package pgadmin

import (
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"

	"w3panel/internal/sqlserver"
)

// Faux serveur PostgreSQL pour les essais : protocole réel (pgproto3) sur une adresse de
// boucle locale, état minimal (rôles, bases) et journal des requêtes reçues. Aucun vrai
// serveur n'est touché.

// pgStmt : requête reçue, avec la base de la connexion et les paramètres.
type pgStmt struct {
	DB   string
	SQL  string
	Args []string
}

type fakePG struct {
	t  *testing.T
	ln net.Listener

	mu         sync.Mutex
	version    string            // réponse à SHOW server_version_num
	roles      map[string]bool   // rôles existants
	dbs        map[string]bool   // bases existantes
	fail       map[string]string // sous-chaîne de requête → message d'erreur du serveur
	log        []pgStmt
	startups   []map[string]string // paramètres de démarrage de chaque connexion
	terminated int                 // connexions fermées proprement (Terminate)
}

func newFakePG(t *testing.T) *fakePG {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePG{t: t, ln: ln, version: "170002", roles: map[string]bool{}, dbs: map[string]bool{"postgres": true}, fail: map[string]string{}}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

// server : paramètres de connexion au faux serveur.
func (f *fakePG) server() sqlserver.Server {
	return sqlserver.Server{Engine: sqlserver.EnginePostgreSQL, Host: "127.0.0.1", Port: f.ln.Addr().(*net.TCPAddr).Port, User: "lpadmin", Password: "Admin-Pw-1"}
}

// open : Admin connecté au faux serveur, fermé en fin d'essai.
func (f *fakePG) open(t *testing.T) *Admin {
	t.Helper()
	a, err := Open(ctx, f.server())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	return a
}

// sqls : requêtes reçues (texte seul), dans l'ordre.
func (f *fakePG) sqls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.log))
	for _, s := range f.log {
		out = append(out, s.SQL)
	}
	return out
}

// stmts : copie du journal.
func (f *fakePG) stmts() []pgStmt {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]pgStmt(nil), f.log...)
}

// reset vide le journal (après Open, par exemple).
func (f *fakePG) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = nil
}

func (f *fakePG) setFail(substr, msg string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail[substr] = msg
}

func (f *fakePG) has(kind map[string]bool, name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return kind[name]
}

// pgResult : réponse à une requête.
type pgResult struct {
	cols []pgproto3.FieldDescription
	rows [][]any // string ou bool
	tag  string
	err  string
}

const (
	oidBool = 16
	oidText = 25
)

func field(name string, oid uint32) pgproto3.FieldDescription {
	return pgproto3.FieldDescription{Name: []byte(name), DataTypeOID: oid, DataTypeSize: -1, TypeModifier: -1}
}

var quotedIdentRe = regexp.MustCompile(`"((?:[^"]|"")*)"`)

// firstIdent : premier identifiant cité d'une requête (guillemets doublés retirés).
func firstIdent(q string) string {
	m := quotedIdentRe.FindStringSubmatch(q)
	if m == nil {
		return ""
	}
	return strings.ReplaceAll(m[1], `""`, `"`)
}

// describe : colonnes du résultat d'une requête (sans l'exécuter).
func describe(q string) []pgproto3.FieldDescription {
	switch {
	case q == "SHOW server_version_num":
		return []pgproto3.FieldDescription{field("server_version_num", oidText)}
	case strings.HasPrefix(q, "SELECT EXISTS"):
		return []pgproto3.FieldDescription{field("exists", oidBool)}
	case strings.HasPrefix(q, "SELECT datname"):
		return []pgproto3.FieldDescription{field("datname", oidText)}
	}
	return nil
}

// run : exécute une requête sur l'état du faux serveur et la journalise.
func (f *fakePG) run(db, q string, args []string) pgResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, pgStmt{DB: db, SQL: q, Args: args})
	for sub, msg := range f.fail {
		if strings.Contains(q, sub) {
			return pgResult{err: msg}
		}
	}
	res := pgResult{cols: describe(q)}
	arg := func() string {
		if len(args) == 0 {
			return ""
		}
		return args[0]
	}
	switch {
	case q == "SHOW server_version_num":
		res.rows, res.tag = [][]any{{f.version}}, "SHOW"
	case strings.Contains(q, "FROM pg_roles WHERE rolname = $1"):
		res.rows, res.tag = [][]any{{f.roles[arg()]}}, "SELECT 1"
	case strings.Contains(q, "FROM pg_database WHERE datname = $1"):
		res.rows, res.tag = [][]any{{f.dbs[arg()]}}, "SELECT 1"
	case strings.HasPrefix(q, "SELECT datname"):
		var names []string
		for n := range f.dbs {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			res.rows = append(res.rows, []any{n})
		}
		res.tag = "SELECT " + strconv.Itoa(len(names))
	case strings.HasPrefix(q, "CREATE ROLE "):
		f.roles[firstIdent(q)], res.tag = true, "CREATE ROLE"
	case strings.HasPrefix(q, "DROP ROLE "):
		delete(f.roles, firstIdent(q))
		res.tag = "DROP ROLE"
	case strings.HasPrefix(q, "CREATE DATABASE "):
		f.dbs[firstIdent(q)], res.tag = true, "CREATE DATABASE"
	case strings.HasPrefix(q, "DROP DATABASE "):
		delete(f.dbs, firstIdent(q))
		res.tag = "DROP DATABASE"
	default:
		res.tag = strings.SplitN(q, " ", 2)[0]
	}
	return res
}

// encode : valeur d'une colonne au format demandé (0 texte, 1 binaire).
func encode(v any, format int16) []byte {
	switch x := v.(type) {
	case bool:
		if format == 1 {
			if x {
				return []byte{1}
			}
			return []byte{0}
		}
		if x {
			return []byte("t")
		}
		return []byte("f")
	case string:
		return []byte(x)
	}
	return nil
}

func formatOf(codes []int16, i int) int16 {
	switch len(codes) {
	case 0:
		return 0
	case 1:
		return codes[0]
	}
	return codes[i]
}

func errorResponse(msg string) *pgproto3.ErrorResponse {
	return &pgproto3.ErrorResponse{Severity: "ERROR", SeverityUnlocalized: "ERROR", Code: "42501", Message: msg}
}

var paramRe = regexp.MustCompile(`\$(\d+)`)

// serve : une connexion du client (démarrage sans authentification, puis requêtes simples
// et étendues).
func (f *fakePG) serve(c net.Conn) {
	defer c.Close()
	be := pgproto3.NewBackend(c, c)
	msg, err := be.ReceiveStartupMessage()
	if err != nil {
		return
	}
	sm, ok := msg.(*pgproto3.StartupMessage)
	if !ok {
		return
	}
	db := sm.Parameters["database"]
	f.mu.Lock()
	f.startups = append(f.startups, sm.Parameters)
	f.mu.Unlock()
	be.Send(&pgproto3.AuthenticationOk{})
	be.Send(&pgproto3.ParameterStatus{Name: "server_version", Value: "17.2"})
	be.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"})
	be.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
	be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{1, 2, 3, 4}})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if be.Flush() != nil {
		return
	}
	type portal struct {
		sql     string
		args    []string
		formats []int16
	}
	stmts := map[string]string{}
	portals := map[string]portal{}
	skip := false // erreur en protocole étendu : messages ignorés jusqu'à Sync
	for {
		msg, err := be.Receive()
		if err != nil {
			return // fin de connexion (io.EOF) ou message illisible
		}
		switch m := msg.(type) {
		case *pgproto3.Terminate:
			f.mu.Lock()
			f.terminated++
			f.mu.Unlock()
			return
		case *pgproto3.Query:
			res := f.run(db, m.String, nil)
			if res.err != "" {
				be.Send(errorResponse(res.err))
			} else {
				if res.cols != nil {
					be.Send(&pgproto3.RowDescription{Fields: res.cols})
					for _, row := range res.rows {
						vals := make([][]byte, len(row))
						for i, v := range row {
							vals[i] = encode(v, 0)
						}
						be.Send(&pgproto3.DataRow{Values: vals})
					}
				}
				be.Send(&pgproto3.CommandComplete{CommandTag: []byte(res.tag)})
			}
			be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		case *pgproto3.Parse:
			if skip {
				continue
			}
			stmts[m.Name] = m.Query
			be.Send(&pgproto3.ParseComplete{})
		case *pgproto3.Describe:
			if skip {
				continue
			}
			if m.ObjectType == 'S' {
				q := stmts[m.Name]
				n := 0
				for _, p := range paramRe.FindAllStringSubmatch(q, -1) {
					if k, _ := strconv.Atoi(p[1]); k > n {
						n = k
					}
				}
				oids := make([]uint32, n)
				for i := range oids {
					oids[i] = oidText
				}
				be.Send(&pgproto3.ParameterDescription{ParameterOIDs: oids})
				if cols := describe(q); cols != nil {
					be.Send(&pgproto3.RowDescription{Fields: cols})
				} else {
					be.Send(&pgproto3.NoData{})
				}
			} else {
				p := portals[m.Name]
				if cols := describe(p.sql); cols != nil {
					for i := range cols {
						cols[i].Format = formatOf(p.formats, i)
					}
					be.Send(&pgproto3.RowDescription{Fields: cols})
				} else {
					be.Send(&pgproto3.NoData{})
				}
			}
		case *pgproto3.Bind:
			if skip {
				continue
			}
			args := make([]string, len(m.Parameters))
			for i, p := range m.Parameters {
				args[i] = string(p)
			}
			portals[m.DestinationPortal] = portal{sql: stmts[m.PreparedStatement], args: args, formats: m.ResultFormatCodes}
			be.Send(&pgproto3.BindComplete{})
		case *pgproto3.Execute:
			if skip {
				continue
			}
			p := portals[m.Portal]
			res := f.run(db, p.sql, p.args)
			if res.err != "" {
				be.Send(errorResponse(res.err))
				skip = true
				continue
			}
			for _, row := range res.rows {
				vals := make([][]byte, len(row))
				for i, v := range row {
					vals[i] = encode(v, formatOf(p.formats, i))
				}
				be.Send(&pgproto3.DataRow{Values: vals})
			}
			be.Send(&pgproto3.CommandComplete{CommandTag: []byte(res.tag)})
		case *pgproto3.Close:
			if !skip {
				be.Send(&pgproto3.CloseComplete{})
			}
		case *pgproto3.Sync:
			skip = false
			be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		case *pgproto3.Flush:
		}
		if be.Flush() != nil {
			return
		}
	}
}
