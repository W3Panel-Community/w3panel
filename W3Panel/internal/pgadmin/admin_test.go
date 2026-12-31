package pgadmin

import (
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"w3panel/internal/sqlserver"
	"w3panel/internal/tlsconf"
)

const (
	qRole = "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)"
	qDB   = "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)"
)

// sameSQL compare les requêtes reçues à la liste attendue.
func sameSQL(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requêtes reçues :\n%s\nattendues :\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// noneMatch : aucune requête reçue ne contient sub.
func noneMatch(t *testing.T, f *fakePG, subs ...string) {
	t.Helper()
	for _, q := range f.sqls() {
		for _, sub := range subs {
			if strings.Contains(q, sub) {
				t.Fatalf("requête inattendue : %s", q)
			}
		}
	}
}

// config : paramètres enregistrés seulement ; TLS vérifié avec un certificat d'autorité,
// refus d'un certificat illisible, pas de TLS sinon.
func TestConfig(t *testing.T) {
	t.Setenv("PGHOST", "ailleurs.test")
	t.Setenv("PGPASSWORD", "fuite")
	sv := sqlserver.Server{Host: "db.test", Port: 6543, User: "lp", Password: "Pw-1"}
	cfg, err := config(sv, "shop-db")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "db.test" || cfg.Port != 6543 || cfg.User != "lp" || cfg.Password != "Pw-1" || cfg.Database != "shop-db" {
		t.Fatalf("paramètres : %s:%d %s %s", cfg.Host, cfg.Port, cfg.User, cfg.Database)
	}
	if cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 {
		t.Fatal("TLS ou repli inattendu sans certificat d'autorité")
	}
	if cfg.ConnectTimeout != 10*time.Second || cfg.RuntimeParams["application_name"] != "w3panel" {
		t.Fatalf("délai %v, application %q", cfg.ConnectTimeout, cfg.RuntimeParams["application_name"])
	}
	ca, _, err := tlsconf.SelfSigned([]string{"db.test"}, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sv.CA = string(ca)
	cfg, err = config(sv, "postgres")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLSConfig == nil || cfg.TLSConfig.ServerName != "db.test" || cfg.TLSConfig.RootCAs == nil || cfg.TLSConfig.InsecureSkipVerify {
		t.Fatalf("TLS non vérifié : %+v", cfg.TLSConfig)
	}
	sv.CA = "-----BEGIN CERTIFICATE-----\nillisible\n-----END CERTIFICATE-----\n"
	if _, err := config(sv, "postgres"); err == nil {
		t.Fatal("certificat d'autorité illisible accepté")
	}
}

// Open : version lue, moteur, base « postgres », paramètres de connexion transmis.
func TestOpenReadsVersion(t *testing.T) {
	f := newFakePG(t)
	f.version = "160004"
	a := f.open(t)
	if a.Major != 16 || a.Version != "16.4" || a.Engine != sqlserver.EnginePostgreSQL {
		t.Fatalf("version %s (%d), moteur %s", a.Version, a.Major, a.Engine)
	}
	f.mu.Lock()
	p := f.startups[0]
	f.mu.Unlock()
	if p["database"] != "postgres" || p["user"] != "lpadmin" || p["application_name"] != "w3panel" {
		t.Fatalf("démarrage : %v", p)
	}
}

// Open : serveur trop ancien refusé (ErrTooOld) et connexion fermée ; erreurs de lecture
// de version et de connexion propagées.
func TestOpenRefusals(t *testing.T) {
	f := newFakePG(t)
	f.version = "150010"
	if a, err := Open(ctx, f.server()); !errors.Is(err, ErrTooOld) || a != nil || !strings.Contains(err.Error(), "15.10") {
		t.Fatalf("serveur 15 : %v", err)
	}
	waitTerminated(t, f, 1)

	f.setFail("server_version_num", "permission refusée")
	if _, err := Open(ctx, f.server()); err == nil || !strings.Contains(err.Error(), "permission refusée") {
		t.Fatalf("erreur de version : %v", err)
	}
	waitTerminated(t, f, 2)

	sv := f.server()
	sv.CA = "illisible"
	if _, err := Open(ctx, sv); err == nil {
		t.Fatal("certificat illisible accepté")
	}
	// Port fermé : connexion refusée.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	sv = f.server()
	sv.Port = ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if _, err := Open(ctx, sv); err == nil {
		t.Fatal("connexion à un port fermé réussie")
	}
}

// waitTerminated attend que n connexions aient été fermées proprement.
func waitTerminated(t *testing.T, f *fakePG, n int) {
	t.Helper()
	for i := 0; i < 200; i++ {
		f.mu.Lock()
		got := f.terminated
		f.mu.Unlock()
		if got >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("connexion non fermée (%d fermetures, %d attendues)", f.terminated, n)
}

// Databases et HasDatabase : lecture de pg_database, nom passé en paramètre (jamais cité
// dans la requête).
func TestDatabasesAndHasDatabase(t *testing.T) {
	f := newFakePG(t)
	f.dbs["shop-db"], f.dbs["blog"] = true, true
	a := f.open(t)
	list, err := a.Databases(ctx)
	if err != nil || strings.Join(list, ",") != "blog,postgres,shop-db" {
		t.Fatalf("bases : %v, %v", list, err)
	}
	f.reset()
	if ok, err := a.HasDatabase(ctx, "shop-db"); !ok || err != nil {
		t.Fatalf("base existante : %v, %v", ok, err)
	}
	if ok, err := a.HasDatabase(ctx, "x'; DROP DATABASE postgres; --"); ok || err != nil {
		t.Fatalf("base absente : %v, %v", ok, err)
	}
	st := f.stmts()
	if len(st) != 2 || st[1].SQL != qDB || st[1].Args[0] != "x'; DROP DATABASE postgres; --" {
		t.Fatalf("requêtes : %+v", st)
	}
	f.setFail("pg_database", "panne")
	if _, err := a.Databases(ctx); err == nil {
		t.Fatal("Databases : erreur attendue")
	}
	if _, err := a.HasDatabase(ctx, "shop-db"); err == nil {
		t.Fatal("HasDatabase : erreur attendue")
	}
}

// CreateDatabase : rôle propriétaire sans connexion, droits du panneau, base sans accès
// pour PUBLIC, identifiants cités.
func TestCreateDatabaseStatements(t *testing.T) {
	f := newFakePG(t)
	a := f.open(t)
	f.reset()
	if err := a.CreateDatabase(ctx, "shop-db"); err != nil {
		t.Fatal(err)
	}
	sameSQL(t, f.sqls(), []string{
		qRole,
		`CREATE ROLE "shop-db_owner" NOLOGIN`,
		`GRANT "shop-db_owner" TO CURRENT_USER WITH INHERIT TRUE, SET TRUE`,
		`CREATE DATABASE "shop-db" OWNER "shop-db_owner"`,
		`REVOKE ALL ON DATABASE "shop-db" FROM PUBLIC`,
	})
	if st := f.stmts(); st[0].Args[0] != "shop-db_owner" {
		t.Fatalf("rôle cherché : %v", st[0].Args)
	}
	if !f.has(f.roles, "shop-db_owner") || !f.has(f.dbs, "shop-db") {
		t.Fatal("rôle ou base absent")
	}
}

// CreateDatabase : nom invalide refusé sans rien envoyer ; rôle propriétaire existant
// refusé sans rien créer ni supprimer.
func TestCreateDatabaseRefusals(t *testing.T) {
	f := newFakePG(t)
	a := f.open(t)
	f.reset()
	for _, bad := range []string{"", "a", "a_owner", `x"; DROP ROLE lpadmin; --`, "Ünicode", strings.Repeat("a", 58)} {
		if err := a.CreateDatabase(ctx, bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("%q : %v", bad, err)
		}
	}
	if q := f.sqls(); len(q) != 0 {
		t.Fatalf("requêtes envoyées pour un nom invalide : %v", q)
	}
	f.roles["shop-db_owner"] = true
	err := a.CreateDatabase(ctx, "shop-db")
	if !errors.Is(err, ErrRoleExists) || !strings.Contains(err.Error(), "shop-db_owner") {
		t.Fatalf("rôle existant : %v", err)
	}
	sameSQL(t, f.sqls(), []string{qRole})
	if !f.has(f.roles, "shop-db_owner") {
		t.Fatal("rôle préexistant supprimé")
	}
	// Erreur de lecture des rôles : propagée, rien créé.
	f.reset()
	f.setFail("pg_roles", "panne")
	if err := a.CreateDatabase(ctx, "blog"); err == nil {
		t.Fatal("erreur de lecture des rôles ignorée")
	}
	sameSQL(t, f.sqls(), []string{qRole})
}

// CreateDatabase : échec du GRANT, rôle retiré ; échec de la création de la base, base et
// rôle retirés. Le message garde le premier mot de la requête et l'erreur du serveur.
func TestCreateDatabaseCompensation(t *testing.T) {
	f := newFakePG(t)
	a := f.open(t)
	f.reset()
	f.setFail("TO CURRENT_USER", "droit refusé")
	err := a.CreateDatabase(ctx, "shop-db")
	var pgErr *pgconn.PgError
	if err == nil || !strings.HasPrefix(err.Error(), "GRANT : ") || !errors.As(err, &pgErr) || pgErr.Message != "droit refusé" {
		t.Fatalf("erreur : %v", err)
	}
	sameSQL(t, f.sqls(), []string{
		qRole,
		`CREATE ROLE "shop-db_owner" NOLOGIN`,
		`GRANT "shop-db_owner" TO CURRENT_USER WITH INHERIT TRUE, SET TRUE`,
		`DROP ROLE IF EXISTS "shop-db_owner"`,
	})
	if f.has(f.roles, "shop-db_owner") {
		t.Fatal("rôle propriétaire restant")
	}

	f2 := newFakePG(t)
	a2 := f2.open(t)
	f2.reset()
	f2.setFail("CREATE DATABASE", "disque plein")
	if err := a2.CreateDatabase(ctx, "shop-db"); err == nil || !strings.HasPrefix(err.Error(), "CREATE : ") {
		t.Fatalf("erreur : %v", err)
	}
	// CREATE DATABASE en échec : rien n'a été créé, seul le rôle est retiré (G-212).
	sameSQL(t, f2.sqls(), []string{
		qRole,
		`CREATE ROLE "shop-db_owner" NOLOGIN`,
		`GRANT "shop-db_owner" TO CURRENT_USER WITH INHERIT TRUE, SET TRUE`,
		`CREATE DATABASE "shop-db" OWNER "shop-db_owner"`,
		`DROP ROLE IF EXISTS "shop-db_owner"`,
	})
	if f2.has(f2.roles, "shop-db_owner") || f2.has(f2.dbs, "shop-db") {
		t.Fatal("rôle ou base restant après échec")
	}

	// Base du même nom apparue entre HasDatabase et la création (course) : CREATE DATABASE
	// échoue et cette base n'est jamais supprimée (G-212 ; DROP DATABASE … WITH (FORCE) avant).
	f3 := newFakePG(t)
	f3.dbs["shop-db"] = true
	a3 := f3.open(t)
	f3.reset()
	f3.setFail("CREATE DATABASE", "la base existe déjà")
	if err := a3.CreateDatabase(ctx, "shop-db"); err == nil {
		t.Fatal("création acceptée")
	}
	for _, q := range f3.sqls() {
		if strings.HasPrefix(q, "DROP DATABASE") {
			t.Fatalf("base existante supprimée : %q", q)
		}
	}
	if !f3.has(f3.dbs, "shop-db") || f3.has(f3.roles, "shop-db_owner") {
		t.Fatal("base existante perdue ou rôle restant")
	}

	// REVOKE en échec : la base vient d'être créée par cet appel, elle est retirée avec son rôle.
	f4 := newFakePG(t)
	a4 := f4.open(t)
	f4.reset()
	f4.setFail("REVOKE ALL ON DATABASE", "droit refusé")
	if err := a4.CreateDatabase(ctx, "shop-db"); err == nil || !strings.HasPrefix(err.Error(), "REVOKE : ") {
		t.Fatalf("erreur : %v", err)
	}
	q := f4.sqls()
	sameSQL(t, q[len(q)-2:], []string{`DROP DATABASE IF EXISTS "shop-db" WITH (FORCE)`, `DROP ROLE IF EXISTS "shop-db_owner"`})
	if f4.has(f4.roles, "shop-db_owner") || f4.has(f4.dbs, "shop-db") {
		t.Fatal("rôle ou base restant après échec du REVOKE")
	}
}

// DropDatabase : base (connexions coupées) puis rôle propriétaire ; nom invalide refusé.
func TestDropDatabase(t *testing.T) {
	f := newFakePG(t)
	f.dbs["shop-db"], f.roles["shop-db_owner"] = true, true
	a := f.open(t)
	f.reset()
	if err := a.DropDatabase(ctx, "a_b"); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("nom invalide : %v", err)
	}
	if err := a.DropDatabase(ctx, "shop-db"); err != nil {
		t.Fatal(err)
	}
	sameSQL(t, f.sqls(), []string{`DROP DATABASE IF EXISTS "shop-db" WITH (FORCE)`, `DROP ROLE IF EXISTS "shop-db_owner"`})
	// Échec de la suppression de la base : le rôle n'est pas touché.
	f.reset()
	f.setFail("DROP DATABASE", "base utilisée")
	if err := a.DropDatabase(ctx, "blog"); err == nil || !strings.HasPrefix(err.Error(), "DROP : ") {
		t.Fatalf("erreur : %v", err)
	}
	sameSQL(t, f.sqls(), []string{`DROP DATABASE IF EXISTS "blog" WITH (FORCE)`})
}

// CreateUser en lecture-écriture : empreinte SCRAM (jamais le mot de passe), CONNECT,
// appartenance au rôle propriétaire et rôle de session dans la base.
func TestCreateUserReadWrite(t *testing.T) {
	f := newFakePG(t)
	f.dbs["shop-db"] = true
	a := f.open(t)
	f.reset()
	const pw = "Pa'ss\"wo rd-1"
	if err := a.CreateUser(ctx, "shop-rw", pw, sqlserver.PermReadWrite, "shop-db"); err != nil {
		t.Fatal(err)
	}
	q := f.sqls()
	if len(q) != 6 || q[0] != qRole || !strings.HasPrefix(q[1], `CREATE ROLE "shop-rw" LOGIN PASSWORD 'SCRAM-SHA-256$4096:`) || !strings.HasSuffix(q[1], "'") {
		t.Fatalf("requêtes : %v", q)
	}
	sameSQL(t, q[2:], []string{
		`GRANT "shop-rw" TO CURRENT_USER WITH INHERIT TRUE, SET TRUE`,
		`GRANT CONNECT ON DATABASE "shop-db" TO "shop-rw"`,
		`GRANT "shop-db_owner" TO "shop-rw"`,
		`ALTER ROLE "shop-rw" IN DATABASE "shop-db" SET role TO 'shop-db_owner'`,
	})
	for _, s := range f.stmts() {
		if all := s.SQL + " " + strings.Join(s.Args, " "); strings.Contains(all, "Pa'ss") || strings.Contains(all, "Pa''ss") || strings.Contains(all, "wo rd") {
			t.Fatalf("mot de passe en clair envoyé : %s", s.SQL)
		}
		if s.DB != "postgres" {
			t.Fatalf("requête hors de la base postgres : %+v", s)
		}
	}
}

// CreateUser en lecture seule : droits de lecture posés dans la base elle-même, au nom du
// rôle propriétaire (droits par défaut sur les tables futures).
func TestCreateUserReadOnly(t *testing.T) {
	f := newFakePG(t)
	f.dbs["shop-db"] = true
	a := f.open(t)
	f.reset()
	if err := a.CreateUser(ctx, "shop-ro", "Ro-Pass-1234", sqlserver.PermReadOnly, "shop-db"); err != nil {
		t.Fatal(err)
	}
	var main, inDB []string
	for _, s := range f.stmts() {
		switch s.DB {
		case "postgres":
			main = append(main, s.SQL)
		case "shop-db":
			inDB = append(inDB, s.SQL)
		default:
			t.Fatalf("base inattendue : %+v", s)
		}
	}
	if len(main) != 4 || !strings.HasPrefix(main[1], `CREATE ROLE "shop-ro" LOGIN PASSWORD 'SCRAM-SHA-256$`) {
		t.Fatalf("requêtes principales : %v", main)
	}
	noneMatch(t, f, `GRANT "shop-db_owner" TO "shop-ro"`, "SET role TO")
	sameSQL(t, inDB, []string{
		`SET ROLE "shop-db_owner"`,
		`GRANT USAGE ON SCHEMA public TO "shop-ro"`,
		`GRANT SELECT ON ALL TABLES IN SCHEMA public TO "shop-ro"`,
		`GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO "shop-ro"`,
		`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO "shop-ro"`,
		`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON SEQUENCES TO "shop-ro"`,
		`RESET ROLE`,
	})
}

// G-425 : compte temporaire du module MCP, données des tables existantes seulement : ni membre
// du rôle propriétaire (structure), ni droits par défaut.
func TestCreateUserData(t *testing.T) {
	f := newFakePG(t)
	f.dbs["shop-db"] = true
	a := f.open(t)
	f.reset()
	if err := a.CreateUser(ctx, "lpmcp-1", "Data-Pass-1234", sqlserver.PermData, "shop-db"); err != nil {
		t.Fatal(err)
	}
	var inDB []string
	for _, s := range f.stmts() {
		if s.DB == "shop-db" {
			inDB = append(inDB, s.SQL)
		}
	}
	noneMatch(t, f, `GRANT "shop-db_owner" TO "lpmcp-1"`, "SET role TO", "ALTER DEFAULT PRIVILEGES")
	sameSQL(t, inDB, []string{
		`SET ROLE "shop-db_owner"`,
		`GRANT USAGE ON SCHEMA public TO "lpmcp-1"`,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "lpmcp-1"`,
		`GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO "lpmcp-1"`,
		`RESET ROLE`,
	})
}

// G-462 : compte temporaire du module MCP pour les tables, mêmes droits qu'un utilisateur du site
// en lecture et écriture (membre du rôle propriétaire, à qui reviennent les tables créées).
func TestCreateUserTables(t *testing.T) {
	grants := func(perm string) []string {
		f := newFakePG(t)
		f.dbs["shop-db"] = true
		a := f.open(t)
		f.reset()
		if err := a.CreateUser(ctx, "lpmcp-1", "Data-Pass-1234", perm, "shop-db"); err != nil {
			t.Fatal(err)
		}
		return f.sqls()[1:] // sans la requête d'existence, ni l'empreinte du mot de passe ci-dessous
	}
	drop := func(l []string) []string {
		return slices.DeleteFunc(l, func(q string) bool { return strings.HasPrefix(q, "CREATE ROLE") })
	}
	tables := drop(grants(sqlserver.PermTables))
	if !slices.Contains(tables, `GRANT "shop-db_owner" TO "lpmcp-1"`) {
		t.Errorf("sans le rôle propriétaire : %v", tables)
	}
	sameSQL(t, tables, drop(grants(sqlserver.PermReadWrite)))
}

// CreateUser : noms, droits invalides refusés sans rien envoyer ; rôle existant (AM-17)
// refusé sans être recréé ni supprimé.
func TestCreateUserRefusals(t *testing.T) {
	f := newFakePG(t)
	f.dbs["shop-db"] = true
	a := f.open(t)
	f.reset()
	for _, c := range []struct{ user, perm, db string }{
		{"bad_user", sqlserver.PermReadWrite, "shop-db"},
		{`x" SUPERUSER`, sqlserver.PermReadWrite, "shop-db"},
		{"shop-rw", sqlserver.PermReadWrite, "bad_db"},
		{"shop-rw", sqlserver.PermReadWrite, ""},
	} {
		if err := a.CreateUser(ctx, c.user, "Pw-123456", c.perm, c.db); !errors.Is(err, ErrInvalidName) {
			t.Errorf("%+v : %v", c, err)
		}
	}
	for _, perm := range []string{"", "all", "READ-WRITE"} {
		if err := a.CreateUser(ctx, "shop-rw", "Pw-123456", perm, "shop-db"); err == nil || errors.Is(err, ErrInvalidName) {
			t.Errorf("droits %q : %v", perm, err)
		}
	}
	if q := f.sqls(); len(q) != 0 {
		t.Fatalf("requêtes envoyées pour une demande invalide : %v", q)
	}
	f.roles["lpadmin"] = true
	if err := a.CreateUser(ctx, "lpadmin", "Pw-123456", sqlserver.PermReadWrite, "shop-db"); !errors.Is(err, ErrRoleExists) {
		t.Fatalf("rôle existant : %v", err)
	}
	sameSQL(t, f.sqls(), []string{qRole})
	if !f.has(f.roles, "lpadmin") {
		t.Fatal("rôle existant supprimé")
	}
	// Erreur de lecture des rôles : propagée, rien créé.
	f.reset()
	f.setFail("pg_roles", "panne")
	if err := a.CreateUser(ctx, "shop-rw", "Pw-123456", sqlserver.PermReadWrite, "shop-db"); err == nil || errors.Is(err, ErrRoleExists) {
		t.Fatalf("erreur de lecture : %v", err)
	}
	noneMatch(t, f, "CREATE ROLE", "DROP")
}

// CreateUser : un échec après la création du rôle le retire (DropUser) ; en lecture seule,
// l'échec dans la base retire aussi le rôle et ses droits dans la base.
func TestCreateUserCompensation(t *testing.T) {
	f := newFakePG(t)
	f.dbs["shop-db"] = true
	a := f.open(t)
	f.reset()
	f.setFail("GRANT CONNECT", "droit refusé")
	if err := a.CreateUser(ctx, "shop-rw", "Pw-123456", sqlserver.PermReadWrite, "shop-db"); err == nil || !strings.Contains(err.Error(), "droit refusé") {
		t.Fatalf("erreur : %v", err)
	}
	q := f.sqls()
	sameSQL(t, q[len(q)-6:], []string{
		qRole,
		qDB,
		`REASSIGN OWNED BY "shop-rw" TO "shop-db_owner"`,
		`DROP OWNED BY "shop-rw"`,
		`DROP OWNED BY "shop-rw"`,
		`DROP ROLE "shop-rw"`,
	})
	if f.has(f.roles, "shop-rw") {
		t.Fatal("rôle restant après échec")
	}

	f2 := newFakePG(t)
	f2.dbs["shop-db"] = true
	a2 := f2.open(t)
	f2.reset()
	f2.setFail("GRANT SELECT ON ALL TABLES", "schéma verrouillé")
	if err := a2.CreateUser(ctx, "shop-ro", "Pw-123456", sqlserver.PermReadOnly, "shop-db"); err == nil || !strings.Contains(err.Error(), "schéma verrouillé") {
		t.Fatalf("erreur : %v", err)
	}
	if f2.has(f2.roles, "shop-ro") {
		t.Fatal("rôle lecture seule restant après échec")
	}
	noneMatch(t, f2, "ALTER DEFAULT PRIVILEGES")
}

// SuspendUser (G-465) : connexion du rôle bloquée ; rôle absent, rien n'est fait ; nom invalide refusé.
func TestSuspendUser(t *testing.T) {
	f := newFakePG(t)
	a := f.open(t)
	f.reset()
	if err := a.SuspendUser(ctx, "bad_user"); !errors.Is(err, ErrInvalidName) || len(f.sqls()) != 0 {
		t.Fatalf("utilisateur invalide : %v", err)
	}
	if err := a.SuspendUser(ctx, "ghost"); err != nil {
		t.Fatalf("rôle absent : %v", err)
	}
	sameSQL(t, f.sqls(), []string{qRole})
	f.roles["shop-rw"] = true
	f.reset()
	if err := a.SuspendUser(ctx, "shop-rw"); err != nil {
		t.Fatal(err)
	}
	sameSQL(t, f.sqls(), []string{qRole, `ALTER ROLE "shop-rw" NOLOGIN`})
}

// DropUser : rôle absent, rien n'est fait ; base donnée et présente, objets rendus au
// propriétaire dans la base ; base absente, seulement le rôle ; noms invalides refusés.
func TestDropUser(t *testing.T) {
	f := newFakePG(t)
	a := f.open(t)
	f.reset()
	if err := a.DropUser(ctx, "bad_user", ""); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("utilisateur invalide : %v", err)
	}
	if len(f.sqls()) != 0 {
		t.Fatal("requête envoyée pour un nom invalide")
	}
	if err := a.DropUser(ctx, "ghost", "shop-db"); err != nil {
		t.Fatalf("rôle absent : %v", err)
	}
	sameSQL(t, f.sqls(), []string{qRole})

	f.roles["shop-rw"] = true
	f.reset()
	if err := a.DropUser(ctx, "shop-rw", "bad_db"); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("base invalide : %v", err)
	}
	noneMatch(t, f, "DROP")

	f.reset()
	if err := a.DropUser(ctx, "shop-rw", ""); err != nil {
		t.Fatal(err)
	}
	sameSQL(t, f.sqls(), []string{qRole, `DROP OWNED BY "shop-rw"`, `DROP ROLE "shop-rw"`})

	f.roles["shop-rw"] = true
	f.reset()
	if err := a.DropUser(ctx, "shop-rw", "gone-db"); err != nil {
		t.Fatal(err)
	}
	sameSQL(t, f.sqls(), []string{qRole, qDB, `DROP OWNED BY "shop-rw"`, `DROP ROLE "shop-rw"`})

	f.roles["shop-rw"], f.dbs["shop-db"] = true, true
	f.reset()
	if err := a.DropUser(ctx, "shop-rw", "shop-db"); err != nil {
		t.Fatal(err)
	}
	st := f.stmts()
	if len(st) != 6 || st[2].DB != "shop-db" || st[3].DB != "shop-db" || st[4].DB != "postgres" {
		t.Fatalf("bases des requêtes : %+v", st)
	}
	sameSQL(t, f.sqls(), []string{qRole, qDB, `REASSIGN OWNED BY "shop-rw" TO "shop-db_owner"`, `DROP OWNED BY "shop-rw"`, `DROP OWNED BY "shop-rw"`, `DROP ROLE "shop-rw"`})
}

// DropUser : erreurs propagées (lecture des rôles, des bases, réassignation) ; le rôle
// n'est pas supprimé si ses objets n'ont pas pu être rendus.
func TestDropUserErrors(t *testing.T) {
	f := newFakePG(t)
	f.roles["shop-rw"], f.dbs["shop-db"] = true, true
	a := f.open(t)
	for _, fail := range []string{"pg_roles", "pg_database", "REASSIGN OWNED"} {
		f.mu.Lock()
		f.fail = map[string]string{fail: "panne " + fail}
		f.mu.Unlock()
		if err := a.DropUser(ctx, "shop-rw", "shop-db"); err == nil || !strings.Contains(err.Error(), "panne "+fail) {
			t.Errorf("%s : %v", fail, err)
		}
		if !f.has(f.roles, "shop-rw") {
			t.Fatalf("%s : rôle supprimé malgré l'erreur", fail)
		}
	}
}

// ReplaceUser : suppression puis recréation ; un échec de la suppression arrête tout.
func TestReplaceUser(t *testing.T) {
	f := newFakePG(t)
	f.roles["shop-rw"], f.dbs["shop-db"] = true, true
	a := f.open(t)
	f.reset()
	if err := a.ReplaceUser(ctx, "shop-rw", "New-Pass-1", sqlserver.PermReadWrite, "shop-db"); err != nil {
		t.Fatal(err)
	}
	q := f.sqls()
	if len(q) < 8 || q[5] != `DROP ROLE "shop-rw"` || !strings.HasPrefix(q[7], `CREATE ROLE "shop-rw" LOGIN PASSWORD 'SCRAM-SHA-256$`) {
		t.Fatalf("requêtes : %v", q)
	}
	if !f.has(f.roles, "shop-rw") {
		t.Fatal("rôle non recréé")
	}
	f.reset()
	f.setFail("REASSIGN OWNED", "panne")
	if err := a.ReplaceUser(ctx, "shop-rw", "New-Pass-2", sqlserver.PermReadWrite, "shop-db"); err == nil {
		t.Fatal("erreur de suppression ignorée")
	}
	noneMatch(t, f, "CREATE ROLE")
}
