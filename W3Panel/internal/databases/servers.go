package databases

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"w3panel/internal/mysqladmin"
	"w3panel/internal/pgadmin"
	"w3panel/internal/sqlserver"
	"w3panel/internal/store"
	"w3panel/internal/validate"
)

// Serveurs SQL de l'administration (réglages des serveurs de bases).

// Événements d'audit des serveurs SQL.
const (
	EventServerAdd    = "DATABASE_SERVER_ADD"
	EventServerEdit   = "DATABASE_SERVER_EDIT"
	EventServerDelete = "DATABASE_SERVER_DELETE"
	EventServerChange = "DATABASE_SERVER_CHANGE"
)

// MsgCredentials : connexion d'essai refusée.
const MsgCredentials = "Database Server credentials are not valid."

// DefaultPort : port MySQL/MariaDB proposé par défaut.
const DefaultPort = 3306

// ErrServerInUse : des bases de sites sont rattachées au serveur ; le supprimer effacerait
// leurs fiches (clé étrangère ON DELETE CASCADE) sans toucher aux bases elles-mêmes.
var ErrServerInUse = errors.New("Database Server is used by site databases.")

// ErrCredentials : connexion d'essai refusée (activation d'un serveur).
var ErrCredentials = errors.New(MsgCredentials)

// ServerRow : ligne de database_server (sans le mot de passe).
type ServerRow struct {
	ID              int64
	Host, User      string
	Port            int
	Engine, Version string
	Active, Default bool
	Certificate     string
}

// ServerInput : saisie des formulaires d'ajout et de modification d'un serveur SQL.
// Engine : famille du moteur (sqlserver.FamilyMySQL par défaut, ou FamilyPostgreSQL).
type ServerInput struct {
	Engine, Host, Port, User, Password, Certificate string
}

// Probe : connexion d'essai ; renvoie moteur et version.
type Probe func(ctx context.Context, s mysqladmin.Server) (engine, version string, err error)

// ProbeReal ouvre une vraie connexion avec le pilote du moteur, puis la ferme.
func ProbeReal(ctx context.Context, s mysqladmin.Server) (string, string, error) {
	if s.Family() == sqlserver.FamilyPostgreSQL {
		a, err := pgadmin.Open(ctx, s)
		if err != nil {
			return "", "", err
		}
		defer a.Close()
		return a.Engine, a.Version, nil
	}
	a, err := mysqladmin.Open(ctx, s)
	if err != nil {
		return "", "", err
	}
	defer a.Close()
	return a.Engine, a.Version, nil
}

// probe se connecte au serveur SQL et renvoie son moteur et sa version.
func (s *Service) probe(ctx context.Context, sv mysqladmin.Server) (string, string, error) {
	if s.Probe != nil {
		return s.Probe(ctx, sv)
	}
	return ProbeReal(ctx, sv)
}

const serverColumns = `id, host, user_name, port, engine, version, is_active, is_default, COALESCE(certificate, '')`

// scanServer lit un serveur SQL depuis une ligne de résultat.
func scanServer(row interface{ Scan(...any) error }) (*ServerRow, error) {
	var r ServerRow
	err := row.Scan(&r.ID, &r.Host, &r.User, &r.Port, &r.Engine, &r.Version, &r.Active, &r.Default, &r.Certificate)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &r, err
}

// ListServers : serveurs triés par hôte.
func (s *Service) ListServers(ctx context.Context) ([]ServerRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+serverColumns+` FROM database_server ORDER BY host ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ServerRow
	for rows.Next() {
		r, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// GetServer renvoie un serveur, ou (nil, nil) s'il n'existe pas.
func (s *Service) GetServer(ctx context.Context, id int64) (*ServerRow, error) {
	return scanServer(s.DB.QueryRowContext(ctx, `SELECT `+serverColumns+` FROM database_server WHERE id = ?`, id))
}

var hostRe = regexp.MustCompile(`^(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$`)

// validHost : adresse IP littérale ou nom DNS (le PHP n'exigeait qu'une valeur non vide).
func validHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return !strings.Contains(h, "%")
	}
	return len(h) <= 253 && hostRe.MatchString(h)
}

// SaveServer ajoute (id 0) ou modifie un serveur après une connexion d'essai ; le mot de
// passe est toujours ressaisi et enregistré chiffré. Un serveur modifié garde ses indicateurs
// actif et par défaut (le PHP retirait « par défaut » à chaque modification). Erreurs de
// saisie et connexion refusée : Violations ; id inconnu : ErrNotFound.
func (s *Service) SaveServer(ctx context.Context, id int64, in ServerInput) (Violations, *ServerRow, error) {
	v := Violations{}
	in.Host, in.User, in.Port = strings.TrimSpace(in.Host), strings.TrimSpace(in.User), strings.TrimSpace(in.Port)
	if in.Engine == "" {
		in.Engine = sqlserver.FamilyMySQL
	}
	if !sqlserver.ValidFamily(in.Engine) {
		v.add("engine", validate.MsgChoice)
	}
	in.Certificate = strings.TrimSpace(in.Certificate)
	if in.Host == "" {
		v.add("host", validate.MsgNotBlank)
	} else if !validHost(in.Host) {
		v.add("host", validate.MsgNotValid)
	}
	port, err := strconv.Atoi(in.Port)
	if in.Port == "" {
		v.add("port", validate.MsgNotBlank)
	} else if err != nil || port < 1 || port > 65535 {
		v.add("port", validate.MsgNotValid)
	}
	if in.User == "" {
		v.add("userName", validate.MsgNotBlank)
	}
	if in.Password == "" {
		v.add("password", validate.MsgNotBlank)
	}
	if in.Certificate != "" {
		if !x509.NewCertPool().AppendCertsFromPEM([]byte(in.Certificate)) {
			v.add("certificate", validate.MsgNotValid)
		}
	}
	if len(v) > 0 {
		return v, nil, nil
	}
	// Index unique (host, port, user_name) : signalé comme une erreur de champ (le PHP
	// laissait remonter l'exception de la base).
	var one int
	switch err := s.DB.QueryRowContext(ctx, `SELECT 1 FROM database_server WHERE host = ? AND port = ? AND user_name = ? AND id <> ?`, in.Host, port, in.User, id).Scan(&one); {
	case err == nil:
		v.add("host", MsgExists)
		return v, nil, nil
	case !errors.Is(err, sql.ErrNoRows):
		return nil, nil, err
	}
	probeEngine := sqlserver.EngineMySQL
	if in.Engine == sqlserver.FamilyPostgreSQL {
		probeEngine = sqlserver.EnginePostgreSQL
	}
	engine, version, err := s.probe(ctx, mysqladmin.Server{Engine: probeEngine, Host: in.Host, Port: port, User: in.User, Password: in.Password, CA: in.Certificate})
	if err != nil {
		v.add("host", MsgCredentials)
		return v, nil, nil
	}
	enc, err := s.Cipher.Encrypt(in.Password)
	if err != nil {
		return nil, nil, err
	}
	now := store.FormatTime(s.Now())
	var cert any
	if in.Certificate != "" {
		cert = in.Certificate
	}
	if id == 0 {
		res, err := s.DB.ExecContext(ctx, `INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, certificate, port)
			VALUES (?, ?, 0, 0, ?, ?, ?, ?, ?, ?, ?)`, now, now, engine, version, in.Host, in.User, enc, cert, port)
		if err != nil {
			return nil, nil, err
		}
		if id, err = res.LastInsertId(); err != nil {
			return nil, nil, err
		}
	} else {
		res, err := s.DB.ExecContext(ctx, `UPDATE database_server SET updated_at = ?, engine = ?, version = ?, host = ?, user_name = ?, password = ?, certificate = ?, port = ? WHERE id = ?`,
			now, engine, version, in.Host, in.User, enc, cert, port, id)
		if err != nil {
			return nil, nil, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil, nil, ErrNotFound
		}
	}
	row, err := s.GetServer(ctx, id)
	return nil, row, err
}

// SetActiveServer rend actif le serveur id (celui des nouvelles bases de sa famille de
// moteurs), après une connexion d'essai (ErrCredentials si elle échoue), dans une transaction (le PHP faisait deux écritures séparées). Renvoie l'ancien et
// le nouveau serveur actifs ; (nil, nil) si id est inconnu ou déjà actif.
func (s *Service) SetActiveServer(ctx context.Context, id int64) (*ServerRow, *ServerRow, error) {
	next, err := s.GetServer(ctx, id)
	if err != nil || next == nil || next.Active {
		return nil, nil, err
	}
	sv, err := s.server(ctx, `id = ?`, id)
	if err != nil {
		return nil, nil, err
	}
	if _, _, err := s.probe(ctx, sv.Server); err != nil {
		return nil, nil, ErrCredentials
	}
	var old *ServerRow
	err = s.DB.InTx(ctx, func(tx *sql.Tx) error {
		// Un serveur actif par famille de moteurs (G-052) : seul celui de la même famille est
		// remplacé.
		family := familyCondition(sqlserver.Family(next.Engine))
		var oldID int64
		switch err := tx.QueryRowContext(ctx, `SELECT id FROM database_server WHERE is_active = 1 AND `+family+` ORDER BY id LIMIT 1`).Scan(&oldID); {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		}
		now := store.FormatTime(s.Now())
		if _, err := tx.ExecContext(ctx, `UPDATE database_server SET is_active = (id = ?), updated_at = ? WHERE (is_active = 1 AND `+family+`) OR id = ?`, id, now, id); err != nil {
			return err
		}
		if oldID != 0 {
			old, err = scanServer(tx.QueryRowContext(ctx, `SELECT `+serverColumns+` FROM database_server WHERE id = ?`, oldID))
		}
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	next.Active = true
	return old, next, nil
}

// DeleteServer retire un serveur de la configuration (pas du serveur distant). Un serveur
// actif ou par défaut est ignoré (nil, comme le PHP) ; un serveur portant des bases de sites,
// ou des utilisateurs SQL sans base (G-465), est refusé (ErrServerInUse).
func (s *Service) DeleteServer(ctx context.Context, id int64) (*ServerRow, error) {
	var deleted *ServerRow
	err := s.DB.InTx(ctx, func(tx *sql.Tx) error {
		r, err := scanServer(tx.QueryRowContext(ctx, `SELECT `+serverColumns+` FROM database_server WHERE id = ?`, id))
		if err != nil || r == nil || r.Active || r.Default {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM "database" WHERE database_server_id = ?1) + (SELECT COUNT(*) FROM w3panel_database_free_user WHERE database_server_id = ?1)`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrServerInUse
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM database_server WHERE id = ?`, id); err != nil {
			return err
		}
		deleted = r
		return nil
	})
	return deleted, err
}

// ServerByID : serveur SQL id, mot de passe déchiffré (ErrNoServer s'il n'existe pas).
func (s *Service) ServerByID(ctx context.Context, id int64) (*Server, error) {
	return s.server(ctx, `id = ?`, id)
}

// ClientOptions : fichier d'options [client] de mysqldump (identifiants passés par l'entrée
// standard, jamais en argument ni dans un fichier temporaire comme le faisait le PHP).
// Valeurs entre guillemets, « \ » et « " » échappés ; caractère de contrôle refusé.
// Si le serveur a un certificat d'autorité, il suit le fichier d'options, réécrit en blocs
// PEM propres : les scripts w3panel-db-export et w3panel-db-import le séparent à la première
// ligne « -----BEGIN » et le passent au client avec vérification du serveur (L93).
// Serveur de la machine (sqlserver.Server.Local, G-508) : « socket » à la place de « port ».
func ClientOptions(sv mysqladmin.Server) ([]byte, error) {
	var b strings.Builder
	b.WriteString("[client]\n")
	where := [2][2]string{{"host", sv.Host}, {"port", strconv.Itoa(sv.Port)}}
	if sv.Local() {
		where = [2][2]string{{"host", "localhost"}, {"socket", sqlserver.MySQLSocket()}}
	}
	for _, kv := range [][2]string{where[0], where[1], {"user", sv.User}, {"password", sv.Password}} {
		if strings.IndexFunc(kv[1], func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return nil, errors.New("valeur de connexion SQL invalide (caractère de contrôle)")
		}
		b.WriteString(kv[0] + "=\"" + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(kv[1]) + "\"\n")
	}
	if strings.TrimSpace(sv.CA) != "" {
		ca, err := normalizeCA(sv.CA)
		if err != nil {
			return nil, err
		}
		b.Write(ca)
	}
	return []byte(b.String()), nil
}

// PGConnInput : entrée standard des scripts w3panel-pg-export et w3panel-pg-import
// (G-052) : hôte, port, utilisateur et mot de passe, une ligne chacun, puis le certificat
// d'autorité facultatif (réencodé). Serveur de la machine (G-508) : dossier du socket à la place de
// l'hôte. Caractère de contrôle refusé (aucune ligne ne peut en
// cacher une autre).
func PGConnInput(sv mysqladmin.Server) ([]byte, error) {
	var b strings.Builder
	host := sv.Host
	if sv.Local() {
		host = sqlserver.PostgreSQLSocketDir()
	}
	for _, v := range []string{host, strconv.Itoa(sv.Port), sv.User, sv.Password} {
		if v == "" || strings.IndexFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return nil, errors.New("valeur de connexion SQL invalide (vide ou caractère de contrôle)")
		}
		b.WriteString(v + "\n")
	}
	if strings.TrimSpace(sv.CA) != "" {
		ca, err := normalizeCA(sv.CA)
		if err != nil {
			return nil, err
		}
		b.Write(ca)
	}
	return []byte(b.String()), nil
}

// ConnInput : entrée standard des scripts de dump selon le moteur du serveur
// (ClientOptions pour MySQL/MariaDB, PGConnInput pour PostgreSQL).
func ConnInput(sv mysqladmin.Server) ([]byte, error) {
	if sv.Family() == sqlserver.FamilyPostgreSQL {
		return PGConnInput(sv)
	}
	return ClientOptions(sv)
}

// normalizeCA ne garde que les certificats lisibles du PEM, réencodés : aucun autre texte ne
// peut se glisser dans l'entrée standard des scripts.
func normalizeCA(text string) ([]byte, error) {
	var out []byte
	rest := []byte(text)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			continue
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
	}
	if len(out) == 0 {
		return nil, errors.New("certificat d'autorité du serveur SQL illisible")
	}
	return out, nil
}
