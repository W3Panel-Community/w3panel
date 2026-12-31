package mysqladmin

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
)

// recorder enregistre les requêtes au lieu de les exécuter (aucun serveur touché).
type recorder struct {
	queries []string
	args    [][]any
}

func (r *recorder) ExecContext(_ context.Context, q string, args ...any) (sql.Result, error) {
	r.queries = append(r.queries, q)
	r.args = append(r.args, args)
	return nil, nil
}

func (r *recorder) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	return nil, errors.New("non utilisé")
}

var ctx = context.Background()

func TestCreateUserStatements(t *testing.T) {
	// ARC-17 (audit du 3 déc. 2026) : plafond de connexions simultanées posé sur tout utilisateur
	// créé, en lecture seule aussi ; 0 (ou hors des bornes) : sans plafond.
	for _, tc := range []struct {
		engine, version, perm string
		maxConn               int
		want                  []string
	}{
		{EngineMySQL, "8.0", PermReadWrite, 30, []string{
			"CREATE USER ?@'%' IDENTIFIED WITH mysql_native_password BY ?",
			"GRANT USAGE ON *.* TO ?@'%'",
			"GRANT " + readWritePrivileges + " ON `shop-db`.* TO ?@'%'",
			"ALTER USER ?@'%' REQUIRE NONE WITH MAX_QUERIES_PER_HOUR 0 MAX_CONNECTIONS_PER_HOUR 0 MAX_UPDATES_PER_HOUR 0 MAX_USER_CONNECTIONS 30",
			"FLUSH PRIVILEGES"}},
		{EngineMySQL, "8.4", PermReadWrite, -5, []string{
			"CREATE USER ?@'%' IDENTIFIED BY ?",
			"GRANT USAGE ON *.* TO ?@'%'",
			"GRANT " + readWritePrivileges + " ON `shop-db`.* TO ?@'%'",
			"ALTER USER ?@'%' REQUIRE NONE WITH MAX_QUERIES_PER_HOUR 0 MAX_CONNECTIONS_PER_HOUR 0 MAX_UPDATES_PER_HOUR 0 MAX_USER_CONNECTIONS 0",
			"FLUSH PRIVILEGES"}},
		{EngineMySQL, "8.4", PermReadOnly, 0, []string{
			"CREATE USER ?@'%' IDENTIFIED BY ?",
			"GRANT USAGE ON *.* TO ?@'%'",
			"GRANT SELECT ON `shop-db`.* TO ?@'%'",
			"ALTER USER ?@'%' WITH MAX_USER_CONNECTIONS 0",
			"FLUSH PRIVILEGES"}},
		// G-425 : compte temporaire du module MCP, données seulement (ni structure, ni procédures).
		{EngineMariaDB, "11.8", PermData, 30, []string{
			"CREATE USER ?@'%' IDENTIFIED BY ?",
			"GRANT USAGE ON *.* TO ?@'%'",
			"GRANT SELECT, INSERT, UPDATE, DELETE ON `shop-db`.* TO ?@'%'",
			"ALTER USER ?@'%' WITH MAX_USER_CONNECTIONS 1",
			"FLUSH PRIVILEGES"}},
		// G-462 : même compte pour les tables ; ni vues, ni procédures, ni déclencheurs, ni GRANT.
		{EngineMariaDB, "11.8", PermTables, 30, []string{
			"CREATE USER ?@'%' IDENTIFIED BY ?",
			"GRANT USAGE ON *.* TO ?@'%'",
			"GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER ON `shop-db`.* TO ?@'%'",
			"ALTER USER ?@'%' WITH MAX_USER_CONNECTIONS 1",
			"FLUSH PRIVILEGES"}},
		{EngineMariaDB, "10.11", PermReadOnly, 30, []string{
			"CREATE USER ?@'%' IDENTIFIED BY ?",
			"GRANT USAGE ON *.* TO ?@'%'",
			"GRANT SELECT ON `shop-db`.* TO ?@'%'",
			"ALTER USER ?@'%' WITH MAX_USER_CONNECTIONS 30",
			"FLUSH PRIVILEGES"}},
	} {
		r := &recorder{}
		a := &Admin{DB: r, Engine: tc.engine, Version: tc.version, MaxUserConnections: tc.maxConn}
		if err := a.CreateUser(ctx, "shop-user", "p'a\\ss\"word", tc.perm, "shop-db"); err != nil {
			t.Fatal(err)
		}
		if strings.Join(r.queries, "\n") != strings.Join(tc.want, "\n") {
			t.Errorf("%s %s :\n%s", tc.engine, tc.version, strings.Join(r.queries, "\n"))
		}
		// Le mot de passe n'est jamais dans le texte de la requête.
		for _, q := range r.queries {
			if strings.Contains(q, "p'a") {
				t.Fatal("mot de passe dans la requête")
			}
		}
		if r.args[0][0] != "shop-user" || r.args[0][1] != "p'a\\ss\"word" {
			t.Fatalf("paramètres : %v", r.args[0])
		}
	}
}

func TestNamesValidated(t *testing.T) {
	a := &Admin{DB: &recorder{}, Engine: EngineMySQL, Version: "8.0"}
	for _, bad := range []string{"", "1abc", "a", "a`b", "a b", "a;drop", "été", strings.Repeat("a", 65)} {
		if err := a.CreateDatabase(ctx, bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("base %q acceptée", bad)
		}
		if err := a.SuspendUser(ctx, bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("SuspendUser(%q) : %v", bad, err)
		}
		if err := a.DropUser(ctx, bad, "db"); !errors.Is(err, ErrInvalidName) {
			t.Errorf("utilisateur %q accepté", bad)
		}
	}
	r := &recorder{}
	a.DB = r
	a.CreateDatabase(ctx, "Shop-1")
	a.DropDatabase(ctx, "shop1")
	a.DropUser(ctx, "u-1", "db")
	want := "CREATE DATABASE IF NOT EXISTS `Shop-1`\nDROP DATABASE IF EXISTS `shop1`\nDROP USER IF EXISTS ?@'%'\nFLUSH PRIVILEGES"
	if got := strings.Join(r.queries, "\n"); got != want {
		t.Fatalf("requêtes :\n%s", got)
	}
}

// Essai contre un vrai serveur, seulement si une base de test est désignée explicitement
// (W3PANEL_TEST_MYSQL : hôte:port:utilisateur:mot de passe d'un serveur jetable).
func TestAgainstRealServerOptIn(t *testing.T) {
	spec := os.Getenv("W3PANEL_TEST_MYSQL")
	if spec == "" {
		t.Skip("W3PANEL_TEST_MYSQL non défini : aucun serveur touché")
	}
	p := strings.SplitN(spec, ":", 4)
	if len(p) != 4 {
		t.Fatal("format attendu hôte:port:utilisateur:mot de passe")
	}
	var port int
	for _, c := range p[1] {
		port = port*10 + int(c-'0')
	}
	a, err := Open(ctx, Server{Host: p[0], Port: port, User: p[2], Password: p[3]})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	const db, other, user = "w3panel-test-db", "w3panel-test-other", "w3panel-test-user"
	defer a.DropDatabase(ctx, db)
	defer a.DropDatabase(ctx, other)
	defer a.DropUser(ctx, user, "")
	for _, name := range []string{db, other} {
		if err := a.CreateDatabase(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _ := a.HasDatabase(ctx, db); !ok {
		t.Fatal("base non créée")
	}
	// TST-6 (G-383) : droits réellement donnés par le serveur, pas seulement le texte des
	// requêtes. Lecture-écriture (compte d'un site, compte temporaire d'import) : sa base
	// seulement, jamais une autre ; lecture seule : aucune écriture.
	const pass = "p'a\\ss\"word-123"
	if err := a.CreateUser(ctx, user, pass, PermReadWrite, db); err != nil {
		t.Fatal(err)
	}
	as := func(password string) *Admin {
		t.Helper()
		u, err := Open(ctx, Server{Host: p[0], Port: port, User: user, Password: password})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { u.Close() })
		return u
	}
	rw := as(pass)
	if _, err := rw.DB.ExecContext(ctx, "CREATE TABLE `"+db+"`.t (i INT)"); err != nil {
		t.Fatalf("écriture refusée dans sa base : %v", err)
	}
	for _, q := range []string{"CREATE TABLE `" + other + "`.t (i INT)", "SELECT COUNT(*) FROM `" + other + "`.t", "SELECT COUNT(*) FROM mysql.user"} {
		if _, err := rw.DB.ExecContext(ctx, q); err == nil {
			t.Errorf("accès hors de sa base accepté : %s", q)
		}
	}
	if err := a.ReplaceUser(ctx, user, "autre-mot-de-passe", PermReadOnly, db); err != nil {
		t.Fatal(err)
	}
	ro := as("autre-mot-de-passe")
	if _, err := ro.DB.ExecContext(ctx, "SELECT COUNT(*) FROM `"+db+"`.t"); err != nil {
		t.Fatalf("lecture refusée : %v", err)
	}
	if _, err := ro.DB.ExecContext(ctx, "INSERT INTO `"+db+"`.t VALUES (1)"); err == nil {
		t.Error("écriture acceptée en lecture seule")
	}
	// G-465 : utilisateur sans base : plus aucun droit, compte bloqué, connexion ouverte coupée ;
	// rejouable, et sans effet sur un compte absent.
	for range 2 {
		if err := a.SuspendUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.SuspendUser(ctx, "w3panel-test-none"); err != nil {
		t.Fatalf("compte absent : %v", err)
	}
	grants, err := a.DB.QueryContext(ctx, "SHOW GRANTS FOR ?@'%'", user)
	if err != nil {
		t.Fatal(err)
	}
	for grants.Next() {
		var g string
		if err := grants.Scan(&g); err != nil || !strings.HasPrefix(g, "GRANT USAGE ON *.* ") {
			t.Errorf("droit restant : %s %v", g, err)
		}
	}
	grants.Close()
	if _, err := Open(ctx, Server{Host: p[0], Port: port, User: user, Password: "autre-mot-de-passe"}); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("compte non bloqué : %v", err)
	}
	if err := a.ReplaceUser(ctx, user, "autre-mot-de-passe", PermReadOnly, db); err != nil {
		t.Fatal(err)
	}
	if _, err := as("autre-mot-de-passe").DB.ExecContext(ctx, "SELECT COUNT(*) FROM `"+db+"`.t"); err != nil {
		t.Errorf("compte non rendu : %v", err)
	}
	// G-451 : base d'un Staging, comme celle de la production ; taille d'une base.
	const like = "w3panel-test-like"
	defer a.DropDatabase(ctx, like)
	if _, err := a.DB.ExecContext(ctx, "ALTER DATABASE `"+db+"` CHARACTER SET latin1 COLLATE latin1_general_ci"); err != nil {
		t.Fatal(err)
	}
	if err := a.CreateDatabaseLike(ctx, like, db); err != nil {
		t.Fatal(err)
	}
	rows, err := a.DB.QueryContext(ctx, "SELECT DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = ?", like)
	if err != nil {
		t.Fatal(err)
	}
	var collation string
	if rows.Next() {
		rows.Scan(&collation)
	}
	rows.Close()
	if collation != "latin1_general_ci" {
		t.Errorf("interclassement %q", collation)
	}
	if err := a.CreateDatabaseLike(ctx, "w3panel-test-none", "w3panel-absente"); err == nil {
		t.Error("base créée d'après une base absente")
	}
	if n, err := a.DatabaseSize(ctx, db); err != nil || n < 16384 {
		t.Errorf("taille : %d %v", n, err)
	}
	if n, err := a.DatabaseSize(ctx, like); err != nil || n != 0 {
		t.Errorf("taille d'une base vide : %d %v", n, err)
	}
}

// Interclassement à la création d'une base : liste fermée, jeu de caractères déduit, aucune
// valeur hors de la liste dans la requête ; "" : défaut du serveur.
func TestCreateDatabaseCollate(t *testing.T) {
	r := &recorder{}
	a := &Admin{DB: r, Engine: EngineMariaDB, Version: "11.8"}
	for _, c := range []string{"utf8mb4_unicode_ci", "latin1_swedish_ci", ""} {
		if err := a.CreateDatabaseCollate(ctx, "shop", c); err != nil {
			t.Fatal(c, err)
		}
	}
	want := "CREATE DATABASE IF NOT EXISTS `shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci\n" +
		"CREATE DATABASE IF NOT EXISTS `shop` CHARACTER SET latin1 COLLATE latin1_swedish_ci\nCREATE DATABASE IF NOT EXISTS `shop`"
	if got := strings.Join(r.queries, "\n"); got != want {
		t.Fatalf("requêtes :\n%s", got)
	}
	r.queries = nil
	for _, bad := range []string{"utf8mb4_unicode_ci; DROP DATABASE x", "utf8mb4_french_ci", "UTF8MB4_UNICODE_CI"} {
		if err := a.CreateDatabaseCollate(ctx, "shop", bad); err == nil {
			t.Errorf("interclassement %q accepté", bad)
		}
	}
	if err := a.CreateDatabaseCollate(ctx, "a`b", "utf8mb4_bin"); !errors.Is(err, ErrInvalidName) {
		t.Error("nom invalide accepté")
	}
	if len(r.queries) != 0 {
		t.Fatalf("requête lancée pour une saisie refusée : %v", r.queries)
	}
}

// G-310 : dans un GRANT, « _ » et « % » sont des jokers de MySQL ; échappés par précaution,
// même si les noms permis n'en contiennent pas.
func TestGrantEscapesWildcards(t *testing.T) {
	if got := grantDB(`a_b%c\d`); got != "`a\\_b\\%c\\\\d`" {
		t.Fatalf("%s", got)
	}
	r := &recorder{}
	a := &Admin{DB: r, Engine: EngineMariaDB, Version: "11.8"}
	if err := a.CreateUser(ctx, "lp-toto-com-wpuser", "Pw-123456789", PermReadWrite, "lp-toto-com-wp"); err != nil {
		t.Fatal(err)
	}
	if want := "GRANT " + readWritePrivileges + " ON `lp-toto-com-wp`.* TO ?@'%'"; r.queries[2] != want {
		t.Fatalf("%s", r.queries[2])
	}
}

// failingRecorder : comme recorder, mais la requête qui commence par failOn échoue.
type failingRecorder struct {
	recorder
	failOn string
}

func (r *failingRecorder) ExecContext(c context.Context, q string, args ...any) (sql.Result, error) {
	r.recorder.ExecContext(c, q, args...)
	if strings.HasPrefix(q, r.failOn) {
		return nil, errors.New("refusé")
	}
	return nil, nil
}

// LP-AUDIT-220 : compte créé puis droit refusé : le compte est retiré (il restait sur le serveur
// avec un mot de passe connu du client) ; échec du CREATE USER lui-même : rien à retirer.
func TestCreateUserDropsPartialAccount(t *testing.T) {
	r := &failingRecorder{failOn: "GRANT SELECT"}
	a := &Admin{DB: r, Engine: EngineMariaDB, Version: "11.8"}
	if err := a.CreateUser(ctx, "shopuser", "Pw-123456789", PermReadOnly, "shopdb"); err == nil {
		t.Fatal("échec du droit non rendu")
	}
	if last := r.queries[len(r.queries)-1]; last != "DROP USER IF EXISTS ?@'%'" || r.args[len(r.args)-1][0] != "shopuser" {
		t.Fatalf("compte non retiré : %v", r.queries)
	}
	r = &failingRecorder{failOn: "CREATE USER"}
	a.DB = r
	a.CreateUser(ctx, "shopuser", "Pw-123456789", PermReadOnly, "shopdb")
	if len(r.queries) != 1 {
		t.Fatalf("retrait sans compte créé : %v", r.queries)
	}
}
