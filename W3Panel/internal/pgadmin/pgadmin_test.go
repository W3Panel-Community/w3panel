package pgadmin

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	osexec "os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"w3panel/internal/sqlserver"
)

var ctx = context.Background()

// Noms refusés avant tout envoi au serveur : motif des entités, longueur (suffixe compris).
func TestCheckName(t *testing.T) {
	for _, ok := range []string{"ab", "site-db", "lp-toto-com-wp", strings.Repeat("a", 57)} {
		if err := checkName(ok); err != nil {
			t.Errorf("%q refusé : %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a", "1ab", "a_b", "a_owner", `a"b`, "a b", "a;drop", strings.Repeat("a", 58)} {
		if err := checkName(bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("%q accepté", bad)
		}
	}
	if OwnerRole("shop-db") != "shop-db_owner" {
		t.Fatal(OwnerRole("shop-db"))
	}
	if ident(`a"b`) != `"a""b"` || literal("o'k") != "'o''k'" {
		t.Fatal("citation")
	}
}

// Empreinte SCRAM-SHA-256 au format stocké par PostgreSQL ; sel aléatoire ; mot de passe
// absent de l'empreinte. La validité réelle est vérifiée par TestRealServer (connexion).
func TestScramVerifier(t *testing.T) {
	re := regexp.MustCompile(`^SCRAM-SHA-256\$4096:([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+):([A-Za-z0-9+/=]+)$`)
	a, err := scramVerifier("Secret-Pw-1")
	if err != nil {
		t.Fatal(err)
	}
	m := re.FindStringSubmatch(a)
	if m == nil {
		t.Fatalf("format : %s", a)
	}
	for i, n := range map[int]int{1: 16, 2: 32, 3: 32} {
		if b, _ := base64.StdEncoding.DecodeString(m[i]); len(b) != n {
			t.Errorf("partie %d : %d octets", i, len(b))
		}
	}
	b, _ := scramVerifier("Secret-Pw-1")
	if a == b || strings.Contains(a, "Secret") {
		t.Fatal("sel non aléatoire ou mot de passe visible")
	}
	x, _ := scramVerifierWithSalt("Secret-Pw-1", []byte("0123456789abcdef"))
	y, _ := scramVerifierWithSalt("Secret-Pw-1", []byte("0123456789abcdef"))
	if x != y {
		t.Fatal("empreinte non déterministe à sel égal")
	}
}

// TestRealServer : essai contre un vrai PostgreSQL jetable (W3PANEL_TEST_PG :
// hôte:port:utilisateur:mot de passe d'un compte CREATEDB CREATEROLE, non superutilisateur).
func TestRealServer(t *testing.T) {
	spec := os.Getenv("W3PANEL_TEST_PG")
	if spec == "" {
		t.Skip("W3PANEL_TEST_PG non défini : aucun serveur touché")
	}
	parts := strings.SplitN(spec, ":", 4)
	port, _ := strconv.Atoi(parts[1])
	sv := sqlserver.Server{Engine: sqlserver.EnginePostgreSQL, Host: parts[0], Port: port, User: parts[2], Password: parts[3]}
	a, err := Open(ctx, sv)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if a.Major < MinMajor || a.Engine != sqlserver.EnginePostgreSQL {
		t.Fatalf("version %s, moteur %s", a.Version, a.Engine)
	}
	const dbA, dbB = "lp-test-a", "lp-test-b"
	cleanup := func() {
		for _, u := range []string{"lp-a-rw", "lp-a-ro", "lp-b-rw"} {
			_ = a.DropUser(ctx, u, "")
		}
		_ = a.DropDatabase(ctx, dbA)
		_ = a.DropDatabase(ctx, dbB)
	}
	cleanup()
	defer cleanup()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(a.CreateDatabase(ctx, dbA))
	must(a.CreateDatabase(ctx, dbB))
	if ok, _ := a.HasDatabase(ctx, dbA); !ok {
		t.Fatal("base absente")
	}
	if err := a.CreateDatabase(ctx, dbA); err == nil {
		t.Fatal("base créée deux fois")
	}
	if n, err := a.DatabaseSize(ctx, dbA); err != nil || n < 1<<20 { // G-451
		t.Fatalf("taille : %d %v", n, err)
	}
	must(a.CreateUser(ctx, "lp-a-rw", "Rw-Pass-1234", sqlserver.PermReadWrite, dbA))
	// AM-17 : un rôle qui existe déjà (ici le compte d'administration lui-même, puis un
	// utilisateur d'une base) n'est ni recréé ni supprimé par la compensation.
	for _, existing := range []string{sv.User, "lp-a-rw"} {
		if err := a.CreateUser(ctx, existing, "Autre-Pass-1234", sqlserver.PermReadWrite, dbA); !errors.Is(err, ErrRoleExists) {
			t.Fatalf("rôle existant %s : %v", existing, err)
		}
		if ok, err := a.roleExists(ctx, existing); err != nil || !ok {
			t.Fatalf("rôle existant %s supprimé par la compensation : %v", existing, err)
		}
	}
	if _, err := a.Databases(ctx); err != nil {
		t.Fatalf("le compte d'administration ne répond plus : %v", err)
	}
	must(a.CreateUser(ctx, "lp-a-ro", "Ro-Pass-1234", sqlserver.PermReadOnly, dbA))
	must(a.CreateUser(ctx, "lp-b-rw", "Rw-Pass-5678", sqlserver.PermReadWrite, dbB))

	connect := func(user, pw, db string) (*pgx.Conn, error) {
		cfg, _ := config(sqlserver.Server{Host: sv.Host, Port: sv.Port, User: user, Password: pw}, db)
		return pgx.ConnectConfig(ctx, cfg)
	}
	execAs := func(c *pgx.Conn, q string) error { _, err := c.Exec(ctx, q); return err }

	// Lecture-écriture : tables créées au nom du propriétaire de la base.
	rw, err := connect("lp-a-rw", "Rw-Pass-1234", dbA)
	must(err)
	must(execAs(rw, "CREATE TABLE t1 (i int)"))
	must(execAs(rw, "INSERT INTO t1 VALUES (1)"))
	var owner string
	must(rw.QueryRow(ctx, "SELECT tableowner FROM pg_tables WHERE tablename = 't1'").Scan(&owner))
	if owner != OwnerRole(dbA) {
		t.Fatalf("propriétaire de t1 : %s", owner)
	}
	// Mauvais mot de passe : refusé (empreinte SCRAM réellement vérifiée par le serveur).
	if c, err := connect("lp-a-rw", "faux", dbA); err == nil {
		c.Close(ctx)
		t.Fatal("mauvais mot de passe accepté")
	}
	// Lecture seule : SELECT, y compris sur une table créée après l'utilisateur ; ni écriture
	// ni création.
	must(execAs(rw, "CREATE TABLE t2 (i int)"))
	ro, err := connect("lp-a-ro", "Ro-Pass-1234", dbA)
	must(err)
	for _, q := range []string{"SELECT * FROM t1", "SELECT * FROM t2"} {
		if err := execAs(ro, q); err != nil {
			t.Errorf("lecture seule, %s : %v", q, err)
		}
	}
	for _, q := range []string{"INSERT INTO t1 VALUES (2)", "CREATE TABLE t3 (i int)", "DROP TABLE t1", "SET ROLE \"lp-test-a_owner\""} {
		if err := execAs(ro, q); err == nil {
			t.Errorf("lecture seule, %s accepté", q)
		}
	}
	ro.Close(ctx)
	// Cloisonnement : l'utilisateur d'un autre site ne se connecte pas à la base.
	if c, err := connect("lp-b-rw", "Rw-Pass-5678", dbA); err == nil {
		c.Close(ctx)
		t.Fatal("utilisateur d'un autre site connecté à la base")
	}
	// Changement de droits : rw devenu ro n'écrit plus ; ses tables restent à la base.
	rw.Close(ctx)
	must(a.ReplaceUser(ctx, "lp-a-rw", "Rw-Pass-9999", sqlserver.PermReadOnly, dbA))
	rw, err = connect("lp-a-rw", "Rw-Pass-9999", dbA)
	must(err)
	if err := execAs(rw, "INSERT INTO t1 VALUES (3)"); err == nil {
		t.Error("écriture après passage en lecture seule")
	}
	if err := execAs(rw, "SELECT * FROM t1"); err != nil {
		t.Errorf("lecture : %v", err)
	}
	// Suppression d'un utilisateur, puis de la base malgré une connexion ouverte.
	must(a.DropUser(ctx, "lp-a-ro", dbA))
	if ok, _ := a.roleExists(ctx, "lp-a-ro"); ok {
		t.Fatal("rôle lp-a-ro restant")
	}
	must(a.DropDatabase(ctx, dbA))
	rw.Close(ctx)
	if ok, _ := a.HasDatabase(ctx, dbA); ok {
		t.Fatal("base restante")
	}
	if ok, _ := a.roleExists(ctx, OwnerRole(dbA)); ok {
		t.Fatal("rôle propriétaire restant")
	}
	must(a.DropUser(ctx, "lp-a-rw", dbA)) // base déjà supprimée
	if ok, _ := a.roleExists(ctx, "lp-a-rw"); ok {
		t.Fatal("rôle lp-a-rw restant")
	}
}

// TestRealDumpRestore : export par pg_dump (options de w3panel-pg-export, compte du
// panneau) puis import par psql (options de w3panel-pg-import, compte temporaire en
// lecture-écriture) dans une autre base. W3PANEL_TEST_PG et W3PANEL_TEST_PG_BIN (dossier
// de pg_dump et psql) requis.
func TestRealDumpRestore(t *testing.T) {
	spec, bin := os.Getenv("W3PANEL_TEST_PG"), os.Getenv("W3PANEL_TEST_PG_BIN")
	if spec == "" || bin == "" {
		t.Skip("W3PANEL_TEST_PG ou W3PANEL_TEST_PG_BIN non défini")
	}
	parts := strings.SplitN(spec, ":", 4)
	port, _ := strconv.Atoi(parts[1])
	sv := sqlserver.Server{Engine: sqlserver.EnginePostgreSQL, Host: parts[0], Port: port, User: parts[2], Password: parts[3]}
	a, err := Open(ctx, sv)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	const src, dst = "lp-dump-src", "lp-dump-dst"
	cleanup := func() {
		for _, u := range []string{"lp-dump-rw", "lp-dump-imp"} {
			_ = a.DropUser(ctx, u, "")
		}
		_ = a.DropDatabase(ctx, src)
		_ = a.DropDatabase(ctx, dst)
	}
	cleanup()
	defer cleanup()
	for _, db := range []string{src, dst} {
		if err := a.CreateDatabase(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.CreateUser(ctx, "lp-dump-rw", "Rw-Pass-1234", sqlserver.PermReadWrite, src); err != nil {
		t.Fatal(err)
	}
	cfg, _ := config(sqlserver.Server{Host: sv.Host, Port: sv.Port, User: "lp-dump-rw", Password: "Rw-Pass-1234"}, src)
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"CREATE TABLE produits (id serial PRIMARY KEY, nom text)", "INSERT INTO produits (nom) VALUES ('a'), ('b'), ('c')"} {
		if _, err := c.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	c.Close(ctx)
	env := func(user, pw string) []string {
		return append(os.Environ(), "PGPASSWORD="+pw, "PGSSLMODE=disable", "PGCONNECT_TIMEOUT=10")
	}
	dump := osexec.Command(bin+"/pg_dump", "--no-password", "--no-owner", "--no-privileges", "--clean", "--if-exists", "--format=plain", "-h", sv.Host, "-p", parts[1], "-U", sv.User, "-d", src)
	dump.Env = env(sv.User, sv.Password)
	out, err := dump.Output()
	if err != nil {
		t.Fatalf("pg_dump : %v", err)
	}
	if strings.Contains(string(out), "OWNER TO") || strings.Contains(string(out), "GRANT ") {
		t.Fatal("dump avec propriétaires ou droits")
	}
	// Import : compte temporaire en lecture-écriture sur la base cible (ImportAccount).
	if err := a.CreateUser(ctx, "lp-dump-imp", "Imp-Pass-1234", sqlserver.PermReadWrite, dst); err != nil {
		t.Fatal(err)
	}
	// Deux imports : base vide, puis base déjà remplie (restauration d'un site existant, G-067) ;
	// le second ne doit ni échouer (« already exists ») ni doubler les lignes.
	for i := 0; i < 2; i++ {
		restore := osexec.Command(bin+"/psql", "-X", "-q", "--no-password", "-v", "ON_ERROR_STOP=0", "-h", sv.Host, "-p", parts[1], "-U", "lp-dump-imp", "-d", dst)
		restore.Env = env("lp-dump-imp", "Imp-Pass-1234")
		restore.Stdin = strings.NewReader(string(out))
		if msg, err := restore.CombinedOutput(); err != nil || strings.Contains(string(msg), "ERROR") {
			t.Fatalf("psql, import %d : %v\n%s", i+1, err, msg)
		}
	}
	if err := a.DropUser(ctx, "lp-dump-imp", dst); err != nil {
		t.Fatal(err)
	}
	var n int
	var owner string
	err = a.in(ctx, dst, func(c *pgx.Conn) error {
		if err := c.QueryRow(ctx, "SELECT count(*) FROM produits").Scan(&n); err != nil {
			return err
		}
		return c.QueryRow(ctx, "SELECT tableowner FROM pg_tables WHERE tablename = 'produits'").Scan(&owner)
	})
	if err != nil || n != 3 || owner != OwnerRole(dst) {
		t.Fatalf("après import : %d lignes, propriétaire %s, %v", n, owner, err)
	}
}
