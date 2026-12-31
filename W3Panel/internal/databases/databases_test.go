package databases

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/mysqladmin"
	"w3panel/internal/secret"
	"w3panel/internal/sitelock"
	"w3panel/internal/sqlserver"
	"w3panel/internal/store"
	"w3panel/internal/validate"
)

var ctx = context.Background()

type fakeAdmin struct {
	ops      []string
	existing map[string]bool
	failOn   string
}

func (f *fakeAdmin) do(op string) error {
	f.ops = append(f.ops, op)
	if f.failOn != "" && strings.HasPrefix(op, f.failOn) {
		return errors.New("échec simulé")
	}
	return nil
}
func (f *fakeAdmin) HasDatabase(_ context.Context, n string) (bool, error) { return f.existing[n], nil }
func (f *fakeAdmin) CreateDatabase(_ context.Context, n string) error      { return f.do("create db " + n) }
func (f *fakeAdmin) DropDatabase(_ context.Context, n string) error        { return f.do("drop db " + n) }
func (f *fakeAdmin) CreateUser(_ context.Context, u, p, perm, d string) error {
	return f.do("create user " + u + " " + perm + " " + d + " " + p)
}
func (f *fakeAdmin) DropUser(_ context.Context, u, _ string) error { return f.do("drop user " + u) }
func (f *fakeAdmin) ReplaceUser(_ context.Context, u, p, perm, d string) error {
	return f.do("replace user " + u + " " + perm + " " + d + " " + p)
}
func (f *fakeAdmin) SuspendUser(_ context.Context, u string) error { return f.do("suspend user " + u) }
func (f *fakeAdmin) Close() error                                  { return nil }

func setup(t *testing.T) (*Service, *fakeAdmin, *mysqladmin.Server) {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store.Migrate(ctx, db, time.Now())
	c, _ := secret.New([]byte("app-secret"))
	enc, _ := c.Encrypt("root-pass")
	db.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port) VALUES ('2024-01-01 00:00:00','2024-01-01 00:00:00',1,1,'MySQL','8.0','127.0.0.1','root',?,3306)`, enc)
	for i, d := range []string{"a.test", "b.test"} {
		db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00','2024-01-01 00:00:00','php',?,'',?,0,'',0,0)`, d, []string{"s", "z"}[i]) // comptes des sites
	}
	fa := &fakeAdmin{existing: map[string]bool{"mysql": true}}
	var seen mysqladmin.Server
	s := &Service{DB: db, Cipher: c, Now: time.Now, Open: func(_ context.Context, sv mysqladmin.Server) (Admin, error) { seen = sv; return fa, nil }}
	return s, fa, &seen
}

func TestAddDatabase(t *testing.T) {
	s, fa, seen := setup(t)
	v, err := s.AddDatabase(ctx, 1, "shopdb", "shopuser", "secret123456")
	if err != nil || len(v) != 0 {
		t.Fatalf("%v %v", v, err)
	}
	if seen.Password != "root-pass" || seen.Host != "127.0.0.1" {
		t.Fatalf("connexion : %+v", seen)
	}
	if got := strings.Join(fa.ops, " | "); got != "create db shopdb | create user shopuser rw shopdb secret123456" {
		t.Fatalf("opérations : %s", got)
	}
	var enc, perm string
	s.DB.QueryRow(`SELECT password, permissions FROM database_user WHERE user_name = 'shopuser'`).Scan(&enc, &perm)
	if pw, _ := s.Cipher.Decrypt(enc); pw != "secret123456" || perm != "rw" {
		t.Fatalf("enregistrement : %q %q", pw, perm)
	}
	// Doublons et validations.
	v, _ = s.AddDatabase(ctx, 1, "shopdb", "shopuser", "short")
	if v["name"][0] != MsgExists || v["userName"][0] != MsgExists || len(v["userPassword"]) == 0 {
		t.Fatalf("validations : %v", v)
	}
	fa.existing["serverdb"] = true
	v, _ = s.AddDatabase(ctx, 1, "serverdb", "shopx", "secret123456")
	if v["name"][0] != MsgExists || v["userName"][0] != "This value is too short. It should have 6 characters or more." {
		t.Fatalf("base existante sur le serveur : %v", v)
	}
	v, _ = s.AddDatabase(ctx, 1, "a;dropdb", "1shopuser", "secret123456")
	if v["name"][0] != validate.MsgNotValid || v["userName"][0] != validate.MsgNotValid {
		t.Fatalf("motifs : %v", v)
	}
}

func TestAddDatabaseCleansUpOnFailure(t *testing.T) {
	s, fa, _ := setup(t)
	fa.failOn = "create user"
	if _, err := s.AddDatabase(ctx, 1, "shopdb", "shopuser", "secret123456"); err == nil {
		t.Fatal("erreur attendue")
	}
	if got := strings.Join(fa.ops, " | "); !strings.HasSuffix(got, "drop db shopdb") {
		t.Fatalf("base non retirée : %s", got)
	}
	var n int
	s.DB.QueryRow(`SELECT COUNT(*) FROM "database"`).Scan(&n)
	if n != 0 {
		t.Fatal("enregistrement malgré l'échec")
	}
}

func TestUsersStayWithinTheirSite(t *testing.T) {
	s, fa, _ := setup(t)
	s.AddDatabase(ctx, 1, "shopdb", "shopuser", "secret123456")
	var dbID int64
	s.DB.QueryRow(`SELECT id FROM "database"`).Scan(&dbID)
	// Le site 2 ne peut ni modifier, ni supprimer, ni ajouter sur la base du site 1.
	if _, err := s.EditUser(ctx, 2, "shopuser", "newpass123", "ro"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("modification depuis un autre site : %v", err)
	}
	if err := s.DeleteUser(ctx, 2, "shopuser"); !errors.Is(err, ErrNotFound) {
		t.Fatal("suppression depuis un autre site")
	}
	if v, _ := s.AddUser(ctx, 2, dbID, "intruder", "secret123456", "rw"); v["database"][0] != validate.MsgChoice {
		t.Fatalf("ajout sur la base d'un autre site : %v", v)
	}
	if err := s.DeleteDatabase(ctx, 2, "shopdb"); !errors.Is(err, ErrNotFound) {
		t.Fatal("suppression de la base d'un autre site")
	}
	// Nom d'utilisateur existant (même sur un autre site) refusé, pas recréé.
	fa.ops = nil
	if v, _ := s.AddUser(ctx, 1, dbID, "shopuser", "secret123456", "rw"); v["userName"][0] != MsgExists || len(fa.ops) != 0 {
		t.Fatalf("reprise d'un compte existant : %v %v", v, fa.ops)
	}
}

func TestUserLifecycle(t *testing.T) {
	s, fa, _ := setup(t)
	s.AddDatabase(ctx, 1, "shopdb", "shopuser", "secret123456")
	var dbID int64
	s.DB.QueryRow(`SELECT id FROM "database"`).Scan(&dbID)
	fa.ops = nil
	if v, err := s.AddUser(ctx, 1, dbID, "shopread", "secret456789", "ro"); err != nil || len(v) != 0 {
		t.Fatal(v, err)
	}
	if v, err := s.EditUser(ctx, 1, "shopread", "changed789xyz", "rw"); err != nil || len(v) != 0 {
		t.Fatal(v, err)
	}
	if v, _ := s.EditUser(ctx, 1, "shopread", "changed789xyz", "admin"); v["permissions"][0] != validate.MsgChoice {
		t.Fatal("permission hors liste acceptée")
	}
	if err := s.DeleteUser(ctx, 1, "shopread"); err != nil {
		t.Fatal(err)
	}
	want := "create user shopread ro shopdb secret456789 | replace user shopread rw shopdb changed789xyz | drop user shopread"
	if got := strings.Join(fa.ops, " | "); got != want {
		t.Fatalf("opérations : %s", got)
	}
	fa.ops = nil
	if err := s.DeleteDatabase(ctx, 1, "shopdb"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fa.ops, " | "); got != "drop db shopdb | suspend user shopuser" {
		t.Fatalf("suppression de base : %s", got)
	}
	var n int
	s.DB.QueryRow(`SELECT COUNT(*) FROM database_user`).Scan(&n)
	if n != 0 {
		t.Fatal("utilisateurs restants")
	}
}

func TestNoActiveServer(t *testing.T) {
	s, _, _ := setup(t)
	s.DB.Exec(`UPDATE database_server SET is_active = 0`)
	if _, err := s.AddDatabase(ctx, 1, "shopdb", "shopuser", "secret123456"); !errors.Is(err, ErrNoServer) {
		t.Fatal(err)
	}
}

func TestUniqueNames(t *testing.T) {
	s, fa, _ := setup(t)
	d, u, err := s.UniqueNames(ctx) // G-341, G-357 : wpdb01, wpus01, puis les premiers libres
	if err != nil || d != "wpdb01" || u != "wpus01" {
		t.Fatalf("%s %s %v", d, u, err)
	}
	fa.existing["wpdb02"] = true // base présente sur le serveur
	if v, err := s.AddDatabase(ctx, 1, "wpdb01", "wpus01", "secret123456"); err != nil || len(v) != 0 {
		t.Fatal(v, err)
	}
	s.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00','2024-01-01 00:00:00','php','www.siladel.fr','','wpus02',0,'',0,0)`)
	if d, u, _ = s.UniqueNames(ctx); d != "wpdb03" || u != "wpus03" {
		t.Fatalf("suivants : %s %s", d, u)
	}
}

// UniqueNamesFor (Dolibarr) : préfixes donnés, serveur actif de la famille demandée ;
// préfixe hors de 4 à 8 lettres refusé (noms de 6 à 12 caractères, G-357).
func TestUniqueNamesFor(t *testing.T) {
	s, fa, _ := setup(t)
	fa.existing["dolidb01"] = true
	if d, u, err := s.UniqueNamesFor(ctx, sqlserver.FamilyMySQL, "dolidb", "dolius"); err != nil || d != "dolidb02" || u != "dolius01" {
		t.Fatalf("%s %s %v", d, u, err)
	}
	if _, _, err := s.UniqueNamesFor(ctx, sqlserver.FamilyPostgreSQL, "dolidb", "dolius"); !errors.Is(err, ErrNoServer) {
		t.Fatalf("PostgreSQL absent : %v", err)
	}
	for _, p := range []string{"abc", "abcdefghi", "Doli", "dol1"} {
		if _, _, err := s.UniqueNamesFor(ctx, sqlserver.FamilyMySQL, p, "dolius"); err == nil {
			t.Errorf("préfixe %q accepté", p)
		}
	}
}

// G-341, G-357 : noms de base et d'utilisateur SQL choisis librement, sans préfixe du site, 6 à
// 12 caractères ; toujours jamais le nom du compte Linux d'un site (LP-AUDIT-219) ; rien n'est
// créé sinon.
func TestFreeNames(t *testing.T) {
	const tooLong, tooShort = "This value is too long. It should have 12 characters or less.", "This value is too short. It should have 6 characters or more."
	s, fa, _ := setup(t)
	v, err := s.AddDatabase(ctx, 2, "shopdatabase1", "shopuseracc12", "secret123456")
	if err != nil || len(v["name"]) != 1 || v["name"][0] != tooLong || len(v["userName"]) != 1 || v["userName"][0] != tooLong || len(fa.ops) != 0 {
		t.Fatalf("13 caractères acceptés : %v %v %v", v, err, fa.ops)
	}
	v, err = s.AddDatabase(ctx, 2, "shopd", "shopu", "secret123456")
	if err != nil || len(v["name"]) != 1 || v["name"][0] != tooShort || len(v["userName"]) != 1 || v["userName"][0] != tooShort || len(fa.ops) != 0 {
		t.Fatalf("5 caractères acceptés : %v %v %v", v, err, fa.ops)
	}
	if v, err := s.AddDatabase(ctx, 2, "shopdb", "shopuser", "secret123456"); err != nil || len(v) != 0 {
		t.Fatalf("noms libres refusés : %v %v", v, err)
	}
	// Nom du compte d'un site : refusé comme utilisateur SQL.
	s.DB.Exec(`UPDATE site SET user = 'compte' WHERE id = 1`)
	if v, _ := s.AddDatabase(ctx, 2, "blogdb", "compte", "secret123456"); len(v["userName"]) != 1 || v["userName"][0] != MsgReservedUser {
		t.Fatalf("compte d'un site pris comme utilisateur SQL : %v", v)
	}
	var dbID int64
	s.DB.QueryRow(`SELECT id FROM "database" WHERE name = 'shopdb'`).Scan(&dbID)
	if v, _ := s.AddUser(ctx, 2, dbID, "readeraccount", "secret123456", "ro"); len(v["userName"]) != 1 || v["userName"][0] != tooLong {
		t.Fatalf("AddUser de 13 caractères : %v", v)
	}
	if v, _ := s.AddUser(ctx, 2, dbID, "readr", "secret123456", "ro"); len(v["userName"]) != 1 || v["userName"][0] != tooShort {
		t.Fatalf("AddUser de 5 caractères : %v", v)
	}
	if v, err := s.AddUser(ctx, 2, dbID, "reader", "secret123456", "ro"); err != nil || len(v) != 0 {
		t.Fatalf("AddUser : %v %v", v, err)
	}
}

// TestImportAccount : l'import utilise un compte temporaire en lecture-écriture sur la seule
// base visée, jamais le compte d'administration du serveur (audit AC-2) ; il est supprimé
// ensuite, même si le contexte de l'opération est annulé.
func TestImportAccount(t *testing.T) {
	s, fa, seen := setup(t)
	opts, drop, err := s.ImportAccount(ctx, 1, "shopdb")
	if err != nil {
		t.Fatal(err)
	}
	if seen.User != "root" { // le compte d'administration ne sert qu'à créer le compte temporaire
		t.Fatalf("connexion d'administration : %+v", seen)
	}
	if len(fa.ops) != 1 || !strings.HasPrefix(fa.ops[0], "create user lpimport-") || !strings.Contains(fa.ops[0], " rw shopdb ") {
		t.Fatalf("création : %v", fa.ops)
	}
	user := strings.Fields(fa.ops[0])[2]
	o := string(opts)
	if !strings.Contains(o, `user="`+user+`"`) || strings.Contains(o, "root") || !strings.Contains(o, `host="127.0.0.1"`) {
		t.Fatalf("options du client :\n%s", o)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := drop(cancelled); err != nil || fa.ops[len(fa.ops)-1] != "drop user "+user {
		t.Fatalf("suppression : %v %v", err, fa.ops)
	}
	// Échec de création des droits : le compte partiel est supprimé.
	fa.ops, fa.failOn = nil, "create user"
	if _, _, err := s.ImportAccount(ctx, 1, "shopdb"); err == nil || len(fa.ops) != 2 || !strings.HasPrefix(fa.ops[1], "drop user lpimport-") {
		t.Fatalf("échec : %v %v", err, fa.ops)
	}
}

// Demande de l'utilisateur (17 nov. 2026) : mot de passe d'au moins 12 caractères, nom
// d'utilisateur distinct du nom de la base (casse ignorée), rien n'est créé sinon.
func TestDatabaseNameAndPasswordRules(t *testing.T) {
	s, fa, _ := setup(t)
	if v, _ := s.AddDatabase(ctx, 1, "shopdb", "shopuser", "secret12345"); len(v["userPassword"]) == 0 {
		t.Fatal("mot de passe de 11 caractères accepté")
	}
	for _, user := range []string{"shopdb", "SHOPDB"} {
		if v, _ := s.AddDatabase(ctx, 1, "shopdb", user, "secret123456"); len(v["userName"]) == 0 || v["userName"][len(v["userName"])-1] != ErrSameName {
			t.Fatalf("utilisateur %q identique à la base accepté : %v", user, v)
		}
	}
	if len(fa.ops) != 0 {
		t.Fatalf("opérations lancées : %v", fa.ops)
	}
	if v, err := s.AddDatabase(ctx, 1, "shopdb", "shopuser", "secret123456"); err != nil || len(v) != 0 {
		t.Fatalf("12 caractères refusés : %v %v", v, err)
	}
	if msgs := ValidatePassword("abcdefghijk"); len(msgs) == 0 {
		t.Fatal("ValidatePassword : 11 caractères acceptés")
	}
}

// collateAdmin : faux serveur MySQL qui sait choisir l'interclassement.
type collateAdmin struct{ *fakeAdmin }

func (c collateAdmin) CreateDatabaseCollate(_ context.Context, n, coll string) error {
	return c.do("create db " + n + " " + coll)
}

// Interclassement d'une nouvelle base (panneau) : liste fermée, MySQL/MariaDB seulement, refusé
// sans rien créer sinon ; serveur qui ne sait pas le choisir : erreur, rien de créé.
func TestAddDatabaseCollate(t *testing.T) {
	svc, fa, _ := setup(t)
	for _, c := range []struct{ family, collation string }{{"mysql", "utf8mb4_french_ci"}, {"postgresql", "utf8mb4_unicode_ci"}} {
		v, err := svc.AddDatabaseCollate(ctx, c.family, 1, "shopdb", "shopuser", "Password-1234", c.collation)
		if err != nil || len(v["collation"]) == 0 || len(fa.ops) != 0 {
			t.Fatalf("%v : %v %v %v", c, v, err, fa.ops)
		}
	}
	// Faux serveur sans CreateDatabaseCollate : refus, aucune base créée.
	if _, err := svc.AddDatabaseCollate(ctx, "mysql", 1, "shopdb", "shopuser", "Password-1234", "utf8mb4_unicode_ci"); err == nil || len(fa.ops) != 0 {
		t.Fatalf("serveur sans interclassement : %v %v", err, fa.ops)
	}
	open := svc.Open
	svc.Open = func(ctx context.Context, s mysqladmin.Server) (Admin, error) {
		a, err := open(ctx, s)
		if err != nil {
			return nil, err
		}
		return collateAdmin{a.(*fakeAdmin)}, nil
	}
	if v, err := svc.AddDatabaseCollate(ctx, "mysql", 1, "shopdb", "shopuser", "Password-1234", "utf8mb4_unicode_ci"); err != nil || len(v) > 0 {
		t.Fatalf("création : %v %v", v, err)
	}
	if fa.ops[0] != "create db shopdb utf8mb4_unicode_ci" {
		t.Fatalf("opérations : %v", fa.ops)
	}
}

// G-309 : noms réservés refusés comme utilisateur de base, quelle que soit la casse (root, comptes
// des moteurs, compte de W3Panel, préfixe des comptes d'import, compte d'administration d'un
// serveur enregistré), à la création d'une base comme à l'ajout d'un utilisateur, sans rien
// créer sur le serveur ; la génération des noms de WordPress les saute.
func TestReservedUserNames(t *testing.T) {
	s, fa, _ := setup(t)
	s.DB.Exec(`UPDATE database_server SET user_name = 'dbadmin'`)
	// Noms de 6 à 12 caractères : refusés comme réservés ; plus courts ou plus longs : refusés
	// par la longueur (G-341, G-357), avant même la liste.
	for _, name := range []string{"root", "ROOT", "Root", "mysql", "public", "PUBLIC", "dbadmin", "DBAdmin", "mariadb", "debian-sys-maint", "postgres", "w3panel", "lpimport-abc"} {
		v, err := s.AddDatabase(ctx, 1, "shopdb", name, "secret123456")
		if err != nil || len(v["userName"]) == 0 || (len(name) >= MinNameLength && len(name) <= MaxNameLength && v["userName"][0] != MsgReservedUser) {
			t.Fatalf("%s accepté : %v %v", name, v, err)
		}
	}
	for _, name := range []string{"lpimport-abc", "root", "mysql"} {
		if reserved, _ := s.ReservedUserName(ctx, name); !reserved {
			t.Fatalf("%s non réservé", name)
		}
	}
	if len(fa.ops) != 0 {
		t.Fatalf("opérations sur le serveur : %v", fa.ops)
	}
	if v, err := s.AddDatabase(ctx, 1, "shopdb", "shoproot", "secret123456"); err != nil || len(v) != 0 {
		t.Fatalf("shoproot refusé : %v %v", v, err)
	}
	var dbID int64
	s.DB.QueryRow(`SELECT id FROM "database" WHERE name = 'shopdb'`).Scan(&dbID)
	if v, _ := s.AddUser(ctx, 1, dbID, "postgres", "secret123456", "rw"); len(v["userName"]) == 0 || v["userName"][0] != MsgReservedUser {
		t.Fatalf("AddUser postgres : %v", v)
	}
}

// LP-AUDIT-181 : reconstruction après la perte du serveur. Bases du site recréées vides sur leur
// serveur (une base déjà présente n'est pas recréée), utilisateurs recréés avec leur mot de passe
// enregistré (déchiffré) et leurs droits ; les autres sites ne sont pas touchés.
func TestRecreateSiteDatabases(t *testing.T) {
	s, fa, _ := setup(t)
	if v, err := s.AddDatabase(ctx, 1, "sshopdb", "sshopuser", "secret123456"); err != nil || len(v) != 0 {
		t.Fatalf("%v %v", v, err)
	}
	if v, err := s.AddDatabase(ctx, 1, "sblogdb", "sbloguser", "autre1234567"); err != nil || len(v) != 0 {
		t.Fatalf("%v %v", v, err)
	}
	if v, err := s.AddDatabase(ctx, 2, "zotherdb", "zotheruser", "zzzz12345678"); err != nil || len(v) != 0 {
		t.Fatalf("%v %v", v, err)
	}
	fa.ops = nil
	fa.existing["sblogdb"] = true // déjà là (relance)
	created, err := s.RecreateSiteDatabases(ctx, 1)
	if err != nil || strings.Join(created, ",") != "sblogdb,sshopdb" {
		t.Fatalf("bases recréées : %v %v", created, err)
	}
	want := "replace user sbloguser rw sblogdb autre1234567|create db sshopdb|replace user sshopuser rw sshopdb secret123456"
	if got := strings.Join(fa.ops, "|"); got != want {
		t.Fatalf("opérations :\n%s\nattendu :\n%s", got, want)
	}
}

// OPS-07 (G-376) : base ou utilisateur SQL d'un site supprimé entre-temps : refusés avant tout
// appel au serveur (ils restaient orphelins).
func TestDeletedSiteGetsNoDatabase(t *testing.T) {
	s, fa, _ := setup(t)
	s.DB.Exec(`DELETE FROM site WHERE id = 1`)
	if _, err := s.AddDatabase(ctx, 1, "shopdb", "shopuser", "secret123456"); !errors.Is(err, sitelock.ErrGone) {
		t.Fatalf("base : %v", err)
	}
	if _, err := s.AddUser(ctx, 1, 1, "shopuser", "secret123456", mysqladmin.PermReadWrite); !errors.Is(err, sitelock.ErrGone) {
		t.Fatalf("utilisateur : %v", err)
	}
	if len(fa.ops) != 0 {
		t.Fatalf("serveur appelé : %v", fa.ops)
	}
}
