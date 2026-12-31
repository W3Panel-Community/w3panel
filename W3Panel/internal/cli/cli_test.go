package cli

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/databases"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/secret"
	"w3panel/internal/store"
)

var ctx = context.Background()

type harness struct {
	db  *store.DB
	now time.Time
	// apiDB : base de l'API (user:delete révoque les clés du compte) ; vide : aucune.
	apiDB string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	return &harness{db: db, now: time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)}
}

// run lance wpanelctl avec SUDO_USER = caller ; renvoie code, stdout, stderr.
func (h *harness) run(caller string, stdin string, tty bool, args ...string) (int, string, string) {
	var out, errw bytes.Buffer
	e := &Env{Out: &out, Err: &errw, In: strings.NewReader(stdin), IsTTY: tty, DB: h.db, Secret: []byte("app-secret"),
		Caller: caller, Now: func() time.Time { return h.now }, Registry: Registry(), AppName: "W3Panel CLI", APIDatabase: h.apiDB, BusyTimeout: time.Second}
	code := Run(ctx, e, args)
	return code, out.String(), errw.String()
}

func TestProfilesFilterCommands(t *testing.T) {
	h := newHarness(t)
	code, out, _ := h.run("root", "", false)
	if code != 0 || !strings.HasPrefix(out, "W3Panel CLI\n\n") || !strings.Contains(out, " wpanelctl user:list") || strings.Contains(out, "monitoring") {
		t.Fatalf("liste root : %q", out)
	}
	_, out, _ = h.run("wpanel", "", false, "app:list")
	if !strings.Contains(out, "monitoring\n Cleans up monitoring data") || strings.Contains(out, "user:list") {
		t.Fatalf("liste wpanel : %q", out)
	}
	code, out, errOut := h.run("web1", "", false, "user:list")
	if code != 1 || out != "" || errOut != "\n  Command \"user:list\" is not defined.\n\n" {
		t.Fatalf("utilisateur de site : %d %q %q", code, out, errOut)
	}
	if code, _, _ := h.run("", "", false, "user:list"); code != 1 {
		t.Fatal("appelant inconnu : commande root accessible")
	}
}

func TestOptionErrors(t *testing.T) {
	h := newHarness(t)
	if code, out, _ := h.run("root", "", false, "user:disable:mfa"); code != 1 || out != "The \"--userName\" option requires a value.\n" {
		t.Fatalf("option manquante : %d %q", code, out)
	}
	if code, out, _ := h.run("root", "", false, "user:disable:mfa", "--userName=  "); code != 1 || !strings.Contains(out, "requires a value") {
		t.Fatalf("option vide : %d %q", code, out)
	}
	if code, _, errOut := h.run("root", "", false, "user:list", "--nope=1"); code != 1 || !strings.Contains(errOut, `The "--nope" option does not exist.`) {
		t.Fatalf("option inconnue : %d %q", code, errOut)
	}
	if code, _, errOut := h.run("wpanel", "", false, "app:get:config-value"); code != 1 || !strings.Contains(errOut, `Not enough arguments (missing: "key").`) {
		t.Fatalf("argument manquant : %q", errOut)
	}
}

func TestUserLifecycle(t *testing.T) {
	h := newHarness(t)
	h.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'domain.com', '', 'u1', 0, '', 0, 0)`)

	if code, out, _ := h.run("root", "", false, "user:add", "--userName=bob", "--email=b@x.io", "--firstName=Bob", "--lastName=Doe", "--password=secret123", "--role=user"); code != 1 || out != "Sites cannot be empty.\n" {
		t.Fatalf("sites manquants : %d %q", code, out)
	}
	if code, out, _ := h.run("root", "", false, "user:add", "--userName=bob", "--email=b@x.io", "--firstName=Bob", "--lastName=Doe", "--password=secret123", "--role=user", "--sites=nope.com"); code != 1 || out != "Site \"nope.com\" does not exist.\n" {
		t.Fatalf("site inconnu : %q", out)
	}
	if code, out, _ := h.run("root", "", false, "user:add", "--userName=bob", "--email=b@x.io", "--firstName=Bob", "--lastName=Doe", "--password=secret123", "--role=boss"); code != 1 || !strings.HasPrefix(out, `Role "ROLE_BOSS" is not valid`) {
		t.Fatalf("rôle : %q", out)
	}
	if code, out, _ := h.run("root", "", false, "user:add", "--userName=bob", "--email=b@x.io", "--firstName=Bob", "--lastName=Doe", "--password=secret123", "--timezone=Mars/Base"); code != 1 || out != "Timezone \"Mars/Base\" is not a valid timezone\n" {
		t.Fatalf("fuseau : %q", out)
	}
	if code, out, _ := h.run("root", "", false, "user:add", "--userName=1b", "--email=bad", "--firstName=Bob", "--lastName=Doe", "--password=short", "--role=admin"); code != 1 ||
		!strings.Contains(out, "userName: This value is not valid.") || !strings.Contains(out, "email: This value is not a valid email address.") || !strings.Contains(out, "password: This value is too short.") {
		t.Fatalf("validation : %q", out)
	}
	code, out, _ := h.run("root", "", false, "user:add", "--userName=Bob", "--email=B@X.io", "--firstName=Bob", "--lastName=Doe", "--password=secret123", "--role=user", "--sites=domain.com", "--status=0")
	if code != 0 || out != "User \"bob\" has been added.\n" {
		t.Fatalf("ajout : %d %q", code, out)
	}
	var email string
	var active bool
	var sites int
	h.db.QueryRow(`SELECT email, status FROM user WHERE user_name='bob'`).Scan(&email, &active)
	h.db.QueryRow(`SELECT COUNT(*) FROM user_sites`).Scan(&sites)
	if email != "b@x.io" || active || sites != 1 {
		t.Fatalf("enregistrement : %s %v %d", email, active, sites)
	}
	var ev string
	h.db.QueryRow(`SELECT event_name FROM event WHERE user_agent='wpanelctl'`).Scan(&ev)
	if ev != "ADMIN_USER_ADD" {
		t.Fatalf("audit : %q", ev)
	}

	// user:list
	h.run("root", "", false, "user:add", "--userName=alice", "--email=a@x.io", "--firstName=Alice", "--lastName=Liddell", "--password=secret123", "--role=admin")
	_, out, _ = h.run("root", "", false, "user:list")
	want := "+-----------+------------+-----------+--------+-------+------------+\n" +
		"| User Name | First Name | Last Name | E-Mail | Role  | Status     |\n" +
		"+-----------+------------+-----------+--------+-------+------------+\n" +
		"| alice     | Alice      | Liddell   | a@x.io | Admin | Active     |\n" +
		"| bob       | Bob        | Doe       | b@x.io | User  | Not Active |\n" +
		"+-----------+------------+-----------+--------+-------+------------+\n"
	if out != want {
		t.Fatalf("user:list :\n%s\nattendu :\n%s", out, want)
	}

	// user:reset:password
	if code, out, _ := h.run("root", "", false, "user:reset:password", "--userName=alice", "--password=  newpass123  "); code != 0 || out != "Password for \"alice\" has been reset.\n" {
		t.Fatalf("mot de passe : %d %q", code, out)
	}
	u, _ := account.Repo{DB: h.db}.ByUserName(ctx, "alice")
	if ok, _, _ := auth.VerifyPassword(u.Password, "newpass123"); !ok {
		t.Fatal("nouveau mot de passe (trim) non enregistré")
	}
	if code, _, _ := h.run("root", "", false, "user:reset:password", "--userName=alice", "--password=short"); code != 1 {
		t.Fatal("mot de passe court accepté")
	}
	// APP-4 (G-380) : sessions du compte fermées, celles des autres gardées ; mot de passe lu sur
	// l'entrée standard avec --password-stdin.
	h.db.Exec(`INSERT INTO w3panel_session (id_hash, data, created_at, last_seen_at) VALUES ('s1', ?, 0, 0), ('s2', ?, 0, 0)`,
		fmt.Sprintf(`{"uid":%d}`, u.ID), `{"uid":999999}`)
	if code, out, _ := h.run("root", "Mot-de-passe-stdin-1\n", false, "user:reset:password", "--userName=alice", "--password-stdin"); code != 0 || out != "Password for \"alice\" has been reset.\n" {
		t.Fatalf("--password-stdin : %d %q", code, out)
	}
	u, _ = account.Repo{DB: h.db}.ByUserName(ctx, "alice")
	if ok, _, _ := auth.VerifyPassword(u.Password, "Mot-de-passe-stdin-1"); !ok {
		t.Fatal("mot de passe de l'entrée standard non enregistré")
	}
	var left []string
	srows, _ := h.db.Query(`SELECT id_hash FROM w3panel_session ORDER BY id_hash`)
	for srows.Next() {
		var id string
		srows.Scan(&id)
		left = append(left, id)
	}
	srows.Close()
	if strings.Join(left, ",") != "s2" {
		t.Fatalf("sessions restantes : %v", left)
	}
	for args, want := range map[string]string{
		"": "The password is required", "--password=Autre-mot-de-passe-9 --password-stdin": "not both",
	} {
		a := append([]string{"user:reset:password", "--userName=alice"}, strings.Fields(args)...)
		if code, out, errOut := h.run("root", "x\n", false, a...); code != 1 || !strings.Contains(out+errOut, want) {
			t.Fatalf("%q : %d %q %q", args, code, out, errOut)
		}
	}
	if code, out, errOut := h.run("root", "Mot-de-passe-carol-1\n", false, "user:add", "--userName=carol", "--email=c@x.io", "--firstName=Carol", "--lastName=Doe", "--password-stdin", "--role=admin"); code != 0 {
		t.Fatalf("user:add --password-stdin : %d %q %q", code, out, errOut)
	}
	if c, _ := (account.Repo{DB: h.db}).ByUserName(ctx, "carol"); c == nil {
		t.Fatal("compte créé avec --password-stdin absent")
	} else if ok, _, _ := auth.VerifyPassword(c.Password, "Mot-de-passe-carol-1"); !ok {
		t.Fatal("mot de passe de carol non enregistré")
	}

	// user:disable:mfa
	h.db.Exec(`UPDATE user SET mfa=1 WHERE user_name='alice'`)
	if code, out, _ := h.run("root", "", false, "user:disable:mfa", "--userName=alice"); code != 0 || out != "Two-Factor authentication for \"alice\" has been disabled.\n" {
		t.Fatalf("mfa : %q", out)
	}
	if code, out, _ := h.run("root", "", false, "user:disable:mfa", "--userName=ghost"); code != 1 || out != "User \"ghost\" does not exist\n" {
		t.Fatalf("mfa inconnu : %q", out)
	}
	// G-271 (LP-AUDIT-162) : mot de passe et MFA journalisés comme par l'API.
	var updates []string
	rows, _ := h.db.Query(`SELECT event_data FROM event WHERE event_name='ADMIN_USER_UPDATE' AND user_agent='wpanelctl' ORDER BY id`)
	for rows.Next() {
		var d string
		rows.Scan(&d)
		updates = append(updates, d)
	}
	rows.Close()
	// (deux remises du mot de passe : --password, puis --password-stdin)
	if strings.Join(updates, " ") != `{"password":"changed","userName":"alice"} {"password":"changed","userName":"alice"} {"mfa":0,"userName":"alice"}` {
		t.Fatalf("événements : %v", updates)
	}

	// user:delete : sans terminal ni --force → refus explicite (écart), avec --force → supprimé.
	if code, out, _ := h.run("root", "", false, "user:delete", "--userName=bob"); code != 1 || !strings.Contains(out, "confirmation required, use --force") {
		t.Fatalf("suppression non confirmée : %d %q", code, out)
	}
	if code, out, _ := h.run("root", "no\n", true, "user:delete", "--userName=bob"); code != 0 || !strings.Contains(out, "Confirm to delete the user: bob (yes/no): ") {
		t.Fatalf("réponse non : %d %q", code, out)
	}
	if code, out, _ := h.run("root", "yes\n", true, "user:delete", "--userName=bob"); code != 0 || !strings.HasSuffix(out, "User bob has been deleted.\n") {
		t.Fatalf("réponse oui : %d %q", code, out)
	}
	if code, out, _ := h.run("root", "", false, "user:delete", "--userName=bob", "--force"); code != 1 || out != "User \"bob\" does not exist.\n" {
		t.Fatalf("inconnu : %q", out)
	}
	h.db.QueryRow(`SELECT COUNT(*) FROM user_sites`).Scan(&sites)
	if sites != 0 {
		t.Fatal("rattachements aux sites non supprimés")
	}
}

func TestConfigCommands(t *testing.T) {
	h := newHarness(t)
	if code, out, _ := h.run("wpanel", "", false, "app:set:config-value", "cloud", " aws "); code != 0 || out != "" {
		t.Fatalf("écriture : %d %q", code, out)
	}
	if code, out, _ := h.run("wpanel", "", false, "app:get:config-value", "cloud"); code != 0 || out != "aws" {
		t.Fatalf("lecture (sans saut de ligne) : %q", out)
	}
	if _, out, _ := h.run("wpanel", "", false, "app:get:config-value", "absent"); out != "" {
		t.Fatalf("clé absente : %q", out)
	}
	if code, out, _ := h.run("wpanel", "", false, "app:set:config-value", "le_private_key", "x"); code != 1 || out != "Key \"le_private_key\" cannot be changed.\n" {
		t.Fatalf("clé protégée : %d %q", code, out)
	}
	if code, _, _ := h.run("wpanel", "", false, "app:set:config-value", " ", "x"); code != 0 {
		t.Fatal("clé vide : code 0 attendu (PHP)")
	}
	if code, out, _ := h.run("root", "", false, "wpanel:set:release-channel", "--channel=beta"); code != 1 || out != "Channel is not available, available channels: stable, test\n" {
		t.Fatalf("canal : %q", out)
	}
	if code, out, _ := h.run("root", "", false, "wpanel:set:release-channel", "--channel", "test"); code != 0 || out != "" {
		t.Fatalf("canal test : %d %q", code, out)
	}
	if _, out, _ := h.run("wpanel", "", false, "app:get:config-value", "release_channel"); out != "test" {
		t.Fatalf("canal enregistré : %q", out)
	}
}

func TestShowMasterCredentials(t *testing.T) {
	h := newHarness(t)
	if code, out, _ := h.run("root", "", false, "db:show:master-credentials"); code != 0 || out != "" {
		t.Fatal("aucun serveur : rien attendu")
	}
	c, _ := secret.New([]byte("app-secret"))
	enc, _ := c.Encrypt("p'w d")
	h.db.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 1, 'MySQL', '8.4', '127.0.0.1', 'root', ?, 3306)`, enc)
	_, out, _ := h.run("root", "", false, "db:show:master-credentials")
	if !strings.Contains(out, "| Password  | p'w d     |") || !strings.Contains(out, `Connect Command: mysql -h'127.0.0.1' -P'3306' -u'root' -p'p'\''w d' -A`) {
		t.Fatalf("sortie :\n%s", out)
	}
}

func TestMonitoringAndSessionsCleanup(t *testing.T) {
	h := newHarness(t)
	h.db.Exec(`INSERT INTO instance_cpu (created_at, value) VALUES ('2026-11-12 11:00:00', 1), ('2026-11-12 13:00:00', 2)`)
	// Mesures par site (G-068) : même rétention ; la dernière mesure du disque est gardée.
	h.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'm.example.test', 'public', 'msite', 0, '', 0, 0)`)
	h.db.Exec(`INSERT INTO w3panel_site_cpu (site_id, created_at, value) VALUES (1, '2026-11-12 11:00:00', 1), (1, '2026-11-12 13:00:00', 2)`)
	h.db.Exec(`INSERT INTO w3panel_site_disk_usage (site_id, created_at, value) VALUES (1, '2026-11-10 03:40:00', 1), (1, '2026-11-11 03:40:00', 2)`)
	if code, _, _ := h.run("wpanel", "", false, "monitoring:data:clean"); code != 0 {
		t.Fatal("purge")
	}
	var n, sites, disks int
	h.db.QueryRow(`SELECT COUNT(*) FROM instance_cpu`).Scan(&n)
	h.db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_cpu`).Scan(&sites)
	h.db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_disk_usage WHERE value = 2`).Scan(&disks)
	if n != 1 || sites != 1 || disks != 1 {
		t.Fatalf("mesures restantes : %d serveur, %d sites, %d disque", n, sites, disks)
	}
	h.db.Exec(`INSERT INTO w3panel_session (id_hash, data, created_at, last_seen_at) VALUES ('a', '{}', ?, ?), ('b', '{}', ?, ?)`,
		h.now.Add(-72*time.Hour).Unix(), h.now.Add(-49*time.Hour).Unix(), h.now.Add(-time.Hour).Unix(), h.now.Unix())
	h.run("wpanel", "", false, "app:clean-up:sessions")
	h.db.QueryRow(`SELECT COUNT(*) FROM w3panel_session`).Scan(&n)
	if n != 1 {
		t.Fatalf("sessions restantes : %d", n)
	}
	if code, out, _ := h.run("wpanel", "", false, "announcement:check"); code != 0 || out != "" {
		t.Fatal("annonces : service de l'éditeur désactivé")
	}
}

// Tableaux de la CLI : bordures +---+, colonnes alignées sur la largeur affichée (caractères
// accentués comptés pour un), cellule vide.
func TestTable(t *testing.T) {
	var got bytes.Buffer
	Table(&got, []string{"Name", "Value"}, [][]string{{"Host", "127.0.0.1"}, {"Mot", "éàü"}, {"Vide", ""}})
	want := "+------+-----------+\n| Name | Value     |\n+------+-----------+\n| Host | 127.0.0.1 |\n| Mot  | éàü       |\n| Vide |           |\n+------+-----------+\n"
	if got.String() != want {
		t.Fatalf("tableau :\n%s", got.String())
	}
}

type cliFakeAdmin struct{ ops []string }

func (f *cliFakeAdmin) HasDatabase(context.Context, string) (bool, error) { return false, nil }
func (f *cliFakeAdmin) CreateDatabase(_ context.Context, n string) error {
	f.ops = append(f.ops, "create db "+n)
	return nil
}
func (f *cliFakeAdmin) DropDatabase(_ context.Context, n string) error {
	f.ops = append(f.ops, "drop db "+n)
	return nil
}
func (f *cliFakeAdmin) CreateUser(_ context.Context, u, _, perm, d string) error {
	f.ops = append(f.ops, "create user "+u)
	return nil
}
func (f *cliFakeAdmin) DropUser(_ context.Context, u, _ string) error {
	f.ops = append(f.ops, "drop user "+u)
	return nil
}
func (f *cliFakeAdmin) SuspendUser(_ context.Context, u string) error {
	f.ops = append(f.ops, "suspend user "+u)
	return nil
}
func (f *cliFakeAdmin) ReplaceUser(context.Context, string, string, string, string) error { return nil }
func (f *cliFakeAdmin) Close() error                                                      { return nil }

func TestDatabaseCommands(t *testing.T) {
	h := newHarness(t)
	c, _ := secret.New([]byte("app-secret"))
	enc, _ := c.Encrypt("root")
	h.db.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port) VALUES ('2024-01-01 00:00:00','2024-01-01 00:00:00',1,1,'MySQL','8.0','127.0.0.1','root',?,3306)`, enc)
	h.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache) VALUES ('2024-01-01 00:00:00','2024-01-01 00:00:00','php','www.domain.com','','u1',0,'',0,0)`)
	fa := &cliFakeAdmin{}
	svc := &databases.Service{DB: h.db, Cipher: c, Now: time.Now, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) { return fa, nil }}
	run := func(stdin string, tty bool, args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(stdin), IsTTY: tty, DB: h.db, Caller: "root", Now: time.Now, Registry: Registry(), AppName: "W3Panel CLI", Databases: svc}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	if code, out := run("", false, "db:add", "--domainName=nope.com", "--databaseName=my-shop-db", "--databaseUserName=johnshop", "--databaseUserPassword=secret123456"); code != 1 || out != "DomainName \"nope.com\" does not exist.\n" {
		t.Fatalf("site inconnu : %d %q", code, out)
	}
	if code, out := run("", false, "db:add", "--domainName=www.domain.com", "--databaseName=x", "--databaseUserName=1j", "--databaseUserPassword=short"); code != 1 ||
		!strings.Contains(out, "name: This value is too short.") || !strings.Contains(out, "userName: This value is too short.") || !strings.Contains(out, "password: This value is too short.") {
		t.Fatalf("validations : %q", out)
	}
	// Noms choisis librement, 6 à 12 caractères (G-341, G-357).
	if code, out := run("", false, "db:add", "--domainName=www.domain.com", "--databaseName=mydatabase123", "--databaseUserName=johnaccount12", "--databaseUserPassword=secret123456"); code != 1 ||
		out != "name: This value is too long. It should have 12 characters or less.\nuserName: This value is too long. It should have 12 characters or less.\n" {
		t.Fatalf("longueur de 13 caractères : %d %q", code, out)
	}
	if code, out := run("", false, "db:add", "--domainName=www.domain.com", "--databaseName=mydbx", "--databaseUserName=johnx", "--databaseUserPassword=secret123456"); code != 1 ||
		out != "name: This value is too short. It should have 6 characters or more.\nuserName: This value is too short. It should have 6 characters or more.\n" {
		t.Fatalf("longueur de 5 caractères : %d %q", code, out)
	}
	if code, out := run("", false, "db:add", "--domainName=www.domain.com", "--databaseName=my-shop-db", "--databaseUserName=johnshop", "--databaseUserPassword=secret123456"); code != 0 || out != "Database my-shop-db has been added.\n" {
		t.Fatalf("ajout : %d %q", code, out)
	}
	if code, out := run("", false, "db:delete", "--databaseName=my-shop-db"); code != 1 || !strings.Contains(out, "confirmation required, use --force") {
		t.Fatalf("sans confirmation : %q", out)
	}
	if code, out := run("", false, "db:delete", "--databaseName=my-shop-db", "--force"); code != 0 || out != "Database my-shop-db has been deleted.\n" {
		t.Fatalf("suppression : %d %q", code, out)
	}
	if strings.Join(fa.ops, ",") != "create db my-shop-db,create user johnshop,drop db my-shop-db,suspend user johnshop" {
		t.Fatalf("opérations : %v", fa.ops)
	}
	// G-465 : recréée sous le même nom, elle retrouve son utilisateur, sans --databaseUserName.
	if code, out := run("", false, "db:add", "--domainName=www.domain.com", "--databaseName=my-new-db"); code != 1 || !strings.Contains(out, "userName: This value should not be blank.") {
		t.Fatalf("base sans utilisateur : %d %q", code, out)
	}
	if code, out := run("", false, "db:add", "--domainName=www.domain.com", "--databaseName=my-shop-db"); code != 0 {
		t.Fatalf("base recréée : %d %q", code, out)
	}
	if code, out := run("", false, "db:delete", "--databaseName=my-shop-db", "--force"); code != 0 {
		t.Fatalf("suppression : %d %q", code, out)
	}
	if code, out := run("", false, "db:delete", "--databaseName=my-shop-db", "--force"); code != 1 || out != "Database \"my-shop-db\" does not exist.\n" {
		t.Fatalf("inconnue : %q", out)
	}
}

// testCipher : chiffreur des essais (secret applicatif fixe).
func testCipher() *secret.Cipher {
	c, _ := secret.New([]byte("app-secret"))
	return c
}
