package siteusers

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

var ctx = context.Background()

type fixture struct {
	svc  *Service
	run  *system.Fake
	site *site.Site
	db   *store.DB
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store.Migrate(ctx, db, time.Now())
	db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'www.example.com', 'www.example.com', 'example', 0, 'x', 0, 0)`)
	db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'other.org', 'other.org', 'other', 0, 'x', 0, 0)`)
	// SSH, SFTP et FTP ouverts pour les deux sites (G-188 : un nouveau site n'a que le FTP).
	db.Exec(`INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp) SELECT id, 1, 1, 'ftps' FROM site`)
	run := &system.Fake{}
	svc := &Service{DB: db, Run: run, LookupUser: func(n string) bool { return n == "root" || n == "www-data" || n == "taken-user" }}
	s, _ := site.Repo{DB: db}.ByDomain(ctx, "www.example.com")
	return &fixture{svc: svc, run: run, site: s, db: db}
}

// rootOps : arguments des appels « w3panel-root account <opération> … » (identité en tête).
func rootOps(run *system.Fake, op string) [][]string {
	var out [][]string
	for _, c := range run.Snapshot() {
		if c.Program == system.ProgRoot && len(c.Args) > 1 && c.Args[0] == "account" && c.Args[1] == op {
			out = append(out, append([]string{c.As}, c.Args[2:]...))
		}
	}
	return out
}

func argsOf(run *system.Fake, prog string) [][]string {
	var out [][]string
	for _, c := range run.Snapshot() {
		if c.Program == prog {
			out = append(out, append([]string{c.As}, c.Args...))
		}
	}
	return out
}

func TestValidation(t *testing.T) {
	f := setup(t)
	f.run.Responses = map[string]system.FakeResponse{"realpath": {Result: system.Result{Stdout: []byte("/etc\n")}}}
	v, err := f.svc.Create(ctx, FTP, f.site, Input{UserName: "taken-user", Password: "short", HomeDirectory: "/home/example/htdocs/link"})
	if err != nil || !reflect.DeepEqual(v, Violations{"userName": {MsgExists}, "password": {"This value is too short. It should have 12 characters or more."}, "homeDirectory": {"This value is not valid."}}) {
		t.Fatalf("%v %v", v, err)
	}
	// AE-7 : nom d'un groupe du système ou qui donne des droits, refusé avant tout lancement.
	// Noms d'au moins 6 caractères (longueur minimale par défaut, G-130).
	// « w3panel » est le rôle PostgreSQL du panneau, « w3panel-site-owners » et
	// « w3panel-ftp-plain » des groupes de W3Panel (G-219, LP-AUDIT-001).
	for _, name := range []string{"docker", "Docker", "w3panel-sites", "ftp-user", "w3panel-sftp", "incus-admin", "systemd-journal",
		"w3panel", "W3Panel", "w3panel-site-owners", "w3panel-ftp-plain"} {
		if msgs, err := f.svc.ValidateUserName(ctx, name); err != nil || len(msgs) != 1 || msgs[0] != MsgReserved {
			t.Errorf("nom %q : %v %v", name, msgs, err)
		}
	}
	// G-219 (LP-AUDIT-001) : nom d'un utilisateur de base de données refusé, quelle que soit la
	// casse. Un compte Linux du même nom qu'un rôle PostgreSQL d'un autre site le prenait par
	// l'authentification peer du socket local.
	if _, err := f.svc.DB.Exec(`INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (?, NULL, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'shopdb')`, f.site.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.DB.Exec(`INSERT INTO database_user (database_id, created_at, updated_at, user_name, password, permissions) SELECT id, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'shopuser1', 'x', 'rw' FROM "database" WHERE name = 'shopdb'`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"shopuser1", "ShopUser1"} {
		if msgs, err := f.svc.ValidateUserName(ctx, name); err != nil || len(msgs) != 1 || msgs[0] != MsgExists {
			t.Errorf("nom d'un utilisateur de base %q : %v %v", name, msgs, err)
		}
	}
	if msgs, err := f.svc.ValidateUserName(ctx, "shopuser2"); err != nil || len(msgs) != 0 {
		t.Errorf("nom libre refusé : %v %v", msgs, err)
	}
	for _, home := range []string{"/", "/etc/", "/home/other/htdocs/", "/home/example/../other/", "relative/", "/home/examplex/"} {
		if msgs, _ := f.svc.ValidateHome(ctx, f.site, NormalizeHome(home)); len(msgs) == 0 {
			t.Errorf("%q accepté", home)
		}
	}
	// Dossier absent et impossible à créer : refusé (G-084 : création essayée sous
	// l'identité du site).
	f.run.Responses = map[string]system.FakeResponse{"realpath": {Err: errors.New("No such file")}, "mkdir": {Err: errors.New("Permission denied")}}
	if msgs, _ := f.svc.ValidateHome(ctx, f.site, "/home/example/absent/"); len(msgs) == 0 {
		t.Error("dossier absent accepté")
	}
	for _, bad := range []string{"ab", "1abc", "a b", strings.Repeat("a", 33), "example", "bad;name"} {
		if msgs, _ := f.svc.ValidateUserName(ctx, bad); len(msgs) == 0 {
			t.Errorf("%q accepté", bad)
		}
	}
	if msgs := ValidatePassword("good password\nroot:x", true, 12); len(msgs) == 0 {
		t.Error("saut de ligne accepté dans le mot de passe")
	}
	if len(f.run.Calls) > 3 {
		t.Fatalf("commandes : %v", f.run.Names())
	}
}

// G-084 : un dossier FTP absent est créé sous l'identité du site (770), puis son chemin réel
// est contrôlé ; un dossier existant n'est jamais recréé ni modifié.
func TestValidateHomeCreatesMissing(t *testing.T) {
	f := setup(t)
	f.run.Responses = map[string]system.FakeResponse{"realpath": {Err: errors.New("No such file")}}
	f.run.OnRun = func(c system.Cmd) {
		if c.Name == "mkdir" { // créé : realpath le trouve ensuite
			f.run.Responses["realpath"] = system.FakeResponse{Result: system.Result{Stdout: []byte("/home/example/htdocs/neuf\n")}}
		}
	}
	if msgs, err := f.svc.ValidateHome(ctx, f.site, "/home/example/htdocs/neuf/"); err != nil || len(msgs) != 0 {
		t.Fatalf("dossier créé refusé : %v %v", msgs, err)
	}
	calls := f.run.Snapshot()
	if names := f.run.Names(); strings.Join(names, ",") != "realpath,mkdir,realpath" {
		t.Fatalf("commandes : %v", names)
	}
	if mk := calls[1]; mk.As != "example" || strings.Join(mk.Args, " ") != "-d -m 770 -- /home/example/htdocs/neuf" {
		t.Fatalf("mkdir : %s %v", mk.As, mk.Args)
	}
	// Créé, mais son chemin réel sort du site (lien vers /tmp) : refusé.
	f.run.Calls = nil
	f.run.Responses = map[string]system.FakeResponse{"realpath": {Err: errors.New("No such file")}}
	f.run.OnRun = func(c system.Cmd) {
		if c.Name == "mkdir" {
			f.run.Responses["realpath"] = system.FakeResponse{Result: system.Result{Stdout: []byte("/tmp/neuf\n")}}
		}
	}
	if msgs, _ := f.svc.ValidateHome(ctx, f.site, "/home/example/htdocs/lien/neuf/"); len(msgs) == 0 {
		t.Fatal("dossier créé hors du site accepté")
	}
	// Existant : aucune création.
	f.run.Calls, f.run.OnRun = nil, nil
	f.run.Responses = map[string]system.FakeResponse{"realpath": {Result: system.Result{Stdout: []byte("/home/example/htdocs\n")}}}
	if msgs, _ := f.svc.ValidateHome(ctx, f.site, "/home/example/htdocs/"); len(msgs) != 0 || strings.Join(f.run.Names(), ",") != "realpath" {
		t.Fatalf("dossier existant : %v %v", msgs, f.run.Names())
	}
}

// G-084 : dossier FTP hors de htdocs signalé (permis, avec un avertissement).
func TestOutsideHtdocs(t *testing.T) {
	st := &site.Site{User: "example"}
	for home, want := range map[string]bool{"/home/example/htdocs/": false, "/home/example/htdocs/www.example.com/": false, "/home/example/htdocs": false,
		"/home/example/": true, "/home/example/backups/": true, "/home/example/htdocsx/": true} {
		if got := OutsideHtdocs(st, home); got != want {
			t.Errorf("OutsideHtdocs(%q) = %v", home, got)
		}
	}
}

func TestFTPLifecycle(t *testing.T) {
	f := setup(t)
	f.run.Responses = map[string]system.FakeResponse{"realpath": {Result: system.Result{Stdout: []byte("/home/example/htdocs/www.example.com\n")}}}
	v, err := f.svc.Create(ctx, FTP, f.site, Input{UserName: " John-FTP ", Password: "password1234", HomeDirectory: "/home/example/htdocs/www.example.com"})
	if err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	// AE-7 : compte, site et dossier seulement ; shell, groupes et options sont fixés par
	// w3panel-root.
	add := rootOps(f.run, "add-ftp")
	if len(add) != 1 || strings.Join(add[0], " ") != "root john-ftp example /home/example/htdocs/www.example.com" {
		t.Fatalf("useradd : %v", add)
	}
	for _, c := range f.run.Snapshot() {
		if c.Name == "chpasswd" && (string(c.Stdin) != "john-ftp:password1234\n" || strings.Join(c.Args, " ") != "account password john-ftp") {
			t.Fatal("chpasswd")
		}
		if strings.Contains(strings.Join(c.Args, " "), "password1234") {
			t.Fatal("mot de passe en argument")
		}
	}
	a, err := f.svc.Get(ctx, FTP, f.site, "john-ftp")
	if err != nil || a.HomeDirectory != "/home/example/htdocs/www.example.com/" {
		t.Fatalf("%+v %v", a, err)
	}
	other, _ := site.Repo{DB: f.db}.ByDomain(ctx, "other.org")
	if _, err := f.svc.Get(ctx, FTP, other, "john-ftp"); !errors.Is(err, ErrNotFound) {
		t.Fatal("compte visible depuis un autre site")
	}
	f.run.Calls = nil
	f.run.Responses["realpath"] = system.FakeResponse{Result: system.Result{Stdout: []byte("/home/example/htdocs\n")}}
	if v, err := f.svc.Update(ctx, FTP, f.site, a, Input{HomeDirectory: "/home/example/htdocs/"}); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if mod := rootOps(f.run, "ftp-home"); len(mod) != 1 || strings.Join(mod[0], " ") != "root john-ftp /home/example/htdocs" {
		t.Fatalf("usermod : %v", mod)
	}
	if len(rootOps(f.run, "password")) != 0 {
		t.Fatal("mot de passe changé sans saisie")
	}
	if err := f.svc.Delete(ctx, FTP, a); err != nil {
		t.Fatal(err)
	}
	// Compte FTP : son dossier est dans celui du site, jamais supprimé avec lui.
	if del := rootOps(f.run, "delete"); len(del) != 1 || strings.Join(del[0], " ") != "root john-ftp" || len(rootOps(f.run, "delete-home")) != 0 {
		t.Fatalf("userdel : %v", del)
	}
	// G-084 : sessions FTP en cours coupées avant la suppression du compte.
	names := f.run.Names()
	if k, d := slices.Index(names, "pkill john-ftp"), slices.Index(names, "userdel john-ftp"); k < 0 || d < 0 || k > d {
		t.Fatalf("session FTP non coupée avant userdel : %v", names)
	}
}

func TestSSHLifecycleAndRollback(t *testing.T) {
	f := setup(t)
	key := edKey(t)
	v, err := f.svc.Create(ctx, SSH, f.site, Input{UserName: "john-ssh", Password: "password1234", SSHKeys: key + "\n"})
	if err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	add := rootOps(f.run, "add-ssh")
	if len(add) != 1 || strings.Join(add[0], " ") != "root john-ssh example" {
		t.Fatalf("useradd : %v", add)
	}
	ln := argsOf(f.run, system.ProgLn)
	if len(ln) != 3 || ln[0][0] != "john-ssh" || !strings.Contains(strings.Join(ln[1], " "), "/home/example/htdocs /home/john-ssh/htdocs") {
		t.Fatalf("liens : %v", ln)
	}
	var keysWrite system.WrittenFile
	for _, w := range system.WrittenFiles(f.run.Snapshot()) {
		if w.Install.As == "john-ssh" {
			keysWrite = w
		}
	}
	if string(keysWrite.Content) != key+"\n" {
		t.Fatalf("clés : %q", keysWrite.Content)
	}
	a, _ := f.svc.Get(ctx, SSH, f.site, "john-ssh")
	if a.SSHKeys != key {
		t.Fatalf("%q", a.SSHKeys)
	}
	// Modification : clés vidées, mot de passe changé.
	f.run.Calls = nil
	if v, err := f.svc.Update(ctx, SSH, f.site, a, Input{Password: "newpassword1"}); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if len(rootOps(f.run, "password")) != 1 {
		t.Fatal("mot de passe")
	}
	a, _ = f.svc.Get(ctx, SSH, f.site, "john-ssh")
	if a.SSHKeys != "" {
		t.Fatal("clés non vidées")
	}
	f.run.Calls = nil
	if err := f.svc.Delete(ctx, SSH, a); err != nil {
		t.Fatal(err)
	}
	// Crontab retirée avant le compte (G-202, AG-24).
	if n := f.run.Names(); len(n) != 3 || n[0] != "pkill john-ssh" || n[1] != "crontab -r john-ssh" || n[2] != "userdel john-ssh" {
		t.Fatal(n)
	}
	// Échec après useradd : compte supprimé, rien en base.
	f.run.Calls = nil
	f.run.Responses = map[string]system.FakeResponse{"chpasswd": {Err: errors.New("PAM")}}
	if _, err := f.svc.Create(ctx, SSH, f.site, Input{UserName: "jane-ssh", Password: "password1234"}); err == nil {
		t.Fatal("erreur attendue")
	}
	if n := f.run.Names(); n[len(n)-1] != "userdel jane-ssh" {
		t.Fatalf("annulation : %v", n)
	}
	if _, err := f.svc.Get(ctx, SSH, f.site, "jane-ssh"); !errors.Is(err, ErrNotFound) {
		t.Fatal("compte enregistré malgré l'échec")
	}
}

// L234 (revue du 17 nov. 2026) : client déconnecté au milieu de la création d'un compte SSH
// (après useradd et chpasswd) : la compensation (userdel) part quand même ; aucun compte
// Linux ne reste sans ligne en base.
func TestCreateUndoneWhenRequestCancelled(t *testing.T) {
	f := setup(t)
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f.run.OnRun = func(c system.Cmd) {
		if strings.HasPrefix(c.Name, "ln ") || c.Program == system.ProgLn {
			cancel() // le navigateur part pendant la création des liens du compte
		}
	}
	_, err := f.svc.Create(cctx, SSH, f.site, Input{UserName: "gone-ssh", Password: "password1234"})
	if err == nil {
		t.Fatal("erreur attendue")
	}
	// Le faux exécuteur inscrit aussi une commande refusée pour contexte annulé : l'échec de
	// l'annulation se lit dans l'erreur.
	if strings.Contains(err.Error(), "annulation") {
		t.Fatalf("userdel refusé : %v", err)
	}
	calls := f.run.Snapshot()
	last := calls[len(calls)-1]
	if last.Program != system.ProgRoot || strings.Join(last.Args, " ") != "account delete-home gone-ssh" {
		t.Fatalf("compensation absente : %v", f.run.Names())
	}
	if _, err := f.svc.Get(ctx, SSH, f.site, "gone-ssh"); !errors.Is(err, ErrNotFound) {
		t.Fatal("compte enregistré")
	}
}
