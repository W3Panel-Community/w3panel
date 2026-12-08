package webaccess

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

var ctx = context.Background()

// fixture : service sur une base d'essai, un exécuteur simulé, un fichier des groupes et un
// dossier de processus d'essai. « w3panel-root account web-group|web-ungroup » y sont
// rejoués : ils changent le fichier des groupes, et les processus de nginx suivent au
// rechargement, comme sur un vrai système.
type fixture struct {
	svc   *Service
	run   *system.Fake
	st    *site.Site
	dir   string
	http  int
	stuck bool // les processus de nginx ne suivent pas le rechargement
}

func setup(t *testing.T) *fixture {
	t.Helper()
	// Dossier des verrous propre à l'essai : sur une machine où W3Panel est installé (essais
	// sur les systèmes cibles, P1-8), le vrai dossier existe et n'est pas modifiable.
	oldDir := sitelock.Dir
	sitelock.Dir = t.TempDir()
	t.Cleanup(func() { sitelock.Dir = oldDir })
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2026-11-25', '2026-11-25', 'php', 'a.test', 'a.test/public', 'example', 0, 'x', 0, 0), ('2026-11-25', '2026-11-25', 'static', 'b.test', 'b.test', 'shop', 0, 'x', 0, 0)`)
	f := &fixture{run: &system.Fake{Responses: map[string]system.FakeResponse{}}, dir: t.TempDir(), http: 200}
	f.st, _ = site.Repo{DB: db}.ByDomain(ctx, "a.test")
	f.svc = &Service{DB: db, Run: f.run, GroupFile: filepath.Join(f.dir, "group"), ProcDir: filepath.Join(f.dir, "proc"), Wait: 40 * time.Millisecond, Poll: time.Millisecond,
		HTTP: func(context.Context, string, string) (int, error) { return f.http, nil }}
	f.groups(t, true, true)
	f.procs(t, true)
	f.run.OnRun = func(c system.Cmd) {
		if c.Program == system.ProgRoot && len(c.Args) == 3 && c.Args[0] == "account" && c.Args[2] == "example" {
			f.groups(t, c.Args[1] == "web-group", true)
		}
		if c.Name == "systemctl reload nginx" && !f.stuck {
			_, member, _ := f.svc.group(f.st)
			f.procs(t, member)
		}
	}
	return f
}

// groups écrit le fichier des groupes : nginx membre ou non du groupe de chacun des deux sites.
func (f *fixture) groups(t *testing.T, example, shop bool) {
	t.Helper()
	m := func(in bool) string {
		if in {
			return "www-data"
		}
		return ""
	}
	text := "root:x:0:\nwww-data:x:33:\nexample:x:1001:" + m(example) + "\nshop:x:1002:bob," + m(shop) + "\n"
	if err := os.WriteFile(f.svc.GroupFile, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// procs écrit les processus : le maître de nginx (root), deux processus de service qui ont ou
// non le groupe 1001, et un autre programme qui l'a.
func (f *fixture) procs(t *testing.T, with bool) {
	t.Helper()
	os.RemoveAll(f.svc.ProcDir)
	groups := "33"
	if with {
		groups = "33 1001 1002"
	}
	for pid, status := range map[string]string{
		"10":   "Name:\tnginx\nUid:\t0\t0\t0\t0\nGroups:\t\n",
		"11":   "Name:\tnginx\nUid:\t33\t33\t33\t33\nGroups:\t" + groups + "\n",
		"12":   "Name:\tnginx\nUid:\t33\t33\t33\t33\nGroups:\t" + groups + "\n",
		"13":   "Name:\tphp-fpm8.4\nUid:\t1001\t1001\t1001\t1001\nGroups:\t1001\n",
		"self": "Name:\tx\n",
	} {
		os.MkdirAll(filepath.Join(f.svc.ProcDir, pid), 0o755)
		os.WriteFile(filepath.Join(f.svc.ProcDir, pid, "status"), []byte(status), 0o644)
	}
}

func (f *fixture) names() string { return strings.Join(f.run.Names(), " | ") }

func scriptCall(run *system.Fake, name string) system.Cmd {
	for _, c := range run.Snapshot() {
		if c.Name == name {
			return c
		}
	}
	return system.Cmd{}
}

func TestStateReadFromSystem(t *testing.T) {
	f := setup(t)
	if by, err := f.svc.ByACL(f.st); err != nil || by {
		t.Fatalf("nginx membre du groupe : %v %v", by, err)
	}
	f.groups(t, false, true)
	if by, err := f.svc.ByACL(f.st); err != nil || !by {
		t.Fatalf("nginx hors du groupe : %v %v", by, err)
	}
	// « www-data » doit être un membre entier, pas un morceau de nom.
	os.WriteFile(f.svc.GroupFile, []byte("example:x:1001:www-data2,xwww-data\n"), 0o644)
	if by, _ := f.svc.ByACL(f.st); !by {
		t.Error("un autre compte pris pour nginx")
	}
	// G-259 (LP-AUDIT-179 b) : l'ancien compte nginx (G-146) resté membre lit aussi le site par
	// son groupe.
	os.WriteFile(f.svc.GroupFile, []byte("example:x:1001:nginx\n"), 0o644)
	if by, _ := f.svc.ByACL(f.st); by {
		t.Error("ancien compte nginx ignoré")
	}
	os.WriteFile(f.svc.GroupFile, []byte("autre:x:1001:www-data\n"), 0o644)
	if _, err := f.svc.ByACL(f.st); err == nil {
		t.Error("groupe absent accepté")
	}
	// Processus : seuls ceux de nginx qui ne sont pas root comptent.
	f.groups(t, true, true)
	if total, with, err := f.svc.workers("1001"); err != nil || total != 2 || with != 2 {
		t.Fatalf("processus : %d %d %v", total, with, err)
	}
	f.procs(t, false)
	if total, with, _ := f.svc.workers("1001"); total != 2 || with != 0 {
		t.Fatalf("processus sans le groupe : %d %d", total, with)
	}
}

func TestStrictWithoutAccounts(t *testing.T) {
	f := setup(t)
	if strict, err := f.svc.Strict(ctx, f.st); err != nil || !strict {
		t.Fatalf("site sans compte : %v %v", strict, err)
	}
	for _, q := range []string{
		`INSERT INTO ftp_user (site_id, created_at, updated_at, user_name, home_directory) VALUES (?, '2026-11-25', '2026-11-25', 'bob-ftp', '/home/example/htdocs')`,
		`INSERT INTO ssh_user (site_id, created_at, updated_at, user_name) VALUES (?, '2026-11-25', '2026-11-25', 'bob-ssh')`,
		`INSERT INTO w3panel_sftp_user (site_id, created_at, updated_at, user_name, password_set) VALUES (?, '2026-11-25', '2026-11-25', 'bob-sftp', 0)`,
	} {
		if _, err := f.svc.DB.Exec(q, f.st.ID); err != nil {
			t.Fatal(err)
		}
		if strict, err := f.svc.Strict(ctx, f.st); err != nil || strict {
			t.Fatalf("site avec un compte dans son groupe tenu pour strict : %v", err)
		}
		f.svc.DB.Exec(`DELETE FROM ftp_user; DELETE FROM ssh_user; DELETE FROM w3panel_sftp_user`)
	}
}

func TestPaths(t *testing.T) {
	f := setup(t)
	root := "/home/example/htdocs/a.test/public"
	links := strings.Join([]string{
		root + "/storage\td\t../storage/app/public",                         // Laravel : gardé
		root + "/img/logo.png\tf\t/home/example/htdocs/a.test/art/logo.png", // cible absolue dans le site : gardée
		root + "/deep\td\t../storage/app/public/sub",                        // contenu dans un chemin déjà gardé
		root + "/again\td\t../storage/app/public",                           // doublon
		root + "/self\td\tcss",                                              // sous la racine : déjà couvert
		root + "/up\td\t..",                                                 // contient la racine : refusé
		root + "/etc\tf\t/etc/passwd",                                       // hors du site
		root + "/other\td\t/home/shop/htdocs",                               // autre site
		root + "/dead\tN\t../absent",                                        // lien mort
		root + "/chain\tl\t../x",                                            // boucle ou lien de lien
		root + "/dash\tf\t../-rf",                                           // nom qui commence par un tiret : accepté s'il est sous un dossier
		"ligne sans tabulation",
	}, "\n")
	f.run.Responses["liens de la racine web"] = system.FakeResponse{Result: system.Result{Stdout: []byte(links)}}
	got, err := f.svc.Paths(ctx, f.st)
	want := []string{"htdocs/a.test/public", "htdocs/a.test/-rf", "htdocs/a.test/art/logo.png", "htdocs/a.test/storage/app/public"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v\n%q\nattendu\n%q", err, got, want)
	}
	find := scriptCall(f.run, "liens de la racine web")
	if find.As != "example" || find.Program != system.ProgFind || strings.Join(find.Args[:4], " ") != "-P "+root+" -type l" {
		t.Fatalf("recherche des liens : %+v", find)
	}
	// Racine inutilisable : refus avant tout lancement.
	for _, bad := range []string{"", "/", "../x", "a/../../b"} {
		st := *f.st
		st.RootDirectory = bad
		if _, err := Root(&st); err == nil {
			t.Errorf("racine %q acceptée", bad)
		}
	}
	// Trop de chemins : coupé.
	var many []string
	for i := 0; i < MaxExtraPaths+20; i++ {
		many = append(many, fmt.Sprintf("%s/l%03d\td\t../pub%03d", root, i, i))
	}
	f.run.Responses["liens de la racine web"] = system.FakeResponse{Result: system.Result{Stdout: []byte(strings.Join(many, "\n"))}}
	if got, _ := f.svc.Paths(ctx, f.st); len(got) != MaxExtraPaths+1 {
		t.Errorf("%d chemins", len(got))
	}
}

func TestApplyCommand(t *testing.T) {
	c, err := applyCmd("example", true, []string{"htdocs/a.test/public", "htdocs/a.test/storage/app/public"})
	if err != nil || c.As != "example" || c.Program != system.ProgBash || len(c.Args) != 8 || c.Args[0] != "-c" || c.Args[1] != applyScript ||
		strings.Join(c.Args[2:], " ") != "w3panel-web-access www-data /home/example 1 htdocs/a.test/public htdocs/a.test/storage/app/public" {
		t.Fatalf("%v %q", err, c.Args[2:])
	}
	if c, _ := applyCmd("example", false, []string{"htdocs/a"}); c.Args[5] != "0" {
		t.Errorf("site partagé : %q", c.Args[5])
	}
	for name, call := range map[string]func() (system.Cmd, error){
		"compte root":         func() (system.Cmd, error) { return applyCmd("root", true, []string{"htdocs/a"}) },
		"compte du panneau":   func() (system.Cmd, error) { return applyCmd("wpanel", true, []string{"htdocs/a"}) },
		"aucun chemin":        func() (system.Cmd, error) { return applyCmd("example", true, nil) },
		"chemin absolu":       func() (system.Cmd, error) { return applyCmd("example", true, []string{"/etc"}) },
		"remontée":            func() (system.Cmd, error) { return applyCmd("example", true, []string{"htdocs/../../x"}) },
		"option":              func() (system.Cmd, error) { return applyCmd("example", true, []string{"-R"}) },
		"retour à la ligne":   func() (system.Cmd, error) { return applyCmd("example", true, []string{"htdocs/a\nb"}) },
		"retrait, compte nul": func() (system.Cmd, error) { return removeCmd("root") },
	} {
		if _, err := call(); !errors.Is(err, system.ErrNotAllowed) {
			t.Errorf("%s : %v", name, err)
		}
	}
	if c, err := removeCmd("example"); err != nil || c.As != "example" || strings.Join(c.Args[2:], " ") != "w3panel-web-access www-data /home/example" || c.Args[1] != removeScript {
		t.Fatalf("retrait : %v %q", err, c.Args[2:])
	}
}

func TestEnable(t *testing.T) {
	f := setup(t)
	// Simulation : la recherche des liens seulement, rien n'est écrit.
	rep, err := f.svc.Enable(ctx, f.st, true)
	if err != nil || !rep.Strict || !slices.Equal(rep.Paths, []string{"htdocs/a.test/public"}) || f.names() != "liens de la racine web" {
		t.Fatalf("simulation : %v %+v [%s]", err, rep, f.names())
	}
	if by, _ := f.svc.ByACL(f.st); by {
		t.Fatal("la simulation a sorti nginx du groupe")
	}
	// Passage : ACL posées d'abord (nginx encore dans le groupe), puis sortie du groupe,
	// rechargement, attente des processus, page d'accueil comparée.
	f.run.Calls = nil
	rep, err = f.svc.Enable(ctx, f.st, false)
	if err != nil || rep.Before != 200 || rep.After != 200 || rep.OldWorkers != 0 {
		t.Fatalf("%v %+v", err, rep)
	}
	if f.names() != "liens de la racine web | accès de nginx par ACL | gpasswd www-data | systemctl reload nginx" {
		t.Fatalf("enchaînement : %s", f.names())
	}
	if by, _ := f.svc.ByACL(f.st); !by {
		t.Fatal("nginx encore dans le groupe")
	}
	// Déjà fait : refus.
	if _, err := f.svc.Enable(ctx, f.st, false); !errors.Is(err, ErrByACL) {
		t.Fatalf("second passage : %v", err)
	}
}

// La page d'accueil ne répond plus pareil : nginx est remis dans le groupe, et ses ACL ne sont
// retirées qu'une fois ses processus porteurs du groupe.
func TestEnableRollsBack(t *testing.T) {
	f := setup(t)
	inner := f.run.OnRun
	f.run.OnRun = func(c system.Cmd) {
		inner(c)
		if c.Name == "gpasswd www-data" {
			f.http = 404
		}
	}
	_, err := f.svc.Enable(ctx, f.st, false)
	if err == nil || !strings.Contains(err.Error(), "answered 200 before and 404 after") || !strings.Contains(err.Error(), "put back in the group") {
		t.Fatalf("%v", err)
	}
	want := "liens de la racine web | accès de nginx par ACL | gpasswd www-data | systemctl reload nginx | usermod www-data | systemctl reload nginx | retrait des ACL de nginx"
	if f.names() != want {
		t.Fatalf("enchaînement :\n%s\nattendu\n%s", f.names(), want)
	}
	if by, _ := f.svc.ByACL(f.st); by {
		t.Fatal("nginx resté hors du groupe")
	}
	// Pose des ACL en échec (système de fichiers sans ACL) : nginx ne quitte pas le groupe.
	g := setup(t)
	g.run.Responses["accès de nginx par ACL"] = system.FakeResponse{Err: errors.New("setfacl: Operation not supported")}
	if _, err := g.svc.Enable(ctx, g.st, false); err == nil || !strings.Contains(err.Error(), "the site is unchanged") {
		t.Fatalf("%v", err)
	}
	if g.names() != "liens de la racine web | accès de nginx par ACL | retrait des ACL de nginx" {
		t.Fatalf("enchaînement : %s", g.names())
	}
	if by, _ := g.svc.ByACL(g.st); by {
		t.Fatal("nginx sorti du groupe malgré l'échec")
	}
	// Retour arrière impossible (nginx ne reprend pas le groupe) : dit, et les ACL restent.
	h := setup(t)
	hInner := h.run.OnRun
	h.run.OnRun = func(c system.Cmd) {
		hInner(c)
		if c.Name == "gpasswd www-data" {
			h.http = 500
		}
		if c.Name == "usermod www-data" {
			h.stuck = true // le rechargement qui suit ne remplace pas les processus
		}
	}
	if _, err := h.svc.Enable(ctx, h.st, false); err == nil || !strings.Contains(err.Error(), "ROLLBACK INCOMPLETE") {
		t.Fatalf("%v", err)
	}
	if strings.Contains(h.names(), "retrait des ACL de nginx") {
		t.Fatalf("ACL retirées alors qu'aucun processus n'a le groupe : %s", h.names())
	}
}

func TestDisable(t *testing.T) {
	f := setup(t)
	if err := f.svc.Disable(ctx, f.st); !errors.Is(err, ErrByGroup) || len(f.run.Calls) != 0 {
		t.Fatalf("site servi par le groupe : %v", err)
	}
	f.groups(t, false, true)
	f.procs(t, false)
	if err := f.svc.Disable(ctx, f.st); err != nil {
		t.Fatal(err)
	}
	if f.names() != "usermod www-data | systemctl reload nginx | retrait des ACL de nginx" {
		t.Fatalf("enchaînement : %s", f.names())
	}
	// Aucun processus de nginx du tout (nginx arrêté) : rien à attendre, les ACL sont retirées.
	g := setup(t)
	g.groups(t, false, true)
	g.stuck = true
	os.RemoveAll(g.svc.ProcDir)
	if err := g.svc.Disable(ctx, g.st); err != nil || !strings.HasSuffix(g.names(), "retrait des ACL de nginx") {
		t.Fatalf("nginx arrêté : %v [%s]", err, g.names())
	}
}

func TestReapplyAndApplyAll(t *testing.T) {
	f := setup(t)
	// Site servi par le groupe : rien.
	if err := f.svc.Reapply(ctx, f.st); err != nil || len(f.run.Calls) != 0 {
		t.Fatalf("%v %s", err, f.names())
	}
	f.groups(t, false, true)
	if err := f.svc.Reapply(ctx, f.st); err != nil || f.names() != "liens de la racine web | accès de nginx par ACL" {
		t.Fatalf("%v %s", err, f.names())
	}
	// Site dont le groupe n'existe pas (site en cours de suppression, base d'essai) : rien, sans
	// erreur ; les opérations du panneau qui rappellent Reapply ne doivent pas échouer pour cela.
	ghost := *f.st
	ghost.User = "absent"
	f.run.Calls = nil
	if err := f.svc.Reapply(ctx, &ghost); err != nil || len(f.run.Calls) != 0 {
		t.Fatalf("groupe absent : %v %s", err, f.names())
	}
	// Tâche de nuit : seuls les sites servis par ACL ; un échec n'arrête pas les autres.
	f.run.Calls = nil
	out, err := f.svc.ApplyAll(ctx)
	if err != nil || len(out) != 1 || out[0].Domain != "a.test" || out[0].Err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	f.groups(t, false, false)
	f.run.Calls = nil
	f.run.OnRun = func(c system.Cmd) {}
	f.run.Responses["accès de nginx par ACL"] = system.FakeResponse{Err: errors.New("échec")}
	out, _ = f.svc.ApplyAll(ctx)
	if len(out) != 2 || out[0].Err == nil || out[1].Err == nil || out[1].Domain != "b.test" {
		t.Fatalf("%+v", out)
	}
	// Le second site a un compte dans son groupe (« bob » n'est pas un compte du panneau ici) :
	// strict tant que la base ne lui en connaît aucun.
	if c := scriptCall(f.run, "accès de nginx par ACL"); c.Args[5] != "1" {
		t.Errorf("drapeau strict : %q", c.Args[5])
	}
}

// G-251 : remise en état des exécutables une seule fois par serveur, seulement sur les sites
// servis par ACL ; un échec laisse la clé absente, et la passe suivante recommence.
func TestRepairExecOnce(t *testing.T) {
	f := setup(t)
	f.groups(t, false, true) // a.test servi par ACL, b.test encore par le groupe
	count := func() (n int, users []string) {
		for _, c := range f.run.Snapshot() {
			if c.Name == "remise en état des exécutables" {
				n++
				users = append(users, c.As)
			}
		}
		return n, users
	}
	f.run.Responses["remise en état des exécutables"] = system.FakeResponse{Err: errors.New("échec")}
	if n, err := f.svc.RepairExecOnce(ctx); err == nil || n != 0 {
		t.Fatalf("échec : %d %v", n, err)
	}
	delete(f.run.Responses, "remise en état des exécutables")
	f.run.Calls = nil
	if n, err := f.svc.RepairExecOnce(ctx); err != nil || n != 1 {
		t.Fatalf("remise en état : %d %v", n, err)
	}
	if n, users := count(); n != 1 || users[0] != "example" {
		t.Fatalf("lancée pour %v", users)
	}
	f.run.Calls = nil
	if n, err := f.svc.RepairExecOnce(ctx); err != nil || n != 0 {
		t.Fatalf("seconde fois : %d %v", n, err)
	}
	if n, _ := count(); n != 0 {
		t.Fatal("remise en état relancée")
	}
}

// G-258 (LP-AUDIT-152) : Apply, Enable et Disable prennent le verrou du site (refus ErrBusy
// pendant une suppression, une restauration ou une conversion lancée ailleurs, sans aucune
// commande) et le reprennent sans attente dans un contexte qui le porte ; les rechargements de
// nginx se font sous le verrou de sa configuration.
func TestSiteAndNginxLocks(t *testing.T) {
	f := setup(t)
	oldDir := sitelock.Dir
	sitelock.Dir = t.TempDir()
	t.Cleanup(func() { sitelock.Dir = oldDir })
	nginxLock := filepath.Join(t.TempDir(), "nginx.lock")
	os.WriteFile(nginxLock, nil, 0o600)
	oldNginx := system.NginxLockFile
	system.NginxLockFile = nginxLock
	t.Cleanup(func() { system.NginxLockFile = oldNginx })

	unlock, err := sitelock.Lock(ctx, f.st.User, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.run.Calls = nil
	if err := f.svc.Apply(ctx, f.st); !errors.Is(err, sitelock.ErrBusy) {
		t.Fatalf("Apply pendant une autre opération : %v", err)
	}
	if len(f.run.Calls) != 0 {
		t.Fatalf("commandes lancées malgré le verrou : %s", f.names())
	}
	unlock()
	held, unlock, err := sitelock.LockCtx(ctx, f.st.User, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := f.svc.Apply(held, f.st); err != nil {
		t.Fatalf("Apply sous le verrou déjà tenu : %v", err)
	}
	// Rechargement de nginx : le verrou de sa configuration est pris à ce moment-là.
	inner := f.run.OnRun
	reloads := 0
	f.run.OnRun = func(c system.Cmd) {
		inner(c)
		if c.Name == "systemctl reload nginx" {
			reloads++
			if free, err := system.LockFile(ctx, nginxLock, false, 0); err == nil {
				free()
				t.Error("rechargement de nginx hors de son verrou")
			}
		}
	}
	if _, err := f.svc.Enable(held, f.st, false); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Disable(held, f.st); err != nil {
		t.Fatal(err)
	}
	if reloads != 2 {
		t.Fatalf("rechargements : %d", reloads)
	}
}

// G-259 : le nombre d'éléments d'un autre propriétaire rendu par le script est signalé
// (wpanelctl site:web-access:apply l'affiche), sans faire échouer la pose.
func TestApplyReportsForeignElements(t *testing.T) {
	f := setup(t)
	var logged []string
	f.svc.Log = func(l string) { logged = append(logged, l) }
	f.run.Responses["accès de nginx par ACL"] = system.FakeResponse{Result: system.Result{Stdout: []byte("foreign=3\n")}}
	if err := f.svc.Apply(ctx, f.st); err != nil {
		t.Fatal(err)
	}
	if strings.Join(logged, "|") != f.st.DomainName+": 3 element(s) of another owner left unchanged" {
		t.Fatalf("journal : %q", logged)
	}
	if foreignCount([]byte("autre\n")) != 0 || foreignCount([]byte("foreign=12\n")) != 12 {
		t.Fatal("lecture du nombre")
	}
}
