package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/system"
	"w3panel/internal/webaccess"
)

// webAccessHarness : commandes site:web-access:* sur un service dont l'exécuteur, le fichier
// des groupes et les processus sont simulés ; l'enchaînement lui-même est essayé dans
// internal/webaccess.
type webAccessHarness struct {
	h     *harness
	run   *system.Fake
	group string
	svc   *webaccess.Service
	http  int
}

func newWebAccessHarness(t *testing.T) *webAccessHarness {
	t.Helper()
	w := &webAccessHarness{h: newHarness(t), run: &system.Fake{Responses: map[string]system.FakeResponse{}}, http: 200}
	w.h.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2026-11-25', '2026-11-25', 'php', 'a.test', 'a.test', 'example', 0, 'Generic', 0, 0), ('2026-11-25', '2026-11-25', 'static', 'b.test', 'b.test', 'shop', 0, 'Generic', 0, 0)`)
	w.h.db.Exec(`INSERT INTO ftp_user (site_id, created_at, updated_at, user_name, home_directory) SELECT id, '2026-11-25', '2026-11-25', 'bob-ftp', '/home/shop/htdocs' FROM site WHERE user = 'shop'`)
	dir := t.TempDir()
	w.group = filepath.Join(dir, "group")
	w.groups(t, true, true)
	os.MkdirAll(filepath.Join(dir, "proc"), 0o755)
	w.svc = &webaccess.Service{DB: w.h.db, Run: w.run, GroupFile: w.group, ProcDir: filepath.Join(dir, "proc"), Wait: time.Millisecond, Poll: time.Millisecond,
		HTTP: func(context.Context, string, string) (int, error) { return w.http, nil }}
	w.run.OnRun = func(c system.Cmd) {
		if c.Program == system.ProgRoot && len(c.Args) == 3 && c.Args[2] == "example" {
			w.groups(t, c.Args[1] == "web-group", true)
		}
	}
	return w
}

func (w *webAccessHarness) groups(t *testing.T, example, shop bool) {
	t.Helper()
	m := map[bool]string{true: "www-data", false: ""}
	if err := os.WriteFile(w.group, []byte("example:x:1001:"+m[example]+"\nshop:x:1002:"+m[shop]+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (w *webAccessHarness) exec(caller string, args ...string) (int, string) {
	var out, errw bytes.Buffer
	e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: w.h.db, Caller: caller, Now: func() time.Time { return w.h.now }, Registry: Registry(), AppName: "W3Panel CLI", WebAccess: w.svc}
	return Run(ctx, e, args), out.String() + errw.String()
}

func TestWebAccessCommands(t *testing.T) {
	w := newWebAccessHarness(t)
	// Refus : option manquante, site inconnu ; rien n'est lancé.
	for _, args := range [][]string{{"site:web-access:acl"}, {"site:web-access:acl", "--domainName=inconnu.test"}, {"site:web-access:group", "--domainName=inconnu.test"}} {
		if code, out := w.exec("root", args...); code == 0 || len(w.run.Calls) != 0 {
			t.Fatalf("%v : code %d, %s", args, code, out)
		}
	}
	// État : lu dans le système (groupe du site) et dans la base (comptes du site).
	code, out := w.exec("root", "site:web-access:status")
	if code != 0 || !strings.Contains(out, "a.test nginx=group modes=640-750\n") || !strings.Contains(out, "b.test nginx=group modes=left as they are") {
		t.Fatalf("status : %d\n%s", code, out)
	}
	// Simulation : rien n'est écrit.
	code, out = w.exec("root", "site:web-access:acl", "--domainName=a.test", "--dry-run")
	for _, want := range []string{`a.test: nginx would leave the group "example" and read through ACLs:`, "  /home/example/htdocs/a.test", "files would be kept in 640 and directories in 750", "Simulation only: nothing was changed."} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("simulation, absent : %q (code %d)\n%s", want, code, out)
		}
	}
	if names := strings.Join(w.run.Names(), ","); names != "liens de la racine web" {
		t.Fatalf("la simulation a lancé : %s", names)
	}
	if code, out := w.exec("root", "site:web-access:acl", "--domainName=b.test", "--dry-run"); code != 0 || !strings.Contains(out, "its modes would be left as they are") {
		t.Fatalf("simulation d'un site qui a des comptes : %d %s", code, out)
	}
	// Passage, puis état.
	w.run.Calls = nil
	code, out = w.exec("root", "site:web-access:acl", "--domainName=a.test")
	if code != 0 || !strings.Contains(out, "nginx now reaches a.test through ACLs only (home page: 200).") ||
		strings.Join(w.run.Names(), ",") != "liens de la racine web,accès de nginx par ACL,gpasswd www-data,systemctl reload nginx" {
		t.Fatalf("passage : %d %v\n%s", code, w.run.Names(), out)
	}
	if _, out := w.exec("root", "site:web-access:status"); !strings.Contains(out, "a.test nginx=acl modes=640-750\n") {
		t.Fatalf("status après : %s", out)
	}
	if code, out := w.exec("root", "site:web-access:acl", "--domainName=a.test"); code != 1 || !strings.Contains(out, "already reaches this site through ACLs only") {
		t.Fatalf("second passage : %d %s", code, out)
	}
	// Réapplication : un site, puis tous (seuls ceux servis par ACL) ; refus pour un site servi
	// par le groupe.
	w.run.Calls = nil
	if code, out := w.exec("root", "site:web-access:apply", "--domainName=a.test"); code != 0 || !strings.Contains(out, "applied again on a.test") {
		t.Fatalf("apply : %d %s", code, out)
	}
	if code, out := w.exec("root", "site:web-access:apply", "--domainName=b.test"); code != 1 || !strings.Contains(out, "member of the group") {
		t.Fatalf("apply d'un site servi par le groupe : %d %s", code, out)
	}
	if code, out := w.exec("wpanel", "site:web-access:apply"); code != 0 || !strings.Contains(out, "applied again on 1 site(s)") {
		t.Fatalf("apply de nuit : %d %s", code, out)
	}
	// Échec de la tâche de nuit : code 1 et notification.
	w.run.Responses["accès de nginx par ACL"] = system.FakeResponse{Err: errors.New("setfacl: Operation not permitted")}
	code, out = w.exec("wpanel", "site:web-access:apply")
	var n int
	w.h.db.QueryRow(`SELECT COUNT(*) FROM notification WHERE subject = ?`, WebAccessSubject).Scan(&n)
	if code != 1 || !strings.Contains(out, "could not be applied again on 1 site(s): a.test") || n != 1 {
		t.Fatalf("échec de nuit : %d, %d notification(s)\n%s", code, n, out)
	}
	delete(w.run.Responses, "accès de nginx par ACL")
	// Retour au groupe.
	w.run.Calls = nil
	code, out = w.exec("root", "site:web-access:group", "--domainName=a.test")
	if code != 0 || !strings.Contains(out, "member of the group of a.test again") || strings.Join(w.run.Names(), ",") != "usermod www-data,systemctl reload nginx,retrait des ACL de nginx" {
		t.Fatalf("retour : %d %v\n%s", code, w.run.Names(), out)
	}
	if code, out := w.exec("root", "site:web-access:group", "--domainName=a.test"); code != 1 || !strings.Contains(out, "member of the group") {
		t.Fatalf("second retour : %d %s", code, out)
	}
	// Profils : un utilisateur de site ne voit aucune de ces commandes ; wpanel (cron) seulement apply.
	for _, c := range []string{"site:web-access:status", "site:web-access:acl", "site:web-access:group", "site:web-access:apply"} {
		if code, _ := w.exec("example", c, "--domainName=a.test"); code == 0 {
			t.Errorf("%s ouverte à un utilisateur de site", c)
		}
	}
	if code, _ := w.exec("wpanel", "site:web-access:acl", "--domainName=b.test"); code == 0 {
		t.Error("site:web-access:acl ouverte à wpanel")
	}
}
