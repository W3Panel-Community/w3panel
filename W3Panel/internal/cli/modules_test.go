package cli

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"w3panel/internal/databases"
	"w3panel/internal/module"
	"w3panel/internal/secret"
	"w3panel/internal/siteops"
	"w3panel/internal/system"
)

// demoCLI : module d'essai du lot M0 (G-332) avec une commande.
type demoCLI struct{ cmd string }

func (m *demoCLI) Name() string        { return "demo" }
func (m *demoCLI) Title() string       { return "Demo" }
func (m *demoCLI) Description() string { return "Module d'essai." }
func (m *demoCLI) Requirements() []module.Requirement {
	return []module.Requirement{{Program: "/usr/bin/demo", Package: "demo-tools"}}
}
func (m *demoCLI) Migrations() []module.Migration {
	return []module.Migration{{Version: 1, Name: "demo", SQL: "CREATE TABLE w3panel_demo (id INTEGER)"}}
}
func (m *demoCLI) Commands() []module.Command {
	name := m.cmd
	if name == "" {
		name = "site:demo:hello"
	}
	return []module.Command{{Name: name, Description: "wpanelctl site:demo:hello --who=x", Profiles: []string{module.ProfileRoot, module.ProfileWpanel},
		Options: []module.Option{{Name: "who", Required: true}, {Name: "loud", Flag: true}},
		Run: func(_ context.Context, c *module.CLIRequest) int {
			msg := "hello " + c.Opt("who")
			if c.Has("loud") {
				msg = strings.ToUpper(msg)
			}
			c.Out.Write([]byte(msg + " (" + c.Caller + ")\n"))
			return 0
		}}}
}

// Lot M0 (G-332) : module:list, module:enable (programmes requis, migrations), module:disable
// (données gardées) ; commande d'un module refusée tant qu'il est désactivé ; module:* réservé
// à root.
func TestModuleCommands(t *testing.T) {
	h := newHarness(t)
	reg := &module.Registry{}
	if err := reg.Add(&demoCLI{}); err != nil {
		t.Fatal(err)
	}
	present := false
	run := func(caller string, args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: caller, Now: time.Now, AppName: "W3Panel CLI",
			Registry: append(Registry(), moduleCommands(reg)...), Modules: reg, ModuleExecutable: func(string) bool { return present }}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	if code, out := run("root", "module:list"); code != 0 || !strings.Contains(out, "| demo | Demo  | unavailable | /usr/bin/demo (demo-tools) |") {
		t.Fatalf("liste : %d %q", code, out)
	}
	if code, out := run("root", "site:demo:hello", "--who=bob"); code != 1 || out != "Module \"demo\" is disabled.\n" {
		t.Fatalf("module désactivé : %d %q", code, out)
	}
	if code, out := run("root", "module:enable", "--name=demo"); code != 1 || !strings.Contains(out, "apt install demo-tools") {
		t.Fatalf("programme absent : %d %q", code, out)
	}
	present = true
	if code, out := run("root", "module:enable", "--name=demo"); code != 0 || out != "Migration 1 (demo) applied.\nModule \"demo\" has been enabled.\n" {
		t.Fatalf("activation : %d %q", code, out)
	}
	if code, out := run("wpanel", "site:demo:hello", "--who=bob", "--loud"); code != 0 || out != "HELLO BOB (wpanel)\n" {
		t.Fatalf("commande du module : %d %q", code, out)
	}
	if code, out := run("alice", "site:demo:hello", "--who=bob"); code != 1 || !strings.Contains(out, `Command "site:demo:hello" is not defined.`) {
		t.Fatalf("profil refusé : %d %q", code, out)
	}
	if code, out := run("wpanel", "module:disable", "--name=demo"); code != 1 || !strings.Contains(out, `Command "module:disable" is not defined.`) {
		t.Fatalf("module:disable hors root : %d %q", code, out)
	}
	h.db.Exec(`INSERT INTO w3panel_demo (id) VALUES (1)`)
	if code, out := run("root", "module:disable", "--name=demo"); code != 0 || out != "Module \"demo\" has been disabled. Its data is kept.\n" {
		t.Fatalf("désactivation : %d %q", code, out)
	}
	var n int
	h.db.QueryRow(`SELECT COUNT(*) FROM w3panel_demo`).Scan(&n)
	if n != 1 {
		t.Fatal("données perdues")
	}
	if code, out := run("root", "module:enable", "--name=absent"); code != 1 || out != "Module \"absent\" does not exist.\n" {
		t.Fatalf("module inconnu : %d %q", code, out)
	}
	if code, out := run("root", "module:list"); code != 0 || !strings.Contains(out, "| demo | Demo  | disabled |") {
		t.Fatalf("liste après désactivation : %d %q", code, out)
	}
}

// Commande hors des préfixes du module (celle du cœur) : panique.
func TestModuleCommandPrefixEnforced(t *testing.T) {
	reg := &module.Registry{}
	reg.Add(&demoCLI{cmd: "site:delete"})
	defer func() {
		if recover() == nil {
			t.Fatal("commande hors préfixe acceptée")
		}
	}()
	moduleCommands(reg)
}

// Aucun module compilé : liste vide.
func TestModuleListEmpty(t *testing.T) {
	h := newHarness(t)
	var out bytes.Buffer
	e := &Env{Out: &out, Err: &out, In: strings.NewReader(""), DB: h.db, Caller: "root", Now: time.Now, Registry: Registry(), Modules: &module.Registry{}}
	if code := Run(ctx, e, []string{"module:list"}); code != 0 || out.String() != "No module is included in this version of W3Panel.\n" {
		t.Fatalf("%d %q", code, out.String())
	}
}

// demoTools : module d'essai qui se sert de ce que wpanelctl lui prête (G-337) : site, root,
// chiffrement, audit.
type demoTools struct{ demoCLI }

// SiteTabs : module à onglet de site, donc permis site par site (G-350).
func (m *demoTools) SiteTabs() []module.Tab {
	return []module.Tab{{Key: "demo", Label: "Demo", Icon: "list", Page: "demo"}}
}

// phpTools : module à onglet réservé aux sites PHP (G-478).
type phpTools struct{ demoTools }

func (m *phpTools) Name() string { return "phptools" }
func (m *phpTools) SiteTabs() []module.Tab {
	return []module.Tab{{Key: "phptools", Label: "PHP", Icon: "list", Page: "phptools", Types: []string{"php"}}}
}
func (m *phpTools) Commands() []module.Command { return nil }

func (m *demoTools) Commands() []module.Command {
	return []module.Command{{Name: "site:demo:tools", Description: "wpanelctl site:demo:tools --domainName=x", Options: []module.Option{{Name: "domainName", Required: true}},
		Run: func(ctx context.Context, c *module.CLIRequest) int {
			s, err := c.Site(c.Opt("domainName"))
			if err != nil {
				c.Out.Write([]byte(err.Error() + "\n"))
				return 1
			}
			enc, _ := c.Encrypt("secret")
			plain, _ := c.Decrypt(enc)
			out, err := c.Root(ctx, "run", nil, []byte(s.User), time.Second)
			c.Audit("DEMO_TOOLS", map[string]any{"site": s.Domain})
			c.Out.Write([]byte(s.Domain + " " + s.User + " " + plain + " " + string(out) + " " + fmt.Sprint(err) + "\n"))
			return 0
		}}}
}

// Lot G5 du module Git (G-337) : une commande de module reçoit le site d'un domaine, l'appel
// root (« w3panel-root module <nom> <op> », demande sur stdin), le chiffrement et l'audit.
func TestModuleCommandTools(t *testing.T) {
	h := newHarness(t)
	h.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'shop.example.test', 'public', 'shop', 0, 'server { }', 0, 0)`)
	reg := &module.Registry{}
	if err := reg.Add(&demoTools{}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Add(&phpTools{}); err != nil {
		t.Fatal(err)
	}
	(&module.Manager{DB: h.db, Registry: reg, Executable: func(string) bool { return true }}).Enable(ctx, "demo")
	cipher, _ := secret.New([]byte("cli-test-secret"))
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"module demo run": {Result: system.Result{Stdout: []byte("root-ok")}}}}
	run := func(args ...string) (int, string) {
		var out bytes.Buffer
		e := &Env{Out: &out, Err: &out, In: strings.NewReader(""), DB: h.db, Caller: "root", Now: time.Now, AppName: "W3Panel CLI",
			Registry: append(Registry(), moduleCommands(reg)...), Modules: reg, Ops: &siteops.Ops{DB: h.db, Run: fake},
			Databases: &databases.Service{DB: h.db, Cipher: cipher, Now: time.Now}}
		return Run(ctx, e, args), out.String()
	}
	// G-350 : module activé mais non coché pour le site : refusé ; coché par module:site:enable.
	if code, out := run("site:demo:tools", "--domainName=SHOP.example.test"); code != 1 || !strings.Contains(out, `Module "demo" is not enabled for the site shop.example.test`) {
		t.Fatalf("site non coché : %d %q", code, out)
	}
	if code, out := run("module:site:enable", "--name=demo", "--domainName=shop.example.test"); code != 0 || !strings.Contains(out, `Module "demo" is enabled for the site shop.example.test.`) {
		t.Fatalf("module:site:enable : %d %q", code, out)
	}
	// Type de site sans onglet du module (G-478) : refusé ; retirer reste possible.
	h.db.Exec(`UPDATE site SET type = 'reverse-proxy'`)
	if code, out := run("module:site:enable", "--name=phptools", "--domainName=shop.example.test"); code != 1 || !strings.Contains(out, `Module "phptools" is not available for a site of type reverse-proxy.`) {
		t.Fatalf("type sans onglet : %d %q", code, out)
	}
	h.db.Exec(`UPDATE site SET type = 'php'`)
	if code, out := run("module:site:list", "--name=demo"); code != 0 || !strings.Contains(out, "shop.example.test\n") || !strings.Contains(out, "enabled for 1 of 1 site(s)") {
		t.Fatalf("module:site:list : %d %q", code, out)
	}
	if code, out := run("site:demo:tools", "--domainName=SHOP.example.test"); code != 0 || out != "shop.example.test shop secret root-ok <nil>\n" {
		t.Fatalf("outils : %d %q", code, out)
	}
	calls := fake.Snapshot()
	if len(calls) != 1 || calls[0].Program != system.ProgRoot || calls[0].As != system.AsRoot || strings.Join(calls[0].Args, " ") != "module demo run" || string(calls[0].Stdin) != "shop" {
		t.Fatalf("appel root : %+v", calls)
	}
	if code, out := run("site:demo:tools", "--domainName=absent.test"); code != 1 || out != "Site \"absent.test\" does not exist.\n" {
		t.Fatalf("site inconnu : %d %q", code, out)
	}
	var n int
	h.db.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'DEMO_TOOLS' AND user_name = 'root'`).Scan(&n)
	if n != 1 {
		t.Fatalf("audit : %d", n)
	}
}
