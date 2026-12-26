package module

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/store"
)

var ctx = context.Background()

// fake : module d'essai (lot M0 : aucun vrai module n'est compilé).
type fake struct {
	name string
	reqs []Requirement
	migs []Migration
	ops  map[string]RootOp
}

func (f *fake) Name() string                { return f.name }
func (f *fake) Title() string               { return "Fake" }
func (f *fake) Description() string         { return "Module d'essai." }
func (f *fake) Requirements() []Requirement { return f.reqs }
func (f *fake) Migrations() []Migration     { return f.migs }
func (f *fake) RootOps() map[string]RootOp  { return f.ops }

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), BusyTimeout: time.Second, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestRegistryRejectsBadNamesAndDuplicates(t *testing.T) {
	r := &Registry{}
	for _, n := range []string{"", "G", "git-x", "1git", "a", strings.Repeat("a", 32), "../x"} {
		if err := r.Add(&fake{name: n}); err == nil {
			t.Errorf("nom %q accepté", n)
		}
	}
	if err := r.Add(&fake{name: "git"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Add(&fake{name: "git"}); err == nil {
		t.Fatal("doublon accepté")
	}
	if err := r.Add(&fake{name: "bad", migs: []Migration{{Version: 0, Name: "x", SQL: "SELECT 1"}}}); err == nil {
		t.Fatal("migration 0 acceptée")
	}
	if err := r.Add(&fake{name: "aaa"}); err != nil {
		t.Fatal(err)
	}
	if all := r.All(); len(all) != 2 || all[0].Name() != "aaa" || all[1].Name() != "git" {
		t.Fatalf("modules : %v", all)
	}
	if r.Get("absent") != nil || (*Registry)(nil).Get("git") != nil || (*Registry)(nil).All() != nil {
		t.Fatal("module absent trouvé")
	}
}

// Un module ne peut pas prendre les adresses, routes, commandes ou portées du cœur ni d'un autre
// module.
func TestPrefixesConfineModules(t *testing.T) {
	ok := []error{
		CheckPagePattern("git", "GET /site/{domainName}/git"),
		CheckPagePattern("git", "POST /site/{domainName}/git/pull"),
		CheckPagePattern("git", "GET /admin/modules/git"),
		CheckAPIPath("git", "/sites/{site}/git/pull"),
		CheckAPIPath("git", "/modules/git"),
		CheckCommandName("git", "site:git:pull"),
		CheckCommandName("git", "git:keys"),
		CheckScope("git", "git:read"),
	}
	for i, err := range ok {
		if err != nil {
			t.Errorf("%d : %v", i, err)
		}
	}
	bad := []error{
		CheckPagePattern("git", "GET /site/{domainName}/settings"),
		CheckPagePattern("git", "GET /site/{domainName}/gitx"),
		CheckPagePattern("git", "GET /admin/settings"),
		CheckPagePattern("git", "/site/{domainName}/git"),
		CheckPagePattern("git", "get /site/{domainName}/git"),
		CheckPagePattern("git", "GET /site/{domainName}/git/../settings"),
		CheckAPIPath("git", "/sites/{site}"),
		CheckAPIPath("git", "/host/git"),
		CheckAPIPath("git", "/sites/{site}/gitx"),
		CheckCommandName("git", "site:delete"),
		CheckCommandName("git", "gitx:y"),
		CheckScope("git", "sites:write"),
		CheckScope("git", "git:"),
		CheckScope("git", "admin"),
	}
	for i, err := range bad {
		if err == nil {
			t.Errorf("%d : accepté", i)
		}
	}
}

// Activation : programmes requis vérifiés, migrations appliquées une fois, réglage à 1.
// Désactivation : réglage à 0, tables et données gardées ; réactivation sans rien refaire.
func TestEnableDisableKeepsData(t *testing.T) {
	db := openDB(t)
	present := map[string]bool{"/usr/bin/fake": false}
	reg := &Registry{}
	mod := &fake{name: "fake", reqs: []Requirement{{Program: "/usr/bin/fake", Package: "fake-tools"}},
		migs: []Migration{{Version: 1, Name: "items", SQL: "CREATE TABLE w3panel_fake_item (id INTEGER PRIMARY KEY, v TEXT)"},
			{Version: 2, Name: "items_note", SQL: "ALTER TABLE w3panel_fake_item ADD COLUMN note TEXT"}}}
	if err := reg.Add(mod); err != nil {
		t.Fatal(err)
	}
	m := &Manager{DB: db, Registry: reg, Executable: func(p string) bool { return present[p] }}

	list, err := m.List(ctx)
	if err != nil || len(list) != 1 || list[0].Enabled || list[0].Available() {
		t.Fatalf("liste : %+v %v", list, err)
	}
	_, err = m.Enable(ctx, "fake")
	var miss *MissingError
	if !errors.As(err, &miss) || len(miss.Packages()) != 1 || miss.Packages()[0] != "fake-tools" || !strings.Contains(err.Error(), "/usr/bin/fake") {
		t.Fatalf("programme absent : %v", err)
	}
	if on, _ := Enabled(ctx, db, "fake"); on {
		t.Fatal("activé sans ses programmes")
	}
	var n int
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE name = 'w3panel_fake_item'`).Scan(&n)
	if n != 0 {
		t.Fatal("migrations appliquées avant l'activation")
	}

	present["/usr/bin/fake"] = true
	applied, err := m.Enable(ctx, "fake")
	if err != nil || len(applied) != 2 {
		t.Fatalf("activation : %+v %v", applied, err)
	}
	if on, _ := Enabled(ctx, db, "fake"); !on {
		t.Fatal("non activé")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO w3panel_fake_item (v, note) VALUES ('donnée', 'n')`); err != nil {
		t.Fatal(err)
	}
	if err := m.Disable(ctx, "fake"); err != nil {
		t.Fatal(err)
	}
	if on, _ := Enabled(ctx, db, "fake"); on {
		t.Fatal("toujours activé")
	}
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM w3panel_fake_item`).Scan(&n)
	if n != 1 {
		t.Fatal("données perdues à la désactivation")
	}
	applied, err = m.Enable(ctx, "fake")
	if err != nil || len(applied) != 0 {
		t.Fatalf("réactivation : %+v %v", applied, err)
	}
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM w3panel_fake_item`).Scan(&n)
	if n != 1 {
		t.Fatal("données perdues à la réactivation")
	}
	if _, err := m.Enable(ctx, "absent"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("module inconnu : %v", err)
	}
	if err := m.Disable(ctx, "absent"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("module inconnu : %v", err)
	}
}

// db migrate : migrations nouvelles des seuls modules activés ; un module désactivé n'est pas
// touché. Migration en échec : annulée, non enregistrée.
func TestMigrateEnabledOnly(t *testing.T) {
	db := openDB(t)
	reg := &Registry{}
	on := &fake{name: "aon", migs: []Migration{{Version: 1, Name: "t", SQL: "CREATE TABLE w3panel_aon (id INTEGER)"}}}
	off := &fake{name: "boff", migs: []Migration{{Version: 1, Name: "t", SQL: "CREATE TABLE w3panel_boff (id INTEGER)"}}}
	reg.Add(on)
	reg.Add(off)
	m := &Manager{DB: db, Registry: reg, Executable: func(string) bool { return true }}
	if _, err := m.Enable(ctx, "aon"); err != nil {
		t.Fatal(err)
	}
	on.migs = append(on.migs, Migration{Version: 2, Name: "u", SQL: "CREATE TABLE w3panel_aon2 (id INTEGER)"})
	applied, err := m.MigrateEnabled(ctx)
	if err != nil || len(applied) != 1 || applied[0].Module != "aon" || applied[0].Version != 2 {
		t.Fatalf("migrations : %+v %v", applied, err)
	}
	var n int
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE name = 'w3panel_boff'`).Scan(&n)
	if n != 0 {
		t.Fatal("module désactivé migré")
	}
	on.migs = append(on.migs, Migration{Version: 3, Name: "bad", SQL: "CREATE TABLE w3panel_aon3 (id INTEGER); SELECT * FROM absente"})
	if _, err := m.MigrateEnabled(ctx); err == nil {
		t.Fatal("migration fautive acceptée")
	}
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+MigrationsTable+` WHERE module = 'aon' AND version = 3`).Scan(&n)
	if n != 0 {
		t.Fatal("migration fautive enregistrée")
	}
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE name = 'w3panel_aon3'`).Scan(&n)
	if n != 0 {
		t.Fatal("migration fautive non annulée")
	}
}

func TestRootDispatch(t *testing.T) {
	reg := &Registry{}
	var got []string
	reg.Add(&fake{name: "fake", ops: map[string]RootOp{"run": func(_ RootHost, args []string, stdin io.Reader, stdout, _ io.Writer) (int, error) {
		b, _ := io.ReadAll(stdin)
		got = append(args, string(b))
		io.WriteString(stdout, "ok")
		return 0, nil
	}}})
	reg.Add(&nonRoot{fake{name: "plain"}})
	var out bytes.Buffer
	code, err := RootDispatch(reg, nil, []string{"fake", "run", "a", "b"}, strings.NewReader("demande"), &out, io.Discard)
	if code != 0 || err != nil || out.String() != "ok" || strings.Join(got, ",") != "a,b,demande" {
		t.Fatalf("code %d, %v, %q, %v", code, err, out.String(), got)
	}
	for _, args := range [][]string{nil, {"fake"}, {"absent", "run"}, {"fake", "autre"}, {"plain", "run"}} {
		if code, err := RootDispatch(reg, nil, args, strings.NewReader(""), io.Discard, io.Discard); code != RootRefused || err == nil {
			t.Errorf("%v : code %d, %v", args, code, err)
		}
	}
}

// nonRoot : module sans opération root (n'implémente pas RootModule).
type nonRoot struct{ f fake }

func (n *nonRoot) Name() string                { return n.f.Name() }
func (n *nonRoot) Title() string               { return n.f.Title() }
func (n *nonRoot) Description() string         { return n.f.Description() }
func (n *nonRoot) Requirements() []Requirement { return nil }
func (n *nonRoot) Migrations() []Migration     { return nil }

// endpointFake : module à point d'entrée public (todo_module-mcp.md, lot M0).
type endpointFake struct{ fake }

func (f *endpointFake) Endpoint(EndpointHost) http.Handler { return http.NotFoundHandler() }

// Lot M0 du module MCP : seul un module de la liste fermée peut avoir un point d'entrée public,
// et son adresse est exactement « /<nom> ».
func TestEndpointReservedToClosedList(t *testing.T) {
	r := &Registry{}
	for _, n := range []string{"git", "console", "demo", "mcpx", "api"} {
		if err := r.Add(&endpointFake{fake{name: n}}); err == nil {
			t.Errorf("point d'entrée public accepté pour %q", n)
		}
	}
	if err := r.Add(&endpointFake{fake{name: "mcp"}}); err != nil {
		t.Fatal(err)
	}
	if got := EndpointPath("mcp"); got != "/mcp" {
		t.Fatalf("adresse : %q", got)
	}
	if len(endpointModules) != 1 {
		t.Fatalf("liste fermée élargie sans essai : %v", endpointModules)
	}
}

type stagingFake struct{ fake }

func (f *stagingFake) RegisterStaging(StagingHost) {}

// G-451 : opérations de Staging (création de sites) prêtées au seul module « staging ».
func TestStagingReservedToClosedList(t *testing.T) {
	r := &Registry{}
	for _, n := range []string{"git", "mcp", "demo", "stagingx"} {
		if err := r.Add(&stagingFake{fake{name: n}}); err == nil {
			t.Errorf("opérations de Staging données à %q", n)
		}
	}
	if err := r.Add(&stagingFake{fake{name: "staging"}}); err != nil {
		t.Fatal(err)
	}
	if len(stagingModules) != 1 {
		t.Fatalf("liste fermée élargie sans essai : %v", stagingModules)
	}
}
