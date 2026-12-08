package siteredis

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

func setup(t *testing.T) (*Service, *system.Fake, *site.Site) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2026-11-17 00:00:00', '2026-11-17 00:00:00', 'php', 'www.example.com', '', 'example', 0, '', 0, 0)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	return &Service{DB: db, Run: fake, Now: time.Now}, fake, &site.Site{ID: id, User: "example", DomainName: "www.example.com"}
}

// steps : commandes reçues, résumées (libellé et dernier argument).
func steps(f *system.Fake) []string {
	var out []string
	for _, c := range f.Snapshot() {
		out = append(out, c.Name+" "+c.Args[len(c.Args)-1])
	}
	f.Calls = nil
	return out
}

func TestEnableDisable(t *testing.T) {
	s, fake, st := setup(t)
	ctx := context.Background()
	if err := s.Enable(ctx, st); err != nil { // maximum par défaut : 64 Mo
		t.Fatal(err)
	}
	got := steps(fake)
	// Première activation : réglages écrits, unité propre au site écrite (todo_sites-autonomes.md),
	// puis activée et lancée.
	if len(got) != 3 || got[0] != "écriture de example.conf /etc/w3panel/redis/example.conf" ||
		got[1] != "unité w3panel-redis@example.service w3panel-redis@example.service" ||
		got[2] != "systemctl enable --now w3panel-redis@example" {
		t.Fatalf("activation :\n%s", strings.Join(got, "\n"))
	}
	if c := fake.Calls; c != nil {
		t.Fatal("steps n'a pas vidé les appels")
	}
	if cur, _ := s.Get(ctx, st.ID); !cur.Enabled || cur.MaxMemoryMB != 64 {
		t.Fatalf("réglages : %+v", cur)
	}

	// Même limite, instance en marche : rien n'est relancé (le cache est gardé).
	fake.Responses["systemctl is-active"] = system.FakeResponse{Result: system.Result{Stdout: []byte("active\n")}}
	if err := s.Enable(ctx, st); err != nil {
		t.Fatal(err)
	}
	if got := steps(fake); len(got) != 1 || got[0] != "systemctl is-active w3panel-redis@example" {
		t.Fatalf("même limite :\n%s", strings.Join(got, "\n"))
	}

	// Nouvelle limite fixée par l'administrateur : fichier réécrit (MAXMEMORY), instance relancée.
	if err := s.SetSiteLimit(ctx, st, 128); err != nil {
		t.Fatal(err)
	}
	calls := fake.Snapshot()
	got = steps(fake)
	if got[len(got)-1] != "systemctl restart w3panel-redis@example w3panel-redis@example" || !strings.Contains(string(calls[0].Stdin), "MAXMEMORY=128mb\n") {
		t.Fatalf("nouvelle limite :\n%s", strings.Join(got, "\n"))
	}
	// Mode et propriétaire fixés par w3panel-root (AE-7, lot 3).
	if op, paths, ok := system.RootFile(calls[0]); !ok || op != "write" || paths[0] != "/etc/w3panel/redis/example.conf" {
		t.Fatalf("fichier de réglages écrit sans w3panel-root : %v", calls[0].Args)
	}
	if cur, _ := s.Get(ctx, st.ID); cur.MaxMemoryMB != 128 {
		t.Fatalf("limite enregistrée : %+v", cur)
	}

	// Désactivation : unité arrêtée et retirée, fichier supprimé, ligne effacée.
	if err := s.Disable(ctx, st); err != nil {
		t.Fatal(err)
	}
	if got := steps(fake); strings.Join(got, "|") != "systemctl disable --now w3panel-redis@example|unité w3panel-redis@example.service w3panel-redis@example.service|rm /etc/w3panel/redis/example.conf" {
		t.Fatalf("désactivation : %v", got)
	}
	if cur, _ := s.Get(ctx, st.ID); cur.Enabled || cur.MaxMemoryMB != DefaultMB {
		t.Fatalf("après désactivation : %+v", cur)
	}
	// La limite propre au site reste après la désactivation (fixée par l'administrateur).
	if mb, custom, _ := s.Limit(ctx, st.ID); mb != 128 || !custom {
		t.Fatalf("limite propre perdue : %d %v", mb, custom)
	}
}

// Limites hors bornes : refusées avant toute commande (défaut et site).
func TestEnableBounds(t *testing.T) {
	s, fake, st := setup(t)
	for _, mb := range []int{-1, MinMB - 1, MaxMB + 1} {
		if err := s.SetSiteLimit(context.Background(), st, mb); !errors.Is(err, ErrMaxMemory) {
			t.Fatalf("site, %d Mo : %v", mb, err)
		}
		if _, err := s.SetDefaultLimit(context.Background(), mb); !errors.Is(err, ErrMaxMemory) {
			t.Fatalf("défaut, %d Mo : %v", mb, err)
		}
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("commandes lancées : %v", fake.Names())
	}
	for _, mb := range []int{MinMB, MaxMB} {
		if err := s.SetSiteLimit(context.Background(), st, mb); err != nil {
			t.Fatalf("%d Mo refusé : %v", mb, err)
		}
	}
}

// G-089 : maximum par défaut appliqué aussitôt aux sites qui le suivent et ont Redis activé
// (relancés) ; ni aux sites à limite propre, ni aux sites sans Redis ; retour au défaut par 0.
func TestDefaultLimitApplies(t *testing.T) {
	s, fake, a := setup(t)
	ctx := context.Background()
	add := func(domain, user string) *site.Site {
		res, err := s.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2026-11-17 00:00:00', '2026-11-17 00:00:00', 'php', ?, '', ?, 0, '', 0, 0)`, domain, user)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		return &site.Site{ID: id, User: user, DomainName: domain}
	}
	b, c := add("b.example.com", "bsite"), add("c.example.com", "csite")
	if d, _ := s.DefaultLimit(ctx); d != DefaultMB {
		t.Fatalf("défaut initial : %d", d)
	}
	s.Enable(ctx, a)            // suit le défaut
	s.SetSiteLimit(ctx, b, 256) // limite propre
	s.Enable(ctx, b)            // activé avec 256
	fake.Calls = nil            // c : Redis désactivé
	if n, err := s.SetDefaultLimit(ctx, 96); err != nil || n != 1 {
		t.Fatalf("instances mises à jour : %d %v", n, err)
	}
	got := strings.Join(steps(fake), "\n")
	if !strings.Contains(got, "systemctl restart w3panel-redis@example") || strings.Contains(got, "bsite") || strings.Contains(got, "csite") {
		t.Fatalf("application du défaut :\n%s", got)
	}
	if d, _ := s.DefaultLimit(ctx); d != 96 {
		t.Fatalf("défaut enregistré : %d", d)
	}
	rows, _ := s.Sites(ctx)
	byDomain := map[string]SiteRow{}
	for _, r := range rows {
		byDomain[r.Domain] = r
	}
	if r := byDomain["www.example.com"]; !r.Enabled || r.Applied != 96 || r.Limit != 96 || r.Custom {
		t.Fatalf("site au défaut : %+v", r)
	}
	if r := byDomain["b.example.com"]; !r.Enabled || r.Applied != 256 || r.Limit != 256 || !r.Custom {
		t.Fatalf("site à limite propre : %+v", r)
	}
	if r := byDomain["c.example.com"]; r.Enabled || r.Limit != 96 || r.Custom {
		t.Fatalf("site sans Redis : %+v", r)
	}
	// Retour au défaut : limite propre retirée, instance relancée avec le défaut.
	fake.Calls = nil
	if err := s.SetSiteLimit(ctx, b, 0); err != nil {
		t.Fatal(err)
	}
	if mb, custom, _ := s.Limit(ctx, b.ID); mb != 96 || custom || !strings.Contains(strings.Join(steps(fake), "\n"), "systemctl restart w3panel-redis@bsite") {
		t.Fatalf("retour au défaut : %d %v", mb, custom)
	}
	_ = c
}

// Première activation refusée par systemd : défaite (unité arrêtée, fichier retiré), rien
// en base.
func TestEnableFailureRollsBack(t *testing.T) {
	s, fake, st := setup(t)
	fake.Responses["systemctl enable --now"] = system.FakeResponse{Err: errors.New("exit status 1")}
	if err := s.Enable(context.Background(), st); err == nil {
		t.Fatal("erreur attendue")
	}
	got := steps(fake)
	if strings.Join(got[len(got)-3:], "|") != "systemctl disable --now w3panel-redis@example|unité w3panel-redis@example.service w3panel-redis@example.service|rm /etc/w3panel/redis/example.conf" {
		t.Fatalf("activation non défaite :\n%s", strings.Join(got, "\n"))
	}
	if cur, _ := s.Get(context.Background(), st.ID); cur.Enabled {
		t.Fatal("activation enregistrée malgré l'échec")
	}
}

// Noms : unité, socket et fichier dérivés du compte du site ; la ligne part avec le site.
func TestNamesAndCascade(t *testing.T) {
	if Unit("example") != "w3panel-redis@example" || Socket("example") != "/run/w3panel-redis/example/redis.sock" || ConfFile("example") != "/etc/w3panel/redis/example.conf" {
		t.Fatal("noms")
	}
	s, _, st := setup(t)
	ctx := context.Background()
	if err := s.Enable(ctx, st); err != nil {
		t.Fatal(err)
	}
	s.SetSiteLimit(ctx, st, 128)
	s.DB.Exec(`DELETE FROM site WHERE id = ?`, st.ID)
	var n int
	s.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM w3panel_site_redis) + (SELECT COUNT(*) FROM w3panel_site_redis_limit)`).Scan(&n)
	if n != 0 {
		t.Fatal("ligne Redis gardée après la suppression du site")
	}
}

// L'unité livrée (packaging/systemd/w3panel-redis@.service) correspond aux chemins du
// panneau, tourne sous le compte du site, sans port TCP ni persistance.
func TestPackagedUnitMatches(t *testing.T) {
	b, err := os.ReadFile("../../packaging/systemd/w3panel-redis@.service")
	if err != nil {
		t.Fatal(err)
	}
	unit := string(b)
	for _, want := range []string{
		"\nUser=%i\n", "\nGroup=%i\n", "\nType=notify\n",
		"\nEnvironmentFile=" + ConfFile("%i") + "\n", "\nConditionPathExists=" + ConfFile("%i") + "\n",
		"\nRuntimeDirectory=" + strings.TrimPrefix(RuntimeDir, "/run/") + "/%i\n", "\nRuntimeDirectoryMode=0750\n",
		" --port 0 ", " --unixsocket " + Socket("%i") + " ", " --unixsocketperm 770 ", ` --save "" `, " --appendonly no ",
		" --maxmemory ${MAXMEMORY} ", "\nRestrictAddressFamilies=AF_UNIX\n", "\nProtectSystem=strict\n", "\nProtectHome=yes\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unité : %q absent", strings.TrimSpace(want))
		}
	}
}

// todo_sites-autonomes.md (S4) : à la mise à jour, chaque Redis activé reçoit son unité propre
// au site, sans arrêt ni relance ; un site sans Redis n'est pas touché ; rejouable.
func TestSyncUnits(t *testing.T) {
	s, fake, st := setup(t)
	ctx := context.Background()
	if written, err := s.SyncUnits(ctx); err != nil || len(written) != 0 || len(fake.Calls) != 0 {
		t.Fatalf("aucun Redis : %v %v %d appels", written, err, len(fake.Calls))
	}
	if err := s.Enable(ctx, st); err != nil {
		t.Fatal(err)
	}
	fake.Calls = nil
	written, err := s.SyncUnits(ctx)
	if err != nil || strings.Join(written, ",") != "example" {
		t.Fatalf("%v %v", written, err)
	}
	got := steps(fake)
	if strings.Join(got, "|") != "unité w3panel-redis@example.service w3panel-redis@example.service" {
		t.Fatalf("étapes : %v", got)
	}
	// Un échec est signalé, le compte n'est pas compté comme fait.
	fake.Responses["unité w3panel-redis@example.service"] = system.FakeResponse{Err: errors.New("exit status 1")}
	if written, err := s.SyncUnits(ctx); err == nil || len(written) != 0 {
		t.Fatalf("échec non signalé : %v %v", written, err)
	}
}
