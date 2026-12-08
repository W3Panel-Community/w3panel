package waf

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/system"
)

// Réglages globaux (G-104) : valeurs par défaut de CRS, valeurs invalides ignorées en
// lecture et refusées à l'enregistrement ; settings.conf écrit seulement si le niveau ou les
// seuils changent ; refus de nginx : ancien fichier remis, rien d'enregistré.
func TestGlobalSettings(t *testing.T) {
	f := setup(t)
	g, err := GetGlobal(ctx, f.svc.DB)
	if err != nil || g != DefaultGlobal() {
		t.Fatalf("défaut : %+v %v", g, err)
	}
	// Valeurs invalides en base : défaut.
	setConfig(ctx, f.svc.DB, map[string]string{ConfigParanoiaKey: "9", ConfigInboundKey: "abc", ConfigDefaultModeKey: "blocking"})
	if g, _ = GetGlobal(ctx, f.svc.DB); g != DefaultGlobal() {
		t.Fatalf("valeurs invalides : %+v", g)
	}
	for _, bad := range []Global{
		{Paranoia: 5, Inbound: 5, Outbound: 4, DefaultMode: ModeOff},
		{Paranoia: 1, Inbound: 6, Outbound: 4, DefaultMode: ModeOff},
		{Paranoia: 1, Inbound: 5, Outbound: 3, DefaultMode: ModeOff},
		{Paranoia: 1, Inbound: 5, Outbound: 4, DefaultMode: ModeBlocking},
	} {
		if err := f.svc.SaveGlobal(ctx, bad); !errors.Is(err, ErrGlobal) {
			t.Errorf("%+v accepté : %v", bad, err)
		}
	}
	if n := len(f.fake.Snapshot()); n != 0 {
		t.Fatalf("%d commande(s) pour des valeurs refusées", n)
	}

	// Mode des nouveaux sites seulement : aucune commande.
	next := DefaultGlobal()
	next.DefaultMode = ModeDetection
	if err := f.svc.SaveGlobal(ctx, next); err != nil {
		t.Fatal(err)
	}
	if got := f.names(); got != "" {
		t.Fatalf("mode seulement : %s", got)
	}
	if g, _ = GetGlobal(ctx, f.svc.DB); g != next {
		t.Fatalf("enregistré : %+v", g)
	}

	// Niveau et seuils : fichier, contrôle, rechargement.
	next.Paranoia, next.Inbound, next.Outbound = 2, 10, 5
	if err := f.svc.SaveGlobal(ctx, next); err != nil {
		t.Fatal(err)
	}
	calls := f.fake.Snapshot()
	if got := f.names(); got != "mkdir | écriture de settings.conf | nginx -t | systemctl reload nginx" {
		t.Fatalf("commandes : %s", got)
	}
	w, ok := system.Written(calls, SettingsFile)
	if !ok || !strings.Contains(string(w.Content), "setvar:tx.blocking_paranoia_level=2\"") ||
		!strings.Contains(string(w.Content), "setvar:tx.inbound_anomaly_score_threshold=10,setvar:tx.outbound_anomaly_score_threshold=5\"") ||
		!strings.Contains(string(w.Content), `"id:900000,`) || !strings.Contains(string(w.Content), `"id:900110,`) {
		t.Fatalf("settings.conf : %q", w.Content)
	}
	for _, c := range calls {
		if c.As != system.AsRoot {
			t.Errorf("%s : identité %q", c.Name, c.As)
		}
	}

	// Refus de nginx : ancien fichier remis, base inchangée.
	f.fake.Responses["nginx -t"] = system.FakeResponse{Err: errors.New("emerg")}
	refused := next
	refused.Paranoia = 4
	if err := f.svc.SaveGlobal(ctx, refused); !errors.Is(err, ErrRefused) {
		t.Fatalf("refus : %v", err)
	}
	if w, _ := system.Written(f.fake.Snapshot(), SettingsFile); !strings.Contains(string(w.Content), "blocking_paranoia_level=2\"") {
		t.Errorf("ancien fichier non remis : %q", w.Content)
	}
	if g, _ = GetGlobal(ctx, f.svc.DB); g.Paranoia != 2 {
		t.Errorf("base modifiée : %+v", g)
	}

	// Mode des nouveaux sites seul : Off ou Detection, jamais Blocking ; autres réglages gardés.
	if err := f.svc.SetDefaultMode(ctx, ModeBlocking); !errors.Is(err, ErrGlobal) {
		t.Errorf("Blocking accepté : %v", err)
	}
	if err := f.svc.SetDefaultMode(ctx, ModeOff); err != nil {
		t.Fatal(err)
	}
	if g, _ = GetGlobal(ctx, f.svc.DB); g.DefaultMode != ModeOff || g.Paranoia != 2 {
		t.Errorf("mode des nouveaux sites : %+v", g)
	}
}

// Droits (G-121) : pare-feu applicatif des sites à l'administrateur, au gestionnaire de sites et
// à l'Utilisateur (sur ses sites, contrôlé à part) ; rôle inconnu refusé ; clés des anciens
// droits (G-115) ignorées.
func TestGlobalRights(t *testing.T) {
	f := setup(t)
	db := f.svc.DB
	setConfig(ctx, db, map[string]string{"waf_site_managers": "1", "waf_default_mode_managers": "1"})
	for role, want := range map[string]bool{account.RoleAdmin: true, account.RoleSiteManager: true, account.RoleUser: true, "": false, "ROLE_INCONNU": false} {
		if got := CanManage(ctx, db, role); got != want {
			t.Errorf("CanManage(%q) = %v", role, got)
		}
	}
	if g, _ := GetGlobal(ctx, db); g != DefaultGlobal() {
		t.Errorf("anciennes clés lues : %+v", g)
	}
}

// Nouveau site : rien en Off ; en Detection, profil d'après le modèle de vhost.
func TestApplyDefault(t *testing.T) {
	f := setup(t)
	if err := f.svc.ApplyDefault(ctx, f.site, "WordPress"); err != nil || f.names() != "" {
		t.Fatalf("Off : %v", err)
	}
	f.svc.SetDefaultMode(ctx, ModeDetection)
	if err := f.svc.ApplyDefault(ctx, f.site, "WordPress"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.svc.Get(ctx, f.site.ID); got.Mode != ModeDetection || got.Profile != ProfileWordPress {
		t.Fatalf("nouveau site : %+v", got)
	}
	for app, want := range map[string]Profile{"WordPress": ProfileWordPress, "wordpress": ProfileWordPress, "WooCommerce": ProfileWordPress,
		"Drupal": ProfileDrupal, "Nextcloud": ProfileNextcloud, "Generic": ProfileNone, "Laravel": ProfileNone, "": ProfileNone} {
		if got := ProfileFor(app); got != want {
			t.Errorf("ProfileFor(%q) = %q", app, got)
		}
	}
	// Module absent : erreur rendue, site laissé coupé.
	g := setup(t)
	g.svc.SetDefaultMode(ctx, ModeDetection)
	g.fake.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte(statusOff)}}
	if err := g.svc.ApplyDefault(ctx, g.site, "Drupal"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("module absent : %v", err)
	}
	if got, _ := g.svc.Get(ctx, g.site.ID); got.Mode != ModeOff {
		t.Fatalf("site activé sans module : %+v", got)
	}
}

// Adresse du visiteur (G-107), pour tous les sites : celle du journal (real_ip déjà appliqué
// par nginx) ; en-tête CF-Connecting-IP retenu seulement quand l'adresse du journal est encore
// une adresse de Cloudflare (journal d'avant la 0.4.16) ; en-tête d'une autre connexion
// (forgé) jamais retenu.
func TestVisitorIP(t *testing.T) {
	cf := []netip.Prefix{netip.MustParsePrefix("173.245.48.0/20"), netip.MustParsePrefix("2400:cb00::/32")}
	cases := []struct {
		name, client, header string
		want, proxy          string
		via                  bool
	}{
		{"connexion directe, en-tête forgé", "203.0.113.5", "198.51.100.9", "203.0.113.5", "", false},
		{"real_ip appliqué", "198.51.100.9", "198.51.100.9", "198.51.100.9", "", true},
		{"journal sans real_ip", "173.245.48.10", "198.51.100.9", "198.51.100.9", "173.245.48.10", true},
		{"Cloudflare IPv6", "2400:cb00::1", " 2001:db8::7 ", "2001:db8::7", "2400:cb00::1", true},
		{"Cloudflare sans en-tête", "173.245.48.10", "", "", "173.245.48.10", true},
		{"en-tête invalide", "173.245.48.10", "198.51.100.9, 10.0.0.1", "", "173.245.48.10", true},
		{"adresse IPv4 dans IPv6", "::ffff:173.245.48.10", "198.51.100.9", "198.51.100.9", "173.245.48.10", true},
		{"adresse illisible", "inconnue", "198.51.100.9", "", "", false},
		{"locale", "127.0.0.1", "", "127.0.0.1", "", false},
	}
	for _, c := range cases {
		ev := Event{ClientIP: c.client, CFConnectingIP: c.header}
		if got := ev.VisitorIP(cf); got != c.want {
			t.Errorf("%s : %q, attendu %q", c.name, got, c.want)
		}
		if got := ev.CloudflareProxy(cf); got != c.proxy {
			t.Errorf("%s : proxy %q, attendu %q", c.name, got, c.proxy)
		}
		if got := ev.ViaCloudflare(cf); got != c.via {
			t.Errorf("%s : via Cloudflare %v", c.name, got)
		}
	}
	// L'en-tête est lu dans le journal, quelle que soit sa casse.
	line := `{"transaction":{"client_ip":"173.245.48.10","time_stamp":"Tue Nov 17 19:22:27 2026","request":{"method":"GET","uri":"/","headers":{"cf-connecting-ip":"198.51.100.9"}},"response":{"http_code":403},"messages":[]}}`
	events, _ := ParseEvents([]byte(line))
	if len(events) != 1 || events[0].CFConnectingIP != "198.51.100.9" {
		t.Fatalf("en-tête : %+v", events)
	}
}

// G-139 : profil d'une application connue enregistré à la création d'un site, pare-feu coupé.
// Base seulement : aucune commande, le site n'est pas analysé. Une autre application n'écrit
// rien ; des réglages déjà faits (mode, profil ou exclusion) ne sont jamais remplacés.
func TestRecordProfile(t *testing.T) {
	f := setup(t)
	for _, app := range []string{"Generic", "Laravel", ""} {
		if err := f.svc.RecordProfile(ctx, f.site, app); err != nil {
			t.Fatal(err)
		}
	}
	var rows int
	f.svc.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_site_waf`).Scan(&rows)
	if rows != 0 || f.names() != "" {
		t.Fatalf("application sans profil : %d ligne(s), commandes %q", rows, f.names())
	}
	if err := f.svc.RecordProfile(ctx, f.site, "WordPress"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.svc.Get(ctx, f.site.ID); got.Mode != ModeOff || got.Profile != ProfileWordPress || f.names() != "" {
		t.Fatalf("WordPress : %+v, commandes %q", got, f.names())
	}
	// Profil déjà choisi : gardé.
	if err := f.svc.RecordProfile(ctx, f.site, "Drupal"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.svc.Get(ctx, f.site.ID); got.Profile != ProfileWordPress {
		t.Fatalf("profil remplacé : %+v", got)
	}
	// Site sans profil mais avec une exclusion : rien n'est touché.
	f = setup(t)
	if _, err := f.svc.DB.Exec(`INSERT INTO w3panel_site_waf (site_id, created_at, updated_at, mode, profile) VALUES (?, '2026-11-20 00:00:00', '2026-11-20 00:00:00', 'off', 'none')`, f.site.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.DB.Exec(`INSERT INTO w3panel_site_waf_exclusion (site_id, created_at, rule_id, path, note) VALUES (?, '2026-11-20 00:00:00', 942100, '', '')`, f.site.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.RecordProfile(ctx, f.site, "WordPress"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.svc.Get(ctx, f.site.ID); got.Profile != ProfileNone || len(got.Exclusions) != 1 {
		t.Fatalf("réglages existants modifiés : %+v", got)
	}
}
