package sitecreate

import (
	"errors"
	"strings"
	"testing"

	"w3panel/internal/site"
	"w3panel/internal/system"
)

// LP-AUDIT-181 : reconstruction d'un site connu de la base sur une machine neuve. Le compte est
// recréé sous son nom enregistré (même s'il n'est pas déduit du domaine : décision 2), avec ses
// limites, son pool PHP-FPM, sa structure Varnish, son certificat (depuis la base) et son vhost ;
// rien d'autre n'est écrit en base que les noms du site (G-358 : fichiers au nom du compte,
// names_by_account et fpm_by_account à 1). Compte déjà présent : ErrAccountExists, aucune commande.
func TestRebuildSite(t *testing.T) {
	f := setup(t)
	r := &Request{Type: site.TypePHP, Application: "WordPress", DomainName: "example.com", SiteUser: "example", PHPVersion: "8.3"}
	if _, err := f.c.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	// Ancien site (avant G-310) : compte libre, pas déduit du domaine.
	f.db.Exec(`UPDATE site SET user = 'monsite' WHERE domain_name = 'example.com'`)
	// Cache de pages actif (todo_cache-nginx.md) : zone écrite avant le vhost qui s'en sert.
	f.db.Exec(`UPDATE w3panel_site_page_cache SET enabled = 1`)
	s, err := site.Repo{DB: f.db}.ByDomain(ctx, "example.com")
	if err != nil || s == nil {
		t.Fatal(err)
	}
	var sitesBefore int
	f.db.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&sitesBefore)
	f.fake.Calls = nil
	if err := f.c.RebuildSite(ctx, s, false); err != nil {
		t.Fatalf("reconstruction : %v", err)
	}
	var args []string
	for _, c := range f.fake.Calls {
		args = append(args, strings.Join(c.Args, " "))
	}
	all := strings.Join(args, "\n")
	// G-358 : fichiers au nom du compte (certificat, pool, vhost).
	for _, want := range []string{"account add-site monsite", "account site-limits monsite 1024 100 200", "file write /etc/nginx/ssl-certificates/monsite.key", "file write /etc/nginx/ssl-certificates/monsite.crt"} {
		if !strings.Contains(all, want) {
			t.Errorf("commande absente : %q\n%s", want, all)
		}
	}
	names := strings.Join(f.fake.Names(), " | ")
	for _, want := range []string{"systemctl reload w3panel-php-fpm@8.3-monsite.service", "nginx -t", "systemctl reload nginx"} {
		if !strings.Contains(names, want) {
			t.Errorf("étape absente : %q\n%s", want, names)
		}
	}
	if _, ok := system.Written(f.fake.Calls, "/home/monsite/.wpanel-cache/controller.php"); !ok {
		t.Error("contrôleur du cache de pages non recréé")
	}
	zones, vhostWrite := -1, -1
	for i, c := range f.fake.Calls {
		if zones < 0 && c.Name == "zones du cache de pages" {
			zones = i
		}
		if vhostWrite < 0 && strings.Contains(strings.Join(c.Args, " "), f.c.Ops.VhostFile("monsite")) {
			vhostWrite = i
		}
	}
	if zones < 0 || vhostWrite < 0 || zones > vhostWrite {
		t.Errorf("zones du cache (%d) attendues avant le vhost (%d)", zones, vhostWrite)
	}
	// Certificat posé avant le vhost (nginx -t le lit) ; au nom du compte (G-358 : fichiers au nom
	// du compte).
	crt, vhost := -1, -1
	for i, a := range args {
		if crt < 0 && strings.HasSuffix(a, "ssl-certificates/monsite.crt") {
			crt = i
		}
		if vhost < 0 && strings.Contains(a, "sites-enabled") || strings.Contains(a, f.c.Ops.VhostDir) {
			if vhost < 0 {
				vhost = i
			}
		}
	}
	if crt < 0 || (vhost >= 0 && crt > vhost) {
		t.Errorf("certificat écrit après le vhost (%d, %d)", crt, vhost)
	}
	// Le vhost reconstruit vise le certificat écrit (G-358 : fichiers au nom du compte).
	if w, ok := system.Written(f.fake.Calls, f.c.Ops.VhostFile("monsite")); !ok || !strings.Contains(string(w.Content), "ssl_certificate /etc/nginx/ssl-certificates/monsite.crt;") {
		t.Errorf("vhost reconstruit sans le certificat du compte :\n%s", w.Content)
	}
	var sitesAfter int
	f.db.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&sitesAfter)
	if sitesAfter != sitesBefore {
		t.Error("la reconstruction a écrit en base")
	}
	// (G-358 : fichiers au nom du compte) le site reconstruit est marqué comme tel en base.
	var namesByAccount, fpmByAccount int
	f.db.QueryRow(`SELECT names_by_account, fpm_by_account FROM site WHERE id = ?`, s.ID).Scan(&namesByAccount, &fpmByAccount)
	if namesByAccount != 1 || fpmByAccount != 1 || !s.NamesByAccount || !s.FPMByAccount {
		t.Errorf("noms du site après reconstruction : names_by_account %d, fpm_by_account %d (%v, %v)", namesByAccount, fpmByAccount, s.NamesByAccount, s.FPMByAccount)
	}
	// Compte déjà présent : sauté.
	f.users["monsite"] = true
	f.fake.Calls = nil
	if err := f.c.RebuildSite(ctx, s, false); !errors.Is(err, ErrAccountExists) || len(f.fake.Calls) != 0 {
		t.Fatalf("compte présent : %v, %d commande(s)", err, len(f.fake.Calls))
	}
	// OPS-03 (G-372) : reprise d'une reconstruction interrompue : compte gardé (pas de création),
	// les autres étapes refaites (vhost, pool).
	f.fake.Calls = nil
	if err := f.c.RebuildSite(ctx, s, true); err != nil {
		t.Fatalf("reprise : %v", err)
	}
	var resumed []string
	for _, c := range f.fake.Calls {
		resumed = append(resumed, strings.Join(c.Args, " "))
	}
	if r := strings.Join(resumed, "\n"); strings.Contains(r, "account add-site") {
		t.Errorf("reprise : compte recréé\n%s", r)
	}
	if _, ok := system.Written(f.fake.Calls, f.c.Ops.VhostFile("monsite")); !ok {
		t.Error("reprise : vhost non réécrit")
	}
	if !strings.Contains(strings.Join(f.fake.Names(), " | "), "systemctl reload w3panel-php-fpm@8.3-monsite.service") {
		t.Error("reprise : pool non refait")
	}
	// Reprise sans compte : refusée, aucune commande.
	delete(f.users, "monsite")
	f.fake.Calls = nil
	if err := f.c.RebuildSite(ctx, s, true); !errors.Is(err, ErrAccountMissing) || len(f.fake.Calls) != 0 {
		t.Fatalf("reprise sans compte : %v, %d commande(s)", err, len(f.fake.Calls))
	}
}

// G-483 : reconstruction d'un reverse proxy dont le vhost, tenu par un module, cite sa zone de
// cache : la zone est écrite avant le vhost (nginx -t refuse un vhost qui cite une zone inconnue).
// Sans zone enregistrée, la commande des zones n'est pas lancée.
func TestRebuildReverseProxyWithCache(t *testing.T) {
	f := setup(t)
	id, err := f.c.Create(ctx, &Request{Type: site.TypeReverseProxy, DomainName: "rp.example.com", SiteUser: "rpsite", ReverseProxyURL: "http://127.0.0.1:8000"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := site.Repo{DB: f.db}.ByID(ctx, id)
	if err != nil || s == nil {
		t.Fatal(err)
	}
	order := func() (zones, vhostWrite int, stdin string) {
		zones, vhostWrite = -1, -1
		for i, c := range f.fake.Calls {
			if zones < 0 && c.Name == "zones du cache de pages" {
				zones, stdin = i, string(c.Stdin)
			}
			if vhostWrite < 0 && strings.Contains(strings.Join(c.Args, " "), f.c.Ops.VhostFile("rpsite")) {
				vhostWrite = i
			}
		}
		return
	}
	f.fake.Calls = nil
	if err := f.c.RebuildSite(ctx, s, false); err != nil {
		t.Fatalf("reconstruction sans cache : %v", err)
	}
	if zones, vhostWrite, _ := order(); zones >= 0 || vhostWrite < 0 {
		t.Errorf("sans cache : zones %d (aucune attendue), vhost %d", zones, vhostWrite)
	}
	if _, err := f.db.Exec(`INSERT INTO w3panel_site_proxy_cache (site_id, size_mib, updated_at) VALUES (?, 64, '2026-01-01 00:00:00')`, id); err != nil {
		t.Fatal(err)
	}
	f.users["rpsite"] = true // compte recréé par la première reconstruction : reprise
	f.fake.Calls = nil
	if err := f.c.RebuildSite(ctx, s, true); err != nil {
		t.Fatalf("reconstruction avec cache : %v", err)
	}
	zones, vhostWrite, stdin := order()
	if zones < 0 || vhostWrite < 0 || zones > vhostWrite {
		t.Errorf("zones du cache (%d) attendues avant le vhost (%d)", zones, vhostWrite)
	}
	if stdin != "rpsite - 64 - proxy\n" {
		t.Errorf("zones écrites : %q", stdin)
	}
}
