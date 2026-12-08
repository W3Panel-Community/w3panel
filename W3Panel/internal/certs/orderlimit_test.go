package certs

import (
	"errors"
	"strings"
	"testing"
	"time"
	"w3panel/internal/notify"
	"w3panel/internal/site"
)

// AG-07 (G-199) : 5 commandes par site et par 3 heures, demandées par une personne (HTTP-01,
// DNS-01 manuel, ACME-DNS, renouvellement immédiat). La sixième est refusée avant tout appel à
// l'autorité, avec l'heure à laquelle réessayer ; un autre site n'est pas touché ; la fenêtre
// glisse ; les lignes de plus d'un jour sont retirées.
func TestOrderLimit(t *testing.T) {
	f := setup(t)
	prod, _ := autoSetup(t, f) // autorité factice commune à HTTP-01, DNS-01 et ACME-DNS
	first := f.now
	if _, err := f.m.IssueLetsEncrypt(ctx, f.site, DefaultDomains("www.example.com")); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Minute)
	for i := 0; i < OrderLimit-1; i++ {
		if err := f.m.reserveOrder(ctx, f.site); err != nil {
			t.Fatalf("commande %d refusée : %v", i+2, err)
		}
	}
	prod.mu.Lock()
	accts, issued := prod.accts, prod.issued
	prod.mu.Unlock()
	f.site = f.reload(t, "www.example.com")
	var le *OrderLimitError
	if _, err := f.m.IssueLetsEncrypt(ctx, f.site, DefaultDomains("www.example.com")); !errors.As(err, &le) || !le.Retry.Equal(first.Add(OrderWindow)) {
		t.Fatalf("sixième commande (HTTP-01) : %v", err)
	}
	if _, err := f.m.StartDNSOrder(ctx, f.site, []string{"www.example.com"}); !errors.As(err, &le) {
		t.Fatalf("DNS-01 manuel : %v", err)
	}
	if _, err := f.m.IssueAutoDNS(ctx, f.site, []string{"www.example.com"}); !errors.As(err, &le) {
		t.Fatalf("ACME-DNS : %v", err)
	}
	if err := f.m.RenewSite(ctx, f.site); !errors.As(err, &le) {
		t.Fatalf("renouvellement immédiat : %v", err)
	}
	prod.mu.Lock()
	defer prod.mu.Unlock()
	if prod.accts != accts || prod.issued != issued {
		t.Fatal("autorité appelée malgré la limite")
	}
	if msg := le.Error(); !strings.Contains(msg, "www.example.com") || !strings.Contains(msg, first.Add(OrderWindow).Format("15:04")) {
		t.Fatalf("message : %s", msg)
	}
	// Autre site : sa propre limite.
	other := f.addSite(t, "shop.example.org", "shop", "shop.example.org")
	if err := f.m.reserveOrder(ctx, other); err != nil {
		t.Fatalf("autre site : %v", err)
	}
	// Fenêtre glissante : la première commande sort à first + 3 h.
	f.now = first.Add(OrderWindow)
	if err := f.m.reserveOrder(ctx, f.site); err != nil {
		t.Fatalf("après 3 heures : %v", err)
	}
	if err := f.m.reserveOrder(ctx, f.site); !errors.As(err, &le) {
		t.Fatalf("limite de nouveau atteinte : %v", err)
	}
	// Lignes de plus d'un jour retirées : restent celle de first + 3 h et la nouvelle.
	f.now = first.Add(25 * time.Hour)
	if err := f.m.reserveOrder(ctx, f.site); err != nil {
		t.Fatal(err)
	}
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM w3panel_certificate_order WHERE site_id = ?`, f.site.ID).Scan(&n)
	if n != 2 {
		t.Fatalf("lignes gardées : %d", n)
	}
	// Retirées avec le site.
	f.db.Exec(`PRAGMA foreign_keys = ON`)
	f.db.Exec(`DELETE FROM certificate WHERE site_id = ?`, f.site.ID)
	if _, err := f.db.Exec(`DELETE FROM site WHERE id = ?`, f.site.ID); err != nil {
		t.Fatal(err)
	}
	f.db.QueryRow(`SELECT COUNT(*) FROM w3panel_certificate_order`).Scan(&n)
	if n != 0 {
		t.Fatalf("lignes du site supprimé : %d", n)
	}
}

// G-208 (AG-27) : échéance des certificats importés actifs des sites notifiée : avertissement à
// 30 jours, critique à 7 jours et une fois expiré ; rien au-delà de 30 jours, ni pour un
// certificat importé qui n'est pas l'actif.
func TestCheckImportedExpiry(t *testing.T) {
	f := setup(t)
	add := func(s *site.Site, uid string, days int, active bool) {
		key, crt := f.ca.pair(t, []string{s.DomainName}, f.now.Add(time.Duration(days)*24*time.Hour))
		res, err := f.db.Exec(`INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, private_key, certificate)
			VALUES (?, ?, '2024-01-01', '2024-01-01', '2030-01-01', 0, '3', ?, ?)`, s.ID, uid, key, crt)
		if err != nil {
			t.Fatal(err)
		}
		if active {
			id, _ := res.LastInsertId()
			f.db.Exec(`UPDATE site SET certificate_id = ? WHERE id = ?`, id, s.ID)
		}
	}
	add(f.site, "imp-5", 5, true)
	add(f.addSite(t, "b.example.org", "bsite", "b.example.org"), "imp-20", 20, true)
	add(f.addSite(t, "c.example.org", "csite", "c.example.org"), "imp-60", 60, true)
	add(f.addSite(t, "d.example.org", "dsite", "d.example.org"), "imp-old", -2, true)
	add(f.addSite(t, "e.example.org", "esite", "e.example.org"), "imp-inactif", 3, false)
	got, err := f.m.CheckImportedExpiry(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range got {
		names = append(names, x.Domain)
	}
	if strings.Join(names, ",") != "b.example.org,d.example.org,www.example.com" {
		t.Fatalf("signalés : %v", got)
	}
	var crit, warn int
	f.db.QueryRow(`SELECT COUNT(*) FROM notification WHERE severity = ?`, notify.SeverityCritical).Scan(&crit)
	f.db.QueryRow(`SELECT COUNT(*) FROM notification WHERE severity = ?`, notify.SeverityWarning).Scan(&warn)
	if crit != 2 || warn != 1 {
		t.Fatalf("notifications : %d critiques, %d avertissements", crit, warn)
	}
}
