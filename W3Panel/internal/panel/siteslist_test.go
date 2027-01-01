package panel

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

// G-144 : liste des sites, colonne « User » : comptes de rôle Utilisateur rattachés au site,
// par ordre alphabétique, « - » sans rattachement ; un rattachement resté pour un compte devenu
// gestionnaire de sites ne s'affiche pas. Montrée à l'administrateur et au gestionnaire de
// sites, dans le tableau et dans les cartes ; jamais à un Utilisateur, qui n'apprend pas le nom
// des autres comptes rattachés à son site.
func TestSitesListLinkedUsers(t *testing.T) {
	e, siteID, ids := matrixSetup(t)
	db := e.p.DB
	db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'seul.example.test', 'public', 'seul', 0, 'server { }', 0, 0)`)
	alice := e.addUser(t, "alice", "alice123!", "ROLE_USER", false, "AAAAAAAAAAAAAAAA")
	db.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?), (?, ?)`, alice, siteID, ids["sam"], siteID)
	cells := regexp.MustCompile(`<td data-site-linked-users>([^<]*)</td>`)
	for _, profile := range []string{"admin", "sam"} {
		matrixLogin(t, e, profile)
		_, body := e.get(t, "/")
		got := cells.FindAllStringSubmatch(body, -1)
		// Tri par domaine : seul.example.test, puis www.example.test.
		if len(got) != 2 || got[0][1] != "-" || got[1][1] != "alice, bob" || strings.Count(body, ">Customer</th>") != 1 || strings.Count(body, "data-site-linked-users") != 4 {
			t.Fatalf("%s : cellules %v", profile, got)
		}
	}
	matrixLogin(t, e, "bob")
	if _, body := e.get(t, "/"); strings.Contains(body, "data-site-linked-users") || strings.Contains(body, "alice") || strings.Contains(body, ">Customer</th>") || !strings.Contains(body, "www.example.test") {
		t.Fatal("Utilisateur : colonne ou autre compte affiché")
	}
}

// G-306, G-475 : badge d'un site dont la panne a été notifiée par la sonde de disponibilité
// (5 échecs de suite), dans les cartes et le tableau, avec la raison et le début de la panne ;
// le texte
// est le message HTTP du code reçu, « Down » (traduit) sans réponse ; aucun badge pendant une série plus courte, ni pour un site jamais sondé. Vu aussi par le
// client rattaché au site.
func TestSitesListDownBadge(t *testing.T) {
	e, siteID, _ := matrixSetup(t)
	db := e.p.DB
	db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'seul.example.test', 'public', 'seul', 0, 'server { }', 0, 0)`)
	var seulID int64
	db.QueryRow(`SELECT id FROM site WHERE domain_name = 'seul.example.test'`).Scan(&seulID)
	db.Exec(`INSERT INTO w3panel_site_uptime (site_id, up, failures, last_code, last_error, down_since, alerted, checked_at) VALUES (?, 0, 3, 502, '', '2026-11-29 10:00:00', 0, '2026-11-29 10:03:00')`, seulID)
	matrixLogin(t, e, "admin")
	if _, body := e.get(t, "/"); strings.Contains(body, "data-site-down") {
		t.Fatal("badge avant le seuil")
	}
	db.Exec(`INSERT INTO w3panel_site_uptime (site_id, up, failures, last_code, last_error, down_since, alerted, checked_at) VALUES (?, 0, 6, 502, '', '2026-11-29 10:00:00', 1, '2026-11-29 10:06:00')`, siteID)
	_, body := e.get(t, "/")
	if strings.Count(body, "data-site-down") != 2 || !strings.Contains(body, `title="HTTP 502 · since Nov 29, 2026`) || strings.Count(body, ">Bad Gateway</span>") != 2 || strings.Contains(body, ">Down</span>") {
		t.Fatalf("badge absent :\n%s", body)
	}
	for _, c := range []struct {
		code        int
		err, badge  string
		description string
	}{{503, "", "Service Unavailable", "HTTP 503"}, {520, "", "HTTP 520", "HTTP 520"}, {0, "connection refused", "Down", "no response: connection refused"}} {
		db.Exec(`UPDATE w3panel_site_uptime SET last_code = ?, last_error = ? WHERE site_id = ?`, c.code, c.err, siteID)
		if _, body := e.get(t, "/"); strings.Count(body, ">"+c.badge+"</span>") != 2 || !strings.Contains(body, `title="`+c.description+` · since`) {
			t.Errorf("code %d : badge %q absent", c.code, c.badge)
		}
	}
	matrixLogin(t, e, "bob")
	if _, body := e.get(t, "/"); strings.Count(body, "data-site-down") != 2 {
		t.Fatal("badge absent pour le client")
	}
	// Une seule connexion à la base : la page ne fait aucune requête pendant le parcours de la
	// liste, sinon elle s'attendrait elle-même (ARC2-085).
	db.SetMaxOpenConns(1)
	e.c.Timeout = 20 * time.Second // l'attente sans fin devient un échec
	if _, body := e.get(t, "/"); strings.Count(body, "data-site-down") != 2 {
		t.Fatal("badge absent avec une seule connexion")
	}
}
