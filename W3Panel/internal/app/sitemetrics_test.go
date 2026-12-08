package app

import (
	"bytes"
	"context"
	"database/sql"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"w3panel/internal/system"
)

// Contrat : « w3panel metrics site-disk » mesure chaque site par du sous son identité,
// écrit la taille, et signale un échec par le code 1 sans arrêter les autres sites.
func TestMetricsSiteDiskCommand(t *testing.T) {
	f := newFixture(t)
	db, err := sql.Open("sqlite", f.cfg.Database.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, u := range []string{"web1", "web2"} {
		if _, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, 'public', ?, 0, '', 0, 0)`, u+".test", u); err != nil {
			t.Fatal(err)
		}
	}
	fake := &system.Fake{Responses: map[string]system.FakeResponse{
		"du web1": {Result: system.Result{Stdout: []byte("4096\t/home/web1\n")}},
		"du web2": {Result: system.Result{Stdout: []byte("8192\t/home/web2\n")}},
	}}
	var out, errw bytes.Buffer
	if code := MetricsSiteDisk(context.Background(), f.cfg, fake, &out, &errw); code != 0 || out.String() != "2 site(s) mesuré(s)\n" {
		t.Fatalf("%d %q %q", code, out.String(), errw.String())
	}
	var total int64
	db.QueryRow(`SELECT SUM(value) FROM w3panel_site_disk_usage`).Scan(&total)
	if total != 12288 {
		t.Fatal(total)
	}
	fake.Responses["du web2"] = system.FakeResponse{Result: system.Result{Stdout: []byte("oops")}}
	out.Reset()
	errw.Reset()
	if code := MetricsSiteDisk(context.Background(), f.cfg, fake, &out, &errw); code != 1 || !strings.Contains(errw.String(), "échec pour : web2") {
		t.Fatalf("%d %q", code, errw.String())
	}
}

// G-303 : quotas de disque actifs, du n'est pas lancé (relevé par quota:check).
func TestMetricsSiteDiskSkippedWithQuotas(t *testing.T) {
	f := newFixture(t)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{
		system.QuotaStatus().Name: {Result: system.Result{Stdout: []byte("state=active\ntarget=/\nfstab=yes\nmounted=yes\non=yes\n")}},
	}}
	var out, errw bytes.Buffer
	if code := MetricsSiteDisk(context.Background(), f.cfg, fake, &out, &errw); code != 0 || !strings.Contains(out.String(), "quota:check") {
		t.Fatalf("%d %q %q", code, out.String(), errw.String())
	}
	for _, n := range fake.Names() {
		if strings.HasPrefix(n, "du ") {
			t.Fatalf("du lancé : %q", fake.Names())
		}
	}
}
