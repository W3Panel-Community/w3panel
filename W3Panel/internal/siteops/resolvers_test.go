package siteops

import (
	"errors"
	"os"
	"strings"
	"testing"

	"w3panel/internal/site"
	"w3panel/internal/system"
)

// Serveurs DNS de la machine pour la directive resolver de nginx (G-218) : IPv6 entre
// crochets, trois au plus ; lignes illisibles, commentaires et adresses avec zone ignorés.
func TestParseResolvers(t *testing.T) {
	conf := "# commentaire\nsearch example.org\nnameserver 127.0.0.53\nnameserver fe80::1%eth0\nnameserver 2001:db8::53\nnameserver pas-une-adresse\nnameserver 9.9.9.9\nnameserver 1.1.1.1\n"
	if got := strings.Join(ParseResolvers(conf), " "); got != "127.0.0.53 [2001:db8::53] 9.9.9.9" {
		t.Fatalf("serveurs : %q", got)
	}
	if got := ParseResolvers("options edns0\n"); len(got) != 0 {
		t.Fatalf("aucun serveur attendu : %v", got)
	}
}

// Mise à jour vers G-218 (LP-AUDIT-006) : le vhost d'un proxy inverse vers un nom d'hôte est
// réappliqué sous la forme résolue à chaque requête ; un proxy vers une adresse IP dont le
// vhost est à jour n'est pas touché ; seconde passe sans effet ; un site refusé par nginx est
// signalé sans arrêter les autres. Seuls les sites en proxy inverse reçoivent les serveurs DNS.
func TestSyncReverseProxies(t *testing.T) {
	f := setup(t, false)
	f.ops.Resolvers = func() []string { return []string{"127.0.0.53"} }
	const tpl = "server { location / {\n    proxy_pass {{reverse_proxy_url}};\n} }"
	add := func(domain, user, url string) {
		f.ops.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache, reverse_proxy_url)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'reverse-proxy', ?, '', ?, 0, ?, 0, 0, ?)`, domain, user, tpl, url)
	}
	add("name.test", "nameu", "https://app.example.org/base/")
	add("ip.test", "ipu", "http://127.0.0.1:8000")
	// Vhosts de la version précédente sur le disque : forme statique.
	os.WriteFile(f.ops.VhostFile("name.test"), []byte("server { location / {\n    proxy_pass https://app.example.org/base/;\n} }\n"), 0o644)
	os.WriteFile(f.ops.VhostFile("ip.test"), []byte("server { location / {\n    proxy_pass http://127.0.0.1:8000;\n} }\n"), 0o644)
	done, err := f.ops.SyncReverseProxies(ctx)
	if err != nil || strings.Join(done, ",") != "name.test" {
		t.Fatalf("%v %v", done, err)
	}
	w, ok := system.Written(f.fake.Calls, f.ops.VhostFile("name.test"))
	if !ok || !strings.Contains(string(w.Content), "resolver 127.0.0.53 valid=30s;\n    proxy_pass https://app.example.org/base$request_uri;") {
		t.Fatalf("vhost : %q", w.Content)
	}
	os.WriteFile(f.ops.VhostFile("name.test"), w.Content, 0o644) // le faux exécuteur n'écrit pas sur le disque
	f.fake.Calls = nil
	if done, err := f.ops.SyncReverseProxies(ctx); err != nil || len(done) != 0 || len(f.fake.Calls) != 0 {
		t.Fatalf("seconde passe : %v %v, %d commande(s)", done, err, len(f.fake.Calls))
	}
	// Site d'un autre type : pas de serveurs DNS dans son rendu.
	if vs, err := f.ops.VhostSite(ctx, f.site); err != nil || len(vs.Resolvers) != 0 {
		t.Fatalf("serveurs DNS donnés à un site %s : %v %v", f.site.Type, vs, err)
	}
	rp, _ := site.Repo{DB: f.ops.DB}.ByDomain(ctx, "name.test")
	if vs, err := f.ops.VhostSite(ctx, rp); err != nil || strings.Join(vs.Resolvers, " ") != "127.0.0.53" {
		t.Fatalf("serveurs DNS du proxy inverse : %v %v", vs, err)
	}
	// nginx refuse : site signalé, les autres traités.
	add("bad.test", "badu", "https://autre.example.org")
	add("good.test", "goodu", "https://encore.example.org")
	f.fake.Responses = map[string]system.FakeResponse{"nginx -t": {Err: errors.New("nginx refuse")}}
	if done, err := f.ops.SyncReverseProxies(ctx); err == nil || len(done) != 0 || !strings.Contains(err.Error(), "bad.test") || !strings.Contains(err.Error(), "good.test") {
		t.Fatalf("échec de nginx : %v %v", done, err)
	}
}
