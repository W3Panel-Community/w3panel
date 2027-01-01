package siteops

import (
	"net"
	"strings"
	"testing"

	"w3panel/internal/site"
	"w3panel/internal/system"
)

func TestValidators(t *testing.T) {
	for in, want := range map[string]string{
		"http://127.0.0.1:8000":          "",
		"https://backend.local/app/?a=1": "",
		"http://[::1]:8081/":             "",
		"http://[::1]:8080/":             MsgProxyTargetRefused, // relais interne (LP-AUDIT-200)
		"":                               "This value should not be blank.",
		// Une adresse incomplète ou mal écrite dit la forme attendue (G-494) : « 10.0.0.5:3000 », sans
		// protocole, est la saisie courante.
		"10.0.0.5:3000":         MsgProxyAddressForm,
		"backend.local":         MsgProxyAddressForm,
		"http://x; alias /etc/": MsgProxyAddressForm,
		"http://x}":             MsgProxyAddressForm,
		"ftp://x":               MsgProxyAddressForm,
	} {
		if got := ValidateReverseProxyURL(in); got != want {
			t.Errorf("URL %q : %q", in, got)
		}
	}
}

func appFixture(t *testing.T, typ string) fixture {
	f := setup(t, false)
	f.ops.DB.Exec(`UPDATE site SET type = ?, vhost_template = 'proxy_pass http://127.0.0.1:{{app_port}};'`, typ)
	f.ops.DB.Exec(`INSERT INTO nodejs_settings (site_id, created_at, updated_at, nodejs_version, port) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '20', 3000)`, f.site.ID)
	f.ops.DB.Exec(`INSERT INTO python_settings (site_id, created_at, updated_at, python_version, port) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '3.11', 8000)`, f.site.ID)
	f.site, _ = site.Repo{DB: f.ops.DB}.ByDomain(ctx, "www.example.com")
	return f
}

func TestUpdateNodejs(t *testing.T) {
	f := appFixture(t, "nodejs")
	if err := f.ops.UpdateNodejs(ctx, f.site, site.AppSettings{Version: "22", Port: 3001}); err != nil {
		t.Fatal(err)
	}
	nvm := f.fake.Calls[0]
	if nvm.Program != system.ProgBash || nvm.As != "example" || nvm.Args[len(nvm.Args)-1] != "22" || strings.Contains(nvm.Args[1], "22") {
		t.Fatalf("nvm : version en argument séparé attendue : %+v", nvm)
	}
	// Mode port derrière la porte (G-266) : le nouveau port va au relais, le vhost vise la porte.
	if w, ok := system.Written(f.fake.Calls, site.AppPortFile("example")); !ok || string(w.Content) != "APP_PORT=3001\n" {
		t.Fatalf("fichier du port : %q", w.Content)
	}
	if w, ok := system.Written(f.fake.Calls, f.ops.VhostFile("www.example.com")); !ok || !strings.Contains(string(w.Content), "proxy_pass http://unix:/run/w3panel-app/example.sock;") {
		t.Fatalf("vhost : %q", w.Content)
	}
	var v string
	var port int
	f.ops.DB.QueryRow(`SELECT nodejs_version, port FROM nodejs_settings`).Scan(&v, &port)
	if v != "22" || port != 3001 {
		t.Fatalf("base : %s %d", v, port)
	}
	// Version inchangée : pas de nvm.
	f2 := appFixture(t, "nodejs")
	f2.ops.UpdateNodejs(ctx, f2.site, site.AppSettings{Version: "20", Port: 3002})
	if f2.fake.Calls[0].Program == system.ProgBash {
		t.Fatal("nvm lancé sans changement de version")
	}
}

func TestUpdatePython(t *testing.T) {
	f := appFixture(t, "python")
	if err := f.ops.UpdatePython(ctx, f.site, site.AppSettings{Version: "3.12", Port: 8001}); err != nil {
		t.Fatal(err)
	}
	files := system.WrittenFiles(f.fake.Calls)
	if len(files) == 0 || files[0].Install.As != "example" || string(files[0].Content) != "alias python='/usr/bin/python3.12'\n" {
		t.Fatalf(".python_version : %+v", files)
	}
}

func TestValidateAppPort(t *testing.T) {
	f := appFixture(t, "nodejs")
	f.ops.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'python', 'other.test', '', 'other', 0, '', 0, 0)`)
	f.ops.DB.Exec(`INSERT INTO python_settings (site_id, created_at, updated_at, python_version, port, app_socket) VALUES (2, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '3.11', 8500, 0)`)
	// Site en socket : son ancien port n'est réservé à personne (G-214).
	f.ops.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'python', 'sock.test', '', 'sock', 0, '', 0, 0)`)
	f.ops.DB.Exec(`INSERT INTO python_settings (site_id, created_at, updated_at, python_version, port, app_socket) VALUES (3, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '3.11', 8600, 1)`)
	f.ops.PortInUse = func(p int) bool { return p == 9999 || p == 3000 }
	for raw, want := range map[string]string{
		"3000": "", // inchangé : non contrôlé, même s'il est en écoute (l'application)
		"3001": "",
		"8500": MsgPortInUse, // attribué à un autre site
		"8600": "",           // ancien port d'un site en socket : libre
		"9999": MsgPortInUse, // en écoute
		"0":    "This value is not valid.",
		"abc":  "This value is not valid.",
		"":     "This value should not be blank.",
	} {
		_, msg, err := f.ops.ValidateAppPort(ctx, f.site, raw, 3000)
		if err != nil || msg != want {
			t.Errorf("%q : %q %v", raw, msg, err)
		}
	}
}

func TestPortInUseReadsProc(t *testing.T) {
	// Le port d'écoute d'un serveur de test doit être détecté.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	if !PortInUse(port) {
		t.Fatalf("port %d en écoute non détecté", port)
	}
}

// LP-AUDIT-200 : cibles du proxy inverse. Toujours refusées : lien-local (métadonnées des
// hébergeurs), multidiffusion, non spécifiée, services de la machine sur l'adresse de bouclage
// (l'API la rendait joignable depuis Internet comme locale). Client : adresses publiques seules.
func TestReverseProxyTargets(t *testing.T) {
	for _, raw := range []string{"http://169.254.169.254/latest", "https://127.0.0.1:8444", "http://127.0.0.1:8080", "http://localhost:6081",
		"http://127.0.0.1", "https://[::1]:8443", "http://[fe80::1]:3000", "http://0.0.0.0:3000", "http://224.0.0.1"} {
		if ValidateReverseProxyURL(raw) != MsgProxyTargetRefused {
			t.Errorf("%s accepté", raw)
		}
	}
	for _, raw := range []string{"http://127.0.0.1:3000", "http://10.0.0.5:8000", "https://backend.example.com", "http://203.0.113.7:8080"} {
		if msg := ValidateReverseProxyURL(raw); msg != "" {
			t.Errorf("%s refusé : %s", raw, msg)
		}
	}
	for _, raw := range []string{"http://127.0.0.1:3000", "http://10.0.0.5:8000", "http://localhost:3000", "http://[fd00::1]:80", "http://192.168.1.2"} {
		if ValidateReverseProxyURLForClient(raw) != MsgProxyTargetRefused {
			t.Errorf("Client : %s accepté", raw)
		}
	}
	if msg := ValidateReverseProxyURLForClient("https://203.0.113.7:8443"); msg != "" {
		t.Errorf("Client : adresse publique refusée : %s", msg)
	}
	// SEC-01 (audit du 3 déc. 2026) : un nom d'hôte, résolu par nginx à chaque requête, contournait
	// le filtre (169.254.169.254.nip.io → métadonnées de l'hébergeur). Refusé pour un Client,
	// accepté pour un administrateur.
	for _, raw := range []string{"http://169.254.169.254.nip.io/latest", "http://127.0.0.1.nip.io:8444", "https://backend.example.com", "http://10.0.0.5.nip.io"} {
		if ValidateReverseProxyURLForClient(raw) != MsgProxyHostnameRefused {
			t.Errorf("Client : nom %s accepté", raw)
		}
	}
	if msg := ValidateReverseProxyURL("https://backend.example.com"); msg != "" {
		t.Errorf("administrateur : nom refusé : %s", msg)
	}
}
