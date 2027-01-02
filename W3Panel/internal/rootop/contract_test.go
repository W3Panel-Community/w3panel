package rootop_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/cronjobs"
	"w3panel/internal/customdomain"
	"w3panel/internal/htpasswd"
	"w3panel/internal/loginprotection"
	"w3panel/internal/phpfpm"
	"w3panel/internal/proxyconf"
	"w3panel/internal/remotebackup"
	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/siteusers"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
	"w3panel/internal/waf"
)

// Contrat entre le panneau et w3panel-root (AE-7, lot 3) : tout ce que le panneau écrit en
// root, tel que son code le rend aujourd'hui, doit passer les contrôles du côté root. Sans ces
// essais, un changement d'un modèle de vhost ou d'un rendu serait refusé sur les serveurs, pas
// dans la suite de tests.

// contractHost : machine avec le compte de site « example » ; logrotate lu dans les ressources
// du dépôt.
func contractHost(t *testing.T) *rootop.Host {
	t.Helper()
	dir := t.TempDir()
	passwd, group := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nexample:x:1001:1001::/home/example:/bin/bash\n"), 0o644)
	os.WriteFile(group, []byte("root:x:0:\nwww-data:x:33:\nw3panel-sites:x:121:example\nexample:x:1001:www-data\n"), 0o644)
	tpl, err := os.ReadFile("../../resources/etc/logrotate/template")
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "racine")
	dst := filepath.Join(root, "usr/share/w3panel/resources/etc/logrotate")
	os.MkdirAll(dst, 0o755)
	os.WriteFile(filepath.Join(dst, "template"), tpl, 0o644)
	return &rootop.Host{PasswdFile: passwd, GroupFile: group, FSRoot: root}
}

// accepted : le contenu rendu par le panneau passe le contrôle root de ce chemin.
func accepted(t *testing.T, h *rootop.Host, path, content string) {
	t.Helper()
	if code, err := h.File([]string{"check", path}, strings.NewReader(content)); code != 0 || err != nil {
		t.Errorf("%s : rendu du panneau refusé par w3panel-root : %v\n%s", path, err, content)
	}
}

// Les dix modèles de vhost du paquet, rendus avec toutes les options (pare-feu applicatif,
// basic auth, Cloudflare seulement, adresses et robots bloqués, Varnish, réglages PHP, limite
// des tentatives de connexion).
func TestContractVhostTemplates(t *testing.T) {
	h := contractHost(t)
	files, _ := filepath.Glob("../../resources/vhost-templates/*/*")
	if len(files) < 12 {
		t.Fatalf("%d modèles de vhost trouvés", len(files))
	}
	types := map[string]string{"nodejs": site.TypeNodejs, "python": site.TypePython, "reverseproxy": site.TypeReverseProxy, "static": site.TypeStatic}
	for _, f := range files {
		tpl, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		typ, ok := types[filepath.Base(filepath.Dir(f))]
		if !ok {
			typ = site.TypePHP
		}
		for _, full := range []bool{false, true} {
			s := &vhost.Site{Type: typ, DomainName: "www.example.com", RegistrableDomain: "example.com", Subdomain: "www", User: "example",
				RootDirectory: "www.example.com/public", AppPort: 3000, ReverseProxyURL: "http://127.0.0.1:8000",
				PHP: &vhost.PHPSettings{PoolSocket: phpfpm.SocketPath("example", "8.3"), MemoryLimit: "512M", MaxExecutionTime: "60", MaxInputTime: "60",
					MaxInputVars: "10000", PostMaxSize: "64M", UploadMaxFileSize: "64M"}}
			if full {
				s.WAF, s.CloudflareOnly = true, true
				// Cache de pages (todo_cache-nginx.md) : zone du site et adresse de purge.
				s.PageCache = strings.Contains(string(tpl), "{{page_cache}}")
				s.BasicAuth = &vhost.BasicAuth{Active: true, WhitelistedIPs: "192.0.2.1, 2001:db8::/32"}
				s.BlockedBots, s.BlockedIPs = []string{"AhrefsBot", "Semrush Bot"}, []string{"198.51.100.7", "2001:db8::1"}
				s.PHP.AdditionalConfiguration = "display_errors=on;\ndate.timezone=Europe/Paris;"
				// G-142 : déclarations de la limite des tentatives de connexion hors du bloc server.
				s.LoginLimit = &vhost.LoginLimit{Path: "/admin/wp-login.php", Attempts: 5}
				s.MCPSite = 42 // G-504
			}
			accepted(t, h, "/etc/nginx/sites-enabled/www.example.com.conf", string(system.EchoContent(vhost.Render(string(tpl), s))))
			// G-412 : site suspendu, avec un domaine associé redirigé (bloc server de plus).
			if full {
				s.Suspended, s.RedirectAliases, s.RedirectTemplate = true, []string{"example.net"}, redirectTemplate(t)
				accepted(t, h, "/etc/nginx/sites-enabled/www.example.com.conf", string(system.EchoContent(vhost.Render(string(tpl), s))))
			}
		}
	}
	// Modèle d'avant le cache de pages, écrit à la main avec {{varnish_proxy_pass}}, sur un site
	// sans Varnish : le rendu garde la variable telle quelle, que nginx refuse (accolade
	// inattendue). w3panel-root le refuse de même, avant nginx.
	tpl := "server {\n  listen 443 ssl;\n  {{server_name}}\n  {{root}}\n  location / {\n    {{varnish_proxy_pass}}\n  }\n}\n"
	broken := vhost.Render(tpl, &vhost.Site{Type: site.TypePHP, DomainName: "www.example.com", RegistrableDomain: "example.com", Subdomain: "www",
		User: "example", RootDirectory: "www.example.com", PHP: &vhost.PHPSettings{PoolSocket: phpfpm.SocketPath("example", "8.3")}})
	if !strings.Contains(broken, "{{varnish_proxy_pass}}") {
		t.Fatal("rendu sans réglages Varnish : variable remplacée, cas à revoir")
	}
	if code, err := h.File([]string{"check", "/etc/nginx/sites-enabled/www.example.com.conf"}, strings.NewReader(broken)); code != rootop.CodeRefused {
		t.Errorf("vhost avec une variable non remplacée accepté : %d %v", code, err)
	}
	// Vhost du domaine du panneau (défis Let's Encrypt et redirections), avec et sans TLS.
	accepted(t, h, customdomain.DefaultVhost, customdomain.VhostConfig("cp.example.org", customdomain.DefaultChallengeRoot, 8443, "", ""))
	accepted(t, h, customdomain.DefaultVhost, customdomain.VhostConfig("cp.example.org", customdomain.DefaultChallengeRoot, 8443,
		"/opt/w3panel/services/nginx/ssl-certificates/custom-domain.crt", "/opt/w3panel/services/nginx/ssl-certificates/custom-domain.key"))
}

// Vhosts générés des reverse proxys (G-480) : chaque vecteur de rendu
// (internal/proxyconf/testdata/*.vhost), posé dans le modèle d'un site comme le fait
// internal/siteproxy (bloc de redirection www, ligne de commentaire), passe le
// contrôle root, avec toutes les options du site. Un rendu que root refuserait se voit ici, pas sur un serveur.
func TestContractReverseProxyVectors(t *testing.T) {
	h := contractHost(t)
	files, _ := filepath.Glob("../proxyconf/testdata/*.vhost")
	if len(files) < 6 {
		t.Fatalf("%d vecteurs de reverse proxys trouvés", len(files))
	}
	const path = "/etc/nginx/sites-enabled/www.example.com.conf"
	for _, f := range files {
		tpl, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, full := range []bool{false, true} {
			s := &vhost.Site{Type: site.TypeReverseProxy, DomainName: "www.example.com", RegistrableDomain: "example.com", Subdomain: "www", User: "example",
				RootDirectory: "www.example.com", ReverseProxyURL: "http://127.0.0.1:8000", Resolvers: []string{"192.0.2.53", "[2001:db8::53]"}}
			if full {
				s.WAF, s.CloudflareOnly = true, true
				s.BasicAuth = &vhost.BasicAuth{Active: true, WhitelistedIPs: "192.0.2.1, 2001:db8::/32"}
				s.BlockedBots, s.BlockedIPs = []string{"AhrefsBot", "Semrush Bot"}, []string{"198.51.100.7", "2001:db8::1"}
				s.LoginLimit = &vhost.LoginLimit{Path: "/login", Attempts: 5}
				s.Aliases = []string{"app.example.net"}
			}
			text := vhost.RenderNames(redirectTemplate(t), s) + proxyconf.Marker + string(tpl)
			out := vhost.Render(text, s)
			if strings.Contains(out, "{{") || !strings.Contains(out, "access.log "+vhost.ProxyLogFormat+";") {
				t.Errorf("%s : rendu incomplet\n%s", f, out)
			}
			accepted(t, h, path, string(system.EchoContent(out)))
			if full {
				s.Suspended, s.RedirectAliases, s.RedirectTemplate = true, []string{"example.net"}, redirectTemplate(t)
				accepted(t, h, path, string(system.EchoContent(vhost.Render(text, s))))
			}
		}
	}
}

// Cache d'un reverse proxy configuré (G-483) : le vhost rendu cite la zone de son site, par le jeton du
// cœur, et root l'accepte (TestContractReverseProxyVectors). Le même texte, écrit dans le vhost
// d'un autre site, citerait la zone du premier : root le refuse. Un vhost ne lit ni ne remplit
// que le cache de son site, d'où que vienne son texte.
func TestContractReverseProxyCacheZone(t *testing.T) {
	h := contractHost(t)
	// Second site, avec son compte : son vhost est accepté tant qu'il ne cite que sa zone.
	os.WriteFile(h.PasswdFile, []byte("root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nexample:x:1001:1001::/home/example:/bin/bash\nother01:x:1002:1002::/home/other01:/bin/bash\n"), 0o644)
	os.WriteFile(h.GroupFile, []byte("root:x:0:\nwww-data:x:33:\nw3panel-sites:x:121:example,other01\nexample:x:1001:www-data\nother01:x:1002:www-data\n"), 0o644)
	files, _ := filepath.Glob("../proxyconf/testdata/cache-*.vhost")
	cited := 0
	for _, f := range files {
		tpl, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(tpl), "proxy_cache "+vhost.ProxyCacheZoneToken+";") {
			continue // cache coupé : aucune directive de cache
		}
		cited++
		for _, key := range []string{"", "example"} { // site non migré (zone par domaine), site au nom de son compte
			s := &vhost.Site{Type: site.TypeReverseProxy, DomainName: "www.example.com", RegistrableDomain: "example.com", Subdomain: "www", User: "example",
				RootDirectory: "www.example.com", ReverseProxyURL: "http://127.0.0.1:8000", Resolvers: []string{"192.0.2.53"}, FileKey: key}
			own := "www.example.com"
			if key != "" {
				own = key
			}
			out := vhost.Render(proxyconf.Marker+string(tpl), s)
			if !strings.Contains(out, "proxy_cache "+rootop.CacheZoneName(own)+";") || strings.Contains(out, "{{") {
				t.Fatalf("%s : zone du site absente du rendu\n%s", f, out)
			}
			accepted(t, h, "/etc/nginx/sites-enabled/"+own+".conf", string(system.EchoContent(out)))
			// Le certificat et les journaux d'un autre site le feraient refuser avant la zone : le
			// texte est rendu pour l'autre site, et seule la zone est celle du premier.
			for _, otherKey := range []string{"other.example.org", "other01"} {
				o := *s
				o.DomainName, o.RegistrableDomain, o.Subdomain, o.User, o.RootDirectory, o.FileKey = "other.example.org", "example.org", "other", "other01", "other.example.org", ""
				if !strings.Contains(otherKey, ".") {
					o.FileKey = otherKey
				}
				foreign := strings.ReplaceAll(string(tpl), vhost.ProxyCacheZoneToken, rootop.CacheZoneName(own))
				text := vhost.Render(proxyconf.Marker+foreign, &o)
				code, err := h.File([]string{"check", "/etc/nginx/sites-enabled/" + otherKey + ".conf"}, strings.NewReader(string(system.EchoContent(text))))
				if code != rootop.CodeRefused || !errors.Is(err, rootop.ErrRefused) || !strings.Contains(err.Error(), "proxy_cache") {
					t.Errorf("%s : zone de %s acceptée dans le vhost de %s : %d %v", f, own, otherKey, code, err)
				}
				// Rendu pour l'autre site sans rien changer : sa propre zone, acceptée.
				accepted(t, h, "/etc/nginx/sites-enabled/"+otherKey+".conf", string(system.EchoContent(vhost.Render(proxyconf.Marker+string(tpl), &o))))
			}
		}
	}
	if cited < 4 {
		t.Fatalf("%d vecteurs du cache citent une zone : vecteurs déplacés ?", cited)
	}
}

func redirectTemplate(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../resources/nginx/vhost_template/redirect")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Pool PHP-FPM, tâches cron, logrotate, Redis, basic auth : rendus du panneau.
func TestContractSiteFiles(t *testing.T) {
	h := contractHost(t)
	for _, v := range []string{"5.6", "7.4", "8.3", "8.5"} {
		pool := phpfpm.Build(phpfpm.Pool{Name: "www.example.com", Socket: phpfpm.SocketPath("example", v), User: "example", Group: "example", WebUser: system.WebServerUser})
		accepted(t, h, phpfpm.PoolFile(phpfpm.SiteDir, v, "www.example.com"), string(system.EchoContent(pool)))
	}
	jobs := []cronjobs.Job{
		{Minute: "*/5", Hour: "*", Day: "*", Month: "*", Weekday: "*", Command: "/usr/bin/php8.3 /home/example/htdocs/www.example.com/script.php"},
		{Minute: "0,30", Hour: "4-6", Day: "1", Month: "1-6", Weekday: "1-5", Command: `cd /home/example && ./run.sh "a b" > /dev/null 2>&1`},
		{Minute: "15", Hour: "23", Day: "*/2", Month: "*", Weekday: "*/2", Command: "wp cron event run --due-now"},
	}
	for _, j := range jobs {
		if v := cronjobs.Validate(j); len(v) > 0 {
			t.Fatalf("tâche d'essai refusée par le panneau : %v", v)
		}
	}
	accepted(t, h, cronjobs.CronDir+"/example", cronjobs.Content("example", jobs))
	accepted(t, h, cronjobs.CronDir+"/example", cronjobs.Content("example", nil))
	tpl, _ := os.ReadFile("../../resources/etc/logrotate/template")
	accepted(t, h, "/etc/logrotate.d/example", string(system.EchoContent(strings.NewReplacer("{{user}}", "example", "{{group}}", "example").Replace(string(tpl)))))
	accepted(t, h, "/etc/w3panel/redis/example.conf", string(system.EchoContent("MAXMEMORY=64mb")))
	hash, err := htpasswd.Hash("Secret-123")
	if err != nil {
		t.Fatal(err)
	}
	accepted(t, h, sitesecurity.BasicAuthDir+"/www.example.com", htpasswd.Line("john.doe", hash)+"\n")
	accepted(t, h, system.SiteNginxLogDir("example")+"/access.log", "")
}

// Pare-feu applicatif : réglages du serveur et fichier d'un site, tous profils et exclusions.
func TestContractWAF(t *testing.T) {
	h := contractHost(t)
	for _, g := range []waf.Global{waf.DefaultGlobal(), {Paranoia: 4, Inbound: 10000, Outbound: 1}} {
		accepted(t, h, waf.SettingsFile, string(system.EchoContent(waf.RenderSettings(g))))
	}
	for _, st := range []waf.Settings{
		{Mode: waf.ModeDetection, Profile: waf.ProfileNone},
		{Mode: waf.ModeBlocking, Profile: waf.ProfileWordPress, MCPDomain: true, Exclusions: []waf.Exclusion{{RuleID: 942100}}},
		{Mode: waf.ModeBlocking, Profile: waf.ProfileWordPress, Exclusions: []waf.Exclusion{{RuleID: 942100}, {RuleID: 200002, Path: "/wp-admin/admin-ajax.php"}, {RuleID: 941100, Path: "/a_b/c~d/%20e.f-g/"}}},
		{Mode: waf.ModeBlocking, Profile: waf.ProfileNextcloud},
		{Mode: waf.ModeDetection, Profile: waf.ProfileDrupal, Exclusions: []waf.Exclusion{{RuleID: 999999, Path: "/"}}},
	} {
		content, err := waf.Render("www.example.com", st)
		if err != nil {
			t.Fatal(err)
		}
		accepted(t, h, system.WAFSiteFile("www.example.com"), string(system.EchoContent(content)))
	}
}

// Plages de Cloudflare : les trois fichiers inclus par nginx.
func TestContractCloudflare(t *testing.T) {
	h := contractHost(t)
	ranges := []string{"173.245.48.0/20", "103.21.244.0/22", "2400:cb00::/32", "2606:4700::/32"}
	ips := ""
	for _, r := range ranges {
		ips += "allow " + r + ";\n"
	}
	dir := filepath.Dir(sitesecurity.CloudflareFile)
	accepted(t, h, sitesecurity.CloudflareFile, ips+"deny all;")
	accepted(t, h, filepath.Join(dir, sitesecurity.RealIPFileName), sitesecurity.RealIPContent(ranges))
	accepted(t, h, filepath.Join(dir, sitesecurity.GeoFileName), sitesecurity.GeoContent(ranges))
}

// Sauvegarde distante : tâche cron, configuration de rclone de chaque fournisseur écrit par le
// panneau, clés épinglées du serveur SFTP.
func TestContractRemoteBackup(t *testing.T) {
	h := contractHost(t)
	for _, f := range []string{"daily", "3", "6", "12"} {
		accepted(t, h, remotebackup.CronFile, remotebackup.RenderCron(f, 23))
	}
	accepted(t, h, remotebackup.CronFile, remotebackup.RenderCron("daily", 0))
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	hostKey := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(sshPub.Marshal())
	account := `{"type": "service_account", "project_id": "p", "private_key": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n", "client_email": "a@b.iam.gserviceaccount.com"}`
	for _, st := range []remotebackup.Settings{
		{Provider: remotebackup.AmazonS3, Region: "eu-west-3", AccessKey: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		{Provider: remotebackup.Wasabi, Region: "eu-central-1", AccessKey: "A", SecretAccessKey: "S = x"},
		{Provider: remotebackup.DigitalOceanSpaces, SpaceEndpoint: "fra1.digitaloceanspaces.com", AccessKey: "A", SecretAccessKey: "S"},
		{Provider: remotebackup.GoogleDrive, ServiceAccount: account},
		{Provider: remotebackup.SFTP, Host: "backup.example.org", User: "save", Port: "2222", AuthMethod: "password", Password: "obscured-pass"},
		{Provider: remotebackup.SFTP, Host: "2001:db8::5", User: "save", Port: "22", AuthMethod: "key", KeyFile: "/root/.config/rclone/keys/id_ed25519", HostKey: hostKey},
	} {
		conf, err := remotebackup.RenderConfig(&st)
		if err != nil {
			t.Fatalf("%s : %v", st.Provider, err)
		}
		accepted(t, h, remotebackup.ConfigFile, conf)
		if st.HostKey != "" {
			known, err := remotebackup.KnownHostsContent(st.Host, st.Port, st.HostKey)
			if err != nil {
				t.Fatal(err)
			}
			accepted(t, h, remotebackup.KnownHostsFile, known)
			accepted(t, h, remotebackup.KnownHostsCandidate, known)
		}
	}
	known, err := remotebackup.KnownHostsContent("backup.example.org", "2222", hostKey)
	if err != nil {
		t.Fatal(err)
	}
	accepted(t, h, remotebackup.KnownHostsFile, known)
}

// Le panneau reconnaît un refus de w3panel-root à son code de sortie.
func TestContractRefusedCode(t *testing.T) {
	if system.RootRefusedCode != rootop.CodeRefused {
		t.Fatalf("system.RootRefusedCode = %d, rootop.CodeRefused = %d", system.RootRefusedCode, rootop.CodeRefused)
	}
}

// Comptes SFTP (G-130) : clés telles que le panneau les
// écrit (fins de ligne Windows et lignes vides retirées, une clé par ligne, fin de ligne finale).
func TestContractSFTP(t *testing.T) {
	h := contractHost(t)
	passwd, _ := os.ReadFile(h.PasswdFile)
	group, _ := os.ReadFile(h.GroupFile)
	os.WriteFile(h.PasswdFile, append(passwd, "bob-sftp:x:1002:1001::/example:/usr/sbin/nologin\n"...), 0o644)
	os.WriteFile(h.GroupFile, []byte(strings.Replace(string(group), "w3panel-sites:x:121:example", "w3panel-sites:x:121:example,bob-sftp\nw3panel-sftp:x:122:bob-sftp", 1)), 0o644)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	for _, raw := range []string{line, line + " bob@poste\r\n\r\n" + line + "\r\n", "  " + line + "  "} {
		accepted(t, h, rootop.SFTPKeysDir+"/bob-sftp", siteusers.NormalizeKeys(raw)+"\n")
	}
	accepted(t, h, rootop.SFTPKeysDir+"/bob-sftp", "")
}

// Comptes des sites refusés par sshd (G-195) : « account ssh-deny » et « sshd check-deny » tels
// que le panneau les construit sont acceptés par w3panel-root.
func TestContractSiteSSHDeny(t *testing.T) {
	h := contractHost(t)
	group, _ := os.ReadFile(h.GroupFile)
	group = append(group, "w3panel-site-shell:x:124:\nw3panel-site-sftp:x:125:\n"...)
	os.WriteFile(h.GroupFile, append(group, "w3panel-site-owners:x:123:\n"...), 0o644)
	var ran []string
	h.Run = func(program string, args []string, _ []byte) (int, error) {
		ran = append(ran, program+" "+strings.Join(args, " "))
		return 0, nil
	}
	h.FSRoot = t.TempDir() // sans loginctl : suite indépendante de la machine
	c, err := system.AccountSSHDeny("example")
	if err != nil || c.Program != system.ProgRoot || c.As != system.AsRoot || len(c.Args) < 1 || c.Args[0] != "account" {
		t.Fatalf("commande du panneau : %+v %v", c, err)
	}
	if code, err := h.Account(c.Args[1:], nil); code != 0 || err != nil || len(ran) != 4 { // gpasswd, usermod -L, pkill, crontab -r (G-263)
		t.Fatalf("ssh-deny refusé : %d %v %v", code, err, ran)
	}
	os.WriteFile(h.GroupFile, append(group, "w3panel-site-owners:x:123:example\n"...), 0o644)
	h.Capture = func(string, []string) ([]byte, int, error) {
		return []byte("denygroups w3panel-site-owners\n"), 0, nil
	}
	c, err = system.SSHDCheckDeny("example")
	if err != nil || c.Program != system.ProgRoot || len(c.Args) < 1 || c.Args[0] != "sshd" {
		t.Fatalf("commande du panneau : %+v %v", c, err)
	}
	if code, err := h.SSHD(c.Args[1:], nil, nil); code != 0 || err != nil {
		t.Fatalf("check-deny refusé : %d %v", code, err)
	}
}

// Porte de l'application d'un site (G-217) : les commandes que le panneau construit pour
// l'activer et l'arrêter (siteops.EnableAppProxy, DisableAppProxy) sont celles que
// w3panel-root accepte, pour le compte du site, et elles visent l'unité livrée par le paquet.
func TestContractAppProxy(t *testing.T) {
	h := contractHost(t)
	var ran []string
	h.Run = func(program string, args []string, _ []byte) (int, error) {
		ran = append(ran, program+" "+strings.Join(args, " "))
		return 0, nil
	}
	unit := site.AppProxyUnit("example")
	if unit != rootop.AppProxyUnitPrefix+"example"+rootop.AppProxyUnitSuffix {
		t.Fatalf("unité du panneau : %q", unit)
	}
	for _, f := range []string{"w3panel-app@.socket", "w3panel-app@.service"} {
		b, err := os.ReadFile("../../packaging/systemd/" + f)
		if err != nil || !strings.Contains(string(b), "%i") {
			t.Fatalf("unité livrée %s : %v", f, err)
		}
	}
	sock, _ := os.ReadFile("../../packaging/systemd/w3panel-app@.socket")
	if !strings.Contains(string(sock), "ListenStream="+site.AppProxySocketPath("%i")+"\n") {
		t.Fatalf("la porte n'écoute pas sur %s", site.AppProxySocketPath("%i"))
	}
	svc, _ := os.ReadFile("../../packaging/systemd/w3panel-app@.service")
	if !strings.Contains(string(svc), " "+site.AppSocketPath("%i")+"\n") || !strings.Contains(string(svc), "\nUser=%i\n") {
		t.Fatalf("le relais ne vise pas %s sous le compte du site", site.AppSocketPath("%i"))
	}
	on, err := system.ServiceEnableNow(unit)
	if err != nil || on.Program != system.ProgRoot || on.As != system.AsRoot || on.Args[0] != "service" {
		t.Fatalf("commande du panneau : %+v %v", on, err)
	}
	if code, err := h.Service(on.Args[1:]); code != 0 || err != nil || len(ran) != 1 || ran[0] != "/usr/bin/systemctl enable --now -- w3panel-app@example.socket" {
		t.Fatalf("activation refusée : %d %v %v", code, err, ran)
	}
	off, _ := system.ServiceDisableNow(unit)
	if code, err := h.Service(off.Args[1:]); code != 0 || err != nil || len(ran) != 3 || ran[2] != "/usr/bin/systemctl stop -- w3panel-app@example.service" {
		t.Fatalf("arrêt refusé : %d %v %v", code, err, ran)
	}
}

// G-263 : « account site-logout » tel que le panneau le construit est accepté par
// w3panel-root.
func TestContractSiteLogout(t *testing.T) {
	h := contractHost(t)
	h.FSRoot = t.TempDir()
	group, _ := os.ReadFile(h.GroupFile)
	os.WriteFile(h.GroupFile, append(group, "w3panel-site-owners:x:123:example\nw3panel-site-shell:x:124:example\nw3panel-site-sftp:x:125:\n"...), 0o644)
	var ran []string
	h.Run = func(program string, args []string, _ []byte) (int, error) {
		ran = append(ran, program+" "+strings.Join(args, " "))
		return 0, nil
	}
	c, err := system.AccountSiteLogout("example")
	if err != nil || c.Program != system.ProgRoot || c.As != system.AsRoot || c.Args[0] != "account" {
		t.Fatalf("commande du panneau : %+v %v", c, err)
	}
	if code, err := h.Account(c.Args[1:], nil); code != 0 || err != nil || len(ran) != 1 || !strings.HasPrefix(ran[0], "/usr/bin/pkill ") {
		t.Fatalf("site-logout refusé : %d %v %v", code, err, ran)
	}
}

// Cache de pages (todo_cache-nginx.md, lot C1) : les commandes du panneau ont la forme que
// w3panel-root accepte, jetons par l'entrée standard, jamais en argument.
func TestContractCache(t *testing.T) {
	h := contractHost(t)
	var tests int
	h.Run = func(string, []string, []byte) (int, error) { tests++; return 0, nil }
	h.Chown = func(string, int, int) error { return nil }
	h.Owner = func(string) (int, error) { return 0, nil }
	os.MkdirAll(filepath.Join(h.FSRoot, "var/cache"), 0o755)
	os.MkdirAll(filepath.Join(h.FSRoot, "etc/nginx/conf.d"), 0o755)
	for _, d := range []string{"www.example.com", "xn--bcher-kva.example", "a-b.c-d.fr"} {
		if vhost.CacheZoneName(d) != rootop.CacheZoneName(d) {
			t.Errorf("%s : zone %q dans les vhosts, %q dans w3panel-root", d, vhost.CacheZoneName(d), rootop.CacheZoneName(d))
		}
	}
	token := strings.Repeat("ab", 16)
	zones := system.CacheZones([]byte(rootop.CacheZoneLine(rootop.CacheZone{Key: "www.example.com", Domain: "www.example.com", SizeMiB: 256, Token: token})))
	if zones.Program != system.ProgRoot || strings.Contains(strings.Join(zones.Args, " "), token) {
		t.Fatalf("cache zones : %s %v (jeton en argument ?)", zones.Program, zones.Args)
	}
	if code, err := h.Cache(zones.Args[1:], strings.NewReader(string(zones.Stdin))); code != 0 || err != nil || tests != 1 {
		t.Errorf("cache zones refusé : %d %v (nginx -t : %d)", code, err, tests)
	}
	for _, c := range []system.Cmd{system.CachePurge("www.example.com"), system.CachePurgePage("www.example.com", "www.example.com", "/blog/?p=1")} {
		if code, err := h.Cache(c.Args[1:], nil); code != 0 || err != nil {
			t.Errorf("%v refusé : %d %v", c.Args, code, err)
		}
	}
}

// Protection des connexions SSH (G-398) : les commandes de Login Protection, réglages par
// défaut ou bornes extrêmes, avec des exceptions IPv4 et IPv6 (adresses seules et réseaux),
// sont acceptées par w3panel-root et écrivent ce que le panneau a demandé.
func TestContractLoginProtectionSSH(t *testing.T) {
	h := contractHost(t)
	var ran []string
	h.Run = func(program string, args []string, _ []byte) (int, error) {
		ran = append(ran, program+" "+strings.Join(args, " "))
		return 0, nil
	}
	h.Capture = func(string, []string) ([]byte, int, error) { return nil, 0, nil }
	h.Chown = func(string, int, int) error { return nil }
	os.MkdirAll(filepath.Join(h.FSRoot, "etc/ssh/sshd_config.d"), 0o755)
	var list []loginprotection.Exception
	for _, a := range []string{"203.0.113.7", "198.51.100.0/24", "2001:db8::1", "2001:db8:1::/48", "::ffff:192.0.2.1"} {
		pfx, err := loginprotection.ParseAddress(a)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, loginprotection.Exception{Prefix: pfx})
	}
	for _, s := range []loginprotection.SSH{loginprotection.DefaultSSH,
		{Enabled: true, MaxAuthTries: loginprotection.SSHTriesMin, PenaltyMinutes: 1, MaxMinutes: 1},
		{Enabled: true, MaxAuthTries: loginprotection.SSHTriesMax, PenaltyMinutes: loginprotection.SSHPenaltyMax, MaxMinutes: loginprotection.MinutesMax},
		{MaxAuthTries: 6, PenaltyMinutes: 5, MaxMinutes: 60}} {
		for _, l := range [][]loginprotection.Exception{nil, list} {
			c := s.Cmd(l)
			if c.Program != system.ProgRoot || c.As != system.AsRoot || len(c.Args) < 1 || c.Args[0] != "sshd" {
				t.Fatalf("commande du panneau : %+v", c)
			}
			if code, err := h.SSHD(c.Args[1:], nil, nil); code != 0 || err != nil {
				t.Fatalf("%+v %d exceptions : refusé : %d %v", s, len(l), code, err)
			}
			got, _ := os.ReadFile(filepath.Join(h.FSRoot, rootop.SSHLimitsFile))
			want := []string{"MaxAuthTries " + strconv.Itoa(s.MaxAuthTries) + "\n"}
			if s.Enabled && l != nil {
				want = append(want, "PerSourcePenaltyExemptList 203.0.113.7,198.51.100.0/24,2001:db8::1,2001:db8:1::/48,192.0.2.1\n")
			}
			for _, w := range want {
				if !strings.Contains(string(got), w) {
					t.Errorf("%+v : %q absent de\n%s", s, w, got)
				}
			}
		}
	}
	for _, c := range []system.Cmd{system.SSHDEffective(), system.SSHDPenalties(), system.SSHDClearPenalties()} {
		if code, err := h.SSHD(c.Args[1:], nil, io.Discard); c.Args[0] != "sshd" || code != 0 || err != nil {
			t.Errorf("%s refusé : %d %v", c.Name, code, err)
		}
	}
}

// Protection des connexions FTP et FTPS (G-399) : les commandes de Login Protection, réglages
// par défaut ou bornes extrêmes, avec des exceptions IPv4 et IPv6, sont acceptées par
// w3panel-root et écrivent la règle demandée ; même port du FTP en clair des deux côtés.
func TestContractLoginProtectionFTP(t *testing.T) {
	h := contractHost(t)
	h.Chown = func(string, int, int) error { return nil }
	h.Capture = func(string, []string) ([]byte, int, error) { return nil, 0, nil }
	os.MkdirAll(filepath.Join(h.FSRoot, "etc/proftpd/conf.d"), 0o755)
	if strconv.Itoa(loginprotection.FTPPlainPort) != rootop.FTPPlainPort {
		t.Fatalf("port du FTP en clair : %d côté panneau, %s côté root", loginprotection.FTPPlainPort, rootop.FTPPlainPort)
	}
	var list []loginprotection.Exception
	for _, a := range []string{"203.0.113.7", "198.51.100.0/24", "2001:db8::1", "2001:db8:1::/48"} {
		pfx, err := loginprotection.ParseAddress(a)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, loginprotection.Exception{Prefix: pfx})
	}
	for _, f := range []loginprotection.FTP{loginprotection.DefaultFTP,
		{Enabled: true, Attempts: loginprotection.PanelAttemptsMin, WindowMinutes: loginprotection.MinutesMin, BlockMinutes: loginprotection.MinutesMin},
		{Enabled: true, Attempts: loginprotection.PanelAttemptsMax, WindowMinutes: loginprotection.MinutesMax, BlockMinutes: loginprotection.MinutesMax},
		{Attempts: 5, WindowMinutes: 10, BlockMinutes: 60}} {
		for _, l := range [][]loginprotection.Exception{nil, list} {
			c := f.Cmd(l)
			if c.Program != system.ProgRoot || c.As != system.AsRoot || len(c.Args) < 1 || c.Args[0] != "proftpd" {
				t.Fatalf("commande du panneau : %+v", c)
			}
			if code, err := h.Proftpd(c.Args[1:], nil, nil); code != 0 || err != nil {
				t.Fatalf("%+v %d exceptions : refusé : %d %v", f, len(l), code, err)
			}
			got, _ := os.ReadFile(filepath.Join(h.FSRoot, rootop.FTPLimitsFile))
			if !f.Enabled {
				if strings.Contains(string(got), "BanEngine") {
					t.Errorf("désactivée :\n%s", got)
				}
				continue
			}
			want := []string{"BanOnEvent MaxLoginAttempts " + strconv.Itoa(f.Attempts) + "/"}
			if l != nil {
				want = append(want, "    From 203.0.113.7\n    From 198.51.100.0/24\n    From 2001:db8::1\n    From 2001:db8:1::/48\n")
			}
			for _, w := range want {
				if !strings.Contains(string(got), w) {
					t.Errorf("%+v : %q absent de\n%s", f, w, got)
				}
			}
		}
	}
	permit, err := system.ProftpdPermit("2001:db8::1")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []system.Cmd{system.ProftpdBans(), permit} {
		if code, err := h.Proftpd(c.Args[1:], nil, io.Discard); c.Args[0] != "proftpd" || code != 0 || err != nil {
			t.Errorf("%s refusé : %d %v", c.Name, code, err)
		}
	}
	for _, bad := range []string{"1.2.3.4/32", "::ffff:1.2.3.4", "exemple.test", "fe80::1%eth0"} {
		if _, err := system.ProftpdPermit(bad); err == nil {
			t.Errorf("permit %q construit", bad)
		}
	}
}
