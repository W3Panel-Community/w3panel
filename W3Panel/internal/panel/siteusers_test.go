package panel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/account"
	"w3panel/internal/customdomain"
	"w3panel/internal/firewall"
	"w3panel/internal/instance"
	"w3panel/internal/site"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/siteusers"
	"w3panel/internal/system"
)

func accountsEnv(t *testing.T) (*env, *system.Fake) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	id := e.seedSite(t)
	e.p.DB.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.3', 17001, '512M', '60', '60', '10000', '64M', '64M', '')`, id)
	run := &system.Fake{Responses: map[string]system.FakeResponse{"realpath": {Result: system.Result{Stdout: []byte("/home/example/htdocs/public\n")}}}}
	e.p.System = run
	// Pare-feu sur le même faux exécuteur (créé à l'enregistrement des routes avec l'ancien) :
	// un site passé en FTP en clair y ouvre le port du FTP en clair (G-201).
	e.p.Firewall = &firewall.Service{DB: e.p.DB, Run: run, Now: time.Now}
	e.p.ResourcesDir = "/usr/share/w3panel/resources"
	e.p.VhostDir = t.TempDir()
	e.p.LookupUser = func(n string) bool { return n == "root" || n == "taken-user" }
	// SSH, SFTP et FTPS ouverts pour le site (réglage propre ; d'usine, un nouveau site a le SSH
	// et le SFTP, pas le FTP : G-241).
	if _, err := e.p.DB.Exec(`INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp) VALUES (?, 1, 1, 'ftps')
		ON CONFLICT (site_id) DO UPDATE SET ssh = 1, sftp = 1, ftp = 'ftps'`, id); err != nil {
		t.Fatal(err)
	}
	e.login(t, "admin", "admin123!")
	return e, run
}

// seedAccount enregistre un compte SSH, SFTP ou FTP comme il en existait avant G-240 : ni le
// panneau ni l'API n'en créent plus, et le service ne sait plus en créer (G-272, LP-AUDIT-160).
func seedAccount(t *testing.T, e *env, kind string, in siteusers.Input) {
	t.Helper()
	st, err := site.Repo{DB: e.p.DB}.ByDomain(t.Context(), "www.example.test")
	if err != nil || st == nil {
		t.Fatalf("site d'essai : %v", err)
	}
	var keys any
	if k := siteusers.NormalizeKeys(in.SSHKeys); k != "" {
		keys = k
	}
	const ts = "2026-11-01 10:00:00"
	switch kind {
	case siteusers.FTP:
		_, err = e.p.DB.Exec(`INSERT INTO ftp_user (site_id, created_at, updated_at, user_name, home_directory) VALUES (?, ?, ?, ?, ?)`, st.ID, ts, ts, in.UserName, siteusers.NormalizeHome(in.HomeDirectory))
	case siteusers.SFTP:
		_, err = e.p.DB.Exec(`INSERT INTO w3panel_sftp_user (site_id, created_at, updated_at, user_name, ssh_keys, password_set) VALUES (?, ?, ?, ?, ?, ?)`, st.ID, ts, ts, in.UserName, keys, in.Password != "")
	default:
		_, err = e.p.DB.Exec(`INSERT INTO ssh_user (site_id, created_at, updated_at, user_name, ssh_keys) VALUES (?, ?, ?, ?, ?)`, st.ID, ts, ts, in.UserName, keys)
	}
	if err != nil {
		t.Fatalf("compte %s : %v", in.UserName, err)
	}
}

// G-240 : un site n'a qu'un compte, le sien. Plus aucun compte SSH, SFTP ou FTP ne se crée : les
// pages de création n'existent plus, la page du site le dit et n'offre plus de bouton.
func TestAccountCreationRemoved(t *testing.T) {
	e, run := accountsEnv(t)
	for _, kind := range []string{"ssh", "sftp", "ftp"} {
		if resp, _ := e.get(t, "/site/www.example.test/user/"+kind+"/new"); resp.StatusCode != 404 {
			t.Errorf("page de création %s : %d", kind, resp.StatusCode)
		}
		resp, _ := e.postForm(t, "/site/www.example.test/user/"+kind+"/new", url.Values{"site_" + kind + "_user[userName]": {"bob-" + kind}, "site_" + kind + "_user[password]": {"password1234"}})
		if resp.StatusCode != 404 && resp.StatusCode != 405 {
			t.Errorf("envoi du formulaire de création %s : %d", kind, resp.StatusCode)
		}
	}
	if calls := withoutStatusReads(run.Snapshot()); len(calls) != 0 {
		t.Fatalf("commande lancée : %v", run.Names())
	}
	// Le site d'essai a deux comptes d'avant (« ftpbob », « sshalice ») : aucun de plus.
	var n int
	e.p.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM ssh_user) + (SELECT COUNT(*) FROM ftp_user) + (SELECT COUNT(*) FROM w3panel_sftp_user)`).Scan(&n)
	if n != 2 {
		t.Fatalf("%d compte(s) après les envois, 2 attendus", n)
	}
	// Comptes d'avant : listés, avec la mention, sans bouton ni lien de création.
	_, body := e.get(t, "/site/www.example.test/users")
	if !strings.Contains(body, "data-site-account") || !strings.Contains(body, "This site has a single account, example") || strings.Contains(body, "Add User") ||
		strings.Contains(body, "/new\"") || !strings.Contains(body, "data-legacy-accounts") || !strings.Contains(body, `data-legacy-account="ssh"`) || !strings.Contains(body, "sshalice") ||
		!strings.Contains(body, `data-legacy-account="ftp"`) || !strings.Contains(body, "ftpbob") || !strings.Contains(body, "wpanelctl site:single-account:convert --domainName=www.example.test") {
		t.Fatalf("page du site :\n%s", body)
	}
	// Site sans compte d'avant : le compte du site seul, aucun bloc de comptes.
	e.p.DB.Exec(`DELETE FROM ssh_user; DELETE FROM ftp_user`)
	_, body = e.get(t, "/site/www.example.test/users")
	if !strings.Contains(body, "data-site-account") || strings.Contains(body, "data-legacy-accounts") || strings.Contains(body, "data-legacy-account=") ||
		strings.Contains(body, "Add User") {
		t.Fatalf("page d'un site sans compte d'avant :\n%s", body)
	}
}

func TestAccountPagesFlow(t *testing.T) {
	e, run := accountsEnv(t)
	seedAccount(t, e, siteusers.FTP, siteusers.Input{UserName: "bob-ftp", Password: "password1234", HomeDirectory: "/home/example/htdocs/public"})
	// Modification : nom en lecture seule, dossier changé.
	_, body := e.get(t, "/site/www.example.test/user/ftp/edit/bob-ftp")
	if !strings.Contains(body, `readonly="readonly"`) {
		t.Fatal("nom modifiable")
	}
	etok := formToken(t, body, "site_ftp_user_edit")
	run.Responses["realpath"] = system.FakeResponse{Result: system.Result{Stdout: []byte("/home/example/htdocs\n")}}
	resp, _ := e.postForm(t, "/site/www.example.test/user/ftp/edit/bob-ftp", url.Values{"site_ftp_user_edit[userName]": {"hacker"}, "site_ftp_user_edit[password]": {""},
		"site_ftp_user_edit[homeDirectory]": {"/home/example/htdocs"}, "site_ftp_user_edit[_token]": {etok}})
	if resp.StatusCode != 302 || eventCount(e, "SITE_FTP_USER_EDIT") != 1 {
		t.Fatalf("modification : %d", resp.StatusCode)
	}
	var home string
	e.p.DB.QueryRow(`SELECT home_directory FROM ftp_user WHERE user_name = 'bob-ftp'`).Scan(&home)
	if home != "/home/example/htdocs/" {
		t.Fatalf("dossier : %q", home)
	}
	// G-084 : dossier dans htdocs, pas d'avertissement ; hors de htdocs, permis avec un
	// avertissement.
	const outside = "directory is outside htdocs: it can read and change"
	if _, body := e.get(t, "/site/www.example.test/users"); strings.Contains(body, outside) {
		t.Fatal("avertissement pour un dossier dans htdocs")
	}
	_, body = e.get(t, "/site/www.example.test/user/ftp/edit/bob-ftp")
	run.Responses["realpath"] = system.FakeResponse{Result: system.Result{Stdout: []byte("/home/example\n")}}
	resp, _ = e.postForm(t, "/site/www.example.test/user/ftp/edit/bob-ftp", url.Values{"site_ftp_user_edit[password]": {""},
		"site_ftp_user_edit[homeDirectory]": {"/home/example"}, "site_ftp_user_edit[_token]": {formToken(t, body, "site_ftp_user_edit")}})
	if resp.StatusCode != 302 {
		t.Fatalf("dossier hors de htdocs refusé : %d", resp.StatusCode)
	}
	if _, body := e.get(t, "/site/www.example.test/users"); !strings.Contains(body, outside) {
		t.Fatal("avertissement absent pour un dossier hors de htdocs")
	}
	// SSH.
	seedAccount(t, e, siteusers.SSH, siteusers.Input{UserName: "alice-ssh", Password: "password1234", SSHKeys: testSSHKey(t, "alice")})
	if resp, _ := e.get(t, "/site/www.example.test/user/ssh/edit/bob-ftp"); resp.Header.Get("Location") != "/" {
		t.Fatal("compte FTP ouvert comme SSH")
	}
	_, body = e.get(t, "/site/www.example.test/users")
	for _, name := range []string{"bob-ftp", "alice-ssh"} {
		kind := "ftp"
		if strings.HasSuffix(name, "ssh") {
			kind = "ssh"
		}
		delURL, delTok := actionForm(body, "/site/www.example.test/user/"+kind+"/delete/"+name)
		if delURL == "" {
			t.Fatalf("bouton de suppression de %s absent", name)
		}
		if resp, _ := e.action(t, delURL, delTok); resp.Header.Get("Location") != "/site/www.example.test/users" {
			t.Fatalf("suppression de %s", name)
		}
	}
	if eventCount(e, "SITE_FTP_USER_DELETE") != 1 || eventCount(e, "SITE_SSH_USER_DELETE") != 1 {
		t.Fatal("audit des suppressions")
	}
}

func TestCronJobPagesFlow(t *testing.T) {
	e, run := accountsEnv(t)
	_, body := e.get(t, "/site/www.example.test/cron-job/new")
	if !strings.Contains(body, `value="/usr/bin/php8.3 /home/example/htdocs/public/script.php"`) || !strings.Contains(body, `<option value="*/5 * * * *">Every 5 minutes</option>`) {
		t.Fatalf("formulaire : %s", body)
	}
	tok := formToken(t, body, "site_cron_job")
	post := func(minute, cmd string) (int, string) {
		resp, body := e.postForm(t, "/site/www.example.test/cron-job/new", url.Values{"site_cron_job[template]": {"* * * * *"}, "site_cron_job[minute]": {minute},
			"site_cron_job[hour]": {"*"}, "site_cron_job[day]": {"*"}, "site_cron_job[month]": {"*"}, "site_cron_job[weekday]": {"*"}, "site_cron_job[command]": {cmd}, "site_cron_job[_token]": {tok}})
		return resp.StatusCode, body
	}
	if _, body := post("99", "sudo -u root id"); !strings.Contains(body, "Minute: This value is not valid.") || !strings.Contains(body, "Command: This value is not valid.") {
		t.Fatal("violations")
	}
	if code, _ := post("*/10", "/home/example/run.sh"); code != 302 || eventCount(e, "SITE_CRON_JOB_ADD") != 1 {
		t.Fatalf("ajout : %d", code)
	}
	if _, written := system.Written(run.Snapshot(), "/etc/cron.d/example"); !written {
		t.Fatal("fichier cron non écrit")
	}
	_, body = e.get(t, "/site/www.example.test/cron-jobs")
	m := regexp.MustCompile(`href="/site/www\.example\.test/cron-job/edit/(\d+)"`).FindAllStringSubmatch(body, -1)
	if len(m) < 2 {
		t.Fatal("liens de modification")
	}
	id := m[0][1] // la plus récente d'abord
	_, body = e.get(t, "/site/www.example.test/cron-job/edit/"+id)
	if !strings.Contains(body, `<option value=""></option>`) || !strings.Contains(body, `value="*/10"`) {
		t.Fatalf("formulaire de modification : %s", body)
	}
	etok := formToken(t, body, "site_cron_job_edit")
	resp, _ := e.postForm(t, "/site/www.example.test/cron-job/edit/"+id, url.Values{"site_cron_job_edit[template]": {""}, "site_cron_job_edit[minute]": {"0"},
		"site_cron_job_edit[hour]": {"3"}, "site_cron_job_edit[day]": {"*"}, "site_cron_job_edit[month]": {"*"}, "site_cron_job_edit[weekday]": {"*"},
		"site_cron_job_edit[command]": {"/home/example/run.sh"}, "site_cron_job_edit[_token]": {etok}})
	if resp.StatusCode != 302 || eventCount(e, "SITE_CRON_JOB_EDIT") != 1 {
		t.Fatalf("modification : %d", resp.StatusCode)
	}
	_, body = e.get(t, "/site/www.example.test/cron-jobs")
	delURL, delTok := actionForm(body, "/site/www.example.test/cron-job/delete/"+id)
	if delURL == "" {
		t.Fatal("bouton de suppression")
	}
	if resp, _ := e.action(t, delURL, delTok); resp.Header.Get("Location") != "/site/www.example.test/cron-jobs" || eventCount(e, "SITE_CRON_JOB_DELETE") != 1 {
		t.Fatal("suppression")
	}
	// ARCH-3 : fichier cron non réécrit après l'enregistrement : la tâche est gardée, la page
	// redirige comme pour une réussite (pas de second envoi qui la doublerait) et avertit.
	run.Responses = map[string]system.FakeResponse{"écriture de example": {Err: errors.New("disque plein")}}
	if code, _ := post("*/15", "/home/example/again.sh"); code != 302 || eventCount(e, "SITE_CRON_JOB_ADD") != 2 {
		t.Fatalf("ajout sans fichier : %d", code)
	}
	if _, body := e.get(t, "/site/www.example.test/cron-jobs"); !strings.Contains(body, "/home/example/again.sh") || !strings.Contains(body, "it will be rewritten tonight") || !strings.Contains(body, "disque plein") {
		t.Fatalf("avertissement ou tâche absente : %s", body)
	}
}

// Informations de connexion d'un compte montrées une seule fois sous son formulaire après
// l'enregistrement (24 nov. 2026) : hôte = IPv4 publique, port de sshd, mot de passe saisi ;
// effacées à la lecture (actualisation : plus de mot de passe), jamais pour un autre compte.
func TestAccountConnectionShownOnce(t *testing.T) {
	e, _ := accountsEnv(t)
	cfg := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(cfg, []byte("Port 2222\nPasswordAuthentication no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.p.SSHConfig = cfg
	e.p.Instance = func(context.Context) (instance.Info, error) { return instance.Info{IPv4: "203.0.113.7"}, nil }
	// Depuis G-240 les comptes ne se créent plus : les informations sont montrées après la
	// modification d'un compte d'avant, avec le mot de passe s'il vient d'être changé.
	seedAccount(t, e, siteusers.SSH, siteusers.Input{UserName: "alice-ssh", Password: "Ancien-Pass-1234"})
	_, body := e.get(t, "/site/www.example.test/user/ssh/edit/alice-ssh")
	if strings.Contains(body, "Connection Details") {
		t.Fatal("informations montrées sans enregistrement")
	}
	resp, _ := e.postForm(t, "/site/www.example.test/user/ssh/edit/alice-ssh", url.Values{"site_ssh_user_edit[password]": {"Secret-Pass-9876"}, "site_ssh_user_edit[sshKeys]": {""},
		"site_ssh_user_edit[_token]": {formToken(t, body, "site_ssh_user_edit")}})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/user/ssh/edit/alice-ssh" {
		t.Fatalf("redirection : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, body = e.get(t, "/site/www.example.test/user/ssh/edit/alice-ssh")
	for _, want := range []string{"Connection Details", "Secret-Pass-9876", "203.0.113.7", "2222", "ssh -p 2222 alice-ssh@203.0.113.7",
		"/home/example/htdocs/", "PasswordAuthentication no", "shown only this once"} {
		if !strings.Contains(body, want) {
			t.Fatalf("absent : %q\n%s", want, body)
		}
	}
	// Actualisation : plus rien.
	_, body = e.get(t, "/site/www.example.test/user/ssh/edit/alice-ssh")
	if strings.Contains(body, "Secret-Pass-9876") || strings.Contains(body, "Connection Details") {
		t.Fatal("mot de passe montré deux fois")
	}
	if len(e.p.reveals.m) != 0 {
		t.Fatalf("informations gardées en mémoire : %d", len(e.p.reveals.m))
	}
	// Modification sans nouveau mot de passe : informations sans mot de passe.
	etok := formToken(t, body, "site_ssh_user_edit")
	e.postForm(t, "/site/www.example.test/user/ssh/edit/alice-ssh", url.Values{"site_ssh_user_edit[password]": {""}, "site_ssh_user_edit[sshKeys]": {""}, "site_ssh_user_edit[_token]": {etok}})
	_, body = e.get(t, "/site/www.example.test/user/ssh/edit/alice-ssh")
	if !strings.Contains(body, "Connection Details") || !strings.Contains(body, "Unchanged (not shown)") || strings.Contains(body, "shown only this once") {
		t.Fatalf("modification sans mot de passe :\n%s", body)
	}
	// Jeton d'un autre compte : rien de montré, jeton consommé.
	seedAccount(t, e, siteusers.FTP, siteusers.Input{UserName: "carol-ftp", Password: "Ancien-Ftp-12345", HomeDirectory: "/home/example/htdocs/public"})
	_, body = e.get(t, "/site/www.example.test/user/ftp/edit/carol-ftp")
	e.postForm(t, "/site/www.example.test/user/ftp/edit/carol-ftp", url.Values{"site_ftp_user_edit[password]": {"Ftp-Pass-123456"},
		"site_ftp_user_edit[homeDirectory]": {"/home/example/htdocs/public"}, "site_ftp_user_edit[_token]": {formToken(t, body, "site_ftp_user_edit")}})
	if _, body = e.get(t, "/site/www.example.test/user/ssh/edit/alice-ssh"); strings.Contains(body, "Ftp-Pass-123456") || strings.Contains(body, "Connection Details") {
		t.Fatal("informations montrées pour un autre compte")
	}
	if _, body = e.get(t, "/site/www.example.test/user/ftp/edit/carol-ftp"); strings.Contains(body, "Ftp-Pass-123456") {
		t.Fatal("jeton consommé encore lisible")
	}
	// FTP : FTPS sur le port 21, dossier, mode passif.
	_, body = e.get(t, "/site/www.example.test/user/ftp/edit/carol-ftp")
	etok = formToken(t, body, "site_ftp_user_edit")
	e.postForm(t, "/site/www.example.test/user/ftp/edit/carol-ftp", url.Values{"site_ftp_user_edit[password]": {"Ftp-Pass-654321"},
		"site_ftp_user_edit[homeDirectory]": {"/home/example/htdocs/public"}, "site_ftp_user_edit[_token]": {etok}})
	_, body = e.get(t, "/site/www.example.test/user/ftp/edit/carol-ftp")
	for _, want := range []string{"FTP over explicit TLS (FTPS)", "Ftp-Pass-654321", "203.0.113.7", "Passive", "/home/example/htdocs/public/"} {
		if !strings.Contains(body, want) {
			t.Fatalf("FTP, absent : %q\n%s", want, body)
		}
	}
}

// Hôte des informations de connexion (règle de l'utilisateur, 24 nov. 2026) : FTP et FTPS
// ftp.<domaine enregistré>, le nom du site, puis l'IP ; SSH et SFTP le nom du site, puis l'IP ;
// un nom compte s'il pointe vers ce serveur.
func TestConnectionHost(t *testing.T) {
	e, _ := accountsEnv(t)
	e.p.Instance = func(context.Context) (instance.Info, error) { return instance.Info{IPv4: "203.0.113.7"}, nil }
	prev := localAddrs
	localAddrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("2001:db8::7")} }
	t.Cleanup(func() { localAddrs = prev })
	cfFile := filepath.Join(t.TempDir(), "cloudflare-ips.conf")
	os.WriteFile(cfFile, []byte("allow 188.114.96.0/20;\nallow 2a06:98c0::/29;\n"), 0o644)
	e.p.Cloudflare = &sitesecurity.Cloudflare{File: cfFile}
	r := httptest.NewRequest("GET", "https://panel.example.test:8443/", nil)
	// Exemple de l'utilisateur : blog.toto.fr.
	for kind, want := range map[string]string{siteusers.FTP: "ftp.toto.fr,blog.toto.fr", siteusers.SSH: "blog.toto.fr", siteusers.SFTP: "blog.toto.fr"} {
		if got := strings.Join(hostCandidates(&site.Site{DomainName: "blog.toto.fr"}, kind), ","); got != want {
			t.Fatalf("%s : %s", kind, got)
		}
	}
	if got := strings.Join(hostCandidates(&site.Site{DomainName: "www.shop.co.uk"}, siteusers.FTP), ","); got != "ftp.shop.co.uk,www.shop.co.uk" {
		t.Fatalf("suffixe à deux étiquettes : %s", got)
	}
	s := &site.Site{DomainName: "blog.toto.fr"}
	ours, cf, other := []string{"203.0.113.7", "2001:db8::7"}, []string{"188.114.97.2"}, []string{"198.51.100.9"}
	for _, tc := range []struct {
		name, kind, host string
		dns              fakeDNS
		tried            string
		cloudflare       bool
	}{
		{"FTP : ftp.<domaine> d'abord", siteusers.FTP, "ftp.toto.fr", fakeDNS{"ftp.toto.fr": ours, "blog.toto.fr": ours}, "", false},
		{"FTP : nom du site ensuite", siteusers.FTP, "blog.toto.fr", fakeDNS{"ftp.toto.fr": other, "blog.toto.fr": ours}, "ftp.toto.fr", false},
		{"FTP : tout derrière Cloudflare, IP", siteusers.FTP, "203.0.113.7", fakeDNS{"ftp.toto.fr": cf, "blog.toto.fr": cf}, "ftp.toto.fr,blog.toto.fr", true},
		{"SSH : jamais ftp.<domaine>", siteusers.SSH, "203.0.113.7", fakeDNS{"ftp.toto.fr": ours}, "blog.toto.fr", false},
		{"SFTP : nom du site", siteusers.SFTP, "blog.toto.fr", fakeDNS{"blog.toto.fr": ours}, "", false},
		{"SSH : une adresse ailleurs, IP", siteusers.SSH, "203.0.113.7", fakeDNS{"blog.toto.fr": append([]string{"203.0.113.7"}, other...)}, "blog.toto.fr", false},
	} {
		e.p.Resolver = tc.dns
		e.p.hosts = hostCache{} // pas de cache entre les cas
		h := e.p.connectionHostFor(r, s, tc.kind)
		if h.Host != tc.host || h.Name != (tc.host != "203.0.113.7") || strings.Join(h.Tried, ",") != tc.tried || h.Cloudflare != tc.cloudflare {
			t.Fatalf("%s : %+v", tc.name, h)
		}
	}
	// Cache de 5 minutes : la résolution n'est pas refaite.
	e.p.Resolver = fakeDNS{"blog.toto.fr": other}
	e.p.hosts = hostCache{}
	e.p.connectionHostFor(r, s, siteusers.SSH)
	e.p.Resolver = fakeDNS{"blog.toto.fr": ours}
	if h := e.p.connectionHostFor(r, s, siteusers.SSH); h.Name {
		t.Fatalf("cache ignoré : %+v", h)
	}
	// Bloc d'un compte FTP du site de test (www.example.test) : Cloudflare partout, IP et
	// mention ; certificat du panneau à accepter.
	e.p.hosts = hostCache{}
	e.p.Resolver = fakeDNS{"ftp.example.test": cf, "www.example.test": cf}
	seedAccount(t, e, siteusers.FTP, siteusers.Input{UserName: "dan-ftp", Password: "Ancien-Ftp-12345", HomeDirectory: "/home/example/htdocs/public"})
	_, body := e.get(t, "/site/www.example.test/user/ftp/edit/dan-ftp")
	e.postForm(t, "/site/www.example.test/user/ftp/edit/dan-ftp", url.Values{"site_ftp_user_edit[password]": {"Ftp-Pass-123456"},
		"site_ftp_user_edit[homeDirectory]": {"/home/example/htdocs/public"}, "site_ftp_user_edit[_token]": {formToken(t, body, "site_ftp_user_edit")}})
	if _, body = e.get(t, "/site/www.example.test/user/ftp/edit/dan-ftp"); !strings.Contains(body, ">203.0.113.7</code>") || !strings.Contains(body, "ftp.example.test, www.example.test: not pointed to this server (Cloudflare proxy") || !strings.Contains(body, "accept it once") {
		t.Fatalf("Cloudflare :\n%s", body)
	}
	// ftp.<domaine> vers ce serveur : nom donné, sans mention ; le certificat du panneau
	// (panel.example.test) ne porte pas ce nom : rappel gardé, avec son nom.
	e.p.CustomDomain = &customdomain.Service{DB: e.p.DB}
	e.p.DB.Exec(`INSERT INTO config ("key", value) VALUES (?, ?)`, customdomain.ConfigKey, "panel.example.test")
	e.p.hosts = hostCache{}
	e.p.Resolver = fakeDNS{"ftp.example.test": ours}
	_, body = e.get(t, "/site/www.example.test/user/ftp/edit/dan-ftp")
	etok := formToken(t, body, "site_ftp_user_edit")
	e.postForm(t, "/site/www.example.test/user/ftp/edit/dan-ftp", url.Values{"site_ftp_user_edit[password]": {""},
		"site_ftp_user_edit[homeDirectory]": {"/home/example/htdocs/public"}, "site_ftp_user_edit[_token]": {etok}})
	_, body = e.get(t, "/site/www.example.test/user/ftp/edit/dan-ftp")
	if !strings.Contains(body, ">ftp.example.test</code>") || strings.Contains(body, "data-host-note") || !strings.Contains(body, "certificate of the panel (panel.example.test)") {
		t.Fatalf("ftp.<domaine> vers ce serveur :\n%s", body)
	}
}

// testSSHKey : clé publique ed25519 valide (une ligne d'authorized_keys).
func testSSHKey(t *testing.T, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " " + comment
}
