package panel

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/account"
	"w3panel/internal/siteusers"
	"w3panel/internal/system"
)

// Connexion du compte du site (G-241, lot 2 de docs/todo_compte-unique-par-site.md) : champs
// des formulaires de création, carte « Site account » de la page SSH / FTP du site.

func panelTestKey(t *testing.T) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " david@poste"
}

// loginArgs : appels de w3panel-root qui règlent la connexion d'un compte de site.
func loginArgs(run *system.Fake) string {
	var out []string
	for _, a := range rootArgs(run) {
		if strings.Contains(a, "w3panel-keys") || strings.Contains(a, "site-login") || strings.HasPrefix(a, "sshd check-site") || strings.HasPrefix(a, "account password") {
			out = append(out, a)
		}
	}
	return strings.Join(out, "|")
}

// sshPort2222 : sshd d'essai sur le port 2222 (sinon le port de la machine qui lance les tests).
func sshPort2222(t *testing.T, e *env) {
	t.Helper()
	e.p.SSHConfig = filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(e.p.SSHConfig, []byte("Port 2222\nPasswordAuthentication no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// permitPasswords : mot de passe SSH/SFTP permis pour tous les sites et pour les nouveaux (G-244 :
// choix par site, le réglage global n'existe plus).
func permitPasswords(t *testing.T, e *env) {
	t.Helper()
	svc := e.p.siteUsersService()
	a, err := svc.DefaultSiteAccess(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	a.Password = true
	if err := svc.SaveDefaultSiteAccess(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	e.p.DB.Exec(`UPDATE w3panel_site_access SET password = 1`)
}

// Les six formulaires de création suivent les accès par défaut des nouveaux sites (Paramètres >
// SSH / FTP) : champ des clés seulement si SSH/SFTP leur est ouvert (demande du 25 nov. 2026),
// mot de passe SSH/SFTP s'il est en plus permis, mot de passe FTPS si leur FTP est ouvert.
// Le reverse proxy n'a jamais de mot de passe FTPS (G-478).
func TestNewSiteFormsHaveLoginFields(t *testing.T) {
	e := setup(t)
	e.newSiteSetup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	forms := map[string]string{"php": "site_new_php", "static": "site_new_static", "nodejs": "site_new_nodejs", "python": "site_new_python",
		"reverse-proxy": "site_new_reverse_proxy", "wordpress": "site_new_wordpress"}
	check := func(step string, keys, password, ftp, closed bool) {
		t.Helper()
		for kind, prefix := range forms {
			resp, body := e.get(t, "/site/new/"+kind)
			if resp.StatusCode != 200 {
				t.Fatalf("%s, %s : %d", step, kind, resp.StatusCode)
			}
			if got := strings.Contains(body, `name="`+prefix+`[sshKeys]"`) && strings.Contains(body, "data-site-login>"); got != keys {
				t.Errorf("%s, %s : champ des clés %v", step, kind, got)
			}
			if got := strings.Contains(body, `name="`+prefix+`[password]"`); got != password {
				t.Errorf("%s, %s : champ du mot de passe %v", step, kind, got)
			}
			// Reverse proxy : FTP fermé à la création, jamais de mot de passe FTPS (G-478).
			if got := strings.Contains(body, `name="`+prefix+`[ftpPassword]"`); got != (ftp && kind != "reverse-proxy") {
				t.Errorf("%s, %s : champ du mot de passe FTP %v", step, kind, got)
			}
			// Reverse proxy (G-494) : ses champs sont repliés ; sans aucun champ, la partie repliée part, et
			// la mention de SSH/SFTP fermé avec elle. Il n'a pas de fichiers : son aide n'en parle pas.
			proxy := kind == "reverse-proxy"
			if got := strings.Contains(body, "data-proxy-login>"); got != (proxy && (keys || password)) {
				t.Errorf("%s, %s : champs repliés %v", step, kind, got)
			}
			if got := strings.Contains(body, "data-site-login-ssh-closed"); got != (closed && !proxy) {
				t.Errorf("%s, %s : mention de SSH/SFTP fermé %v", step, kind, got)
			}
			// L'ancienne aide annonçait un compte sans connexion et des comptes SSH, SFTP, FTP.
			help := "the only account that connects to the site over SSH or SFTP"
			if proxy {
				help = "The site and its logs belong to it."
			}
			if strings.Contains(body, "no SSH login") || !strings.Contains(body, help) {
				t.Errorf("%s, %s : aide du compte du site", step, kind)
			}
		}
	}
	def, _ := e.p.siteUsersService().DefaultSiteAccess(t.Context())
	ftpDefault := def.FTP != siteusers.FTPModeOff
	check("clés seules", true, false, ftpDefault, false)
	permitPasswords(t, e)
	check("mot de passe permis", true, true, ftpDefault, false)
	// SSH/SFTP fermé, mot de passe permis et FTPS ouvert : ni clés ni mot de passe SSH/SFTP.
	if err := e.p.siteUsersService().SaveDefaultSiteAccess(t.Context(), siteusers.Access{Password: true, FTP: siteusers.FTPModeFTPS}); err != nil {
		t.Fatal(err)
	}
	check("SSH et SFTP fermés, FTPS ouvert", false, false, true, true)
	if err := e.p.siteUsersService().SaveDefaultSiteAccess(t.Context(), siteusers.Access{FTP: siteusers.FTPModeOff}); err != nil {
		t.Fatal(err)
	}
	check("tout fermé", false, false, false, true)
}

// Création d'un site avec une clé : la connexion du compte est réglée, enregistrée, tracée, et
// l'on arrive sur la page SSH / FTP du site, qui montre comment se connecter.
func TestCreateSiteWithLogin(t *testing.T) {
	e := setup(t)
	fake := e.newSiteSetup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	sshPort2222(t, e)
	key := panelTestKey(t)
	_, body := e.get(t, "/site/new/static")
	tok := formToken(t, body, "site_new_static")
	// user : compte du site choisi librement (G-341).
	post := func(domain, user, keys, password string) (int, string) {
		resp, body := e.postForm(t, "/site/new/static", url.Values{"site_new_static[domainName]": {domain}, "site_new_static[siteUser]": {user},
			"site_new_static[sshKeys]": {keys}, "site_new_static[password]": {password}, "site_new_static[_token]": {tok}})
		return resp.StatusCode, body + resp.Header.Get("Location")
	}
	// Clé invalide : erreur sur le champ, rien de lancé.
	if code, body := post("login-site.dev", "loginsite", "pas une clé", ""); code != 200 || !strings.Contains(body, "SSH Keys:") || len(fake.Snapshot()) != 0 {
		t.Fatalf("clé invalide : %d, %v", code, fake.Names())
	}
	// Mot de passe envoyé sans que le réglage le permette : le champ n'existe pas, il est ignoré.
	code, loc := post("login-site.dev", "loginsite", key+"\r\n", "Un-mot-de-passe-long")
	if code != 302 || loc != "/site/login-site.dev/users" {
		t.Fatalf("création : %d %s", code, loc)
	}
	if got, want := loginArgs(fake), "file write /etc/ssh/w3panel-keys/loginsite|account site-login loginsite shell|sshd check-site loginsite shell"; got != want {
		t.Fatalf("connexion :\n%s\nattendu %s", got, want)
	}
	var keys string
	var pw bool
	if err := e.p.DB.QueryRow(`SELECT l.ssh_keys, l.password_set FROM w3panel_site_login l JOIN site s ON s.id = l.site_id WHERE s.domain_name = 'login-site.dev'`).Scan(&keys, &pw); err != nil || keys != key || pw {
		t.Fatalf("ligne : %q %v %v", keys, pw, err)
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_STATIC_CREATE'`).Scan(&ev)
	if !strings.Contains(ev, `"sshKeys":"ssh-ed25519 `) || !strings.Contains(ev, `"passwordSet":false`) || strings.Contains(ev, "Un-mot-de-passe") {
		t.Fatalf("audit : %s", ev)
	}
	// Page SSH / FTP du site : état, clé dans le formulaire, informations de connexion.
	_, page := e.get(t, "/site/login-site.dev/users")
	for _, want := range []string{"Site has been created.", `data-site-login-mode="shell"`, `data-site-login-state="shell"`, "david@poste</textarea>",
		"data-account-connection", "ssh -p 2222 loginsite@", "SSH key only"} {
		if !strings.Contains(page, want) {
			t.Errorf("page du site, absent : %q", want)
		}
	}
	// L'avertissement tiré du réglage général de sshd ne vaut pas pour le compte du site.
	if strings.Contains(page, "refuses password logins") {
		t.Error("avertissement du réglage général de sshd montré pour le compte du site")
	}
	if strings.Contains(page, "data-account-password") || strings.Contains(page, `name="site_login[password]"`) {
		t.Error("mot de passe montré ou proposé sans que le réglage le permette")
	}
	// Mot de passe permis : posé à la création, montré une seule fois.
	permitPasswords(t, e)
	_, body = e.get(t, "/site/new/static")
	tok = formToken(t, body, "site_new_static")
	fake.Calls = nil
	if code, loc := post("pw-site.dev", "pwuser", "", "Un-mot-de-passe-long"); code != 302 || loc != "/site/pw-site.dev/users" {
		t.Fatalf("création avec mot de passe : %d %s", code, loc)
	}
	if got, want := loginArgs(fake), "file write /etc/ssh/w3panel-keys/pwuser|account site-login pwuser shell|sshd check-site pwuser shell|account password pwuser"; got != want {
		t.Fatalf("connexion :\n%s\nattendu %s", got, want)
	}
	if _, page = e.get(t, "/site/pw-site.dev/users"); !strings.Contains(page, "data-account-password>Un-mot-de-passe-long<") || !strings.Contains(page, "A password is set.") {
		t.Fatalf("mot de passe non montré après la création :\n%s", page)
	}
	if _, page = e.get(t, "/site/pw-site.dev/users"); strings.Contains(page, "Un-mot-de-passe-long") || !strings.Contains(page, "Unchanged (not shown)") {
		t.Fatal("mot de passe encore lisible à l'actualisation")
	}
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_STATIC_CREATE' ORDER BY id DESC LIMIT 1`).Scan(&ev)
	if !strings.Contains(ev, `"passwordSet":true`) || strings.Contains(ev, "Un-mot-de-passe") {
		t.Fatalf("audit : %s", ev)
	}
	// Mot de passe trop court : refusé, rien de lancé.
	fake.Calls = nil
	if code, body := post("court.dev", "courtsite", "", "court"); code != 200 || !strings.Contains(body, "Password:") || len(fake.Snapshot()) != 0 {
		t.Fatalf("mot de passe court : %d %v", code, fake.Names())
	}
	// Site créé sans clé ni mot de passe : retour à la liste ; sa page dit que personne ne peut
	// encore se connecter.
	if code, loc := post("vide.dev", "videsite", "", ""); code != 302 || loc != "/" {
		t.Fatalf("création sans clé : %d %s", code, loc)
	}
	if _, page = e.get(t, "/site/vide.dev/users"); !strings.Contains(page, `data-site-login-state="empty"`) || strings.Contains(page, "data-account-connection") {
		t.Fatalf("site sans clé :\n%s", page)
	}
}

// Carte « Site account » d'un site créé avant G-241 : connexion jamais ouverte ; enregistrer une
// clé l'ouvre ; mot de passe seulement si permis ; accès fermés : dit, sans champ de mot de passe.
func TestSiteLoginCard(t *testing.T) {
	e, run := accountsEnv(t)
	sshPort2222(t, e)
	// SSH et SFTP seulement : le FTPS du compte du site a son propre essai (TestSiteLoginFTPS).
	e.p.DB.Exec(`UPDATE w3panel_site_access SET ftp = 'off'`)
	key := panelTestKey(t)
	const page = "/site/www.example.test/users"
	_, body := e.get(t, page)
	// Bloc « Compte UNIX » venu de l'onglet Paramètres : nom du compte, non modifiable.
	if !strings.Contains(body, `<h2 class="card-title">Site User Settings</h2>`) || !strings.Contains(body, `data-site-user-name>example</dd>`) || strings.Contains(body, "site_login[siteUser]") {
		t.Fatalf("bloc du compte UNIX :\n%s", body)
	}
	if !strings.Contains(body, `data-site-login-state="never"`) || !strings.Contains(body, `data-site-login-mode="off"`) || strings.Contains(body, "data-account-connection") ||
		strings.Contains(body, `name="site_login[password]"`) {
		t.Fatalf("site d'avant :\n%s", body)
	}
	tok := formToken(t, body, "site_login")
	post := func(tok, keys, password string) (int, string) {
		resp, body := e.postForm(t, page, url.Values{"site_login[sshKeys]": {keys}, "site_login[password]": {password}, "site_login[_token]": {tok}})
		return resp.StatusCode, body + resp.Header.Get("Location")
	}
	// Jeton faux, clé invalide : rien de lancé, rien d'enregistré.
	run.Calls = nil
	post("faux", key, "")
	if code, body := post(tok, `command="id" `+key, ""); code != 200 || !strings.Contains(body, "SSH Keys:") {
		t.Fatalf("clé avec option : %d", code)
	}
	if got := loginArgs(run); got != "" || eventCount(e, "SITE_LOGIN_EDIT") != 0 {
		t.Fatalf("lancé malgré le refus : %s", got)
	}
	// Enregistrement : connexion ouverte (le site d'essai a le SSH : shell), tracée.
	if code, loc := post(tok, key, "Un-mot-de-passe-long"); code != 302 || loc != page {
		t.Fatalf("enregistrement : %d %s", code, loc)
	}
	if got, want := loginArgs(run), "file write /etc/ssh/w3panel-keys/example|account site-login example shell|sshd check-site example shell"; got != want {
		t.Fatalf("%s\nattendu %s", got, want)
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_LOGIN_EDIT'`).Scan(&ev)
	if !strings.Contains(ev, `"site":"www.example.test"`) || !strings.Contains(ev, `"siteUser":"example"`) || !strings.Contains(ev, `"passwordChanged":false`) || !strings.Contains(ev, "ssh-ed25519") {
		t.Fatalf("audit : %s", ev)
	}
	_, body = e.get(t, page)
	// Clé enregistrée : fenêtre des paramètres SSH/SFTP ouverte d'office (demande du 25 nov. 2026).
	if !strings.Contains(body, `data-saved-connection="ssh"`) || strings.Contains(body, `data-saved-connection="ftp"`) {
		t.Errorf("fenêtre après l'enregistrement de la clé absente")
	}
	for _, want := range []string{"The site account has been saved.", `data-site-login-state="shell"`, "david@poste</textarea>", "ssh -p 2222 example@", "SSH key only", "Login with an SSH key only"} {
		if !strings.Contains(body, want) {
			t.Errorf("après l'enregistrement, absent : %q", want)
		}
	}
	// Mot de passe permis : champ présent, posé, montré une fois ; champ vide ensuite : gardé.
	permitPasswords(t, e)
	_, body = e.get(t, page)
	if !strings.Contains(body, `name="site_login[password]"`) || !strings.Contains(body, "No password is set.") || !strings.Contains(body, `data-generate-password="site_login_password"`) {
		t.Fatalf("champ du mot de passe :\n%s", body)
	}
	run.Calls = nil
	post(formToken(t, body, "site_login"), key, "Un-mot-de-passe-long")
	if got := loginArgs(run); !strings.HasSuffix(got, "|account password example") {
		t.Fatalf("mot de passe non posé : %s", got)
	}
	if _, body = e.get(t, page); !strings.Contains(body, "data-account-password>Un-mot-de-passe-long<") || !strings.Contains(body, "A password is set.") {
		t.Fatalf("mot de passe non montré :\n%s", body)
	}
	if _, body = e.get(t, page); strings.Contains(body, "Un-mot-de-passe-long") {
		t.Fatal("mot de passe encore lisible à l'actualisation")
	}
	run.Calls = nil
	post(formToken(t, body, "site_login"), key, "")
	if got := loginArgs(run); strings.Contains(got, "account password") {
		t.Fatalf("mot de passe reposé alors que le champ était vide : %s", got)
	}
	if _, body = e.get(t, page); !strings.Contains(body, "A password is set.") {
		t.Fatal("mot de passe oublié après un enregistrement sans mot de passe")
	}
	// SSH/SFTP fermé (FTP fermé aussi) : dit, plus aucun bloc d'authentification ni de connexion
	// (consigne : pas de bloc pour un accès fermé).
	e.p.DB.Exec(`UPDATE w3panel_site_access SET ssh = 0`)
	e.p.DB.Exec(`UPDATE w3panel_site_access SET sftp = 0`)
	if _, body = e.get(t, page); !strings.Contains(body, `data-site-login-state="closed"`) || strings.Contains(body, `name="site_login[password]"`) || strings.Contains(body, "data-account-connection") ||
		strings.Contains(body, "data-authentication") || strings.Contains(body, "site_login[sshKeys]") {
		t.Fatalf("accès fermés :\n%s", body)
	}
}

// G-244 : FTPS par un nom distinct (<compte>.ftp) et un mot de passe à part. Deux blocs
// d'authentification séparés (consigne du 25 nov. 2026), chacun seulement si son accès est ouvert ;
// mot de passe FTPS montré une fois dans le bloc FTP ; mots de passe identiques refusés.
func TestSiteLoginFTPS(t *testing.T) {
	e, run := accountsEnv(t) // SSH, SFTP et FTPS ouverts au site, mot de passe SSH/SFTP non permis
	sshPort2222(t, e)
	key := panelTestKey(t)
	const page = "/site/www.example.test/users"
	postSSH := func(body, keys, password string) (int, string) {
		resp, out := e.postForm(t, page, url.Values{"site_login[sshKeys]": {keys}, "site_login[password]": {password}, "site_login[_token]": {formToken(t, body, "site_login")}})
		return resp.StatusCode, out + resp.Header.Get("Location")
	}
	postFTP := func(body, password string) (int, string) {
		resp, out := e.postForm(t, page, url.Values{"site_login_ftp[ftpPassword]": {password}, "site_login_ftp[_token]": {formToken(t, body, "site_login_ftp")}})
		return resp.StatusCode, out + resp.Header.Get("Location")
	}
	// Site d'avant : deux blocs d'authentification ; pas de champ de mot de passe SSH/SFTP (le
	// site ne le permet pas) ; nom FTPS distinct.
	_, body := e.get(t, page)
	for _, want := range []string{`data-site-login-form="ssh"`, `data-site-login-form="ftp"`, "SSH/SFTP Authentication", "FTPS Authentication", `data-ftp-user>example.ftp<`,
		`name="site_login_ftp[ftpPassword]"`, "data-ssh-password-off"} {
		if !strings.Contains(body, want) {
			t.Errorf("site d'avant, absent : %q", want)
		}
	}
	if strings.Contains(body, `name="site_login[password]"`) || strings.Contains(body, "data-account-connection") {
		t.Fatalf("site d'avant :\n%s", body)
	}
	// Authentification SSH/SFTP dans la carte « Compte UNIX » (demande du 25 nov. 2026).
	card := body[strings.Index(body, "data-site-account"):]
	card = card[:strings.Index(card, "</section>")]
	if !strings.Contains(card, `data-site-login-form="ssh"`) || strings.Contains(card, `data-site-login-form="ftp"`) {
		t.Fatalf("bloc SSH/SFTP hors de la carte du compte :\n%s", card)
	}
	// Clés : connexion ouverte ; bloc FTP de connexion avec le nom distinct, sans mot de passe.
	if code, loc := postSSH(body, key, "ignoré-car-non-permis"); code != 302 || loc != page {
		t.Fatalf("clés : %d %s", code, loc)
	}
	_, body = e.get(t, page)
	// Fenêtres des paramètres de connexion (demande du 25 nov. 2026) : fermées, ouvertes par l'icône
	// de la carte « Compte UNIX » (SSH/SFTP) et par celle du bloc FTP/FTPS.
	card = body[strings.Index(body, "data-site-account"):]
	card = card[:strings.Index(card, "</section>")]
	ftpBlock := body[strings.Index(body, `data-site-login-form="ftp"`):]
	ftpBlock = ftpBlock[:strings.Index(ftpBlock, "</section>")]
	// Bloc des comptes FTPS (G-247) : sans mot de passe principal, aucun compte créé ; le bloc
	// propose de le définir (fenêtre du formulaire de G-244).
	if !strings.Contains(card, `data-dialog-open="ssh-connection-dialog"`) || strings.Contains(card, `data-dialog-open="ftp-connection-dialog"`) ||
		!strings.Contains(ftpBlock, `data-dialog-open="ftp-main-password-dialog"`) || !strings.Contains(ftpBlock, "No FTPS account has been created.") {
		t.Fatalf("icônes des fenêtres :\n%s\n%s", card, ftpBlock)
	}
	for _, want := range []string{`id="ssh-connection-dialog"`, `id="ftp-connection-dialog"`} {
		if !strings.Contains(body, want) {
			t.Errorf("fenêtre absente : %q", want)
		}
	}
	// Clé tout juste enregistrée : la fenêtre SSH/SFTP s'ouvre d'office, pas celle du FTP.
	if strings.Count(body, "data-dialog-show") != 1 || !strings.Contains(body, `data-dialog-show data-saved-connection="ssh"`) {
		t.Error("après la clé : seule la fenêtre SSH/SFTP doit s'ouvrir d'office")
	}
	ftp := body[strings.Index(body, `data-account-connection="ftp"`):]
	for _, want := range []string{"example.ftp</code>", ">Not set</code>", "No FTPS password is set: set one in the FTPS Authentication block", "FTP over explicit TLS (FTPS)"} {
		if !strings.Contains(ftp, want) {
			t.Errorf("bloc FTP sans mot de passe, absent : %q", want)
		}
	}
	// Mot de passe FTPS : posé dans le fichier de ProFTPD, jamais comme mot de passe Linux ;
	// montré une fois dans le bloc FTP seulement.
	run.Calls = nil
	if code, loc := postFTP(body, "Un-mot-de-passe-FTPS"); code != 302 || loc != page {
		t.Fatalf("FTPS : %d %s", code, loc)
	}
	got := strings.Join(rootArgs(run), "|")
	if !strings.Contains(got, "proftpd users") || strings.Contains(got, "account password") {
		t.Fatalf("FTPS : %s", got)
	}
	// Après l'enregistrement : fenêtre FTP ouverte d'office avec le mot de passe, une seule fois ; la
	// fenêtre SSH/SFTP reste fermée, sans mot de passe.
	_, body = e.get(t, page)
	i := strings.Index(body, `id="ftp-connection-dialog"`)
	if i < 0 {
		t.Fatalf("fenêtre FTP absente :\n%s", body)
	}
	dialog := body[i:]
	dialog = dialog[:strings.Index(dialog, "</dialog>")]
	if !strings.Contains(dialog, `data-dialog-show data-saved-connection="ftp"`) || !strings.Contains(dialog, "data-account-password>Un-mot-de-passe-FTPS<") || !strings.Contains(dialog, "example.ftp</code>") {
		t.Fatalf("fenêtre FTP :\n%s", dialog)
	}
	if strings.Count(body, "Un-mot-de-passe-FTPS") != strings.Count(dialog, "Un-mot-de-passe-FTPS") || strings.Contains(body, `data-saved-connection="ssh"`) ||
		!strings.Contains(body, "FTPS password set: a new one replaces it.") {
		t.Fatalf("mot de passe hors de la fenêtre FTP :\n%s", body)
	}
	if _, body = e.get(t, page); strings.Contains(body, "Un-mot-de-passe-FTPS") {
		t.Fatal("mot de passe FTPS encore lisible")
	}
	// Compte principal créé : sa ligne dans le tableau, avec l'icône de sa fenêtre de connexion.
	row := body[strings.Index(body, `data-ftp-account="example.ftp"`):]
	row = row[:strings.Index(row, "</tr>")]
	if !strings.Contains(row, "data-ftp-main") || !strings.Contains(row, `data-dialog-open="ftp-connection-dialog"`) || !strings.Contains(row, "/home/example<") {
		t.Fatalf("ligne du compte principal :\n%s", row)
	}
	// Ligne « Login » de la carte Compte UNIX : le mot de passe porte le nom du protocole du site.
	if !strings.Contains(body, " · FTPS password</dd>") {
		t.Fatalf("ligne Login sans « FTPS password » :\n%s", body)
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_LOGIN_EDIT' ORDER BY id DESC LIMIT 1`).Scan(&ev)
	if !strings.Contains(ev, `"ftpUser":"example.ftp"`) || strings.Contains(ev, "Un-mot-de-passe-FTPS") {
		t.Fatalf("audit : %s", ev)
	}
	if strings.Contains(body, "data-dialog-show") {
		t.Fatal("fenêtre encore ouverte d'office au rechargement")
	}
	// Mot de passe SSH/SFTP permis pour le site : identique au FTPS, refusé.
	permitPasswords(t, e)
	_, body = e.get(t, page)
	if code, out := postSSH(body, key, "Un-mot-de-passe-FTPS"); code != 200 || !strings.Contains(out, "The FTPS password must differ from the SSH/SFTP password.") {
		t.Fatalf("mots de passe identiques : %d", code)
	}
	// SSH et SFTP fermés : plus de bloc SSH/SFTP, ni d'authentification ni de connexion.
	e.p.DB.Exec(`UPDATE w3panel_site_access SET ssh = 0, sftp = 0`)
	_, body = e.get(t, page)
	if strings.Contains(body, `data-site-login-form="ssh"`) || strings.Contains(body, `data-account-connection="ssh"`) || !strings.Contains(body, `data-site-login-form="ftp"`) ||
		!strings.Contains(body, `data-site-login-state="ftp-only"`) {
		t.Fatalf("FTP seul :\n%s", body)
	}
	// FTP en clair seulement (demande du 25 nov. 2026) : libellés « FTP », paramètres en clair sur
	// le port à part ; le FTPS n'est plus proposé.
	e.p.DB.Exec(`UPDATE w3panel_site_access SET ftp = 'ftp'`)
	_, body = e.get(t, page)
	if !strings.Contains(body, "FTP Authentication") || strings.Contains(body, "FTPS Authentication") || !strings.Contains(body, `data-badge="ftp">FTP<`) ||
		!strings.Contains(body, "FTP (unencrypted)") || strings.Contains(body, "FTP over explicit TLS (FTPS)") || !strings.Contains(body, `name="site_login_ftp[ftpPassword]"`) {
		t.Fatalf("FTP en clair :\n%s", body)
	}
	// FTP fermé aussi : plus aucun bloc.
	e.p.DB.Exec(`UPDATE w3panel_site_access SET ftp = 'off'`)
	if _, body = e.get(t, page); strings.Contains(body, "data-authentication") || strings.Contains(body, "data-connections") || !strings.Contains(body, `data-site-login-state="closed"`) {
		t.Fatalf("tout fermé :\n%s", body)
	}
}
