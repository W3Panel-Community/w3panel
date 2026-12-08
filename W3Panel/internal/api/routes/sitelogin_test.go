package routes

import (
	"strings"
	"testing"

	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/siteusers"
)

// Connexion du compte d'un site par l'API (G-241, lot 2 de docs/todo_compte-unique-par-site.md).

// loginCmds : appels de w3panel-root qui règlent la connexion d'un compte de site, depuis
// l'appel de rang from.
func loginCmds(e *testEnv, from int) string {
	var out []string
	for _, l := range strings.Split(cmdLines(e.fake, from), "\n") {
		if strings.Contains(l, "w3panel-keys") || strings.Contains(l, "site-login") || strings.Contains(l, "sshd check-site") || strings.Contains(l, "account password") {
			out = append(out, l[strings.Index(l, " ")+1:])
		}
	}
	return strings.Join(out, "|")
}

// POST /sites : clés et mot de passe du compte du site dès la création.
func TestSiteCreateWithLogin(t *testing.T) {
	e := newEnv(t)
	key := sshPublicKey(t, "poste")
	body := func(domain, extra string) string {
		return `{"type":"static","domainName":"` + domain + `","siteUser":"` + strings.Split(domain, ".")[0] + `site"` + extra + `}`
	}
	// Clé invalide, mot de passe non permis : 422 immédiat, aucune tâche, rien de lancé.
	before := len(e.fake.Snapshot())
	if status, env := e.call("POST", "/api/v1/sites", e.admin, body("cle.example.test", `,"sshKeys":["pas une clé"]`)); status != 422 || !strings.Contains(string(env["error"]), "sshKeys") {
		t.Fatalf("clé invalide : %d %s", status, env["error"])
	}
	if status, env := e.call("POST", "/api/v1/sites", e.admin, body("cle.example.test", `,"password":"Un-mot-de-passe-long"`)); status != 422 ||
		!strings.Contains(string(env["error"]), "password") {
		t.Fatalf("mot de passe non permis : %d %s", status, env["error"])
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Fatalf("%d commandes malgré le refus", n)
	}
	// Création avec une clé : connexion réglée, lue par GET /sites/{site}/login.
	var j jobs.Job
	e.data("POST", "/api/v1/sites", e.admin, body("cle.example.test", `,"sshKeys":["`+key+`"],"siteUserPassword":"ignore-123456"`), 202, &j)
	if done := e.waitJob(j.ID); done.Status != jobs.Completed {
		t.Fatalf("%+v", done)
	}
	if got, want := loginCmds(e, before), "file write /etc/ssh/w3panel-keys/clesite|account site-login clesite shell|sshd check-site clesite shell"; got != want {
		t.Fatalf("%s\nattendu %s", got, want)
	}
	var l SiteLogin
	e.data("GET", "/api/v1/sites/cle.example.test/login", e.token(apikey.ScopeSitesRead), "", 200, &l)
	if l.User != "clesite" || l.Mode != "shell" || !l.Opened || len(l.SSHKeys) != 1 || l.SSHKeys[0].Key != key || !strings.HasPrefix(l.SSHKeys[0].Fingerprint, "SHA256:") || l.PasswordSet || l.PasswordPermitted {
		t.Fatalf("%+v", l)
	}
	if ev := e.panelEvents("SITE_STATIC_CREATE"); len(ev) != 1 || !strings.Contains(ev[0], "ssh-ed25519") || !strings.Contains(ev[0], `"passwordSet":false`) || strings.Contains(ev[0], "ignore-123456") {
		t.Fatalf("audit : %v", ev)
	}
	// Mot de passe SSH/SFTP permis pour les nouveaux sites (G-244 : accès par défaut) : posé à la
	// création, jamais rendu ni tracé.
	if err := e.deps.Services.SiteUsers.SaveDefaultSiteAccess(t.Context(), siteusers.Access{SSH: true, SFTP: true, Password: true, FTP: siteusers.FTPModeOff}); err != nil {
		t.Fatal(err)
	}
	before = len(e.fake.Snapshot())
	e.data("POST", "/api/v1/sites", e.admin, body("pw.example.test", `,"password":"Un-mot-de-passe-long"`), 202, &j)
	done := e.waitJob(j.ID)
	if done.Status != jobs.Completed || strings.Contains(string(done.Result), "Un-mot-de-passe") {
		t.Fatalf("%+v", done)
	}
	if got := loginCmds(e, before); !strings.HasSuffix(got, "|account password pwsite") {
		t.Fatalf("mot de passe non posé : %s", got)
	}
	status, env := e.call("GET", "/api/v1/sites/pw.example.test/login", e.admin, "")
	if status != 200 || !strings.Contains(string(env["data"]), `"passwordSet":true`) || !strings.Contains(string(env["data"]), `"passwordPermitted":true`) || strings.Contains(string(env["data"]), "Un-mot-de-passe") {
		t.Fatalf("%d %s", status, env["data"])
	}
	if ev := e.panelEvents("SITE_STATIC_CREATE"); len(ev) != 2 || strings.Contains(strings.Join(ev, ""), "Un-mot-de-passe") {
		t.Fatalf("audit : %v", ev)
	}
}

// GET et PUT /sites/{site}/login : site créé avant le compte unique (jamais ouvert), ouverture
// par l'enregistrement d'une clé, refus, droits.
func TestSiteLoginRoutes(t *testing.T) {
	e := accountsEnv(t)
	// SSH et SFTP seulement d'abord : le FTPS du compte du site est essayé à la fin.
	e.panel.Exec(`UPDATE w3panel_site_access SET ftp = 'off'`)
	const url = "/api/v1/sites/shop.example.test/login"
	k1, k2 := sshPublicKey(t, "poste"), sshPublicKey(t, "portable")
	var l SiteLogin
	e.data("GET", url, e.admin, "", 200, &l)
	if l.User != "shop" || l.Mode != "off" || l.Opened || l.SSHKeys == nil || len(l.SSHKeys) != 0 || l.PasswordSet {
		t.Fatalf("site d'avant : %+v", l)
	}
	// Refus : clé avec option, mot de passe non permis, jeton en lecture seule, site d'un autre.
	alice := e.userToken("alice")
	before := len(e.fake.Snapshot())
	for name, c := range map[string]struct {
		token, url, body string
		status           int
		code             string
	}{
		"clé avec option":       {e.admin, url, `{"sshKeys":["command=\"id\" ` + k1 + `"]}`, 422, "VALIDATION_FAILED"},
		"pas une clé":           {e.admin, url, `{"sshKeys":["pas une clé"]}`, 422, "VALIDATION_FAILED"},
		"mot de passe interdit": {e.admin, url, `{"sshKeys":["` + k1 + `"],"password":"Un-mot-de-passe-long"}`, 422, "VALIDATION_FAILED"},
		"lecture seule":         {e.token(apikey.ScopeSitesRead), url, `{"sshKeys":["` + k1 + `"]}`, 403, "INSUFFICIENT_SCOPE"},
		"site d'un autre":       {alice, "/api/v1/sites/blog.example.test/login", `{"sshKeys":["` + k1 + `"]}`, 404, "SITE_NOT_FOUND"},
	} {
		if status, env := e.call("PUT", c.url, c.token, c.body); status != c.status || errCode(env) != c.code {
			t.Errorf("%s : %d %s", name, status, env["error"])
		}
	}
	if got := loginCmds(e, before); got != "" || len(e.panelEvents("SITE_LOGIN_EDIT")) != 0 {
		t.Fatalf("lancé ou tracé malgré les refus : %s", got)
	}
	// Utilisateur rattaché au site : il enregistre les clés ; la connexion s'ouvre (le site a le
	// SSH : shell).
	e.data("PUT", url, alice, `{"sshKeys":["`+k1+`","`+k2+`"]}`, 200, &l)
	if l.Mode != "shell" || !l.Opened || len(l.SSHKeys) != 2 || l.SSHKeys[1].Key != k2 || l.PasswordSet {
		t.Fatalf("%+v", l)
	}
	if got, want := loginCmds(e, before), "file write /etc/ssh/w3panel-keys/shop|account site-login shop shell|sshd check-site shop shell"; got != want {
		t.Fatalf("%s\nattendu %s", got, want)
	}
	if ev := e.panelEvents("SITE_LOGIN_EDIT"); len(ev) != 1 || !strings.Contains(ev[0], `"site":"shop.example.test"`) || !strings.Contains(ev[0], `"passwordChanged":false`) {
		t.Fatalf("audit : %v", ev)
	}
	// Mot de passe permis pour le site (G-244) : posé, jamais rendu ; liste vide : plus aucune clé.
	e.panel.Exec(`UPDATE w3panel_site_access SET password = 1`)
	before = len(e.fake.Snapshot())
	status, env := e.call("PUT", url, e.admin, `{"sshKeys":[],"password":"Un-mot-de-passe-long"}`)
	if status != 200 || !strings.Contains(string(env["data"]), `"passwordSet":true`) || !strings.Contains(string(env["data"]), `"sshKeys":[]`) || strings.Contains(string(env["data"]), "Un-mot-de-passe") {
		t.Fatalf("%d %s %s", status, env["data"], env["error"])
	}
	if got := loginCmds(e, before); !strings.HasSuffix(got, "|account password shop") {
		t.Fatalf("mot de passe non posé : %s", got)
	}
	if ev := e.panelEvents("SITE_LOGIN_EDIT"); len(ev) != 2 || strings.Contains(strings.Join(ev, ""), "Un-mot-de-passe") || !strings.Contains(ev[1], `"passwordChanged":true`) {
		t.Fatalf("audit : %v", ev)
	}
	// SSH et SFTP ne font qu'un accès (G-245) : l'un des deux suffit au shell ; les deux fermés :
	// off, mot de passe refusé.
	e.panel.Exec(`UPDATE w3panel_site_access SET ssh = 0`)
	if e.data("GET", url, e.admin, "", 200, &l); l.Mode != "shell" {
		t.Fatalf("SFTP seul en base : %+v", l)
	}
	e.panel.Exec(`UPDATE w3panel_site_access SET sftp = 0`)
	if e.data("GET", url, e.admin, "", 200, &l); l.Mode != "off" || !l.Opened {
		t.Fatalf("fermé : %+v", l)
	}
	if status, env := e.call("PUT", url, e.admin, `{"sshKeys":[],"password":"Un-autre-mot-de-passe"}`); status != 422 || !strings.Contains(string(env["error"]), "password") {
		t.Fatalf("mot de passe, accès fermés : %d %s", status, env["error"])
	}
	// G-244 : FTPS ouvert au site, SSH et SFTP fermés : nom distinct, mot de passe FTPS à part, posé
	// dans le fichier de ProFTPD, jamais comme mot de passe Linux ; le mot de passe SSH/SFTP reste
	// refusé (rien n'est ouvert pour lui).
	e.panel.Exec(`UPDATE w3panel_site_access SET ftp = 'ftps'`)
	if e.data("GET", url, e.admin, "", 200, &l); l.Mode != "off" || l.FTP != "ftps" || l.FTPUser != "shop.ftp" || l.PasswordPermitted || l.FTPPasswordSet {
		t.Fatalf("FTPS : %+v", l)
	}
	if status, env := e.call("PUT", url, e.admin, `{"sshKeys":[],"password":"Un-autre-mot-de-passe"}`); status != 422 || !strings.Contains(string(env["error"]), "password") {
		t.Fatalf("mot de passe SSH, SSH fermé : %d %s", status, env["error"])
	}
	before = len(e.fake.Snapshot())
	if status, env := e.call("PUT", url, e.admin, `{"sshKeys":[],"ftpPassword":"Un-mot-de-passe-FTPS"}`); status != 200 || !strings.Contains(string(env["data"]), `"ftpPasswordSet":true`) ||
		strings.Contains(string(env["data"]), "Un-mot-de-passe-FTPS") {
		t.Fatalf("mot de passe FTPS : %d %s %s", status, env["data"], env["error"])
	}
	got := strings.Join(strings.Split(cmdLines(e.fake, before), "\n"), "|")
	if !strings.Contains(got, "proftpd users") || strings.Contains(got, "account password shop") || strings.Contains(got, "Un-mot-de-passe-FTPS") {
		t.Fatalf("FTPS : %s", got)
	}
	// Identique au mot de passe SSH/SFTP enregistré plus haut : refusé.
	if status, env := e.call("PUT", url, e.admin, `{"sshKeys":[],"ftpPassword":"Un-mot-de-passe-long"}`); status != 422 || !strings.Contains(string(env["error"]), "ftpPassword") {
		t.Fatalf("FTPS identique au mot de passe SSH : %d %s", status, env["error"])
	}
}
