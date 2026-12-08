package routes

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/api/apikey"
	"w3panel/internal/site"
	"w3panel/internal/siteusers"
)

// accountsEnv : deux sites (shop, blog), alice rattachée au premier ; aucun compte système
// n'existe déjà sur la machine d'essai ; SSH, SFTP et FTP ouverts pour les deux sites (G-188).
func accountsEnv(t *testing.T) *testEnv {
	t.Helper()
	e := accessEnv(t)
	e.deps.Services.SiteUsers.LookupUser = func(string) bool { return false }
	if _, err := e.deps.Services.SiteUsers.DB.Exec(`INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp) SELECT id, 1, 1, 'ftps' FROM site`); err != nil {
		t.Fatal(err)
	}
	return e
}

// seedAccount enregistre un compte SSH, SFTP ou FTP comme il en existait avant G-240 : l'API
// n'en crée plus, et le service ne sait plus en créer (G-272, LP-AUDIT-160).
func seedAccount(t *testing.T, e *testEnv, domain, kind string, in siteusers.Input) {
	t.Helper()
	db := e.deps.Services.SiteUsers.DB
	st, err := site.Repo{DB: db}.ByDomain(t.Context(), domain)
	if err != nil || st == nil {
		t.Fatalf("site %s : %v", domain, err)
	}
	var keys any
	if k := siteusers.NormalizeKeys(in.SSHKeys); k != "" {
		keys = k
	}
	const ts = "2026-11-01 10:00:00"
	switch kind {
	case siteusers.FTP:
		_, err = db.Exec(`INSERT INTO ftp_user (site_id, created_at, updated_at, user_name, home_directory) VALUES (?, ?, ?, ?, ?)`, st.ID, ts, ts, in.UserName, siteusers.NormalizeHome(in.HomeDirectory))
	case siteusers.SFTP:
		_, err = db.Exec(`INSERT INTO w3panel_sftp_user (site_id, created_at, updated_at, user_name, ssh_keys, password_set) VALUES (?, ?, ?, ?, ?, ?)`, st.ID, ts, ts, in.UserName, keys, in.Password != "")
	default:
		_, err = db.Exec(`INSERT INTO ssh_user (site_id, created_at, updated_at, user_name, ssh_keys) VALUES (?, ?, ?, ?, ?)`, st.ID, ts, ts, in.UserName, keys)
	}
	if err != nil {
		t.Fatalf("compte %s : %v", in.UserName, err)
	}
}

// G-240 : un site n'a qu'un compte, le sien. L'API ne crée plus de compte SSH, SFTP ou FTP :
// 405, rien n'est lancé, rien n'est enregistré.
func TestAccountCreationRemoved(t *testing.T) {
	e := accountsEnv(t)
	base := "/api/v1/sites/shop.example.test/accounts"
	before := len(e.fake.Snapshot())
	for _, in := range []string{
		`{"type":"ssh","userName":"shop-ssh","password":"Un-mot-de-passe-long"}`,
		`{"type":"sftp","userName":"shop-sftp","sshKeys":["` + sshPublicKey(t, "poste") + `"]}`,
		`{"type":"ftp","userName":"shop-ftp","password":"Un-mot-de-passe-long","homeDirectory":"/home/shop/htdocs"}`,
	} {
		if status, env := e.call("POST", base, e.admin, in); status != 405 || errCode(env) != "METHOD_NOT_ALLOWED" {
			t.Fatalf("%s : %d %s", in, status, env["error"])
		}
	}
	if len(e.fake.Snapshot()) != before {
		t.Fatalf("commande lancée : %v", e.fake.Snapshot()[before:])
	}
	var list []Account
	e.data("GET", base, e.admin, "", 200, &list)
	if len(list) != 0 {
		t.Fatalf("comptes créés : %+v", list)
	}
}

// sshPublicKey : ligne OpenSSH d'une clé Ed25519 neuve.
func sshPublicKey(t *testing.T, comment string) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " " + comment
}

// body : corps JSON d'une requête.
func body(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Comptes SSH, SFTP et FTP d'un site (docs/doc_api.md ; G-164) : création par type avec
// les règles du panneau, liste, fiche, modification, mot de passe, clés, suppression.
func TestAccountsLifecycle(t *testing.T) {
	e := accountsEnv(t)
	base := "/api/v1/sites/shop.example.test/accounts"
	k1, k2 := sshPublicKey(t, "poste"), sshPublicKey(t, "portable")
	const pw = "Un-mot-de-passe-long"

	// Comptes d'avant G-240, enregistrés en base : l'API les liste, les modifie et les supprime.
	seedAccount(t, e, "shop.example.test", siteusers.SFTP, siteusers.Input{UserName: "shop-sftp", SSHKeys: k1})
	seedAccount(t, e, "shop.example.test", siteusers.SSH, siteusers.Input{UserName: "shop-ssh", Password: pw, SSHKeys: k1 + "\n" + k2})
	seedAccount(t, e, "shop.example.test", siteusers.FTP, siteusers.Input{UserName: "shop-ftp", Password: pw, HomeDirectory: "/home/shop/htdocs/media/"})
	seedAccount(t, e, "shop.example.test", siteusers.FTP, siteusers.Input{UserName: "shop-ftp-all", Password: pw, HomeDirectory: "/home/shop"})
	var sftp, sshAcc, ftp Account
	e.data("GET", base+"/shop-sftp", e.admin, "", 200, &sftp)
	e.data("GET", base+"/shop-ssh", e.admin, "", 200, &sshAcc)
	e.data("GET", base+"/shop-ftp", e.admin, "", 200, &ftp)
	if sftp.Type != "sftp" || sftp.Site != "shop.example.test" || sftp.PasswordSet || sftp.SSHKeyCount == nil || *sftp.SSHKeyCount != 1 || sftp.HomeDirectory != "" || sftp.CreatedAt.IsZero() {
		t.Fatalf("%+v", sftp)
	}
	if sshAcc.Type != "ssh" || !sshAcc.PasswordSet || sshAcc.SSHKeyCount == nil || *sshAcc.SSHKeyCount != 2 {
		t.Fatalf("%+v", sshAcc)
	}
	if ftp.Type != "ftp" || ftp.HomeDirectory != "/home/shop/htdocs/media" || !ftp.PasswordSet || ftp.SSHKeyCount != nil {
		t.Fatalf("%+v", ftp)
	}

	// Liste : par nom, filtrée par type, jamais de mot de passe ni de clé.
	var list []Account
	status, env := e.call("GET", base, e.token(apikey.ScopeSitesRead), "")
	json.Unmarshal(env["data"], &list)
	if status != 200 || len(list) != 4 || list[0].UserName != "shop-ftp" || list[1].UserName != "shop-ftp-all" || list[2].UserName != "shop-sftp" || list[3].UserName != "shop-ssh" ||
		strings.Contains(string(env["data"]), "ssh-ed25519") || strings.Contains(string(env["data"]), pw) || !strings.Contains(string(env["meta"]), `"total":4`) {
		t.Fatalf("%d %s %s", status, env["data"], env["meta"])
	}
	e.data("GET", base+"?type=sftp,ssh&sort=-userName", e.admin, "", 200, &list)
	if len(list) != 2 || list[0].Type != "ssh" || list[1].Type != "sftp" {
		t.Fatalf("filtre et tri : %+v", list)
	}
	if status, env := e.call("GET", base+"?type=shell", e.admin, ""); status != 422 || errCode(env) != "INVALID_FILTER" {
		t.Fatalf("%d %s", status, env["error"])
	}
	var one Account
	e.data("GET", base+"/shop-ftp", e.admin, "", 200, &one)
	if one.UserName != "shop-ftp" || one.Type != "ftp" || one.HomeDirectory != "/home/shop/htdocs/media" {
		t.Fatalf("%+v", one)
	}

	// Modification : dossier d'un compte ftp, clés d'un compte ssh ; champ de l'autre type refusé.
	for path, patch := range map[string]string{base + "/shop-ssh": `{"homeDirectory":"/home/shop/htdocs"}`, base + "/shop-ftp": `{"sshKeys":[]}`, base + "/shop-sftp": `{}`} {
		if status, env := e.call("PATCH", path, e.admin, patch); status != 422 || errCode(env) != "VALIDATION_FAILED" {
			t.Errorf("PATCH %s %s : %d %s", path, patch, status, env["error"])
		}
	}
	e.data("PATCH", base+"/shop-ftp", e.admin, `{"homeDirectory":"/home/shop/htdocs/img"}`, 200, &one)
	if one.HomeDirectory != "/home/shop/htdocs/img" {
		t.Fatalf("%+v", one)
	}
	e.data("PATCH", base+"/shop-ssh", e.admin, body(map[string]any{"sshKeys": []string{k2}}), 200, &one)
	if one.SSHKeyCount == nil || *one.SSHKeyCount != 1 {
		t.Fatalf("%+v", one)
	}

	// Clés : lecture avec empreinte, remplacement ; pas de clés pour un compte ftp.
	var keys []SSHKey
	e.data("GET", base+"/shop-ssh/ssh-keys", e.token(apikey.ScopeSitesRead), "", 200, &keys)
	if len(keys) != 1 || keys[0].Key != k2 || !strings.HasPrefix(keys[0].Fingerprint, "SHA256:") {
		t.Fatalf("%+v", keys)
	}
	e.data("PUT", base+"/shop-sftp/ssh-keys", e.admin, body(SSHKeysInput{SSHKeys: []string{k1, k2}}), 200, &keys)
	if len(keys) != 2 || keys[0].Key != k1 || keys[1].Key != k2 || keys[0].Fingerprint == keys[1].Fingerprint {
		t.Fatalf("%+v", keys)
	}
	// Compte sftp : clé avec option refusée ; dernière clé non retirée d'un compte sans mot de passe.
	for _, in := range []SSHKeysInput{{SSHKeys: []string{`command="/bin/sh" ` + k1}}, {SSHKeys: []string{}}, {SSHKeys: []string{"pas une clé"}}} {
		if status, env := e.call("PUT", base+"/shop-sftp/ssh-keys", e.admin, body(in)); status != 422 || len(errFields(env)["sshKeys"]) == 0 {
			t.Errorf("clés %v : %d %s", in.SSHKeys, status, env["error"])
		}
	}
	e.data("GET", base+"/shop-sftp/ssh-keys", e.admin, "", 200, &keys)
	if len(keys) != 2 {
		t.Fatalf("clés changées malgré le refus : %+v", keys)
	}
	for _, c := range [][3]string{{"GET", base + "/shop-ftp/ssh-keys", ""}, {"PUT", base + "/shop-ftp/ssh-keys", `{"sshKeys":[]}`}} {
		if status, env := e.call(c[0], c[1], e.admin, c[2]); status != 422 || errCode(env) != "SSH_KEYS_NOT_SUPPORTED" {
			t.Errorf("%s %s : %d %s", c[0], c[1], status, env["error"])
		}
	}

	// Mot de passe : vide ou trop court refusé ; compte sftp refusé tant que le réglage ne le permet pas.
	for _, in := range []string{`{"password":""}`, `{"password":"court"}`} {
		if status, env := e.call("PUT", base+"/shop-ftp/password", e.admin, in); status != 422 || len(errFields(env)["password"]) == 0 {
			t.Errorf("%s : %d %s", in, status, env["error"])
		}
	}
	before := len(e.fake.Snapshot())
	if status, env := e.call("PUT", base+"/shop-sftp/password", e.admin, `{"password":"Un-autre-mot-de-passe"}`); status != 409 || errCode(env) != "SFTP_PASSWORD_DISABLED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Fatalf("%d commandes pour un mot de passe refusé", n)
	}
	e.data("PUT", base+"/shop-ftp/password", e.admin, `{"password":"Un-autre-mot-de-passe"}`, 204, nil)
	if cmds := cmdLines(e.fake, before); !strings.Contains(cmds, "shop-ftp") {
		t.Fatalf("mot de passe non changé :\n%s", cmds)
	}
	for _, c := range e.fake.Snapshot()[before:] {
		if strings.Contains(strings.Join(c.Args, " "), "Un-autre-mot-de-passe") {
			t.Fatalf("mot de passe en argument d'une commande : %+v", c)
		}
	}
	// Mot de passe SSH/SFTP permis pour le site (G-244, choix par site).
	e.panel.Exec(`UPDATE w3panel_site_access SET password = 1 WHERE site_id = (SELECT id FROM site WHERE domain_name = 'shop.example.test')`)
	e.data("PUT", base+"/shop-sftp/password", e.admin, `{"password":"Un-autre-mot-de-passe"}`, 204, nil)
	e.data("GET", base+"/shop-sftp", e.admin, "", 200, &one)
	if !one.PasswordSet || one.SSHKeyCount == nil || *one.SSHKeyCount != 2 {
		t.Fatalf("après mot de passe : %+v", one)
	}

	// Suppression : confirmation par le nom, 204, compte retiré du système.
	if status, env := e.call("DELETE", base+"/shop-ssh", e.admin, ""); status != 428 || errCode(env) != "CONFIRMATION_REQUIRED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	before = len(e.fake.Snapshot())
	e.data("DELETE", base+"/shop-ssh?confirm=shop-ssh", e.admin, "", 204, nil)
	if cmds := cmdLines(e.fake, before); !strings.Contains(cmds, "delete-home shop-ssh") {
		t.Fatalf("compte ssh non retiré avec son dossier :\n%s", cmds)
	}
	for _, c := range [][3]string{{"GET", base + "/shop-ssh", ""}, {"GET", base + "/personne", ""}, {"PATCH", base + "/personne", `{"sshKeys":[]}`},
		{"DELETE", base + "/personne?confirm=personne", ""}, {"PUT", base + "/personne/password", `{"password":"Un-autre-mot-de-passe"}`}, {"GET", base + "/personne/ssh-keys", ""}} {
		if status, env := e.call(c[0], c[1], e.admin, c[2]); status != 404 || errCode(env) != "ACCOUNT_NOT_FOUND" {
			t.Errorf("%s %s : %d %s", c[0], c[1], status, env["error"])
		}
	}
	// Audit : les événements du panneau, sans mot de passe.
	events := strings.Join(append(e.panelEvents("SITE_FTP_USER_EDIT"), e.panelEvents("SITE_SSH_USER_DELETE")...), "\n")
	if countEvents(e, "SITE_SFTP_USER_ADD")+countEvents(e, "SITE_SSH_USER_ADD")+countEvents(e, "SITE_FTP_USER_ADD") != 0 || countEvents(e, "SITE_FTP_USER_EDIT") != 2 ||
		countEvents(e, "SITE_SSH_USER_DELETE") != 1 || strings.Contains(events, "mot-de-passe") {
		t.Fatalf("audit : %s", events)
	}
}

// Compte d'un autre site : 404 comme un compte inconnu, rien n'est lancé ; un Utilisateur gère
// les comptes de ses sites seulement.
func TestAccountOfAnotherSite(t *testing.T) {
	e := accountsEnv(t)
	key := sshPublicKey(t, "poste")
	seedAccount(t, e, "shop.example.test", siteusers.SFTP, siteusers.Input{UserName: "shop-sftp", SSHKeys: key})
	seedAccount(t, e, "blog.example.test", siteusers.SFTP, siteusers.Input{UserName: "blog-sftp", SSHKeys: key})
	before := len(e.fake.Snapshot())
	foreign := "/api/v1/sites/shop.example.test/accounts/blog-sftp"
	for _, c := range [][3]string{{"GET", foreign, ""}, {"PATCH", foreign, `{"sshKeys":[]}`}, {"DELETE", foreign + "?confirm=blog-sftp", ""},
		{"PUT", foreign + "/password", `{"password":"Un-autre-mot-de-passe"}`}, {"GET", foreign + "/ssh-keys", ""}, {"PUT", foreign + "/ssh-keys", `{"sshKeys":[]}`}} {
		if status, env := e.call(c[0], c[1], e.admin, c[2]); status != 404 || errCode(env) != "ACCOUNT_NOT_FOUND" {
			t.Errorf("%s %s : %d %s", c[0], c[1], status, env["error"])
		}
	}
	var list []Account
	e.data("GET", "/api/v1/sites/shop.example.test/accounts", e.admin, "", 200, &list)
	if len(list) != 1 || list[0].UserName != "shop-sftp" {
		t.Fatalf("liste d'un site : %+v", list)
	}
	// Utilisateur rattaché à shop : ses comptes, pas ceux de blog (site inconnu pour lui).
	alice := e.userToken("alice")
	e.data("GET", "/api/v1/sites/shop.example.test/accounts/shop-sftp", alice, "", 200, nil)
	for _, c := range [][3]string{{"GET", "/api/v1/sites/blog.example.test/accounts", ""}, {"GET", "/api/v1/sites/blog.example.test/accounts/blog-sftp", ""},
		{"DELETE", "/api/v1/sites/blog.example.test/accounts/blog-sftp?confirm=blog-sftp", ""}, {"PUT", "/api/v1/sites/blog.example.test/accounts/blog-sftp/ssh-keys", `{"sshKeys":[]}`}} {
		if status, env := e.call(c[0], c[1], alice, c[2]); status != 404 || errCode(env) != "SITE_NOT_FOUND" {
			t.Errorf("alice, %s %s : %d %s", c[0], c[1], status, env["error"])
		}
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Fatalf("%d commandes système pour des comptes d'un autre site :\n%s", n, cmdLines(e.fake, before))
	}
	var blog Account
	e.data("GET", "/api/v1/sites/blog.example.test/accounts/blog-sftp", e.admin, "", 200, &blog)
	if blog.SSHKeyCount == nil || *blog.SSHKeyCount != 1 {
		t.Fatalf("compte de blog touché : %+v", blog)
	}
}
