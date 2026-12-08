package routes

import (
	"strings"
	"testing"

	"w3panel/internal/api/apikey"
	"w3panel/internal/site"
	"w3panel/internal/siteusers"
)

// G-249 : /sites/{site}/ftp-accounts. Liste (principal d'abord), ajout (201), fiche, mot de passe
// et dossier (PATCH, principal compris pour le mot de passe), suppression (204, ?confirm=) ;
// codes d'erreur : compte inconnu (404), FTP fermé, compte principal, plafond (409), saisie
// (422) ; journal sans mot de passe.
func TestFTPAccountRoutes(t *testing.T) {
	e := accountsEnv(t) // SSH, SFTP et FTPS ouverts aux sites
	st, err := site.Repo{DB: e.deps.Services.SiteUsers.DB}.ByDomain(t.Context(), "shop.example.test")
	if err != nil || st == nil {
		t.Fatal(err)
	}
	web := siteusers.FTPWebDir(st)
	siteusers.RecordLogin(t.Context(), e.deps.Services.SiteUsers.DB, st.ID, siteusers.LoginInput{FTPPassword: "Mot-de-passe-principal-1"}, "2026-11-25 00:00:00")
	const base = "/api/v1/sites/shop.example.test/ftp-accounts"
	var list []FTPAccount
	e.data("GET", base, e.admin, "", 200, &list)
	if len(list) != 1 || !list[0].Main || list[0].Login != "shop.ftp" || list[0].Path != "/home/shop" || list[0].Directory != "." {
		t.Fatalf("liste : %+v", list)
	}
	var a FTPAccount
	e.data("POST", base, e.admin, `{"name":"graphiste","directory":"medias","password":"Mot-de-passe-graphiste-2"}`, 201, &a)
	if a.Login != "shop.graphiste" || a.Main || a.Directory != web+"/medias" || a.Path != "/home/shop/"+web+"/medias" || a.CreatedAt.IsZero() {
		t.Fatalf("ajout : %+v", a)
	}
	e.data("GET", base+"/graphiste", e.admin, "", 200, &a)
	if a.Login != "shop.graphiste" {
		t.Fatalf("fiche : %+v", a)
	}
	for name, c := range map[string]struct {
		method, url, body string
		status            int
		code              string
	}{
		"nom réservé":              {"POST", base, `{"name":"ftp","password":"Autre-mot-de-passe-9"}`, 422, "VALIDATION_FAILED"},
		"mot de passe repris":      {"POST", base, `{"name":"intrus","password":"Mot-de-passe-graphiste-2"}`, 422, "VALIDATION_FAILED"},
		"hors de la racine web":    {"POST", base, `{"name":"intrus","directory":"/home/shop/logs","password":"Autre-mot-de-passe-9"}`, 422, "VALIDATION_FAILED"},
		"compte inconnu":           {"GET", base + "/inconnu", "", 404, "FTP_ACCOUNT_NOT_FOUND"},
		"modification inconnue":    {"PATCH", base + "/inconnu", `{"password":"Autre-mot-de-passe-9"}`, 404, "FTP_ACCOUNT_NOT_FOUND"},
		"principal déplacé":        {"PATCH", base + "/ftp", `{"directory":"medias"}`, 409, "FTP_ACCOUNT_MAIN"},
		"principal supprimé":       {"DELETE", base + "/ftp?confirm=ftp", "", 409, "FTP_ACCOUNT_MAIN"},
		"rien à modifier":          {"PATCH", base + "/graphiste", `{}`, 422, "VALIDATION_FAILED"},
		"suppression sans confirm": {"DELETE", base + "/graphiste", "", 428, "CONFIRMATION_REQUIRED"},
		"lecture seule":            {"POST", base, `{"name":"intrus","password":"Autre-mot-de-passe-9"}`, 403, "INSUFFICIENT_SCOPE"},
	} {
		token := e.admin
		if name == "lecture seule" {
			token = e.token(apikey.ScopeSitesRead)
		}
		status, env := e.call(c.method, c.url, token, c.body)
		if status != c.status || (c.code != "" && errCode(env) != c.code) {
			t.Errorf("%s : %d %s", name, status, env["error"])
		}
	}
	// Mot de passe du principal et d'un autre compte, dossier : sessions coupées.
	e.data("PATCH", base+"/ftp", e.admin, `{"password":"Nouveau-principal-33"}`, 200, &a)
	e.data("PATCH", base+"/graphiste", e.admin, `{"password":"Nouveau-graphiste-44","directory":"medias/2026"}`, 200, &a)
	if a.Directory != web+"/medias/2026" {
		t.Fatalf("dossier : %+v", a)
	}
	kicks := 0
	for _, c := range e.fake.Snapshot() {
		if strings.Contains(strings.Join(c.Args, " "), "proftpd kick") {
			kicks++
		}
	}
	if kicks != 3 {
		t.Fatalf("sessions coupées : %d", kicks)
	}
	// Mot de passe du principal repris par un autre : 422 sur le champ password.
	if status, env := e.call("PATCH", base+"/ftp", e.admin, `{"password":"Nouveau-graphiste-44"}`); status != 422 || !strings.Contains(string(env["error"]), `"password"`) {
		t.Fatalf("principal, mot de passe repris : %d %s", status, env["error"])
	}
	if status, _ := e.call("DELETE", base+"/graphiste?confirm=graphiste", e.admin, ""); status != 204 {
		t.Fatalf("suppression : %d", status)
	}
	// FTP fermé : 409 à l'ajout, la liste reste lisible.
	e.panel.Exec(`UPDATE w3panel_site_access SET ftp = 'off'`)
	if status, env := e.call("POST", base, e.admin, `{"name":"ferme","password":"Autre-mot-de-passe-9"}`); status != 409 || errCode(env) != "FTP_CLOSED" {
		t.Fatalf("FTP fermé : %d %s", status, env["error"])
	}
	e.data("GET", base, e.admin, "", 200, &list)
	if len(list) != 1 {
		t.Fatalf("liste après suppression : %+v", list)
	}
	events := strings.Join(append(append(append(e.panelEvents("SITE_FTP_ACCOUNT_ADD"), e.panelEvents("SITE_FTP_ACCOUNT_PASSWORD")...), e.panelEvents("SITE_FTP_ACCOUNT_DIRECTORY")...), e.panelEvents("SITE_FTP_ACCOUNT_DELETE")...), "\n")
	if strings.Count(events, `"ftpUser":"shop.`) != 5 || strings.Contains(events, "Mot-de-passe") || strings.Contains(events, "Nouveau-") {
		t.Fatalf("journal (%d) :\n%s", strings.Count(events, "shop."), events)
	}
}

// G-285 : PATCH …/ftp-accounts/ftp pose le mot de passe principal même s'il n'en a pas encore
// (LP-AUDIT-176) ; un PATCH dont le mot de passe est refusé ne change pas le dossier
// (LP-AUDIT-177).
func TestFTPAccountPatchMainAndAtomic(t *testing.T) {
	e := accountsEnv(t)
	const base = "/api/v1/sites/shop.example.test/ftp-accounts"
	var a FTPAccount
	e.data("PATCH", base+"/ftp", e.admin, `{"password":"Mot-de-passe-principal-1"}`, 200, &a)
	if !a.Main || a.Login != "shop.ftp" {
		t.Fatalf("principal : %+v", a)
	}
	e.data("POST", base, e.admin, `{"name":"graphiste","directory":"medias","password":"Mot-de-passe-graphiste-2"}`, 201, &a)
	before := a.Directory
	if status, env := e.call("PATCH", base+"/graphiste", e.admin, `{"directory":"autre","password":"court"}`); status != 422 || errCode(env) != "VALIDATION_FAILED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	e.data("GET", base+"/graphiste", e.admin, "", 200, &a)
	if a.Directory != before {
		t.Fatalf("dossier changé malgré le refus : %q, avant %q", a.Directory, before)
	}
}
