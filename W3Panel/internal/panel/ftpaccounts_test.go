package panel

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/siteusers"
	"w3panel/internal/system"
)

// G-247 : tableau des comptes FTPS dans l'onglet SSH / FTP du site (demande du 25 nov. 2026 :
// identifiant et dossier de chaque compte créé), et nombre de comptes dans Paramètres > SSH / FTP.
// Dossiers proposés : vrais dossiers de la racine web, sans nom refusé ; ajout avec le mot de
// passe montré une fois dans la fenêtre de connexion du compte ; refus réaffichés dans la fenêtre
// rouverte ; mot de passe, dossier, suppression.
func TestFTPAccountsPanel(t *testing.T) {
	e, run := accountsEnv(t) // site www.example.test, compte example, racine web htdocs/public, FTPS
	const page = "/site/www.example.test/users"
	var siteID int64
	e.p.DB.QueryRow(`SELECT id FROM site WHERE domain_name = 'www.example.test'`).Scan(&siteID)
	siteusers.RecordLogin(t.Context(), e.p.DB, siteID, siteusers.LoginInput{FTPPassword: "Mot-de-passe-principal-1"}, "2026-11-25 00:00:00")
	// Dossiers lus par find sous le compte du site (racine web d'abord) ; un dossier caché et un
	// nom avec une espace ne sont pas proposés.
	run.Responses["gestionnaire de fichiers : find"] = system.FakeResponse{Result: system.Result{Stdout: []byte("\x00medias\x00images\x00images/2026\x00.git\x00mes photos\x00")}}
	_, body := e.get(t, page)
	for _, want := range []string{`data-ftp-account="example.ftp"`, "data-ftp-main", `data-ftp-account-count>1 / 20`, `id="ftp-account-add-dialog"`,
		"data-ftp-accounts-php-warning", // G-263 (LP-AUDIT-158) : PHP envoyé par FTPS tourne sous le compte du site
		`<option value="htdocs/public"`, `<option value="htdocs/public/medias"`, `<option value="htdocs/public/images/2026"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page, absent : %q", want)
		}
	}
	if strings.Contains(body, "htdocs/public/.git") || strings.Contains(body, "mes photos") {
		t.Fatal("dossier caché ou nom refusé proposé")
	}
	var lister []string
	for _, c := range run.Snapshot() {
		if c.Name == "gestionnaire de fichiers : find" {
			lister = append(lister, c.As+" "+strings.Join(c.Args, " "))
		}
	}
	if len(lister) == 0 || !strings.HasPrefix(lister[0], "example -P /home/example/htdocs/public -mindepth 0 -maxdepth 3 -type d") {
		t.Fatalf("lecture des dossiers : %v", lister)
	}
	add := func(body, name, dir, pw string) (int, string, string) {
		resp, out := e.postForm(t, page, url.Values{"ftp_account_add[name]": {name}, "ftp_account_add[directory]": {dir}, "ftp_account_add[password]": {pw},
			"ftp_account_add[_token]": {formToken(t, body, "ftp_account_add")}})
		return resp.StatusCode, resp.Header.Get("Location"), out
	}
	// Refus : nom réservé, mot de passe du compte principal repris : fenêtre rouverte avec les
	// messages, mot de passe jamais renvoyé.
	code, _, out := add(body, "intrus", "htdocs/public/medias", "Mot-de-passe-principal-1")
	if code != 200 || !strings.Contains(out, siteusers.MsgFTPPasswordReused) ||
		!regexp.MustCompile(`id="ftp-account-add-dialog"[^>]*data-dialog-show`).MatchString(out) || strings.Contains(out, "Mot-de-passe-principal-1") {
		t.Fatalf("refus : %d\n%s", code, out)
	}
	code, _, out = add(body, "ftp", "htdocs/public/medias", "Autre-mot-de-passe-77")
	if code != 200 || !strings.Contains(out, siteusers.MsgFTPAccountReserved) {
		t.Fatalf("refus : %d\n%s", code, out)
	}
	run.Calls = nil
	if code, loc, _ := add(body, "graphiste", "htdocs/public/medias", "Mot-de-passe-graphiste-2"); code != 302 || loc != page {
		t.Fatalf("ajout : %d %s", code, loc)
	}
	if !strings.Contains(strings.Join(rootArgs(run), "|"), "proftpd users") {
		t.Fatal("fichier de ProFTPD pas réécrit")
	}
	// Fenêtre de connexion du nouveau compte ouverte d'office, avec son mot de passe, une fois.
	_, body = e.get(t, page)
	row := body[strings.Index(body, `data-ftp-account="example.graphiste"`):]
	row = row[:strings.Index(row, "</tr>")]
	for _, want := range []string{"/medias<", `data-dialog-open="ftp-connection-dialog-graphiste"`, `data-dialog-open="ftp-password-dialog-graphiste"`, `data-dialog-open="ftp-directory-dialog-graphiste"`, "data-confirm="} {
		if !strings.Contains(row, want) {
			t.Errorf("ligne, absent : %q\n%s", want, row)
		}
	}
	dialog := body[strings.Index(body, `id="ftp-connection-dialog-graphiste"`):]
	dialog = dialog[:strings.Index(dialog, "</dialog>")]
	if !strings.Contains(dialog, `data-dialog-show data-saved-connection="example.graphiste"`) || !strings.Contains(dialog, "data-account-password>Mot-de-passe-graphiste-2<") ||
		!strings.Contains(dialog, "example.graphiste</code>") || !strings.Contains(dialog, "/home/example/htdocs/public/medias") {
		t.Fatalf("fenêtre de connexion :\n%s", dialog)
	}
	if strings.Count(body, "Mot-de-passe-graphiste-2") != strings.Count(dialog, "Mot-de-passe-graphiste-2") || strings.Contains(body, `id="ftp-connection-dialog" `+"data-dialog-show") {
		t.Fatal("mot de passe hors de la fenêtre du compte, ou fenêtre du principal ouverte")
	}
	if _, body = e.get(t, page); strings.Contains(body, "Mot-de-passe-graphiste-2") || strings.Contains(body, "data-dialog-show") {
		t.Fatal("mot de passe encore lisible au rechargement")
	}
	if !strings.Contains(body, `data-ftp-account-count>2 / 20`) {
		t.Fatal("nombre de comptes")
	}
	// Mot de passe et dossier du compte : enregistrés, sessions coupées.
	run.Calls = nil
	resp, _ := e.postForm(t, page, url.Values{"ftp_password_graphiste[password]": {"Nouveau-mot-de-passe-5"}, "ftp_password_graphiste[_token]": {formToken(t, body, "ftp_password_graphiste")}})
	if resp.StatusCode != 302 {
		t.Fatalf("mot de passe : %d", resp.StatusCode)
	}
	_, body = e.get(t, page)
	resp, _ = e.postForm(t, page, url.Values{"ftp_directory_graphiste[directory]": {"htdocs/public/images/2026"}, "ftp_directory_graphiste[_token]": {formToken(t, body, "ftp_directory_graphiste")}})
	if resp.StatusCode != 302 {
		t.Fatalf("dossier : %d", resp.StatusCode)
	}
	if got := strings.Join(rootArgs(run), "|"); strings.Count(got, "proftpd kick example.graphiste") != 2 {
		t.Fatalf("sessions : %s", got)
	}
	_, body = e.get(t, page)
	if !strings.Contains(body, "/images/2026<") {
		t.Fatal("nouveau dossier absent du tableau")
	}
	// Colonne « Comptes FTPS » de Paramètres > SSH / FTP.
	if _, settings := e.get(t, "/admin/settings/ssh"); !strings.Contains(settings, `data-ftps-accounts="2"`) {
		t.Fatal("colonne des comptes FTPS")
	}
	// Suppression (jeton propre) ; le compte principal n'a pas de bouton de suppression.
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"><input type="hidden" name="_action" value="ftp-account-delete">`).FindStringSubmatch(body)
	if tok == nil {
		t.Fatal("jeton de suppression absent")
	}
	main := body[strings.Index(body, `data-ftp-account="example.ftp"`):]
	if main = main[:strings.Index(main, "</tr>")]; strings.Contains(main, "ftp-account-delete") {
		t.Fatal("compte principal supprimable")
	}
	resp, _ = e.postForm(t, page, url.Values{"_token": {tok[1]}, "_action": {"ftp-account-delete"}, "ftpAccount": {"graphiste"}})
	if resp.StatusCode != 302 {
		t.Fatalf("suppression : %d", resp.StatusCode)
	}
	if _, body = e.get(t, page); strings.Contains(body, `data-ftp-account="example.graphiste"`) {
		t.Fatal("compte encore listé")
	}
	var events []string
	rows, _ := e.p.DB.Query(`SELECT event_name FROM event WHERE event_name LIKE 'SITE_FTP_ACCOUNT_%' ORDER BY id`)
	for rows.Next() {
		var n string
		rows.Scan(&n)
		events = append(events, n)
	}
	rows.Close()
	if strings.Join(events, ",") != "SITE_FTP_ACCOUNT_ADD,SITE_FTP_ACCOUNT_PASSWORD,SITE_FTP_ACCOUNT_DIRECTORY,SITE_FTP_ACCOUNT_DELETE" {
		t.Fatalf("journal : %v", events)
	}
	// FTP fermé au site : plus de bloc des comptes.
	e.p.DB.Exec(`UPDATE w3panel_site_access SET ftp = 'off'`)
	if _, body = e.get(t, page); strings.Contains(body, "data-ftp-accounts") {
		t.Fatal("bloc des comptes avec le FTP fermé")
	}
}
