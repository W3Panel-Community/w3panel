package panel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/account"
	"w3panel/internal/sitelock"
	"w3panel/internal/system"
)

// G-250 : bouton de l'explorateur de fichiers qui passe un site d'avant G-239 aux droits 640 et
// 750. Bandeau seulement pour un site pas encore converti ; bouton pour l'administrateur
// seulement ; simulation sans rien changer ; conversion en arrière-plan, résultat montré une fois.
func TestSiteConversionButton(t *testing.T) {
	e := setup(t)
	run := &system.Fake{Responses: map[string]system.FakeResponse{}}
	e.p.System = run
	e.p.siteHTTPStatus = func(context.Context, string, string) (int, error) { return 200, nil }
	groups := filepath.Join(t.TempDir(), "group")
	// nginx encore membre du groupe du site : modèle d'avant.
	os.WriteFile(groups, []byte("example:x:1001:www-data\n"), 0o644)
	e.p.webAccessGroupFile = groups
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.addUser(t, "gestion", "gestion123!", account.RoleSiteManager, false, "QRSTUVWXYZ234567")
	e.seedSite(t)
	const fm = "/site/www.example.test/file-manager"
	const conv = fm + "/permissions"

	// Gestionnaire de sites : bandeau sans bouton, page de conversion refusée.
	e.login(t, "gestion", "gestion123!")
	_, body := e.get(t, fm)
	if !strings.Contains(body, `data-site-model="old"`) || strings.Contains(body, "data-site-model-convert") || !strings.Contains(body, "An administrator can convert it.") {
		t.Fatalf("gestionnaire :\n%s", body)
	}
	if resp, _ := e.get(t, conv); resp.StatusCode != 302 {
		t.Fatalf("page de conversion pour un gestionnaire : %d", resp.StatusCode)
	}
	e.get(t, "/logout")

	e.login(t, "admin", "admin123!")
	_, body = e.get(t, fm)
	if !strings.Contains(body, `data-site-model="old"`) || !strings.Contains(body, `href="`+conv+`" data-site-model-convert`) {
		t.Fatalf("administrateur, bandeau :\n%s", body)
	}
	// Simulation : rien d'écrit, seulement des lectures sous le compte du site.
	run.Calls = nil
	_, body = e.get(t, conv)
	for _, want := range []string{"data-conversion-plan", "nginx will read the site through ACLs", ".ssh and .gnupg folders in 700", "data-conversion-confirm"} {
		if !strings.Contains(body, want) {
			t.Errorf("simulation, absent : %q", want)
		}
	}
	for _, c := range run.Snapshot() {
		if c.As == system.AsRoot {
			t.Errorf("simulation : commande root %s %v", c.Program, c.Args)
		}
	}
	// Conversion : jeton exigé ; lancée en arrière-plan, puis résultat montré une fois.
	if resp, _ := e.postForm(t, conv, url.Values{"_token": {"faux"}}); resp.StatusCode != 403 {
		t.Fatalf("jeton faux : %d", resp.StatusCode)
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	run.OnRun = func(c system.Cmd) {
		// nginx sorti du groupe par w3panel-root : le fichier d'essai le reflète.
		if strings.Join(c.Args, " ") == "account web-ungroup example" || strings.Contains(strings.Join(c.Args, " "), "web-ungroup") {
			os.WriteFile(groups, []byte("example:x:1001:\n"), 0o644)
		}
	}
	resp, _ := e.postForm(t, conv, url.Values{"_token": {tok[1]}})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != fm {
		t.Fatalf("lancement : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if !e.p.conversions.isRunning("www.example.test") || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, body = e.get(t, fm)
	if !strings.Contains(body, `data-site-model="done"`) || !strings.Contains(body, "files are in 640 and folders in 750") {
		t.Fatalf("résultat :\n%s", body)
	}
	got := strings.Join(rootArgs(run), "|")
	for _, want := range []string{"web-ungroup", "service reload nginx"} {
		if !strings.Contains(got, want) {
			t.Errorf("conversion sans %q : %s", want, got)
		}
	}
	// Résultat montré une fois seulement.
	if _, body = e.get(t, fm); strings.Contains(body, `data-site-model="done"`) {
		t.Fatal("résultat montré deux fois")
	}
	var events []string
	rows, _ := e.p.DB.Query(`SELECT event_name FROM event WHERE event_name LIKE 'SITE_PERMISSIONS_%' ORDER BY id`)
	for rows.Next() {
		var n string
		rows.Scan(&n)
		events = append(events, n)
	}
	rows.Close()
	if strings.Join(events, ",") != "SITE_PERMISSIONS_CONVERT,SITE_PERMISSIONS_CONVERT_DONE" {
		t.Fatalf("journal : %v", events)
	}
}

// Site converti (G-250, règle de l'utilisateur du 25 nov. 2026 : plafond 640 et 750) : plus de
// bandeau ; l'aide des permissions annonce le plafond ; un changement de permissions dans
// l'explorateur relance tout de suite la pose des droits, qui baisse ce qui dépasse.
func TestConvertedSiteCapsPermissions(t *testing.T) {
	e, run := fmEnv(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "group"), []byte("example:x:1001:\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "passwd"), []byte("example:x:1001:1001:umask=027:/home/example:/bin/bash\n"), 0o644)
	e.p.webAccessGroupFile, e.p.passwdFile = filepath.Join(dir, "group"), filepath.Join(dir, "passwd")
	e.p.DB.Exec(`DELETE FROM ftp_user`) // comptes d'avant retirés : site converti
	e.p.DB.Exec(`DELETE FROM ssh_user`)
	_, page := e.get(t, "/site/www.example.test/file-manager")
	if strings.Contains(page, "data-site-model=") || !strings.Contains(page, "data-mode-cap") || strings.Contains(page, "Usual values: 644 for files") {
		t.Fatalf("site converti :\n%s", page)
	}
	token := regexp.MustCompile(`data-csrf="([^"]+)"`).FindStringSubmatch(page)[1]
	req, _ := http.NewRequest("POST", e.srv.URL+"/site/www.example.test/file-manager/backend/permissions", strings.NewReader(url.Values{"id": {"/htdocs"}, "permissions": {"755"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", token)
	run.Calls = nil
	resp, err := e.c.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("permissions : %v %v", resp, err)
	}
	resp.Body.Close()
	var names []string
	for _, c := range run.Snapshot() {
		names = append(names, c.Name)
	}
	got := strings.Join(names, "|")
	if !strings.Contains(got, "accès de nginx par ACL") || strings.Index(got, "accès de nginx par ACL") < strings.Index(got, "chmod") && strings.Contains(got, "chmod") {
		t.Fatalf("pose des droits après le changement : %s", got)
	}
	for _, c := range run.Snapshot() {
		if c.Name == "accès de nginx par ACL" && (len(c.Args) < 6 || c.Args[5] != "1") {
			t.Fatalf("site converti posé sans le plafond : %v", c.Args)
		}
	}
}

// waitConversion attend la fin d'une conversion lancée en arrière-plan.
func waitConversion(t *testing.T, e *env, domain string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for e.p.conversions.isRunning(domain) {
		if time.Now().After(deadline) {
			t.Fatal("conversion jamais finie")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// G-261 (LP-AUDIT-161) : le résultat de la conversion est gardé en base ; un gestionnaire ne le
// voit ni ne le consomme (texte de l'erreur compris), l'administrateur le voit une fois. Une
// conversion restée « en cours » après un redémarrage du panneau est montrée interrompue.
// G-258 (LP-AUDIT-152) : verrou du site pris ailleurs, la conversion échoue sans rien lancer ;
// un panic de la conversion donne un échec, le panneau répond toujours.
func TestSiteConversionResultKeptForAdmins(t *testing.T) {
	e := setup(t)
	run := &system.Fake{Responses: map[string]system.FakeResponse{}}
	e.p.System = run
	e.p.siteHTTPStatus = func(context.Context, string, string) (int, error) { return 200, nil }
	groups := filepath.Join(t.TempDir(), "group")
	os.WriteFile(groups, []byte("example:x:1001:www-data\n"), 0o644)
	e.p.webAccessGroupFile = groups
	oldDir := sitelock.Dir
	sitelock.Dir = t.TempDir()
	t.Cleanup(func() { sitelock.Dir = oldDir })
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.addUser(t, "gestion", "gestion123!", account.RoleSiteManager, false, "QRSTUVWXYZ234567")
	e.seedSite(t)
	const fm = "/site/www.example.test/file-manager"
	const conv = fm + "/permissions"
	launch := func() {
		t.Helper()
		_, body := e.get(t, conv)
		tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)
		if resp, _ := e.postForm(t, conv, url.Values{"_token": {tok[1]}}); resp.StatusCode != 302 {
			t.Fatalf("lancement : %d", resp.StatusCode)
		}
		waitConversion(t, e, "www.example.test")
	}

	// Verrou du site tenu par une autre opération : échec, aucune commande root.
	unlock, err := sitelock.Lock(context.Background(), "example", 0) // verrou par le compte (G-358)
	if err != nil {
		t.Fatal(err)
	}
	e.login(t, "admin", "admin123!")
	run.Calls = nil
	launch()
	unlock()
	for _, c := range run.Snapshot() {
		if c.As == system.AsRoot {
			t.Fatalf("commande root malgré le verrou : %s %v", c.Name, c.Args)
		}
	}
	var status, msg, user string
	e.p.DB.QueryRow(`SELECT status, error, user_name FROM w3panel_site_operation`).Scan(&status, &msg, &user)
	if status != "failed" || !strings.Contains(msg, "another operation is running") || user != "admin" {
		t.Fatalf("verrou pris : %q %q %q", status, msg, user)
	}
	// Un gestionnaire ne voit pas le résultat et ne le consomme pas.
	e.get(t, "/logout")
	e.login(t, "gestion", "gestion123!")
	if _, body := e.get(t, fm); strings.Contains(body, `data-site-model="failed"`) || strings.Contains(body, "another operation is running") {
		t.Fatalf("résultat montré à un gestionnaire :\n%s", body)
	}
	e.get(t, "/logout")
	e.login(t, "admin", "admin123!")
	if _, body := e.get(t, fm); !strings.Contains(body, `data-site-model="failed"`) || !strings.Contains(body, "another operation is running") {
		t.Fatalf("résultat absent pour l'administrateur :\n%s", body)
	}
	if _, body := e.get(t, fm); strings.Contains(body, `data-site-model="failed"`) {
		t.Fatal("résultat montré deux fois")
	}

	// Panic pendant la conversion : échec enregistré, panneau vivant.
	run.OnRun = func(c system.Cmd) {
		if c.As == system.AsRoot {
			panic("essai")
		}
	}
	launch()
	run.OnRun = nil
	e.p.DB.QueryRow(`SELECT status, error FROM w3panel_site_operation`).Scan(&status, &msg)
	if status != "failed" || !strings.Contains(msg, "internal error: essai") {
		t.Fatalf("panic : %q %q", status, msg)
	}
	if resp, _ := e.get(t, fm); resp.StatusCode != 200 {
		t.Fatalf("panneau après le panic : %d", resp.StatusCode)
	}

	// Redémarrage pendant une conversion : ligne « running » sans conversion dans ce processus.
	e.p.DB.Exec(`UPDATE w3panel_site_operation SET status = 'running', error = '', dismissed_at = NULL, finished_at = NULL`)
	if _, body := e.get(t, fm); !strings.Contains(body, `data-site-model="failed"`) || !strings.Contains(body, "the panel restarted during the conversion") {
		t.Fatalf("conversion interrompue :\n%s", body)
	}
	e.p.DB.QueryRow(`SELECT status FROM w3panel_site_operation`).Scan(&status)
	if status != "interrupted" {
		t.Fatalf("statut : %q", status)
	}
}

// G-263 (LP-AUDIT-155) : un ancien compte SFTP enfermé a une clé ; la page de conversion
// propose de la reprendre (case), et la clé n'est donnée au compte du site que si la case est
// cochée.
func TestSiteConversionSFTPKeysNeedConfirmation(t *testing.T) {
	for _, keep := range []bool{false, true} {
		e := setup(t)
		run := &system.Fake{Responses: map[string]system.FakeResponse{}}
		e.p.System = run
		e.p.siteHTTPStatus = func(context.Context, string, string) (int, error) { return 200, nil }
		groups := filepath.Join(t.TempDir(), "group")
		os.WriteFile(groups, []byte("example:x:1001:www-data\n"), 0o644)
		e.p.webAccessGroupFile = groups
		run.OnRun = func(c system.Cmd) {
			if strings.Contains(strings.Join(c.Args, " "), "web-ungroup") {
				os.WriteFile(groups, []byte("example:x:1001:\n"), 0o644)
			}
		}
		e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
		siteID := e.seedSite(t)
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		pk, _ := ssh.NewPublicKey(pub)
		key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " carol@poste"
		e.p.DB.Exec(`INSERT INTO w3panel_sftp_user (site_id, created_at, updated_at, user_name, ssh_keys) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'carol-sftp', ?)`, siteID, key)
		e.login(t, "admin", "admin123!")
		const conv = "/site/www.example.test/file-manager/permissions"
		_, body := e.get(t, conv)
		if !strings.Contains(body, "data-conversion-sftp-keys") || !strings.Contains(body, "will NOT be moved unless you tick the box below") {
			t.Fatalf("case absente :\n%s", body)
		}
		tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)
		form := url.Values{"_token": {tok[1]}}
		if keep {
			form.Set("keepSftpKeys", "1")
		}
		e.postForm(t, conv, form)
		waitConversion(t, e, "www.example.test")
		var keys string
		e.p.DB.QueryRow(`SELECT COALESCE((SELECT ssh_keys FROM w3panel_site_login WHERE site_id = ?), '')`, siteID).Scan(&keys)
		if strings.Contains(keys, "carol@poste") != keep {
			t.Fatalf("case cochée %v : clés du compte du site %q", keep, keys)
		}
	}
}
