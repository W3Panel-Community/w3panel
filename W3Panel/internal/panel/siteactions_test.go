package panel

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/filemanager"
	"w3panel/internal/siteshell"
	"w3panel/internal/system"
)

// siteActionsToken : jeton CSRF de la carte Custom actions (G-404).
func siteActionsToken(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`<input type="hidden" name="_token" value="([^"]+)">\s*<input type="hidden" name="action" value="add">`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("formulaire d'ajout d'une action absent")
	}
	return m[1]
}

// siteActionRunToken : jeton CSRF du lancement d'une action, dans sa fenêtre.
func siteActionRunToken(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`<input type="hidden" name="_token" value="([^"]+)">\s*<input type="hidden" name="back"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("formulaire de lancement d'une action absent")
	}
	return m[1]
}

// G-404 : actions personnalisées d'un site. L'administrateur (et le gestionnaire) les écrit dans
// l'onglet Settings ; elles s'affichent dans le menu burger et les tuiles de toutes les sections
// du site ; le client les voit et les lance, sans pouvoir les changer ni voir leurs commandes ;
// lancement par « w3panel-root shell run » en arrière-plan, une exécution à la fois ; un
// bouton ne vaut que pour son site.
func TestSiteActions(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	e.p.System = fake
	e.p.siteActionWait = func(done <-chan struct{}) { <-done }
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	bobID := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	siteID := e.seedSite(t)
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bobID, siteID)
	res, _ := e.p.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'other.test', '', 'other', 0, '', 0, 0)`)
	otherID, _ := res.LastInsertId()
	e.login(t, "admin", "admin123!")

	// Sans action : carte vide, bouton du menu masqué tant que les onglets tiennent.
	_, body := e.get(t, "/site/www.example.test/settings")
	if !strings.Contains(body, `id="site-actions"`) || !strings.Contains(body, "No custom action yet.") || !strings.Contains(body, "0 / 20") {
		t.Fatal("carte Custom actions absente ou incomplète")
	}
	if strings.Contains(body, "data-site-nav-actions") || strings.Contains(body, "data-site-action=") {
		t.Fatal("actions dans la navigation sans aucune action")
	}
	tok := siteActionsToken(t, body)

	// Jeton faux : refusé.
	if resp, _ := e.postForm(t, "/site/www.example.test/actions", url.Values{"_token": {"faux"}, "action": {"add"}, "label": {"x"}, "commands": {"ls"}}); resp.StatusCode != 403 {
		t.Fatalf("jeton faux : %d", resp.StatusCode)
	}
	// Saisie refusée : onglet réaffiché, fenêtre rouverte avec la saisie et le motif.
	resp, page := e.postForm(t, "/site/www.example.test/actions", url.Values{"_token": {tok}, "action": {"add"}, "label": {"Vider le cache"}, "directory": {"../other"}, "commands": {"php artisan cache:clear"}})
	if resp.StatusCode != 422 || !strings.Contains(page, `id="site-action-new" aria-labelledby="site-action-new-title" data-dialog-show`) ||
		!strings.Contains(page, "without “..”") || !strings.Contains(page, `value="../other"`) || !strings.Contains(page, ">php artisan cache:clear</textarea>") {
		t.Fatalf("saisie refusée : %d", resp.StatusCode)
	}
	resp, _ = e.postForm(t, "/site/www.example.test/actions", url.Values{"_token": {tok}, "action": {"add"}, "label": {"Vider le cache"}, "directory": {"htdocs/app"}, "commands": {"php artisan cache:clear"}})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/settings#site-actions" {
		t.Fatalf("ajout : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	var id string
	e.p.DB.QueryRow(`SELECT id FROM w3panel_site_action WHERE site_id = ?`, siteID).Scan(&id)
	if id == "" {
		t.Fatal("action non enregistrée")
	}
	_, body = e.get(t, "/site/www.example.test/settings")
	if !strings.Contains(body, "The action Vider le cache has been added.") || !strings.Contains(body, `data-site-action-item="`+id+`"`) {
		t.Fatal("ajout : message ou ligne absents")
	}

	// Toutes les sections du site : entrée du menu burger (bouton toujours affiché), tuile,
	// fenêtre avec les commandes (gestionnaire) et le bouton de lancement.
	for _, tab := range []string{"settings", "vhost", "databases", "cron-jobs", "users", "certificates", "logs"} {
		_, page := e.get(t, "/site/www.example.test/"+tab)
		for _, want := range []string{
			`data-site-nav-actions>`,
			`<button type="button" class="nav-item nav-item-action" data-dialog-open="site-action-` + id + `" data-site-action="` + id + `">`,
			`<button type="button" class="site-nav-card site-nav-card-action" data-dialog-open="site-action-` + id + `"`,
			`<dialog id="site-action-` + id + `"`,
			`action="/site/www.example.test/actions/` + id + `/run"`,
			`<input type="hidden" name="back" value="/site/www.example.test/` + tab + `">`,
			`>php artisan cache:clear</pre>`,
			`/home/example/htdocs/app`,
			`class="btn btn-action"`,
		} {
			if !strings.Contains(page, want) {
				t.Errorf("%s : absent %q", tab, want)
			}
		}
	}
	// Un autre site ne montre pas ce bouton.
	if _, page := e.get(t, "/site/other.test/settings"); strings.Contains(page, "Vider le cache") {
		t.Fatal("bouton affiché sur un autre site")
	}

	// Modification.
	if resp, _ := e.postForm(t, "/site/www.example.test/actions", url.Values{"_token": {tok}, "action": {"update"}, "id": {id}, "label": {"Cache"}, "directory": {""}, "commands": {"php artisan optimize:clear"}}); resp.StatusCode != 302 {
		t.Fatalf("modification : %d", resp.StatusCode)
	}
	// Bouton d'un autre site modifié depuis cette adresse : rien.
	e.p.DB.Exec(`INSERT INTO w3panel_site_action (site_id, label, directory, commands, created_at, updated_at) VALUES (?, 'Autre', '', 'ls', '2026-12-05 00:00:00', '2026-12-05 00:00:00')`, otherID)
	var otherAction string
	e.p.DB.QueryRow(`SELECT id FROM w3panel_site_action WHERE site_id = ?`, otherID).Scan(&otherAction)
	e.postForm(t, "/site/www.example.test/actions", url.Values{"_token": {tok}, "action": {"update"}, "id": {otherAction}, "label": {"Pirate"}, "commands": {"id"}})
	var label string
	e.p.DB.QueryRow(`SELECT label FROM w3panel_site_action WHERE id = ?`, otherAction).Scan(&label)
	if label != "Autre" {
		t.Fatalf("bouton d'un autre site modifié : %q", label)
	}

	// Client : voit et lance ; ne gère pas, ne voit pas les commandes.
	bob := e.otherClient()
	bob.login(t, "bob", "bob12345!")
	_, page = bob.get(t, "/site/www.example.test/cron-jobs")
	if strings.Contains(page, `id="site-actions"`) || strings.Contains(page, "optimize:clear") || !strings.Contains(page, `data-site-action="`+id+`"`) {
		t.Fatal("client : carte de gestion ou commandes visibles, ou bouton absent")
	}
	if _, settings := bob.get(t, "/site/www.example.test/settings"); strings.Contains(settings, `id="site-actions"`) {
		t.Fatal("client : carte de gestion dans Settings")
	}
	if resp, _ := bob.postForm(t, "/site/www.example.test/actions", url.Values{"_token": {tok}, "action": {"add"}, "label": {"x"}, "commands": {"id"}}); resp.StatusCode != 403 {
		t.Fatalf("client : gestion %d", resp.StatusCode)
	}
	runTok := siteActionRunToken(t, page)
	fake.Responses["shell run"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"code":0,"output":"\u001b[32mCache cleared\u001b[0m\n","durationMs":1200}`)}}
	resp, _ = bob.postForm(t, "/site/www.example.test/actions/"+id+"/run", url.Values{"_token": {runTok}, "back": {"/site/www.example.test/cron-jobs"}})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/cron-jobs?site-action="+id {
		t.Fatalf("lancement : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	var calls []system.Cmd
	for _, c := range fake.Snapshot() {
		if c.Name == "shell run" {
			calls = append(calls, c)
		}
	}
	if len(calls) != 1 || calls[0].Program != system.ProgRoot || calls[0].As != system.AsRoot || strings.Join(calls[0].Args, " ") != "shell run" {
		t.Fatalf("appels : %+v", calls)
	}
	var req siteshell.Request
	if err := json.Unmarshal(calls[0].Stdin, &req); err != nil || req.Account != "example" || req.Dir != "" || req.Commands != "php artisan optimize:clear" || req.TimeoutSec != 600 {
		t.Fatalf("demande : %+v %v", req, err)
	}
	_, page = bob.get(t, "/site/www.example.test/cron-jobs?site-action="+id)
	for _, want := range []string{"The action Cache has started.", `<dialog id="site-action-` + id + `" aria-labelledby="site-action-` + id + `-title" data-dialog-show`,
		`data-site-action-state="success"`, "Succeeded", "data-site-action-output>Cache cleared</pre>", " · bob"} {
		if !strings.Contains(page, want) {
			t.Errorf("après le lancement : absent %q", want)
		}
	}
	var events int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name IN ('SITE_ACTION_RUN', 'SITE_ACTION_DONE')`).Scan(&events)
	if events != 2 {
		t.Errorf("journal d'audit : %d événements", events)
	}

	// Déjà en cours : refusé, rien n'est lancé ; la fenêtre propose d'actualiser.
	e.p.DB.Exec(`UPDATE w3panel_site_action SET last_state = 'running', last_started_at = ? WHERE id = ?`, e.p.Now().UTC().Format("2006-01-02 15:04:05"), id)
	bob.postForm(t, "/site/www.example.test/actions/"+id+"/run", url.Values{"_token": {runTok}, "back": {"/site/www.example.test/logs"}})
	_, page = bob.get(t, "/site/www.example.test/logs?site-action="+id)
	if !strings.Contains(page, "The action Cache is already running.") || !strings.Contains(page, `href="/site/www.example.test/logs?site-action=`+id+`"`) {
		t.Fatal("lancement pendant une exécution : message ou actualisation absents")
	}
	if n := shellRuns(fake); n != 1 {
		t.Fatalf("relancé pendant une exécution : %d lancements", n)
	}
	e.p.DB.Exec(`UPDATE w3panel_site_action SET last_state = 'success' WHERE id = ?`, id)

	// Adresse de retour hors du site : onglet Settings.
	resp, _ = bob.postForm(t, "/site/www.example.test/actions/"+id+"/run", url.Values{"_token": {runTok}, "back": {"https://evil.test/site/www.example.test/x"}})
	if resp.Header.Get("Location") != "/site/www.example.test/settings?site-action="+id {
		t.Fatalf("retour : %s", resp.Header.Get("Location"))
	}
	// Bouton d'un autre site, lancé par l'adresse de ce site : introuvable ; jeton faux : refusé ;
	// site interdit au client : retour à l'accueil. Rien n'est lancé.
	before := shellRuns(fake)
	if resp, _ := bob.postForm(t, "/site/www.example.test/actions/"+otherAction+"/run", url.Values{"_token": {runTok}}); resp.StatusCode != 404 {
		t.Fatalf("bouton d'un autre site : %d", resp.StatusCode)
	}
	if resp, _ := bob.postForm(t, "/site/www.example.test/actions/"+id+"/run", url.Values{"_token": {"faux"}}); resp.StatusCode != 403 {
		t.Fatalf("jeton faux : %d", resp.StatusCode)
	}
	if resp, _ := bob.postForm(t, "/site/other.test/actions/"+otherAction+"/run", url.Values{"_token": {runTok}}); resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
		t.Fatalf("site interdit : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if shellRuns(fake) != before {
		t.Fatal("lancé malgré un refus")
	}

	// Suppression.
	if resp, _ := e.postForm(t, "/site/www.example.test/actions", url.Values{"_token": {tok}, "action": {"delete"}, "id": {id}}); resp.StatusCode != 302 {
		t.Fatalf("suppression : %d", resp.StatusCode)
	}
	if _, page := e.get(t, "/site/www.example.test/settings"); !strings.Contains(page, "The action Cache has been deleted.") || strings.Contains(page, `data-site-action="`+id+`"`) {
		t.Fatal("suppression : message absent ou bouton resté")
	}
}

func shellRuns(f *system.Fake) int {
	n := 0
	for _, c := range f.Snapshot() {
		if c.Name == "shell run" {
			n++
		}
	}
	return n
}

// G-406 : le dossier de travail se choisit dans un select : htdocs, puis ses sous-dossiers sur
// deux niveaux, lus sous le compte du site (liens et dossiers cachés exclus par find) ; dossier
// du site choisi par défaut pour un nouveau bouton ; un dossier non proposé (ou vide : dossier du
// site lui-même) revient en « Other directory » avec sa saisie.
func TestSiteActionDirectories(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{
		filemanager.DirsCommand: {Result: system.Result{Stdout: []byte("public/css\x00public\x00public-old\x00bad name\x00app\x00")}},
	}}
	e.p.System = fake
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	siteID := e.seedSite(t)
	e.login(t, "admin", "admin123!")

	_, body := e.get(t, "/site/www.example.test/settings")
	var find *system.Cmd
	for _, c := range fake.Snapshot() {
		if c.Name == filemanager.DirsCommand {
			find = &c
		}
	}
	if find == nil || find.As != "example" || strings.Join(find.Args, " ") != `-H /home/example/htdocs -mindepth 1 -maxdepth 2 -name .* -prune -o -type d -printf %P\0` {
		t.Fatalf("liste des dossiers : %+v", find)
	}
	sel := regexp.MustCompile(`(?s)<select id="site-action-new-directory-choice" name="directoryChoice"[^>]*>(.*?)</select>`).FindStringSubmatch(body)
	if sel == nil {
		t.Fatal("select des dossiers absent")
	}
	var opts []string
	for _, m := range regexp.MustCompile(`<option value="([^"]+)"( selected)?>`).FindAllStringSubmatch(sel[1], -1) {
		opts = append(opts, m[1]+m[2])
	}
	// Ordre de l'arbre ; « bad name » écarté ; dossier du site (racine web public) par défaut.
	if got := strings.Join(opts, ","); got != "htdocs,htdocs/app,htdocs/public selected,htdocs/public/css,htdocs/public-old,custom" {
		t.Fatalf("options : %s", got)
	}

	tok := siteActionsToken(t, body)
	post := func(choice, dir string) {
		t.Helper()
		resp, _ := e.postForm(t, "/site/www.example.test/actions", url.Values{"_token": {tok}, "action": {"add"}, "label": {"A" + choice}, "directoryChoice": {choice}, "directory": {dir}, "commands": {"ls"}})
		if resp.StatusCode != 302 {
			t.Fatalf("ajout %q : %d", choice, resp.StatusCode)
		}
	}
	post("htdocs/public/css", "ignoré") // le champ libre ne compte qu'avec « Other directory »
	post("custom", "htdocs/absent")
	post("custom", "")
	rows, _ := e.p.DB.Query(`SELECT directory FROM w3panel_site_action WHERE site_id = ? ORDER BY id`, siteID)
	var dirs []string
	for rows.Next() {
		var d string
		rows.Scan(&d)
		dirs = append(dirs, d)
	}
	rows.Close()
	if strings.Join(dirs, "|") != "htdocs/public/css|htdocs/absent|" {
		t.Fatalf("dossiers enregistrés : %q", dirs)
	}
	// Choix forgé : contrôlé comme une saisie.
	resp, page := e.postForm(t, "/site/www.example.test/actions", url.Values{"_token": {tok}, "action": {"add"}, "label": {"X"}, "directoryChoice": {"../etc"}, "commands": {"ls"}})
	if resp.StatusCode != 422 || !strings.Contains(page, "without “..”") {
		t.Fatalf("choix forgé : %d", resp.StatusCode)
	}

	// Fenêtres de modification : dossier proposé sélectionné, sinon « Other directory » et sa saisie.
	_, body = e.get(t, "/site/www.example.test/settings")
	for i, want := range []struct{ choice, custom string }{{"htdocs/public/css", ""}, {"custom", "htdocs/absent"}, {"custom", ""}} {
		var id string
		e.p.DB.QueryRow(`SELECT id FROM w3panel_site_action WHERE site_id = ? ORDER BY id LIMIT 1 OFFSET ?`, siteID, i).Scan(&id)
		d := regexp.MustCompile(`(?s)<dialog id="site-action-edit-` + id + `".*?</dialog>`).FindString(body)
		if !strings.Contains(d, `<option value="`+want.choice+`" selected>`) || !strings.Contains(d, `name="directory" value="`+want.custom+`"`) {
			t.Fatalf("fenêtre %d : choix %q, saisie %q attendus", i, want.choice, want.custom)
		}
	}

	// htdocs absent ou illisible (find sans sortie, code 1) : seul « Other directory ».
	fake.Responses[filemanager.DirsCommand] = system.FakeResponse{Result: system.Result{Code: 1}}
	_, body = e.get(t, "/site/www.example.test/settings")
	sel = regexp.MustCompile(`(?s)<select id="site-action-new-directory-choice" name="directoryChoice"[^>]*>(.*?)</select>`).FindStringSubmatch(body)
	if sel == nil || strings.Count(sel[1], "<option") != 1 || !strings.Contains(sel[1], `<option value="custom" selected>`) {
		t.Fatal("htdocs absent : seul « Other directory » attendu")
	}
}

// G-409 : état d'un lancement lu par la fenêtre ouverte (suivi automatique). JSON pour qui a
// accès au site ; bouton d'un autre site, inconnu ou site interdit : 404 ; fenêtre d'une action
// en cours : adresses du suivi, phrase du suivi cachée et lien Refresh en secours.
func TestSiteActionStatus(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.addUser(t, "eve", "eve12345!", account.RoleUser, false, "EEEEEEEEEEEEEEEE")
	siteID := e.seedSite(t)
	res, _ := e.p.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'other.test', '', 'other', 0, '', 0, 0)`)
	otherID, _ := res.LastInsertId()
	now := e.p.Now().UTC().Format("2006-01-02 15:04:05")
	add := func(site int64, label string) string {
		res, err := e.p.DB.Exec(`INSERT INTO w3panel_site_action (site_id, label, directory, commands, created_at, updated_at, last_state, last_started_at, last_user)
			VALUES (?, ?, '', 'ls', ?, ?, 'running', ?, 'admin')`, site, label, now, now, now)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		return strconv.FormatInt(id, 10)
	}
	id, otherAction := add(siteID, "Build"), add(otherID, "Autre")
	status := func(c *env, path string) (int, map[string]any) {
		t.Helper()
		resp, body := c.get(t, path)
		var m map[string]any
		if resp.StatusCode == 200 {
			if ct := resp.Header.Get("Content-Type"); ct != "application/json" || resp.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("%s : en-têtes %q", path, ct)
			}
			if err := json.Unmarshal([]byte(body), &m); err != nil {
				t.Fatalf("%s : %v", path, err)
			}
		}
		return resp.StatusCode, m
	}
	e.login(t, "admin", "admin123!")

	code, m := status(e, "/site/www.example.test/actions/"+id+"/status")
	if code != 200 || m["ok"] != true || m["state"] != "running" || m["running"] != true || m["output"] != nil {
		t.Fatalf("en cours : %d %v", code, m)
	}
	_, page := e.get(t, "/site/www.example.test/logs?site-action="+id)
	for _, want := range []string{
		`data-status-url="/site/www.example.test/actions/` + id + `/status" data-page-url="/site/www.example.test/logs?site-action=` + id + `"`,
		`data-site-action-state="running"`,
		`data-site-action-wait="manual">The action is running (10 minutes at most). Refresh to see its result.</p>`,
		`data-site-action-wait="auto" hidden>`,
		`The action is running (10 minutes at most). Its result will appear here when it ends.</p>`,
		`href="/site/www.example.test/logs?site-action=` + id + `" data-site-action-refresh>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("fenêtre en cours : absent %q", want)
		}
	}
	e.p.DB.Exec(`UPDATE w3panel_site_action SET last_state = 'failure', last_finished_at = ?, last_output = 'boom' WHERE id = ?`, now, id)
	if code, m := status(e, "/site/www.example.test/actions/"+id+"/status"); code != 200 || m["state"] != "failure" || m["running"] != false {
		t.Fatalf("terminée : %d %v", code, m)
	}
	// Terminée : plus de suivi dans la fenêtre.
	if _, page := e.get(t, "/site/www.example.test/logs?site-action="+id); strings.Contains(page, "data-site-action-wait") || strings.Contains(page, "data-site-action-refresh") {
		t.Fatal("fenêtre terminée : suivi encore proposé")
	}
	// Lancement trop ancien : interrompu, plus en cours.
	e.p.DB.Exec(`UPDATE w3panel_site_action SET last_state = 'running', last_started_at = '2020-01-01 00:00:00' WHERE id = ?`, id)
	if code, m := status(e, "/site/www.example.test/actions/"+id+"/status"); code != 200 || m["state"] != "interrupted" || m["running"] != false {
		t.Fatalf("interrompue : %d %v", code, m)
	}
	for _, path := range []string{
		"/site/www.example.test/actions/" + otherAction + "/status", // bouton d'un autre site
		"/site/www.example.test/actions/999/status",
		"/site/www.example.test/actions/abc/status",
		"/site/www.example.test/actions/0/status",
	} {
		if code, _ := status(e, path); code != 404 {
			t.Errorf("%s : %d", path, code)
		}
	}
	// Client sans accès au site : rien.
	eve := e.otherClient()
	eve.login(t, "eve", "eve12345!")
	if code, m := status(eve, "/site/www.example.test/actions/"+id+"/status"); code == 200 {
		t.Fatalf("client sans accès : %v", m)
	}
}
