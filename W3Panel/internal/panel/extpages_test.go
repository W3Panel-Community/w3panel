package panel

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule"
	"w3panel/internal/extpage"
)

const extPagesManifest = `{"manifest_version":1,"id":"demo","name":"Demo","description":{"en":"Demo."},"version":"1.0.0","min_w3panel_version":"0.50.0",
"architecture":["amd64"],"protocol":{"min":1,"max":1},"ui":{"min":1,"max":1},"entrypoint":"bin/demo","permissions":["sites.create"],"vhost_templates":["Generic"],
"hooks":[{"type":"new_site_card","label":{"en":"Create a <i>demo</i>","fr":"Créer une démo"},"badge":"DMO","route":"create","roles":["admin","site_manager"]}]}`

const extPagesForm = `{"ui":1,"title":"Titre <script>x</script>","blocks":[
{"type":"heading","text":"H <b>","level":3},{"type":"text","text":"T <b>"},{"type":"alert","level":"danger","text":"A <b>"},
{"type":"badge","level":"success","text":"B <b>"},{"type":"code","text":"C <b>"},{"type":"keyvalue","items":[{"label":"K <b>","value":"V <b>"}]},
{"type":"table","columns":["Col <b>"],"rows":[{"cells":["Cell <b>"],"actions":[{"action":"drop","label":"Drop <b>","value":"42","confirm":"Sûr \"<b>\" ?"}]}]},
{"type":"button","action":"ping","label":"Ping"},{"type":"link","page":"installed","label":"Suite"},{"type":"link","page":"ailleurs","label":"Perdu"},
{"type":"form","id":"create","submit":"Go <b>","fields":[
{"type":"text","name":"domain","label":"Domaine <b>","help":"Aide <b>","required":true,"value":"\"><script>y</script>"},
{"type":"password","name":"pass","label":"Mot de passe"},
{"type":"toggle","name":"send","label":"Envoyer","shows":["mail"]},{"type":"email","name":"mail","label":"E-mail"},
{"type":"select","name":"v","label":"Version","options":[{"value":"1","label":"Un <b>"}]},
{"type":"number","name":"n","label":"Nombre","min":0,"max":9},{"type":"checkbox","name":"ok","label":"OK"},{"type":"textarea","name":"note","label":"Note"}]}]}`

type extPagesWorld struct {
	*env
	srv      *http.Server
	page     string // réponse aux GET
	reply    string // réponse aux POST
	onPost   func(r *http.Request) string
	posts    []string
	requests []*http.Request
}

type fakeExtJobs struct {
	owner int64
	job   ExtJob
	taken bool
}

func (f *fakeExtJobs) Job(_ context.Context, module, job string, user int64) (*ExtJob, error) {
	if module != "demo" || job != "j_1" || user != f.owner {
		return nil, nil
	}
	j := f.job
	return &j, nil
}

func (f *fakeExtJobs) TakeSecret(_ context.Context, _, _, name string, _ int64) (string, bool, error) {
	if f.taken || name != "password" {
		return "", false, nil
	}
	f.taken = true
	return "s3cr<t", true, nil
}

// extPagesSetup : module « demo » installé et activé, qui répond sur un vrai socket.
func extPagesSetup(t *testing.T) *extPagesWorld {
	t.Helper()
	w := &extPagesWorld{page: extPagesForm}
	dir, root := t.TempDir(), t.TempDir()
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	w.srv = &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.requests = append(w.requests, r)
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			w.posts = append(w.posts, string(b))
			if w.onPost != nil {
				w.reply = w.onPost(r)
			}
			io.WriteString(rw, w.reply)
			return
		}
		io.WriteString(rw, w.page)
	})}
	go w.srv.Serve(l)
	t.Cleanup(func() { w.srv.Close() })
	code := root + extmodule.CurrentLink("demo")
	if err := os.MkdirAll(code, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(code+"/module.json", []byte(extPagesManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	w.env = setupWith(t, func(p *Panel) {
		p.ExtFormKey = extpage.Key([]byte("secret d'essai"))
		p.ExtModules = &extmanage.Manager{DB: p.DB, Now: p.Now, Version: "0.51.0", Arch: "amd64", FSRoot: root,
			Client: &extmanage.Client{Socket: func(string) string { return filepath.Join(dir, "s") }}}
	})
	if _, err := w.p.DB.Exec(`INSERT INTO w3panel_extmodule (id, name, version, permissions, installed_at, updated_at) VALUES ('demo', 'Demo', '1.0.0', '["sites.create"]', '2026-12-24 00:00:00', '2026-12-24 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	w.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	return w
}

// formValues : jeton et définition du formulaire « create » de la page.
func (w *extPagesWorld) formValues(t *testing.T, body string) url.Values {
	t.Helper()
	i := strings.Index(body, `id="module-form-create"`)
	if i < 0 {
		t.Fatalf("formulaire absent : %s", body)
	}
	get := func(name string) string {
		return regexp.MustCompile(`name="` + name + `" value="([^"]+)"`).FindStringSubmatch(body[i:])[1]
	}
	return url.Values{"_token": {get("_token")}, "_definition": {get("_definition")}, "v[domain]": {"a.test"}, "v[pass]": {"motdepasse"}, "v[v]": {"1"}, "v[n]": {"3"}}
}

// Lot O4 : carte, page dessinée et textes du module toujours échappés.
func TestModulePageRender(t *testing.T) {
	w := extPagesSetup(t)
	w.login(t, "admin", "admin123!")
	if _, body := w.get(t, newSiteApplications); !strings.Contains(body, `href="/site/new/demo"`) || !strings.Contains(body, "Create a &lt;i&gt;demo") {
		t.Error("carte absente ou non échappée")
	}
	if r, body := w.get(t, "/site/new"); r.StatusCode != 200 || strings.Contains(body, "data-module-card") {
		t.Error("carte d'un module hors de l'onglet Applications")
	}
	resp, body := w.get(t, "/site/new/demo")
	if !strings.Contains(body, `href="`+newSiteApplications+`" class="btn btn-secondary"`) {
		t.Error("retour à l'onglet Applications")
	}
	if resp.StatusCode != 200 || strings.Contains(body, "<script>x") || strings.Contains(body, "<script>y") || strings.Contains(body, "<b>") {
		t.Fatalf("page %d, texte non échappé : %s", resp.StatusCode, body)
	}
	for _, s := range []string{"H &lt;b&gt;", "T &lt;b&gt;", "A &lt;b&gt;", "B &lt;b&gt;", "C &lt;b&gt;", "K &lt;b&gt;", "V &lt;b&gt;", "Col &lt;b&gt;", "Cell &lt;b&gt;", "Drop &lt;b&gt;",
		"Go &lt;b&gt;", "Domaine &lt;b&gt;", "Aide &lt;b&gt;", "Un &lt;b&gt;", `href="/site/installed/demo"`, `data-show-when="module_create_send"`, `type="number"`, `max="9"`, `min="0"`, `maxlength="1000"`} {
		if !strings.Contains(body, s) {
			t.Errorf("%q absent", s)
		}
	}
	if strings.Contains(body, "Perdu") {
		t.Error("lien vers une page inconnue dessiné")
	}
	r := w.requests[len(w.requests)-1]
	if r.URL.Path != "/ui/create" || r.Header.Get("W3P-User-Role") != "admin" || r.Header.Get("W3P-Locale") != "en" || r.Header.Get("W3P-Source") != "panel" ||
		len(r.Header.Get("W3P-Request-Id")) != 32 || r.Header.Get("Cookie") != "" {
		t.Errorf("requête : %s %v", r.URL, r.Header)
	}
}

func TestModulePageActions(t *testing.T) {
	w := extPagesSetup(t)
	w.login(t, "admin", "admin123!")
	const path = "/site/new/demo"
	_, body := w.get(t, path)
	good := func() url.Values { return w.formValues(t, body) }

	// Refus : rien n'arrive au module.
	v := good()
	v.Set("_token", "faux")
	if r, _ := w.postForm(t, path, v); r.StatusCode != http.StatusForbidden {
		t.Errorf("CSRF : %d", r.StatusCode)
	}
	for name, change := range map[string]func(url.Values){
		"non déclaré": func(v url.Values) { v.Set("v[role]", "admin") },
		"modifiée":    func(v url.Values) { v.Set("_definition", "x"+v.Get("_definition")) },
		"absente":     func(v url.Values) { v.Del("_definition") },
	} {
		v := good()
		change(v)
		if r, _ := w.postForm(t, path, v); r.StatusCode != http.StatusFound || r.Header.Get("Location") != path {
			t.Errorf("%s : %d", name, r.StatusCode)
		}
	}
	if r, _ := w.postForm(t, "/site/installed/demo", good()); r.Header.Get("Location") != "/site/installed/demo" {
		t.Errorf("définition d'une autre page : %d", r.StatusCode)
	}
	v = good()
	v.Set("v[v]", "9")
	r, out := w.postForm(t, path, v)
	if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(out, "The selected choice is invalid.") || !strings.Contains(out, `value="a.test"`) || strings.Contains(out, "motdepasse") {
		t.Errorf("choix hors liste : %d", r.StatusCode)
	}
	if len(w.posts) != 0 {
		t.Fatalf("transmis au module malgré le refus : %q", w.posts)
	}

	// Redirection, message et tâche.
	w.reply = `{"redirect":"installed","job":"j_1","flash":{"level":"success","text":"Lancé <b>"}}`
	v = good()
	v.Set("v[mail]", "cache@example.test")
	if r, _ := w.postForm(t, path, v); r.Header.Get("Location") != "/site/installed/demo?job=j_1" {
		t.Errorf("redirection : %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	var sent struct {
		Action string
		Values map[string]any
	}
	json.Unmarshal([]byte(w.posts[0]), &sent)
	if _, hidden := sent.Values["mail"]; hidden || sent.Action != "create" || sent.Values["n"] != 3.0 || sent.Values["send"] != false || sent.Values["pass"] != "motdepasse" {
		t.Errorf("transmis : %s", w.posts[0])
	}
	if _, body := w.get(t, "/site/installed/demo?job=j_1"); !strings.Contains(body, "Lancé &lt;b&gt;") || w.requests[len(w.requests)-1].URL.String() != "/ui/installed?job=j_1" {
		t.Error("message ou tâche absents")
	}

	// Erreur du module : saisie gardée, sauf le mot de passe.
	w.reply = strings.Replace(extPagesForm, `"ui":1,`, `"ui":1,"errors":{"domain":["Déjà pris <b>"]},`, 1)
	if r, out := w.postForm(t, path, good()); r.StatusCode != 422 || !strings.Contains(out, "Déjà pris &lt;b&gt;") || !strings.Contains(out, `value="a.test"`) || strings.Contains(out, "motdepasse") {
		t.Errorf("erreur du module : %d", r.StatusCode)
	}

	// Bouton d'une ligne : sa valeur est celle que le panneau a signée.
	def := regexp.MustCompile(`name="_definition" value="([^"]+)"`).FindStringSubmatch(body)[1]
	w.postForm(t, path, url.Values{"_token": good()["_token"], "_definition": {def}})
	if last := w.posts[len(w.posts)-1]; last != `{"action":"drop","values":{"value":"42"}}` {
		t.Errorf("bouton : %s", last)
	}

	// Réponses refusées.
	for _, bad := range []string{`{"redirect":"ailleurs"}`, `{"redirect":"https://evil.test"}`, `pas du json`} {
		w.reply = bad
		if r, out := w.postForm(t, path, good()); r.StatusCode != http.StatusServiceUnavailable || !strings.Contains(out, "may have been processed") {
			t.Errorf("%s : %d", bad, r.StatusCode)
		}
	}
}

// Module muet, page invalide, désactivé, clé absente : le panneau continue.
func TestModulePageUnavailable(t *testing.T) {
	w := extPagesSetup(t)
	w.login(t, "admin", "admin123!")
	down := func(name string) {
		t.Helper()
		if r, body := w.get(t, "/site/new/demo"); r.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "data-module-unavailable") {
			t.Errorf("%s : %d", name, r.StatusCode)
		}
	}
	w.page = `{"ui":7}`
	down("page invalide")
	w.page = extPagesForm
	key := w.p.ExtFormKey
	w.p.ExtFormKey = nil
	down("clé absente")
	w.p.ExtFormKey = key
	w.srv.Close()
	down("module arrêté")
	if r, body := w.get(t, newSiteApplications); r.StatusCode != 200 || !strings.Contains(body, `data-module-card="demo"`) {
		t.Error("l'onglet Applications dépend du module")
	}
	w.p.DB.Exec(`UPDATE w3panel_extmodule SET enabled = 0`)
	if r, _ := w.get(t, "/site/new/demo"); r.StatusCode != http.StatusNotFound {
		t.Errorf("désactivé : %d", r.StatusCode)
	}
	if r, body := w.get(t, newSiteApplications); r.StatusCode != 200 || strings.Contains(body, "data-module-card") {
		t.Error("carte d'un module désactivé")
	}
}

func TestModulePageRoles(t *testing.T) {
	w := extPagesSetup(t)
	w.addUser(t, "client1", "client123!", account.RoleUser, false, "BBCDEFGHIJKLMNOP")
	w.addUser(t, "manager", "manager123!", account.RoleSiteManager, false, "CBCDEFGHIJKLMNOP")
	if r, _ := w.get(t, "/site/new/demo"); r.Header.Get("Location") != "/login" {
		t.Error("page ouverte sans connexion")
	}
	w.login(t, "client1", "client123!")
	for _, path := range []string{"/site/new/demo", "/site/installed/demo"} {
		if r, _ := w.get(t, path); r.Header.Get("Location") != "/" {
			t.Errorf("%s ouverte au client : %d", path, r.StatusCode)
		}
	}
	if len(w.requests) != 0 {
		t.Error("module contacté pour un client")
	}
	w.get(t, "/logout")
	w.env = w.otherClient()
	w.login(t, "manager", "manager123!")
	if r, _ := w.get(t, "/site/new/demo"); r.StatusCode != 200 || w.requests[0].Header.Get("W3P-User-Role") != "site_manager" {
		t.Errorf("gestionnaire : %d", r.StatusCode)
	}
	// Les pages du cœur et les adresses des sites ne passent pas par les modules.
	n := len(w.requests)
	if r, body := w.get(t, "/site/new/static"); r.StatusCode != 200 || !strings.Contains(body, "site_new_static") || len(w.requests) != n {
		t.Errorf("/site/new/static : %d", r.StatusCode)
	}
}

// Blocs « progress » et « secret », avec des tâches simulées (tenues par le cœur au lot O5).
func TestModulePageJobs(t *testing.T) {
	w := extPagesSetup(t)
	w.page = `{"ui":1,"title":"T","blocks":[{"type":"progress","job":"j_1"},{"type":"secret","job":"j_1","name":"password","label":"Mot de passe"}]}`
	w.login(t, "admin", "admin123!")
	const path = "/site/installed/demo?job=j_1"
	if _, body := w.get(t, path); !strings.Contains(body, `data-module-job="unknown"`) || !strings.Contains(body, `data-module-secret="gone"`) {
		t.Error("sans tâches")
	}
	jobs := &fakeExtJobs{job: ExtJob{State: ExtJobRunning, Step: 2, Steps: 5, Text: "Étape <b>"}}
	w.p.DB.QueryRow(`SELECT id FROM user WHERE user_name = 'admin'`).Scan(&jobs.owner)
	w.p.ExtJobs = jobs
	_, body := w.get(t, path)
	for _, s := range []string{`data-module-job="running"`, `data-status-url="/module-jobs/demo/j_1"`, `max="5" value="2"`, "Étape &lt;b&gt;", `data-module-secret="pending"`} {
		if !strings.Contains(body, s) {
			t.Errorf("en cours : %q absent", s)
		}
	}
	if r, out := w.get(t, "/module-jobs/demo/j_1"); r.StatusCode != 200 || !strings.Contains(out, `"state":"running"`) || !strings.Contains(out, `"step":2`) {
		t.Errorf("état : %d %s", r.StatusCode, out)
	}
	jobs.job.State = ExtJobDone
	if _, body = w.get(t, path); !strings.Contains(body, "s3cr&lt;t") || !strings.Contains(body, `data-module-secret="shown"`) {
		t.Error("secret absent")
	}
	if _, body = w.get(t, path); strings.Contains(body, "s3cr") || !strings.Contains(body, `data-module-secret="gone"`) {
		t.Error("secret montré deux fois")
	}
	jobs.owner++
	if r, _ := w.get(t, "/module-jobs/demo/j_1"); r.StatusCode != http.StatusNotFound {
		t.Errorf("tâche d'un autre : %d", r.StatusCode)
	}
}
