package git_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/modules/git"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/modules/git/keys"
	"w3panel/internal/system"
)

// root : « w3panel-root module git <op> » par l'aiguillage réel (comme le panneau).
func (w *wizardEnv) root(ctx context.Context, op string, args []string, stdin []byte, timeout time.Duration) ([]byte, error) {
	res, err := w.sys.Run(ctx, system.Cmd{Name: "module git " + op, Program: system.ProgRoot, Args: append([]string{"module", "git", op}, args...),
		As: system.AsRoot, Stdin: stdin, Timeout: timeout})
	return res.Stdout, err
}

func (w *wizardEnv) site() module.SiteRef {
	return module.SiteRef{ID: w.env.site, Domain: "www.example.test", Type: "php", User: "example", RootDirectory: "www.example.test"}
}

// api : appel direct d'une route d'API du module (requête construite comme le fait le cadre de
// l'API : site déjà autorisé, corps JSON strict, tâches lancées tout de suite).
func (w *wizardEnv) api(t *testing.T, method, path, body string, params map[string]string) (any, error) {
	t.Helper()
	for _, rt := range (&git.Module{}).APIRoutes() {
		if rt.Method != method || rt.Path != "/sites/{site}/git"+strings.SplitN(path, "?", 2)[0] {
			continue
		}
		r := httptest.NewRequest(method, "/api/v1/sites/www.example.test/git"+path, strings.NewReader(body))
		var events []string
		c := &module.APIRequest{R: r, Actor: "api:essai@admin", DB: w.db,
			Site: func() (module.SiteRef, error) { return w.site(), nil },
			Decode: func(v any) error {
				if body == "" {
					return nil
				}
				d := json.NewDecoder(strings.NewReader(body))
				d.DisallowUnknownFields()
				return d.Decode(v)
			},
			Audit:   func(name string, _ map[string]any) { events = append(events, name) },
			Param:   func(n string) string { return params[n] },
			Root:    w.root,
			Encrypt: w.cipher.Encrypt, Decrypt: w.cipher.Decrypt,
			Submit: func(kind, target string, fn func(context.Context) (any, error)) (any, error) {
				if target != "www.example.test" || kind == "" {
					t.Fatalf("tâche %s sur %s", kind, target)
				}
				return fn(context.Background())
			},
		}
		v, err := rt.Handle(c)
		if b, _ := json.Marshal(v); bytes.Contains(b, []byte("PRIVATE KEY")) {
			t.Fatal("clé privée dans une réponse de l'API")
		}
		return v, err
	}
	t.Fatalf("route %s %s absente", method, path)
	return nil, nil
}

func apiCode(err error) string {
	var me *module.Error
	if errors.As(err, &me) {
		return me.Code
	}
	if err != nil {
		return "OTHER: " + err.Error()
	}
	return ""
}

// Lot G5 (G-337) : API du module : clé, contrôle, connexion (branche par défaut), état, mise
// à jour, aperçu et retour arrière, branche, historique, déconnexion ; erreurs métier.
func TestGitAPI(t *testing.T) {
	w := newWizardEnv(t)
	if _, err := w.api(t, "POST", "/update", "", nil); apiCode(err) != "GIT_NOT_CONNECTED" {
		t.Fatalf("non relié : %v", err)
	}
	v, err := w.api(t, "POST", "/keys", `{"name":"deploy"}`, nil)
	k, _ := v.(git.APIKey)
	if err != nil || k.Name != "deploy" || !strings.HasPrefix(k.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("clé : %+v %v", v, err)
	}
	os.WriteFile(w.authorized, []byte(k.PublicKey+"\n"), 0o644)
	if _, err := w.api(t, "POST", "/keys", `{"name":"deploy"}`, nil); apiCode(err) != "GIT_INVALID" {
		t.Fatalf("nom pris : %v", err)
	}
	conn := `{"provider":"github","private":true,"url":"git@github.com:acme/site.git","directory":"htdocs/www.example.test/app","keyId":` + strconv.FormatInt(k.ID, 10)
	v, err = w.api(t, "POST", "/check", conn+`}`, nil)
	ck, _ := v.(git.APICheck)
	if err != nil || ck.Operation != "clone" || ck.DefaultBranch != "production" || len(ck.Branches) != 2 {
		t.Fatalf("contrôle : %+v %v", v, err)
	}
	if _, err := w.api(t, "POST", "/connect", `{"provider":"gitea","url":"x","directory":"a"}`, nil); apiCode(err) != "GIT_INVALID" {
		t.Fatalf("fournisseur inconnu : %v", err)
	}
	v, err = w.api(t, "POST", "/connect", conn+`}`, nil)
	if c, _ := v.(*git.APIConnected); err != nil || c == nil || c.Operation != "clone" || c.Working.Branch != "production" {
		t.Fatalf("connexion : %+v %v", v, err)
	}
	if _, err := w.api(t, "POST", "/connect", conn+`}`, nil); apiCode(err) != "GIT_ALREADY_CONNECTED" {
		t.Fatalf("déjà relié : %v", err)
	}
	v, _ = w.api(t, "GET", "", "", nil)
	if st, _ := v.(git.APIStatus); !st.Connected || st.Repository.Branch != "production" || st.Working == nil || st.Working.Head == "" {
		t.Fatalf("état : %+v", v)
	}
	v1 := w.headOf(t)
	v2 := w.pushRemote(t, "production", "v2", "index.php", "<?php echo 'v2';\n")
	if v, err = w.api(t, "POST", "/update", `{}`, nil); err != nil {
		t.Fatalf("mise à jour : %v", err)
	}
	if w.headOf(t) != v2 {
		t.Fatalf("mise à jour : %+v", v)
	}
	if _, err := w.api(t, "GET", "/rollback?commit=abc", "", nil); apiCode(err) != "GIT_INVALID" {
		t.Fatalf("version mal formée : %v", err)
	}
	if _, err = w.api(t, "GET", "/rollback", "", nil); err != nil {
		t.Fatalf("aperçu : %v", err)
	}
	if _, err = w.api(t, "POST", "/rollback", `{}`, nil); err != nil || w.headOf(t) != v1 {
		t.Fatalf("retour arrière : %v", err)
	}
	if _, err = w.api(t, "PUT", "/branch", `{"branch":"--force"}`, nil); apiCode(err) != "GIT_INVALID" {
		t.Fatalf("branche refusée : %v", err)
	}
	if _, err = w.api(t, "PUT", "/branch", `{"branch":"develop"}`, nil); err != nil {
		t.Fatalf("branche : %v", err)
	}
	v, _ = w.api(t, "GET", "/operations", "", nil)
	kinds := ""
	for _, op := range v.([]git.APIOperation) {
		kinds += op.Kind + " "
	}
	if kinds != "branch rollback pull clone keygen " {
		t.Fatalf("historique : %q", kinds)
	}
	if _, err := w.api(t, "DELETE", "/keys/{id}", "", map[string]string{"id": strconv.FormatInt(k.ID, 10)}); apiCode(err) != "GIT_KEY_IN_USE" {
		t.Fatalf("clé en usage : %v", err)
	}
	// Faux git refusé par root (dossier réservé) : GIT_REFUSED, pas une erreur interne.
	w.db.Exec(`UPDATE w3panel_site_git SET directory = 'logs'`)
	if _, err := w.api(t, "POST", "/update", `{}`, nil); apiCode(err) != "GIT_REFUSED" {
		t.Fatalf("refus de root : %v", err)
	}
	if _, err := w.api(t, "DELETE", "", "", nil); err != nil {
		t.Fatalf("déconnexion : %v", err)
	}
	if _, err := w.api(t, "DELETE", "/keys/{id}", "", map[string]string{"id": strconv.FormatInt(k.ID, 10)}); err != nil {
		t.Fatalf("suppression de la clé : %v", err)
	}
}

func (w *wizardEnv) headOf(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(w.home, "htdocs/www.example.test/app/.git/HEAD"))
	if err != nil {
		t.Fatal(err)
	}
	ref := strings.TrimSpace(strings.TrimPrefix(string(b), "ref: "))
	h, err := os.ReadFile(filepath.Join(w.home, "htdocs/www.example.test/app/.git", ref))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(h))
}

// cli : commande wpanelctl du module, options et entrée standard données.
func (w *wizardEnv) cli(t *testing.T, name string, opts map[string]string, stdin string) (int, string) {
	t.Helper()
	for _, cmd := range (&git.Module{}).Commands() {
		if cmd.Name != name {
			continue
		}
		var out bytes.Buffer
		c := &module.CLIRequest{Out: &out, Err: &out, In: strings.NewReader(stdin), Caller: "admin", DB: w.db, Now: time.Now,
			Opt: func(n string) string { return opts[n] }, Has: func(n string) bool { _, ok := opts[n]; return ok },
			Site: func(d string) (module.SiteRef, error) {
				if d != "www.example.test" {
					return module.SiteRef{}, errors.New("Site \"" + d + "\" does not exist.")
				}
				return w.site(), nil
			},
			Audit: func(string, map[string]any) {}, Root: w.root, Encrypt: w.cipher.Encrypt, Decrypt: w.cipher.Decrypt}
		code := cmd.Run(context.Background(), c)
		if strings.Contains(out.String(), "PRIVATE KEY") {
			t.Fatal("clé privée sur la sortie")
		}
		return code, out.String()
	}
	t.Fatalf("commande %s absente", name)
	return 0, ""
}

// Lot G5 (G-337) : wpanelctl : clé avec passphrase lue sur l'entrée standard, connexion,
// mise à jour, retour arrière confirmé par --yes, historique, état, déconnexion.
func TestGitCLI(t *testing.T) {
	w := newWizardEnv(t)
	const pass = "correct horse battery"
	d := map[string]string{"domainName": "www.example.test"}
	with := func(extra map[string]string) map[string]string {
		out := map[string]string{"domainName": "www.example.test"}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	if code, out := w.cli(t, "site:git:status", map[string]string{"domainName": "absent.test"}, ""); code != 1 || !strings.Contains(out, "does not exist") {
		t.Fatalf("site inconnu : %d %s", code, out)
	}
	code, out := w.cli(t, "site:git:key:create", with(map[string]string{"name": "deploy", "passphrase": ""}), pass+"\n")
	if code != 0 || !strings.HasPrefix(out, "ssh-ed25519 ") {
		t.Fatalf("clé : %d %s", code, out)
	}
	pub := strings.SplitN(out, "\n", 2)[0]
	os.WriteFile(w.authorized, []byte(pub+"\n"), 0o644)
	conn := with(map[string]string{"provider": "github", "private": "", "url": "git@github.com:acme/site.git", "directory": "htdocs/www.example.test/app", "key": "deploy"})
	if code, out = w.cli(t, "site:git:connect", conn, "mauvaise\n"); code != 1 || !strings.Contains(out, "passphrase of the SSH key is wrong") {
		t.Fatalf("passphrase fausse : %d %s", code, out)
	}
	if code, out = w.cli(t, "site:git:connect", conn, pass+"\n"); code != 0 || !strings.Contains(out, "clone, branch production") {
		t.Fatalf("connexion : %d %s", code, out)
	}
	w.pushRemote(t, "production", "v2", "index.php", "<?php echo 'v2';\n")
	if code, out = w.cli(t, "site:git:pull", d, pass+"\n"); code != 0 || !strings.Contains(out, "1 commit(s)") {
		t.Fatalf("mise à jour : %d %s", code, out)
	}
	if code, out = w.cli(t, "site:git:rollback", d, ""); code != 1 || !strings.Contains(out, "Commits removed: 1") || !strings.Contains(out, "--yes") {
		t.Fatalf("retour arrière sans confirmation : %d %s", code, out)
	}
	if code, out = w.cli(t, "site:git:rollback", with(map[string]string{"yes": ""}), ""); code != 0 || !strings.Contains(out, "has been rolled back") {
		t.Fatalf("retour arrière : %d %s", code, out)
	}
	if code, out = w.cli(t, "site:git:status", d, ""); code != 0 || !strings.Contains(out, "rolledback") || !strings.Contains(out, "1 behind") {
		t.Fatalf("état : %d %s", code, out)
	}
	if code, out = w.cli(t, "site:git:branches", d, pass+"\n"); code != 0 || !strings.Contains(out, "production (tracked)") {
		t.Fatalf("branches : %d %s", code, out)
	}
	if code, out = w.cli(t, "site:git:log", d, ""); code != 0 || !strings.Contains(out, "rollback") || !strings.Contains(out, "wpanelctl:admin") {
		t.Fatalf("historique : %d %s", code, out)
	}
	if code, out = w.cli(t, "site:git:key:delete", with(map[string]string{"name": "deploy"}), ""); code != 1 || !strings.Contains(out, "disconnect the repository first") {
		t.Fatalf("clé en usage : %d %s", code, out)
	}
	if code, out = w.cli(t, "site:git:disconnect", with(map[string]string{"yes": ""}), ""); code != 0 {
		t.Fatalf("déconnexion : %d %s", code, out)
	}
	if code, out = w.cli(t, "site:git:key:show", with(map[string]string{"name": "deploy"}), ""); code != 0 || strings.TrimSpace(out) != pub {
		t.Fatalf("clé publique : %d %s", code, out)
	}
}

// Lot G5 (G-337) : serveur Git sur un réseau privé : refusé, puis permis par l'administrateur
// (Paramètres > Modules > Git) ; nom invalide refusé.
func TestGitAllowedHosts(t *testing.T) {
	w := newWizardEnv(t)
	keyID := w.genKey(t, "deploy", "", true)
	w.sys.reg.Get("git").(*git.Module).Resolver = fakeResolver{"git.lan.example": {netip.MustParseAddr("10.0.0.5")}}
	tok := w.connectToken(t)
	form := url.Values{"_token": {tok}, "choice": {"custom"}, "url": {"git@git.lan.example:acme/site.git"}, "dir": {"htdocs/www.example.test/app"},
		"present": {"no"}, "keyId": {keyID}}
	if _, body := w.postBody(t, "/site/www.example.test/git/connect/check", form); !strings.Contains(body, "the URL or its address is refused") {
		t.Fatalf("adresse privée :\n%s", body)
	}
	_, body := w.get(t, "/admin/modules")
	if !strings.Contains(body, `href="/admin/modules/git" data-module-settings`) {
		t.Fatalf("lien des réglages :\n%s", body)
	}
	_, body = w.get(t, "/admin/modules/git")
	m := connectTokRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("réglages :\n%s", body)
	}
	w.post(t, "/admin/modules/git", url.Values{"_token": {m[1]}, "allowedHosts": {"git.lan.example\n10.0.0.5"}})
	if _, body = w.get(t, "/admin/modules/git"); !strings.Contains(body, "Invalid host name") || strings.Contains(body, ">git.lan.example<") {
		t.Fatalf("adresse IP refusée :\n%s", body)
	}
	w.post(t, "/admin/modules/git", url.Values{"_token": {m[1]}, "allowedHosts": {" Git.Lan.Example \n\n"}})
	if hosts, _ := git.AllowedHosts(context.Background(), w.db); len(hosts) != 1 || hosts[0] != "git.lan.example" {
		t.Fatalf("liste : %v", hosts)
	}
	if countRows(t, w, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_SETTINGS'`) != 1 {
		t.Fatal("audit des réglages")
	}
	// Permis : la clé d'hôte du serveur personnel est présentée (l'accès continue).
	hostKey, _ := keys.Generate("host", "")
	old := gitexec.Keyscan
	gitexec.Keyscan = func(_ context.Context, ip netip.Addr, _ int) ([]byte, error) {
		if ip.String() != "10.0.0.5" {
			t.Errorf("adresse lue : %s", ip)
		}
		return []byte("10.0.0.5 " + strings.Join(strings.Fields(hostKey.Public)[:2], " ") + "\n"), nil
	}
	t.Cleanup(func() { gitexec.Keyscan = old })
	if _, body = w.postBody(t, "/site/www.example.test/git/connect/check", form); !strings.Contains(body, "data-git-hostkeys") || !strings.Contains(body, hostKey.Fingerprint) {
		t.Fatalf("hôte permis :\n%s", body)
	}
}
