package git_test

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/site"
	"w3panel/internal/store"
)

// Lot L3a (docs/todo_publication-git.md, §10) : dépôt local du site dans l'onglet Git.

var localTokenRe = regexp.MustCompile(`action="/site/www\.example\.test/git/(?:identity|local)"[^>]*>\s*<input type="hidden" name="_token" value="([^"]+)"`)

func localToken(t *testing.T, body string) string {
	t.Helper()
	m := localTokenRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("jeton des formulaires du dépôt local absent :\n%s", body)
	}
	return m[1]
}

// scanRoot : dossier des dépôts temporaires de l'aperçu (root : /run/w3panel-git-scan).
func scanRoot(t *testing.T) {
	t.Helper()
	old := gitexec.ScanRoot
	gitexec.ScanRoot = t.TempDir()
	t.Cleanup(func() { gitexec.ScanRoot = old })
}

// gitOut : sortie d'une commande git de lecture dans dir.
func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v : %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (e *env) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// postBody : POST et corps de la réponse.
func (e *env) postBody(t *testing.T, path string, v url.Values) (*http.Response, string) {
	t.Helper()
	resp, err := e.c.PostForm(e.srv.URL+path, v)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

var fingerprintRe = regexp.MustCompile(`name="fingerprint" value="([0-9a-f]{64})"`)

// Enchaînement : aperçu (WordPress, fichiers sensibles écartés), .gitignore modifié, empreinte
// périmée refusée, création, Changes, add (fichier écarté refusé), commit sans message refusé,
// unstage sans toucher aux fichiers, identité, commit ; historique et audit ; jetons CSRF.
func TestLocalRepository(t *testing.T) {
	e := setup(t)
	e.enable(t)
	scanRoot(t)
	dir := filepath.Join(e.home, "htdocs", "www.example.test")
	for name, body := range map[string]string{"index.php": "<?php\n", "wp-config.php": "<?php define('DB_PASSWORD', 'secret');\n", "wp-login.php": "<?php\n",
		"wp-content/uploads/photo.jpg": "jpg", ".env": "TOKEN=x\n", "notes.txt": "notes\n"} {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750)
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o640)
	}
	_, body := e.get(t, "/site/www.example.test/git")
	if !strings.Contains(body, `data-git-local="none"`) || !strings.Contains(body, `href="/site/www.example.test/git/local"`) || !strings.Contains(body, "data-git-identity") {
		t.Fatalf("aucun dépôt :\n%s", body)
	}
	tok := localToken(t, body)

	// Aperçu : rien n'est écrit dans le site.
	r, body := e.get(t, "/site/www.example.test/git/local")
	m := fingerprintRe.FindStringSubmatch(body)
	if r.StatusCode != 200 || m == nil || !strings.Contains(body, `data-git-app>WordPress<`) || !strings.Contains(body, "\nwp-config.php\n") ||
		!strings.Contains(body, "data-git-gitignore") || !strings.Contains(body, "W3Panel &lt;noreply@www.example.test&gt;") {
		t.Fatalf("aperçu : %d\n%s", r.StatusCode, body)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		t.Fatal("dépôt créé par l'aperçu")
	}
	first := m[1]
	gitignore := regexp.MustCompile(`(?s)data-git-gitignore>(.*?)</textarea>`).FindStringSubmatch(body)[1]
	gitignore = strings.ReplaceAll(strings.ReplaceAll(gitignore, "&#39;", "'"), "&amp;", "&")
	if r := e.post(t, "/site/www.example.test/git/local", url.Values{"_token": {"faux"}, "fingerprint": {first}, "branch": {"dev"}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("CSRF : %d", r.StatusCode)
	}
	// .gitignore modifié (fins de ligne du navigateur) : nouvel aperçu, notes.txt écarté.
	edited := strings.ReplaceAll(gitignore+"/notes.txt\n", "\n", "\r\n")
	resp, body := e.postBody(t, "/site/www.example.test/git/local/preview", url.Values{"_token": {tok}, "gitignore": {edited}, "branch": {"dev"}})
	m = fingerprintRe.FindStringSubmatch(body)
	if resp.StatusCode != 200 || m == nil || m[1] == first || !strings.Contains(body, `value="dev"`) || !strings.Contains(body, "/notes.txt") {
		t.Fatalf("nouvel aperçu : %d\n%s", resp.StatusCode, body)
	}
	second := m[1]
	// Empreinte du premier aperçu avec le .gitignore modifié : refus, nouvel aperçu, rien de créé.
	resp, body = e.postBody(t, "/site/www.example.test/git/local", url.Values{"_token": {tok}, "gitignore": {edited}, "fingerprint": {first}, "branch": {"dev"}})
	if resp.StatusCode != 200 || !strings.Contains(body, "have changed since the preview") || !strings.Contains(body, "data-git-local-preview") {
		t.Fatalf("empreinte périmée : %d\n%s", resp.StatusCode, body)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		t.Fatal("dépôt créé malgré l'empreinte périmée")
	}
	// Branche invalide : refus.
	if _, body = e.postBody(t, "/site/www.example.test/git/local", url.Values{"_token": {tok}, "gitignore": {edited}, "fingerprint": {second}, "branch": {"-x"}}); !strings.Contains(body, "The branch name is not valid.") {
		t.Fatalf("branche invalide :\n%s", body)
	}
	// Création.
	if r := e.post(t, "/site/www.example.test/git/local", url.Values{"_token": {tok}, "gitignore": {edited}, "fingerprint": {second}, "branch": {"dev"}, "message": {"Mise en ligne"}}); r.StatusCode != http.StatusFound ||
		r.Header.Get("Location") != "/site/www.example.test/git#git-changes" {
		t.Fatalf("création : %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if got := gitOut(t, dir, "log", "-1", "--format=%an <%ae>|%cn|%s"); got != "W3Panel <noreply@www.example.test>|W3Panel|Mise en ligne" {
		t.Fatalf("commit : %q", got)
	}
	if got := gitOut(t, dir, "ls-files"); got != ".gitignore\nindex.php\nwp-login.php" {
		t.Fatalf("fichiers suivis : %q", got)
	}
	if got := gitOut(t, dir, "symbolic-ref", "--short", "HEAD"); got != "dev" {
		t.Fatalf("branche : %q", got)
	}
	_, body = e.get(t, "/site/www.example.test/git")
	for _, want := range []string{"The local repository has been created.", `data-git-local="local"`, `data-git-local-branch>dev<`, "Mise en ligne", "data-git-clean",
		`data-git-operation="init"`, "Local repository"} {
		if !strings.Contains(body, want) {
			t.Errorf("absent : %q", want)
		}
	}
	if e.count(t, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_INIT'`) != 1 {
		t.Fatal("audit GIT_INIT")
	}
	// Déjà un dépôt : l'aperçu renvoie à l'onglet.
	if r, _ := e.get(t, "/site/www.example.test/git/local"); r.StatusCode != http.StatusFound {
		t.Fatalf("aperçu d'un dossier qui a un dépôt : %d", r.StatusCode)
	}

	// Changes.
	os.WriteFile(filepath.Join(dir, "index.php"), []byte("<?php echo 1;\n"), 0o640)
	os.WriteFile(filepath.Join(dir, "new.php"), []byte("<?php\n"), 0o640)
	os.WriteFile(filepath.Join(dir, "wp-config.php"), []byte("<?php // changé\n"), 0o640)
	_, body = e.get(t, "/site/www.example.test/git")
	for _, want := range []string{`value="index.php"`, `value="new.php"`, "data-git-ignored"} {
		if !strings.Contains(body, want) {
			t.Errorf("Changes, absent : %q", want)
		}
	}
	if strings.Contains(body, `value="wp-config.php"`) {
		t.Fatal("fichier écarté listé")
	}
	for _, p := range []string{"add", "unstage", "commit", "identity"} {
		if r := e.post(t, "/site/www.example.test/git/"+p, url.Values{"_token": {"faux"}, "all": {"1"}, "message": {"x"}}); r.StatusCode != http.StatusForbidden {
			t.Fatalf("CSRF de %s : %d", p, r.StatusCode)
		}
	}
	e.post(t, "/site/www.example.test/git/add", url.Values{"_token": {tok}, "files": {"wp-config.php"}})
	if _, body = e.get(t, "/site/www.example.test/git"); !strings.Contains(body, "excluded by the .gitignore: they are never added") {
		t.Fatalf("fichier écarté ajouté :\n%s", body)
	}
	e.post(t, "/site/www.example.test/git/add", url.Values{"_token": {tok}})
	if _, body = e.get(t, "/site/www.example.test/git"); !strings.Contains(body, "Select files first.") {
		t.Fatal("add sans fichier")
	}
	e.post(t, "/site/www.example.test/git/add", url.Values{"_token": {tok}, "files": {"new.php"}})
	if got := gitOut(t, dir, "diff", "--cached", "--name-only"); got != "new.php" {
		t.Fatalf("add : %q", got)
	}
	e.post(t, "/site/www.example.test/git/commit", url.Values{"_token": {tok}, "message": {"  \r\n "}})
	if _, body = e.get(t, "/site/www.example.test/git"); !strings.Contains(body, "Enter a commit message.") {
		t.Fatal("commit sans message")
	}
	e.post(t, "/site/www.example.test/git/add", url.Values{"_token": {tok}, "all": {"1"}})
	e.post(t, "/site/www.example.test/git/unstage", url.Values{"_token": {tok}, "all": {"1"}, "files": {"index.php"}})
	if got := gitOut(t, dir, "diff", "--cached", "--name-only"); got != "" {
		t.Fatalf("unstage : %q", got)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "index.php")); string(b) != "<?php echo 1;\n" {
		t.Fatal("unstage a changé un fichier du site")
	}
	if _, body = e.get(t, "/site/www.example.test/git"); !strings.Contains(body, "The files have been unstaged") {
		t.Fatal("message de unstage")
	}
	// Identité : refusée, puis saisie ; commit avec elle.
	e.post(t, "/site/www.example.test/git/identity", url.Values{"_token": {tok}, "name": {"Jean <x>"}, "email": {"jd@example.com"}})
	if _, body = e.get(t, "/site/www.example.test/git"); !strings.Contains(body, "Enter a name") {
		t.Fatal("identité refusée")
	}
	e.post(t, "/site/www.example.test/git/identity", url.Values{"_token": {tok}, "name": {"Jean Dupont"}, "email": {"123+jd@users.noreply.github.com"}})
	e.post(t, "/site/www.example.test/git/add", url.Values{"_token": {tok}, "all": {"1"}})
	e.post(t, "/site/www.example.test/git/commit", url.Values{"_token": {tok}, "message": {"Nouvelle page\r\n\r\nDétail"}})
	if got := gitOut(t, dir, "log", "-1", "--format=%an <%ae>|%s|%b"); got != "Jean Dupont <123+jd@users.noreply.github.com>|Nouvelle page|Détail" {
		t.Fatalf("commit : %q", got)
	}
	_, body = e.get(t, "/site/www.example.test/git")
	for _, want := range []string{"The changes have been committed.", `data-git-operation="commit"`, `value="Jean Dupont"`, "data-git-clean"} {
		if !strings.Contains(body, want) {
			t.Errorf("après le commit, absent : %q", want)
		}
	}
	if e.count(t, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_COMMIT'`) != 1 || e.count(t, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_IDENTITY'`) != 1 {
		t.Fatal("audit GIT_COMMIT, GIT_IDENTITY")
	}
	// Rien d'ajouté : commit refusé.
	e.post(t, "/site/www.example.test/git/commit", url.Values{"_token": {tok}, "message": {"vide"}})
	if _, body = e.get(t, "/site/www.example.test/git"); !strings.Contains(body, "There is nothing to commit.") {
		t.Fatal("commit sans rien d'ajouté")
	}
	// Identité vidée : celle par défaut.
	e.post(t, "/site/www.example.test/git/identity", url.Values{"_token": {tok}, "name": {""}, "email": {""}})
	if e.count(t, `SELECT COUNT(*) FROM w3panel_git_identity`) != 0 {
		t.Fatal("identité vidée gardée")
	}
	// Trop de fichiers pour une demande root : refus avant l'appel.
	calls := len(e.sys.calls)
	many := url.Values{"_token": {tok}}
	for i := range 1100 {
		many.Add("files", "dossier/fichier-"+strconv.Itoa(i)+".php")
	}
	e.post(t, "/site/www.example.test/git/add", many)
	if len(e.sys.calls) != calls {
		t.Fatal("demande trop longue envoyée à root")
	}
	if _, body = e.get(t, "/site/www.example.test/git"); !strings.Contains(body, "Too many files are selected") {
		t.Fatal("message des fichiers trop nombreux")
	}
	// Suppression du site : identité effacée.
	e.db.Exec(`DELETE FROM site WHERE id = ?`, e.site)
	if e.count(t, `SELECT COUNT(*) FROM w3panel_git_identity`)+e.count(t, `SELECT COUNT(*) FROM w3panel_git_operation`) != 0 {
		t.Fatal("données du module après la suppression du site")
	}
}

// Dépôt relié à l'ancienne manière dans un autre dossier que htdocs/<site> : l'onglet reste
// celui d'avant (ni Changes ni lecture du dossier du site) ; un dépôt refusé (réglage local
// dangereux) est signalé sans proposer l'assistant.
func TestLocalOldModelAndRefused(t *testing.T) {
	e := setup(t)
	e.enable(t)
	dir := filepath.Join(e.home, "htdocs", "www.example.test")
	os.MkdirAll(filepath.Join(dir, "public"), 0o750)
	gitT(t, dir, "init", "-q", "-b", "main")
	gitT(t, dir, "config", "core.sshCommand", "touch /tmp/pwned")
	_, body := e.get(t, "/site/www.example.test/git")
	if !strings.Contains(body, `data-git-local="error"`) || !strings.Contains(body, "core.sshcommand") || strings.Contains(body, "data-git-connect") || strings.Contains(body, "data-git-changes") {
		t.Fatalf("dépôt refusé :\n%s", body)
	}
	now := store.FormatTime(time.Now())
	if _, err := e.db.Exec(`INSERT INTO w3panel_site_git (site_id, provider, private, url, directory, branch, created_at, updated_at) VALUES (?, 'github', 0, 'https://github.com/acme/site.git', 'htdocs/www.example.test/public', 'main', ?, ?)`, e.site, now, now); err != nil {
		t.Fatal(err)
	}
	calls := len(e.sys.calls)
	_, body = e.get(t, "/site/www.example.test/git")
	if !strings.Contains(body, `data-git-local=""`) || strings.Contains(body, "data-git-changes") || strings.Contains(body, "data-git-identity") {
		t.Fatalf("ancien modèle :\n%s", body)
	}
	for _, c := range e.sys.calls[calls:] {
		if strings.Contains(string(c.Stdin), `"op":"status"`) {
			t.Fatal("dossier du site lu pour un dépôt relié ailleurs")
		}
	}
}

// HasClient (D10) : vrai seulement avec un compte de rôle Client rattaché au site.
func TestSiteHasClient(t *testing.T) {
	e := setup(t)
	repo := site.Repo{DB: e.db}
	ctx := context.Background()
	if yes, err := repo.HasClient(ctx, e.site); err != nil || yes {
		t.Fatalf("sans client : %v %v", yes, err)
	}
	ins := func(name, role string) int64 {
		res, err := e.db.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'A', 'B', ?, 'x', ?, 0, ?, 1)`, name, name+"@example.test", role, "SECRET"+name)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		e.db.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, id, e.site)
		return id
	}
	ins("manager", account.RoleSiteManager)
	if yes, _ := repo.HasClient(ctx, e.site); yes {
		t.Fatal("gestionnaire compté comme client")
	}
	ins("client", account.RoleUser)
	if yes, err := repo.HasClient(ctx, e.site); err != nil || !yes {
		t.Fatalf("avec un client : %v %v", yes, err)
	}
}

// loginAs : autre utilisateur, connecté dans son propre navigateur ; linked : rattaché au site
// d'essai.
func (e *env) loginAs(t *testing.T, name, role string, linked bool) *env {
	t.Helper()
	h, _ := auth.HashPassword("other123!")
	res, err := e.db.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'C', 'D', ?, ?, ?, 0, ?, 1)`, name, name+"@example.test", h, role, strings.ToUpper(name)+"SECRETSECRET")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	if linked {
		if _, err := e.db.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, id, e.site); err != nil {
			t.Fatal(err)
		}
	}
	o := *e
	jar, _ := cookiejar.New(nil)
	o.c = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	_, body := o.get(t, "/login")
	tok := regexp.MustCompile(`name="_csrf_token"\s+value="([^"]+)"`).FindStringSubmatch(body)
	resp, err := o.c.PostForm(o.srv.URL+"/login", url.Values{"userName": {name}, "password": {"other123!"}, "_csrf_token": {tok[1]}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return &o
}

// Droits (D1) : un client crée le dépôt local de son site et y enregistre ses changements ; un
// client d'un autre site n'y a accès ni en lecture ni en écriture (rien n'atteint root).
func TestLocalRoles(t *testing.T) {
	e := setup(t)
	e.enable(t)
	scanRoot(t)
	dir := filepath.Join(e.home, "htdocs", "www.example.test")
	os.MkdirAll(dir, 0o750)
	os.WriteFile(filepath.Join(dir, "index.php"), []byte("<?php\n"), 0o640)

	client := e.loginAs(t, "client1", account.RoleUser, true)
	_, body := client.get(t, "/site/www.example.test/git/local")
	m := fingerprintRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("aperçu du client :\n%s", body)
	}
	tok := localToken(t, body)
	gitignore := regexp.MustCompile(`(?s)data-git-gitignore>(.*?)</textarea>`).FindStringSubmatch(body)[1]
	if r := client.post(t, "/site/www.example.test/git/local", url.Values{"_token": {tok}, "gitignore": {gitignore}, "fingerprint": {m[1]}, "branch": {"main"}}); r.StatusCode != http.StatusFound {
		t.Fatalf("création par le client : %d", r.StatusCode)
	}
	os.WriteFile(filepath.Join(dir, "page.php"), []byte("<?php\n"), 0o640)
	client.post(t, "/site/www.example.test/git/add", url.Values{"_token": {tok}, "all": {"1"}})
	client.post(t, "/site/www.example.test/git/commit", url.Values{"_token": {tok}, "message": {"Page"}})
	if got := gitOut(t, dir, "log", "-1", "--format=%s"); got != "Page" {
		t.Fatalf("commit du client : %q", got)
	}
	if e.count(t, `SELECT COUNT(*) FROM w3panel_git_operation WHERE user_name = 'client1' AND kind IN ('init', 'commit') AND result = 'success'`) != 2 {
		t.Fatal("historique du client")
	}

	other := e.loginAs(t, "client2", account.RoleUser, false)
	calls := len(e.sys.calls)
	if r, _ := other.get(t, "/site/www.example.test/git/local"); r.StatusCode == http.StatusOK {
		t.Fatal("aperçu ouvert à un client d'un autre site")
	}
	os.WriteFile(filepath.Join(dir, "autre.php"), []byte("<?php\n"), 0o640)
	for _, p := range []string{"add", "commit", "identity", "local"} {
		other.post(t, "/site/www.example.test/git/"+p, url.Values{"_token": {tok}, "all": {"1"}, "message": {"x"}, "name": {"X"}, "email": {"x@example.com"}})
	}
	if len(e.sys.calls) != calls || e.count(t, `SELECT COUNT(*) FROM w3panel_git_identity`) != 0 || gitOut(t, dir, "diff", "--cached", "--name-only") != "" {
		t.Fatal("client d'un autre site servi")
	}
}
