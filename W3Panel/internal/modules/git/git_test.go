package git_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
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
	"w3panel/internal/databases"
	"w3panel/internal/module"
	"w3panel/internal/modules/git"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/modules/git/keys"
	"w3panel/internal/panel"
	"w3panel/internal/secret"
	"w3panel/internal/session"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/view"
	"w3panel/internal/web"
)

// directRunner : git lancé directement sous le compte des essais (mêmes arguments durcis et même
// environnement que dans l'unité de systemd) ; identifiants dans CREDENTIALS_DIRECTORY ; fakeSSH
// remplace ssh.
type directRunner struct {
	fakeSSH string
	env     []string
}

func (d directRunner) Git(ctx context.Context, acct module.SiteAccount, dir string, timeout time.Duration, x gitexec.Extra, args ...string) (gitexec.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, gitexec.ProgGit, gitexec.GitArgs(dir, append(x.Args, args...)...)...)
	cmd.Env = append(gitexec.Env(acct), d.env...)
	for _, e := range x.Env {
		if d.fakeSSH != "" {
			e = strings.Replace(e, "GIT_SSH_COMMAND=ssh ", "GIT_SSH_COMMAND="+d.fakeSSH+" ", 1)
		}
		cmd.Env = append(cmd.Env, e)
	}
	if len(x.Creds) > 0 {
		cd, err := os.MkdirTemp("", "creds")
		if err != nil {
			return gitexec.Result{}, err
		}
		defer os.RemoveAll(cd)
		for n, b := range x.Creds {
			os.WriteFile(filepath.Join(cd, n), b, 0o600)
		}
		cmd.Env = append(cmd.Env, "CREDENTIALS_DIRECTORY="+cd)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	res := gitexec.Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.Code = ee.ExitCode()
		return res, nil
	}
	return res, err
}

// rootHost : comptes des sites des essais (un seul : « example », dossier personnel temporaire).
type rootHost struct{ acct module.SiteAccount }

func (h rootHost) SiteAccount(name string) (module.SiteAccount, error) {
	if name != h.acct.Name {
		return module.SiteAccount{}, errors.New("compte refusé")
	}
	return h.acct, nil
}

// rootSystem : system.Runner du panneau ; « w3panel-root module … » passe par l'aiguillage
// réel de w3panel-root (module.RootDispatch), le reste est refusé.
type rootSystem struct {
	reg   *module.Registry
	host  rootHost
	calls []system.Cmd
}

func (s *rootSystem) Run(_ context.Context, c system.Cmd) (system.Result, error) {
	s.calls = append(s.calls, c)
	if c.Program != system.ProgRoot || c.As != system.AsRoot || len(c.Args) == 0 || c.Args[0] != "module" {
		return system.Result{}, system.ErrNotAllowed
	}
	var out, errb bytes.Buffer
	code, err := module.RootDispatch(s.reg, s.host, c.Args[1:], bytes.NewReader(c.Stdin), &out, &errb)
	if err != nil || code != 0 {
		return system.Result{Stdout: out.Bytes(), Code: code}, &system.Error{Name: c.Name, Code: code, Err: err}
	}
	return system.Result{Stdout: out.Bytes()}, nil
}

type env struct {
	cipher *secret.Cipher
	srv    *httptest.Server
	c      *http.Client
	db     *store.DB
	sys    *rootSystem
	home   string
	site   int64
}

func setup(t *testing.T) *env { t.Helper(); return setupWith(t, directRunner{}, nil) }

func setupWith(t *testing.T, runner gitexec.Runner, resolver gitexec.Resolver) *env {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git absent")
	}
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	v, err := view.New("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	reg := &module.Registry{}
	if err := reg.Add(&git.Module{Runner: runner, Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	sys := &rootSystem{reg: reg, host: rootHost{module.SiteAccount{Name: "example", UID: os.Getuid(), GID: os.Getgid(), Home: home}}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cipher, err := secret.New([]byte("git-test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	p := &panel.Panel{DB: db, Sessions: session.NewStore(db), Accounts: &account.Service{DB: db, Limiter: auth.NewLimiter(), Now: time.Now},
		View: v, Log: log, TokenDir: t.TempDir(), Now: time.Now, System: sys, Modules: reg, ModuleExecutable: func(string) bool { return true },
		Databases: &databases.Service{DB: db, Cipher: cipher, Now: time.Now}}
	srv := httptest.NewServer(web.New(web.Options{Log: log, Register: p.Register, Wrap: p.Handler}))
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	e := &env{cipher: cipher, srv: srv, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, db: db, sys: sys, home: home}
	res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'www.example.test', 'www.example.test', 'example', 0, 'server { }', 0, 0)`)
	if err != nil {
		t.Fatal(err)
	}
	e.site, _ = res.LastInsertId()
	// Module Git permis pour le site d'essai (G-350 : aucun site par défaut) ; son activation
	// reste à faire par chaque test.
	if err := module.SetSiteAllowed(context.Background(), db, "git", e.site, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	h, _ := auth.HashPassword("admin123!")
	if _, err := db.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'admin', 'A', 'B', 'admin@example.test', ?, ?, 0, 'ABCDEFGHIJKLMNOP', 1)`, h, account.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	_, body := e.get(t, "/login")
	tok := regexp.MustCompile(`name="_csrf_token"\s+value="([^"]+)"`).FindStringSubmatch(body)
	if tok == nil {
		t.Fatal("jeton CSRF absent")
	}
	resp, err := e.c.PostForm(srv.URL+"/login", url.Values{"userName": {"admin"}, "password": {"admin123!"}, "_csrf_token": {tok[1]}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return e
}

func (e *env) get(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	resp, err := e.c.Get(e.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func gitT(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v : %v %s", args, err, out)
	}
}

// Lot G1 (G-333) : module désactivé, onglet absent et page en 404 ; activé : onglet, site non
// relié ; dépôt relié : état lu sous le compte du site par w3panel-root (branche, commit,
// origin sans identifiants, fichiers modifiés), historique ; dossier disparu ; suppression du
// site : données du module effacées.
func TestGitTab(t *testing.T) {
	e := setup(t)
	if r, _ := e.get(t, "/site/www.example.test/git"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("module désactivé : %d", r.StatusCode)
	}
	if _, err := (&module.Manager{DB: e.db, Registry: e.sys.reg, Executable: func(string) bool { return true }}).Enable(context.Background(), "git"); err != nil {
		t.Fatal(err)
	}
	// Non relié, dossier du site sans dépôt (L3a) : un seul appel root (op status), création du
	// dépôt local proposée avec l'assistant de connexion.
	r, body := e.get(t, "/site/www.example.test/git")
	if r.StatusCode != 200 || !strings.Contains(body, `data-git-state="disconnected"`) || !strings.Contains(body, `href="/site/www.example.test/git" aria-current="page"`) ||
		!strings.Contains(body, "No operation yet.") || strings.Contains(body, "git-commit-dialog") || len(e.sys.calls) != 1 ||
		!strings.Contains(body, `data-git-local="none"`) || !strings.Contains(body, `data-git-create-local`) || !strings.Contains(body, `data-git-connect`) {
		t.Fatalf("non relié : %d %d appels\n%s", r.StatusCode, len(e.sys.calls), body)
	}

	dir := filepath.Join(e.home, "htdocs", "www.example.test")
	os.MkdirAll(dir, 0o750)
	os.WriteFile(filepath.Join(dir, "index.php"), []byte("<?php\n"), 0o640)
	gitT(t, dir, "init", "-q", "-b", "release")
	gitT(t, dir, "add", "index.php")
	gitT(t, dir, "commit", "-q", "-m", "Mise en ligne", "-m", "Détail <b>gras</b>\nseconde ligne")
	gitT(t, dir, "remote", "add", "origin", "https://ghp_secret@github.com/acme/site.git")
	os.WriteFile(filepath.Join(dir, "index.php"), []byte("<?php echo 'local';\n"), 0o640)
	now := store.FormatTime(time.Now())
	if _, err := e.db.Exec(`INSERT INTO w3panel_site_git (site_id, provider, private, url, directory, branch, created_at, updated_at) VALUES (?, 'github', 0, 'https://github.com/acme/site.git', 'htdocs/www.example.test', 'release', ?, ?)`, e.site, now, now); err != nil {
		t.Fatal(err)
	}
	if err := git.RecordOperation(context.Background(), e.db, git.Operation{SiteID: e.site, UserName: "admin", Provider: "github", URL: "https://github.com/acme/site.git",
		Branch: "release", Kind: "pull", Result: git.ResultFailure, StartedAt: time.Now(), Duration: 1500 * time.Millisecond, Message: "Your local changes\x1b[31m would be overwritten"}); err != nil {
		t.Fatal(err)
	}
	r, body = e.get(t, "/site/www.example.test/git")
	for _, want := range []string{`data-git-state="connected"`, `data-git-path>/home/example/htdocs/www.example.test<`, `data-git-active-branch>release<`, "Mise en ligne",
		"data-git-dirty", `<li><bdi dir="ltr">index.php</bdi></li>`, `data-git-operation="pull"`, "Your local changes[31m would be overwritten",
		// Fenêtre du commit actuel : message complet échappé, auteur, fichiers du commit.
		`data-dialog-open="git-commit-dialog"`, `<dialog id="git-commit-dialog"`, `data-git-commit-author>t &lt;t@t&gt;<`,
		"data-git-commit-body>Détail &lt;b&gt;gras&lt;/b&gt;\nseconde ligne<", `data-git-commit-count>1<`, `<bdi dir="ltr" class="break-all">index.php</bdi>`} {
		if !strings.Contains(body, want) {
			t.Errorf("absent : %q", want)
		}
	}
	if r.StatusCode != 200 || strings.Contains(body, "ghp_secret") {
		t.Fatalf("relié : %d\n%s", r.StatusCode, body)
	}
	last := e.sys.calls[len(e.sys.calls)-1]
	if strings.Join(last.Args, " ") != "module git run" || !strings.Contains(string(last.Stdin), `"account":"example"`) || last.As != system.AsRoot {
		t.Fatalf("appel root : %+v", last)
	}
	// Dossier disparu.
	os.RemoveAll(dir)
	if _, body = e.get(t, "/site/www.example.test/git"); !strings.Contains(body, "data-git-missing") {
		t.Fatalf("dossier disparu :\n%s", body)
	}
	// Dossier refusé par root (réservé) : erreur affichée, pas de page cassée.
	e.db.Exec(`UPDATE w3panel_site_git SET directory = 'logs' WHERE site_id = ?`, e.site)
	if r, body = e.get(t, "/site/www.example.test/git"); r.StatusCode != 200 || !strings.Contains(body, "data-git-state-error") {
		t.Fatalf("refus de root : %d\n%s", r.StatusCode, body)
	}
	// Suppression du site : données du module effacées.
	if _, err := e.db.Exec(`DELETE FROM site WHERE id = ?`, e.site); err != nil {
		t.Fatal(err)
	}
	var n int
	e.db.QueryRow(`SELECT (SELECT COUNT(*) FROM w3panel_site_git) + (SELECT COUNT(*) FROM w3panel_git_operation)`).Scan(&n)
	if n != 0 {
		t.Fatalf("données du module après la suppression du site : %d", n)
	}
}

// Historique : 200 opérations gardées par site, les plus récentes.
func TestOperationsRetention(t *testing.T) {
	e := setup(t)
	if _, err := (&module.Manager{DB: e.db, Registry: e.sys.reg, Executable: func(string) bool { return true }}).Enable(context.Background(), "git"); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := range git.KeepOperations + 5 {
		if err := git.RecordOperation(context.Background(), e.db, git.Operation{SiteID: e.site, UserName: "admin", Kind: "pull", Result: git.ResultSuccess,
			StartedAt: start.Add(time.Duration(i) * time.Minute), Message: strings.Repeat("é", 800)}); err != nil {
			t.Fatal(err)
		}
	}
	ops, err := git.Operations(context.Background(), e.db, e.site, 1000)
	if err != nil || len(ops) != git.KeepOperations || !ops[0].StartedAt.Equal(start.Add(204*time.Minute)) || len(ops[0].Message) > git.MaxMessage {
		t.Fatalf("%d opérations, %v, %v", len(ops), err, ops[0].StartedAt)
	}
}

func (e *env) post(t *testing.T, path string, v url.Values) *http.Response {
	t.Helper()
	resp, err := e.c.PostForm(e.srv.URL+path, v)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

func (e *env) enable(t *testing.T) {
	t.Helper()
	if _, err := (&module.Manager{DB: e.db, Registry: e.sys.reg, Executable: func(string) bool { return true }}).Enable(context.Background(), "git"); err != nil {
		t.Fatal(err)
	}
}

var tokenRe = regexp.MustCompile(`data-git-key-form>\s*<input type="hidden" name="_token" value="([^"]+)"`)

// Lot G2 (G-334) : clé Ed25519 générée sur le serveur, clé publique seule affichée, partie
// privée chiffrée par app_secret en base (et par la passphrase s'il y en a une), jamais
// renvoyée au navigateur ; nom invalide, passphrases différentes, nom déjà pris et 6e clé
// refusés ; clé du dépôt relié non supprimable ; clé d'un autre site introuvable ; audit et
// historique.
func TestSSHKeys(t *testing.T) {
	e := setup(t)
	e.enable(t)
	_, body := e.get(t, "/site/www.example.test/git")
	m := tokenRe.FindStringSubmatch(body)
	if m == nil || !strings.Contains(body, `value="deploy_www-example-test"`) || !strings.Contains(body, "https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys") {
		t.Fatalf("formulaire :\n%s", body)
	}
	tok := m[1]
	keysURL := "/site/www.example.test/git/keys"
	count := func() int {
		var n int
		e.db.QueryRow(`SELECT COUNT(*) FROM w3panel_git_key`).Scan(&n)
		return n
	}
	if r := e.post(t, keysURL, url.Values{"_token": {"faux"}, "name": {"k"}}); r.StatusCode != http.StatusForbidden || count() != 0 {
		t.Fatalf("CSRF : %d", r.StatusCode)
	}
	for _, v := range []url.Values{{"name": {"../evil"}}, {"name": {"k1"}, "passphrase": {"une passphrase"}, "passphraseConfirm": {"une autre"}},
		{"name": {"k1"}, "passphrase": {"court"}, "passphraseConfirm": {"court"}}} {
		v.Set("_token", tok)
		if r := e.post(t, keysURL, v); r.StatusCode != http.StatusFound || count() != 0 {
			t.Fatalf("%v : %d, %d clé(s)", v, r.StatusCode, count())
		}
	}
	if _, body = e.get(t, "/site/www.example.test/git"); !strings.Contains(body, "passphrase must be between 8 and 1024") {
		t.Fatalf("message :\n%s", body)
	}
	e.post(t, keysURL, url.Values{"_token": {tok}, "name": {"github_site"}})
	e.post(t, keysURL, url.Values{"_token": {tok}, "name": {"github_site"}})
	e.post(t, keysURL, url.Values{"_token": {tok}, "name": {"protected"}, "passphrase": {"correct horse battery"}, "passphraseConfirm": {"correct horse battery"}})
	if count() != 2 {
		t.Fatalf("%d clés", count())
	}
	_, body = e.get(t, "/site/www.example.test/git")
	if !strings.Contains(body, `data-git-key="github_site"`) || !strings.Contains(body, "ssh-ed25519 AAAA") || !strings.Contains(body, "already exists") ||
		strings.Contains(body, "PRIVATE KEY") || !strings.Contains(body, `data-git-operation="keygen"`) {
		t.Fatalf("clés :\n%s", body)
	}
	type row struct {
		id   int64
		enc  string
		pass bool
		fp   string
	}
	var rows []row
	rs, _ := e.db.Query(`SELECT id, private_key, has_passphrase, fingerprint FROM w3panel_git_key ORDER BY name`)
	for rs.Next() {
		var r row
		rs.Scan(&r.id, &r.enc, &r.pass, &r.fp)
		rows = append(rows, r)
	}
	rs.Close()
	for i, r := range rows {
		if strings.Contains(r.enc, "PRIVATE") {
			t.Fatalf("clé privée en clair en base")
		}
		pem, err := e.cipher.Decrypt(r.enc)
		if err != nil || !strings.Contains(pem, "BEGIN OPENSSH PRIVATE KEY") {
			t.Fatalf("déchiffrement : %v", err)
		}
		_, err = keys.Unlock([]byte(pem), "")
		if wantPass := i == 1; r.pass != wantPass || (wantPass != errors.Is(err, keys.ErrPassphrase)) {
			t.Fatalf("clé %d : passphrase %v, %v", i, r.pass, err)
		}
		if strings.Contains(body, strings.Split(pem, "\n")[1]) {
			t.Fatal("clé privée dans la page")
		}
	}
	var events int
	e.db.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'GIT_KEY_CREATE'`).Scan(&events)
	if events != 2 {
		t.Fatalf("%d événements", events)
	}
	// Clé du dépôt relié : non supprimable.
	now := store.FormatTime(time.Now())
	e.db.Exec(`INSERT INTO w3panel_site_git (site_id, provider, private, url, key_id, directory, branch, created_at, updated_at) VALUES (?, 'github', 1, 'git@github.com:a/b.git', ?, 'htdocs/x', 'main', ?, ?)`, e.site, rows[0].id, now, now)
	del := func(id int64) {
		e.post(t, "/site/www.example.test/git/keys/"+strconv.FormatInt(id, 10)+"/delete", url.Values{"_token": {tok}})
	}
	del(rows[0].id)
	if count() != 2 {
		t.Fatal("clé en usage supprimée")
	}
	// Clé d'un autre site : introuvable depuis ce site.
	res, _ := e.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'other.test', 'other.test', 'other', 0, 'server { }', 0, 0)`)
	other, _ := res.LastInsertId()
	res, _ = e.db.Exec(`INSERT INTO w3panel_git_key (site_id, name, public_key, fingerprint, private_key, created_by, created_at) VALUES (?, 'x', 'p', 'f', 'e', 'u', ?)`, other, now)
	otherKey, _ := res.LastInsertId()
	del(otherKey)
	if count() != 3 {
		t.Fatal("clé d'un autre site supprimée")
	}
	del(rows[1].id)
	if count() != 2 {
		t.Fatal("clé non supprimée")
	}
	if _, body = e.get(t, "/site/www.example.test/git"); !strings.Contains(body, `data-git-operation="keydelete"`) || strings.Contains(body, `data-git-key="protected"`) {
		t.Fatalf("suppression :\n%s", body)
	}
	// Cinq clés au plus par site.
	for i := range 5 {
		e.post(t, keysURL, url.Values{"_token": {tok}, "name": {"k" + strconv.Itoa(i)}})
	}
	var n int
	e.db.QueryRow(`SELECT COUNT(*) FROM w3panel_git_key WHERE site_id = ?`, e.site).Scan(&n)
	if n != git.MaxKeys {
		t.Fatalf("%d clés", n)
	}
}

// G-350 : Git activé mais non coché pour le site : onglet absent et page en 404, pour
// l'administrateur aussi ; données du module gardées ; recoché : tout revient.
func TestGitSiteNotAllowed(t *testing.T) {
	e := setup(t)
	e.enable(t)
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	if _, err := e.db.Exec(`INSERT INTO w3panel_site_git (site_id, provider, private, url, directory, branch, created_at, updated_at) VALUES (?, 'github', 0, 'https://github.com/acme/site.git', 'htdocs/www.example.test', 'main', ?, ?)`, e.site, now, now); err != nil {
		t.Fatal(err)
	}
	module.SetSiteAllowed(context.Background(), e.db, "git", e.site, false, time.Now())
	if r, _ := e.get(t, "/site/www.example.test/git"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("site non coché : %d", r.StatusCode)
	}
	if _, body := e.get(t, "/site/www.example.test/settings"); strings.Contains(body, `href="/site/www.example.test/git"`) {
		t.Fatal("onglet Git sur un site non coché")
	}
	data, err := (&git.Module{}).SitesWithData(context.Background(), e.db)
	if err != nil || !data[e.site] {
		t.Fatalf("site avec des données Git non signalé : %v %v", data, err)
	}
	module.SetSiteAllowed(context.Background(), e.db, "git", e.site, true, time.Now())
	if r, _ := e.get(t, "/site/www.example.test/git"); r.StatusCode != 200 {
		t.Fatalf("site recoché : %d", r.StatusCode)
	}
}

// Une opération qui écrit les fichiers du site n'est pas arrêtée par la fermeture du navigateur,
// et son délai laisse le temps de remettre le site à sa version (ARC2-137) ; une lecture
// s'arrête avec l'appel.
func TestWritesOutliveTheCall(t *testing.T) {
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		req    gitexec.Request
		writes bool
	}{
		{gitexec.Request{Op: gitexec.OpUpdate}, true}, {gitexec.Request{Op: gitexec.OpPull}, true}, {gitexec.Request{Op: gitexec.OpBranch}, true},
		{gitexec.Request{Op: gitexec.OpInit}, true}, {gitexec.Request{Op: gitexec.OpRollback}, true}, {gitexec.Request{Op: gitexec.OpLocalRollback}, true},
		{gitexec.Request{Op: gitexec.OpRollback, Preview: true}, false}, {gitexec.Request{Op: gitexec.OpStatus}, false}, {gitexec.Request{Op: gitexec.OpInspect}, false},
	} {
		var seen error
		root := func(ctx context.Context, _ string, _ []string, _ []byte, _ time.Duration) ([]byte, error) {
			seen = ctx.Err()
			return []byte("{}"), nil
		}
		if _, err := git.RunRoot(gone, root, c.req, time.Minute); err != nil {
			t.Fatal(err)
		}
		if (seen == nil) != c.writes {
			t.Errorf("%s (aperçu %v) : appel annulé vu %v", c.req.Op, c.req.Preview, seen)
		}
	}
	if git.RollbackTimeout <= 2*gitexec.TimeoutWrite || git.UpdateTimeout <= gitexec.TimeoutFetch+2*gitexec.TimeoutWrite || git.WriteTimeout <= 2*gitexec.TimeoutWrite {
		t.Error("délai trop court pour remettre le site à sa version")
	}
}

// Une écriture arrêtée en route a son propre message : site remis comme il était, ou fichiers changés.
func TestInterruptedMessages(t *testing.T) {
	put, changed := git.FailureMessages[gitexec.FailInterrupted], git.FailureMessages[gitexec.FailPartial]
	if !strings.Contains(put, "put back as they were") || !strings.Contains(changed, "have changed") {
		t.Errorf("messages : %q, %q", put, changed)
	}
}
