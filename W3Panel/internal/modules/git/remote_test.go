package git_test

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
)

// Lot L3b (docs/todo_publication-git.md, §10) : dépôt local relié au dépôt distant, Push, Pull,
// clé en écriture (D12), propriétaire et droits (D10, D11).

// anonymous : dépôt lisible sans identifiant (D6) selon *public, sans toucher au réseau.
func anonymous(t *testing.T, public *bool) {
	t.Helper()
	old := gitexec.Anonymous
	gitexec.Anonymous = func(context.Context, gitexec.Ops, module.SiteAccount, string) bool { return *public }
	t.Cleanup(func() { gitexec.Anonymous = old })
}

// createLocal : dépôt local du site créé par le panneau (index.php commité sur branch).
func (w *wizardEnv) createLocal(t *testing.T, branch string) string {
	t.Helper()
	dir := filepath.Join(w.home, "htdocs", "www.example.test")
	os.MkdirAll(dir, 0o750)
	os.WriteFile(filepath.Join(dir, "index.php"), []byte("<?php echo 'site';\n"), 0o640)
	_, body := w.get(t, "/site/www.example.test/git/local")
	m := fingerprintRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("aperçu :\n%s", body)
	}
	gitignore := regexp.MustCompile(`(?s)data-git-gitignore>(.*?)</textarea>`).FindStringSubmatch(body)[1]
	gitignore = strings.ReplaceAll(strings.ReplaceAll(gitignore, "&#39;", "'"), "&amp;", "&")
	w.post(t, "/site/www.example.test/git/local", url.Values{"_token": {localToken(t, body)}, "gitignore": {gitignore}, "fingerprint": {m[1]}, "branch": {branch}})
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		t.Fatal("dépôt local non créé")
	}
	return dir
}

// newBare : dépôt nu « distant » vide (branche main) ; readme : créé avec un README (D9).
func (w *wizardEnv) newBare(t *testing.T, name string, readme bool) string {
	t.Helper()
	bare := filepath.Join(filepath.Dir(filepath.Dir(w.bare)), name)
	os.MkdirAll(bare, 0o755)
	gitT(t, bare, "init", "-q", "--bare", "-b", "main")
	if readme {
		work := t.TempDir()
		gitT(t, work, "init", "-q", "-b", "main")
		os.WriteFile(filepath.Join(work, "README.md"), []byte("# Site\n"), 0o644)
		gitT(t, work, "add", ".")
		gitT(t, work, "commit", "-q", "-m", "Initial commit")
		gitT(t, work, "push", "-q", bare, "main")
	}
	return bare
}

// remoteCommit : nouveau commit sur main du dépôt nu, fait ailleurs (le dépôt distant avance).
func remoteCommit(t *testing.T, bare, file, msg string) {
	t.Helper()
	work := filepath.Join(t.TempDir(), "w")
	if out, err := exec.Command("git", "clone", "-q", "-b", "main", bare, work).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	os.WriteFile(filepath.Join(work, file), []byte(msg+"\n"), 0o644)
	gitT(t, work, "add", file)
	gitT(t, work, "commit", "-q", "-m", msg)
	gitT(t, work, "push", "-q", "origin", "main")
}

// genWriteKey : clé en écriture du site (D12), ajoutée chez le « fournisseur ».
func (w *wizardEnv) genWriteKey(t *testing.T, name string) (id, pub string) {
	t.Helper()
	_, body := w.get(t, "/site/www.example.test/git")
	w.post(t, "/site/www.example.test/git/keys", url.Values{"_token": {tokenRe.FindStringSubmatch(body)[1]}, "name": {name}, "write": {"1"}})
	var write bool
	w.db.QueryRow(`SELECT id, public_key, write_access FROM w3panel_git_key WHERE name = ?`, name).Scan(&id, &pub, &write)
	if !write {
		t.Fatalf("clé %s : pas en écriture", name)
	}
	f, _ := os.OpenFile(w.authorized, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(pub + "\n")
	f.Close()
	return id, pub
}

var remoteTokRe = regexp.MustCompile(`data-git-remote-form>\s*<input type="hidden" name="_token" value="([^"]+)"`)

func remoteToken(t *testing.T, e *env) string {
	t.Helper()
	_, body := e.get(t, "/site/www.example.test/git/remote")
	m := remoteTokRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("assistant de liaison :\n%s", body)
	}
	return m[1]
}

// opsTokenOf : jeton des actions de l'onglet vu par e (formulaire Pull).
func opsTokenOf(t *testing.T, e *env) string {
	t.Helper()
	_, body := e.get(t, "/site/www.example.test/git")
	i := strings.Index(body, "data-git-update>")
	if i < 0 {
		t.Fatalf("formulaire Pull absent :\n%s", body)
	}
	return connectTokRe.FindStringSubmatch(body[i:])[1]
}

// localCommit : fichier écrit dans le site, ajouté et commité depuis l'onglet par e.
func localCommit(t *testing.T, e *env, dir, file, msg string) {
	t.Helper()
	os.WriteFile(filepath.Join(dir, file), []byte(msg+"\n"), 0o640)
	_, body := e.get(t, "/site/www.example.test/git")
	tok := localToken(t, body)
	e.post(t, "/site/www.example.test/git/add", url.Values{"_token": {tok}, "files": {file}})
	e.post(t, "/site/www.example.test/git/commit", url.Values{"_token": {tok}, "message": {msg}})
	if got := gitOut(t, dir, "log", "-1", "--format=%s"); got != msg {
		t.Fatalf("commit %q : %q", msg, got)
	}
}

func form(base url.Values, kv ...string) url.Values {
	v := url.Values{}
	for k, x := range base {
		v[k] = x
	}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

func mustContain(t *testing.T, what, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Fatalf("%s : %q absent\n%s", what, want, body)
		}
	}
}

// Enchaînement par l'administrateur (site sans client : dépôt de l'hébergeur) : saisies
// refusées, contrôle (dépôt vide), liaison avec clé en écriture, Push (nouvelle branche, puis
// à jour), dépôt distant avancé : Push refusé, Roll back bloqué, Pull (commits du site placés
// au-dessus), Push ; fichiers suivis écartés par le .gitignore (D18) ; clé passée en lecture seule
// chez le fournisseur ; arrêt de l'envoi (clé en écriture supprimée) ; historique et audit.
func TestRemotePushPull(t *testing.T) {
	w := newWizardEnv(t)
	scanRoot(t)
	public := false
	anonymous(t, &public)
	dir := w.createLocal(t, "main")
	bare := w.newBare(t, "acme/new.git", false)
	readID := w.genKey(t, "read_site", "", true)
	writeID, writePub := w.genWriteKey(t, "write_site")

	_, body := w.get(t, "/site/www.example.test/git")
	mustContain(t, "onglet", body, `data-git-connect-remote`, `href="/site/www.example.test/git/remote"`, `data-git-key-write`, `name="write" value="1"`, "data-git-write-help")
	if strings.Contains(body, `href="/site/www.example.test/git/connect"`) {
		t.Fatal("assistant de clonage proposé pour un dépôt local")
	}
	tok := remoteToken(t, w.env)
	base := url.Values{"_token": {tok}, "provider": {"github"}, "url": {"git@github.com:acme/new.git"}, "branch": {"main"}}
	calls := len(w.sys.calls)
	for _, c := range []struct {
		v    url.Values
		want string
	}{
		{form(base, "keyId", readID, "allowPush", "1"), "choose a key of this site generated with write access"},
		{form(base, "keyId", writeID), "This key has write access"},
		{form(base, "url", "https://github.com/acme/new.git", "keyId", writeID, "allowPush", "1"), "To push, use the SSH URL"},
		{form(base, "keyId", "0"), "An SSH URL needs an SSH key of the site"},
		{form(base, "keyId", readID, "provider", "svn"), "Choose a Git provider."},
		{form(base, "keyId", readID, "branch", "-x"), "The branch name is not valid."},
	} {
		if _, body := w.postBody(t, "/site/www.example.test/git/remote/check", c.v); !strings.Contains(body, c.want) || !strings.Contains(body, "data-git-remote-form") {
			t.Fatalf("%v : %q absent\n%s", c.v, c.want, body)
		}
	}
	if len(w.sys.calls) != calls+6 { // un status par page ; aucun contrôle envoyé à root
		t.Fatalf("appels root : %d", len(w.sys.calls)-calls)
	}
	if r := w.post(t, "/site/www.example.test/git/remote/check", form(base, "_token", "faux", "keyId", writeID, "allowPush", "1")); r.StatusCode != http.StatusForbidden {
		t.Fatalf("CSRF : %d", r.StatusCode)
	}

	// Contrôle : branche absente du dépôt distant, envoi permis, dépôt de l'hébergeur.
	ok := form(base, "keyId", writeID, "allowPush", "1")
	_, body = w.postBody(t, "/site/www.example.test/git/remote/check", ok)
	mustContain(t, "confirmation", body, `data-git-remote-confirm="empty"`, `data-git-remote-push="yes"`, `data-git-remote-owner="host"`, "the first Push will create it")
	if strings.Contains(body, "data-git-public") || strings.Contains(body, "PRIVATE") {
		t.Fatalf("confirmation :\n%s", body)
	}
	if r := w.post(t, "/site/www.example.test/git/remote", ok); r.StatusCode != http.StatusFound {
		t.Fatalf("liaison : %d", r.StatusCode)
	}
	if n := countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE directory = 'htdocs/www.example.test' AND owner = 'host' AND public = 0 AND key_id = ?
		AND provider = 'github' AND private = 1 AND branch = 'main'`, writeID); n != 1 {
		t.Fatal("dépôt relié en base")
	}
	if got := gitOut(t, dir, "remote", "get-url", "origin"); got != "git@github.com:acme/new.git" {
		t.Fatalf("origin : %q", got)
	}
	if r, _ := w.get(t, "/site/www.example.test/git/remote"); r.StatusCode != http.StatusFound {
		t.Fatalf("assistant d'un site relié : %d", r.StatusCode)
	}
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "onglet relié", body, "The local repository is connected to the remote repository.", `data-git-state="connected"`, "data-git-push>", "data-git-pull",
		`data-git-push-access="on"`, `data-git-owner="host"`, "data-git-push-stop", "data-git-changes")

	// Push : branche créée chez le fournisseur.
	ops := opsTokenOf(t, w.env)
	w.post(t, "/site/www.example.test/git/push", url.Values{"_token": {ops}})
	if gitOut(t, bare, "rev-parse", "main") != gitOut(t, dir, "rev-parse", "HEAD") {
		t.Fatal("main non envoyée")
	}
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "push", body, "1 commit(s) pushed to the remote repository.")
	// G-422 : deux zones ; à gauche dépôt local, Changes, historique local (init) ; à droite
	// dépôt distant, clés SSH, historique distant (link, push) ; identité dans une fenêtre.
	left, right := strings.Index(body, `data-git-zone="local"`), strings.Index(body, `data-git-zone="remote"`)
	if left < 0 || right < left {
		t.Fatalf("zones :\n%s", body)
	}
	lz, rz := body[left:right], body[right:]
	for _, want := range []string{"data-git-local-card", "data-git-changes", `data-git-history="local"`, `data-git-operation="init"`, `data-dialog-open="git-identity-dialog"`} {
		if !strings.Contains(lz, want) {
			t.Errorf("zone locale : %q absent", want)
		}
	}
	for _, want := range []string{"data-git-remote-card", "data-git-keys", `data-git-history="remote"`, `data-git-operation="link"`, `data-git-operation="push"`, `<dialog id="git-identity-dialog"`} {
		if !strings.Contains(rz, want) {
			t.Errorf("zone distante : %q absent", want)
		}
	}
	if strings.Contains(lz, `data-git-operation="push"`) || strings.Contains(rz[:strings.Index(rz, "<dialog")], `data-git-operation="init"`) {
		t.Error("historiques mélangés")
	}
	w.post(t, "/site/www.example.test/git/push", url.Values{"_token": {ops}})
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "push à jour", body, "The remote repository is already up to date.")

	// Le dépôt distant avance, le site aussi : Roll back bloqué, Push refusé, Pull, Push.
	remoteCommit(t, bare, "remote.txt", "Remote")
	localCommit(t, w.env, dir, "page.php", "Page")
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "en avance", body, "data-git-local-rollback", "Push sends them.")
	if strings.Contains(body, `href="/site/www.example.test/git/rollback"`) || strings.Contains(body, "data-git-rollback-disabled") {
		t.Fatal("Roll back de la zone distante proposé pour le dossier du site")
	}
	w.post(t, "/site/www.example.test/git/push", url.Values{"_token": {ops}})
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "push refusé", body, "pull first")
	if strings.Contains(gitOut(t, bare, "log", "--format=%s", "main"), "Page") {
		t.Fatal("commit envoyé malgré le refus")
	}
	w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {ops}})
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "pull", body, "The site has been updated.", "have been placed on top of the remote repository")
	if got := gitOut(t, dir, "log", "--format=%s", "-3"); got != "Page\nRemote\nInitial commit" {
		t.Fatalf("historique après le pull : %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "remote.txt")); err != nil {
		t.Fatal("pull : fichier du dépôt distant absent")
	}
	w.post(t, "/site/www.example.test/git/push", url.Values{"_token": {ops}})
	if gitOut(t, bare, "rev-parse", "main") != gitOut(t, dir, "rev-parse", "HEAD") {
		t.Fatal("push après le pull")
	}

	// D18 : fichier suivi que le .gitignore écarte : envoi seulement confirmé.
	localCommit(t, w.env, dir, "notes.txt", "Notes")
	gi, _ := os.ReadFile(filepath.Join(dir, ".gitignore"))
	os.WriteFile(filepath.Join(dir, ".gitignore"), append(gi, []byte("/notes.txt\n")...), 0o640)
	_, body = w.get(t, "/site/www.example.test/git")
	tok = localToken(t, body)
	w.post(t, "/site/www.example.test/git/add", url.Values{"_token": {tok}, "files": {".gitignore"}})
	w.post(t, "/site/www.example.test/git/commit", url.Values{"_token": {tok}, "message": {"Ignore notes"}})
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "suivi écarté", body, "data-git-confirm-ignored", "data-git-tracked-ignored")
	w.post(t, "/site/www.example.test/git/push", url.Values{"_token": {ops}})
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "D18", body, "Files excluded by the .gitignore are tracked by Git")
	if strings.Contains(gitOut(t, bare, "log", "--format=%s", "main"), "Notes") {
		t.Fatal("envoyé sans confirmation")
	}
	w.post(t, "/site/www.example.test/git/push", url.Values{"_token": {ops}, "confirmIgnored": {"1"}})
	if gitOut(t, bare, "rev-parse", "main") != gitOut(t, dir, "rev-parse", "HEAD") {
		t.Fatal("push confirmé")
	}

	// Clé passée en lecture seule chez le fournisseur : refus clair.
	os.WriteFile(w.readonly, []byte(writePub+"\n"), 0o644)
	localCommit(t, w.env, dir, "late.php", "Late")
	w.post(t, "/site/www.example.test/git/push", url.Values{"_token": {ops}, "confirmIgnored": {"1"}})
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "lecture seule", body, "the key of this site has no write access")

	if n := countRows(t, w, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_PUSH'`); n != 3 {
		t.Fatalf("audit GIT_PUSH : %d", n)
	}
	if countRows(t, w, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_PULL'`) != 1 || countRows(t, w, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_CONNECT'`) != 1 {
		t.Fatal("audit GIT_PULL / GIT_CONNECT")
	}
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_git_operation WHERE kind = 'link' AND result = 'success'`) != 1 ||
		countRows(t, w, `SELECT COUNT(*) FROM w3panel_git_operation WHERE kind = 'push' AND result = 'failure'`) != 2 {
		t.Fatal("historique link / push")
	}

	// Arrêt de l'envoi : clé en écriture supprimée du serveur, dépôt toujours relié.
	w.post(t, "/site/www.example.test/git/push/stop", url.Values{"_token": {ops}})
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_git_key WHERE id = ?`, writeID) != 0 ||
		countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE key_id IS NULL AND owner = 'host'`) != 1 {
		t.Fatal("arrêt de l'envoi")
	}
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "envoi arrêté", body, "The write key has been deleted from the server", `data-git-push-access="off"`)
	if strings.Contains(body, "data-git-push>") {
		t.Fatal("Push proposé sans clé en écriture")
	}
	// Une clé en lecture remet le Pull en marche (Test access).
	w.post(t, "/site/www.example.test/git/test", url.Values{"_token": {ops}, "keyId": {readID}})
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE key_id = ? AND state = 'connected'`, readID) != 1 {
		t.Fatal("clé en lecture après l'arrêt")
	}
}

// Droits (D10, D11) : un client relie le dépôt de son site (dépôt du client) et y envoie ses
// commits ; dépôt de l'hébergeur : ni Push, ni arrêt, ni clé en écriture par Test access pour
// le client ; l'administrateur garde tout ; Disconnect supprime la clé en écriture, pas celle
// en lecture.
func TestRemoteRights(t *testing.T) {
	w := newWizardEnv(t)
	scanRoot(t)
	public := false
	anonymous(t, &public)
	dir := w.createLocal(t, "main")
	bare := w.newBare(t, "acme/new.git", false)
	readID := w.genKey(t, "read_site", "", true)
	writeID, _ := w.genWriteKey(t, "write_site")

	client := w.loginAs(t, "client1", account.RoleUser)
	tok := remoteToken(t, client)
	ok := url.Values{"_token": {tok}, "provider": {"github"}, "url": {"git@github.com:acme/new.git"}, "branch": {"main"}, "keyId": {writeID}, "allowPush": {"1"}}
	_, body := client.postBody(t, "/site/www.example.test/git/remote/check", ok)
	mustContain(t, "confirmation du client", body, `data-git-remote-owner="client"`)
	client.post(t, "/site/www.example.test/git/remote", ok)
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE owner = 'client' AND key_id = ?`, writeID) != 1 {
		t.Fatal("dépôt du client")
	}
	ops := opsTokenOf(t, client)
	client.post(t, "/site/www.example.test/git/push", url.Values{"_token": {ops}})
	if gitOut(t, bare, "rev-parse", "main") != gitOut(t, dir, "rev-parse", "HEAD") {
		t.Fatal("push du client")
	}
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_git_operation WHERE kind = 'push' AND user_name = 'client1' AND result = 'success'`) != 1 {
		t.Fatal("historique du push du client")
	}

	// Dépôt de l'hébergeur : le client ne peut ni envoyer ni arrêter l'envoi.
	w.db.Exec(`UPDATE w3panel_site_git SET owner = 'host'`)
	localCommit(t, client, dir, "page.php", "Page")
	_, body = client.get(t, "/site/www.example.test/git")
	mustContain(t, "onglet du client", body, "Only an administrator or a site manager can push to the repository of the host.", "data-git-pull")
	if strings.Contains(body, "data-git-push>") || strings.Contains(body, "data-git-push-stop") {
		t.Fatal("Push proposé au client sur le dépôt de l'hébergeur")
	}
	calls := len(w.sys.calls)
	for _, p := range []string{"push", "push/stop"} {
		if r := client.post(t, "/site/www.example.test/git/"+p, url.Values{"_token": {ops}}); r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s par le client : %d", p, r.StatusCode)
		}
	}
	if len(w.sys.calls) != calls || countRows(t, w, `SELECT COUNT(*) FROM w3panel_git_key WHERE id = ?`, writeID) != 1 ||
		strings.Contains(gitOut(t, bare, "log", "--format=%s", "main"), "Page") {
		t.Fatal("client servi")
	}
	// L'administrateur arrête l'envoi ; le client ne peut pas le rallumer par Test access.
	adminOps := opsTokenOf(t, w.env)
	w.post(t, "/site/www.example.test/git/push/stop", url.Values{"_token": {adminOps}})
	write2, _ := w.genWriteKey(t, "write_two")
	calls = len(w.sys.calls)
	client.post(t, "/site/www.example.test/git/test", url.Values{"_token": {ops}, "keyId": {write2}})
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE key_id IS NULL`) != 1 || len(w.sys.calls) != calls {
		t.Fatal("clé en écriture prise par le client")
	}
	_, body = client.get(t, "/site/www.example.test/git")
	mustContain(t, "test du client", body, "Only an administrator or a site manager can push to the repository of the host.")
	// L'administrateur, lui, rallume l'envoi et envoie.
	w.post(t, "/site/www.example.test/git/test", url.Values{"_token": {adminOps}, "keyId": {write2}})
	w.post(t, "/site/www.example.test/git/push", url.Values{"_token": {adminOps}})
	if gitOut(t, bare, "rev-parse", "main") != gitOut(t, dir, "rev-parse", "HEAD") {
		t.Fatal("push de l'administrateur")
	}
	// Disconnect : clé en écriture supprimée, clé en lecture gardée.
	w.post(t, "/site/www.example.test/git/disconnect", url.Values{"_token": {adminOps}})
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_git_key WHERE id = ?`, write2) != 0 || countRows(t, w, `SELECT COUNT(*) FROM w3panel_git_key WHERE id = ?`, readID) != 1 ||
		countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git`) != 0 {
		t.Fatal("disconnect")
	}
}

// Histoire du dépôt distant (D9) et confirmations : autre projet refusé ; dépôt public (D6)
// confirmé seulement pour l'envoi ; origin différent remplacé seulement sur confirmation ;
// dépôt créé avec un README : Pull puis Push.
func TestRemoteRelations(t *testing.T) {
	w := newWizardEnv(t)
	scanRoot(t)
	public := false
	anonymous(t, &public)
	dir := w.createLocal(t, "main")
	bare := w.newBare(t, "acme/readme.git", true)
	writeID, _ := w.genWriteKey(t, "write_site")
	tok := remoteToken(t, w.env)

	// Autre projet (acme/site.git, branche production) : refusé.
	other := url.Values{"_token": {tok}, "provider": {"github"}, "url": {"git@github.com:acme/site.git"}, "branch": {"production"}, "keyId": {writeID}, "allowPush": {"1"}}
	if _, body := w.postBody(t, "/site/www.example.test/git/remote/check", other); !strings.Contains(body, "contains another project") || !strings.Contains(body, "data-git-remote-form") {
		t.Fatalf("autre projet :\n%s", body)
	}
	w.post(t, "/site/www.example.test/git/remote", other)
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git`) != 0 {
		t.Fatal("autre projet relié")
	}

	// Dépôt public avec envoi, origin différent : deux confirmations exigées.
	public = true
	gitT(t, dir, "remote", "add", "origin", "git@github.com:acme/old.git")
	ok := url.Values{"_token": {tok}, "provider": {"github"}, "url": {"git@github.com:acme/readme.git"}, "branch": {"main"}, "keyId": {writeID}, "allowPush": {"1"}}
	_, body := w.postBody(t, "/site/www.example.test/git/remote/check", ok)
	mustContain(t, "confirmation", body, `data-git-remote-confirm="readme"`, "data-git-public", `name="confirmPublic"`, "data-git-origin-mismatch",
		"git@github.com:acme/old.git", "Pull first, then Push")
	if _, body = w.postBody(t, "/site/www.example.test/git/remote", form(ok, "replaceOrigin", "1")); !strings.Contains(body, "This repository is public") {
		t.Fatalf("public non confirmé :\n%s", body)
	}
	if _, body = w.postBody(t, "/site/www.example.test/git/remote", form(ok, "confirmPublic", "1")); !strings.Contains(body, "points to another repository") {
		t.Fatalf("origin non confirmé :\n%s", body)
	}
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git`) != 0 || gitOut(t, dir, "remote", "get-url", "origin") != "git@github.com:acme/old.git" {
		t.Fatal("relié sans confirmation")
	}
	w.post(t, "/site/www.example.test/git/remote", form(ok, "confirmPublic", "1", "replaceOrigin", "1"))
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE public = 1 AND owner = 'host'`) != 1 ||
		gitOut(t, dir, "remote", "get-url", "origin") != "git@github.com:acme/readme.git" {
		t.Fatal("liaison confirmée")
	}
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "onglet", body, "data-git-public", "Public repository")

	// README du fournisseur : Pull (commit du site placé au-dessus), puis Push.
	ops := opsTokenOf(t, w.env)
	w.post(t, "/site/www.example.test/git/push", url.Values{"_token": {ops}})
	if gitOut(t, bare, "log", "--format=%s", "main") != "Initial commit" {
		t.Fatal("push avant le pull")
	}
	w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {ops}})
	if _, err := os.Stat(filepath.Join(dir, "README.md")); err != nil {
		t.Fatal("pull du README")
	}
	w.post(t, "/site/www.example.test/git/push", url.Values{"_token": {ops}})
	if gitOut(t, bare, "rev-parse", "main") != gitOut(t, dir, "rev-parse", "HEAD") {
		_, body = w.get(t, "/site/www.example.test/git")
		t.Fatalf("push après le pull du README :\n%s", body)
	}
}

// G-423 : Roll back du dépôt local par le panneau : dernier commit pas envoyé retiré (reset) ;
// après un Push, retour avant un commit envoyé : nouveau commit qui l'annule, puis Push ;
// liens « Restore this version » de l'historique local ; jeton exigé ; version invalide.
func TestLocalRollbackPanel(t *testing.T) {
	w := newWizardEnv(t)
	scanRoot(t)
	public := false
	anonymous(t, &public)
	dir := w.createLocal(t, "main")
	initial := gitOut(t, dir, "rev-parse", "HEAD")
	localCommit(t, w.env, dir, "a.php", "A")
	a := gitOut(t, dir, "rev-parse", "HEAD")
	localCommit(t, w.env, dir, "b.php", "B")

	_, body := w.get(t, "/site/www.example.test/git")
	mustContain(t, "onglet", body, `href="/site/www.example.test/git/local/rollback?commit=`+a+`"`, `data-git-restore="`+initial+`"`)
	tok := localToken(t, body)
	r, body := w.get(t, "/site/www.example.test/git/local/rollback?commit="+a)
	mustContain(t, "aperçu", body, `data-git-local-rollback-confirm="reset"`, ">B<", "Commits cancelled: 1")
	if r.StatusCode != http.StatusOK || gitOut(t, dir, "rev-parse", "HEAD") == a {
		t.Fatal("aperçu : rien ne doit changer")
	}
	if r := w.post(t, "/site/www.example.test/git/local/rollback", url.Values{"_token": {"faux"}, "commit": {a}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("CSRF : %d", r.StatusCode)
	}
	w.post(t, "/site/www.example.test/git/local/rollback", url.Values{"_token": {tok}, "commit": {a}})
	if gitOut(t, dir, "rev-parse", "HEAD") != a {
		t.Fatal("reset")
	}
	if _, err := os.Stat(filepath.Join(dir, "b.php")); err == nil {
		t.Fatal("b.php toujours là")
	}
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "après le reset", body, "The site has been rolled back.", `data-git-operation="local-rollback"`)
	if i := strings.Index(body, `data-git-zone="remote"`); strings.Contains(body[i:], `data-git-operation="local-rollback"`) {
		t.Fatal("retour arrière local dans l'historique distant")
	}

	// Envoyé puis annulé par un nouveau commit.
	w.newBare(t, "acme/new.git", false)
	writeID, _ := w.genWriteKey(t, "write_site")
	rt := remoteToken(t, w.env)
	w.post(t, "/site/www.example.test/git/remote", url.Values{"_token": {rt}, "provider": {"github"}, "url": {"git@github.com:acme/new.git"}, "branch": {"main"},
		"keyId": {writeID}, "allowPush": {"1"}})
	localCommit(t, w.env, dir, "c.php", "C")
	ops := opsTokenOf(t, w.env)
	w.post(t, "/site/www.example.test/git/push", url.Values{"_token": {ops}})
	c := gitOut(t, dir, "rev-parse", "HEAD")
	_, body = w.get(t, "/site/www.example.test/git/local/rollback?commit="+a)
	mustContain(t, "aperçu du revert", body, `data-git-local-rollback-confirm="revert"`, "data-git-rollback-revert")
	w.post(t, "/site/www.example.test/git/local/rollback", url.Values{"_token": {tok}, "commit": {a}})
	if gitOut(t, dir, "rev-parse", "HEAD^") != c || !strings.HasPrefix(gitOut(t, dir, "log", "-1", "--format=%s"), "Roll back to "+a[:7]) {
		t.Fatal("revert")
	}
	_, body = w.get(t, "/site/www.example.test/git")
	mustContain(t, "après le revert", body, "have been cancelled by a new commit: push it")
	w.post(t, "/site/www.example.test/git/push", url.Values{"_token": {ops}})
	if gitOut(t, filepath.Join(filepath.Dir(filepath.Dir(w.bare)), "acme/new.git"), "rev-parse", "main") != gitOut(t, dir, "rev-parse", "HEAD") {
		t.Fatal("push du revert")
	}
	if countRows(t, w, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_ROLLBACK'`) != 2 ||
		countRows(t, w, `SELECT COUNT(*) FROM w3panel_git_operation WHERE kind = 'local-rollback' AND result = 'success'`) != 2 {
		t.Fatal("historique et audit")
	}
	// Version invalide : retour à l'onglet avec un message.
	if r, _ := w.get(t, "/site/www.example.test/git/local/rollback?commit=zz"); r.StatusCode != http.StatusFound {
		t.Fatalf("version invalide : %d", r.StatusCode)
	}
}
