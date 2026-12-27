package git_test

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/sitelock"
)

// opsToken : jeton des actions d'un site relié (formulaire Update site de l'onglet).
func (w *wizardEnv) opsToken(t *testing.T) string {
	t.Helper()
	_, body := w.get(t, "/site/www.example.test/git")
	i := strings.Index(body, "data-git-update>")
	if i < 0 {
		t.Fatalf("formulaire Update site absent :\n%s", body)
	}
	m := connectTokRe.FindStringSubmatch(body[i:])
	return m[1]
}

// pushRemote : nouveau commit sur la branche du dépôt « distant ».
func (w *wizardEnv) pushRemote(t *testing.T, branch, msg, file, content string) string {
	t.Helper()
	if out, err := exec.Command("git", "-C", w.work, "checkout", "-q", "-B", branch).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	os.WriteFile(filepath.Join(w.work, file), []byte(content), 0o644)
	gitT(t, w.work, "add", file)
	gitT(t, w.work, "commit", "-q", "-m", msg)
	gitT(t, w.work, "push", "-q", "-f", w.bare, branch)
	out, _ := exec.Command("git", "-C", w.work, "rev-parse", "HEAD").Output()
	return strings.TrimSpace(string(out))
}

// connectClone : dépôt privé relié par l'assistant (clone de production dans app/).
func (w *wizardEnv) connectClone(t *testing.T, keyID, pass string) string {
	t.Helper()
	tok := w.connectToken(t)
	w.post(t, "/site/www.example.test/git/connect", url.Values{"_token": {tok}, "choice": {"github-private"}, "url": {"git@github.com:acme/site.git"},
		"dir": {"htdocs/www.example.test/app"}, "present": {"no"}, "keyId": {keyID}, "plan": {"clone"}, "branch": {"production"}, "passphrase": {pass}})
	if _, body := w.get(t, "/site/www.example.test/git"); !strings.Contains(body, `data-git-state="connected"`) {
		t.Fatalf("connexion :\n%s", body)
	}
	return filepath.Join(w.home, "htdocs/www.example.test/app")
}

func countRows(t *testing.T, w *wizardEnv, query string, args ...any) int {
	t.Helper()
	var n int
	if err := w.db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Lot G4 (G-336) : Update site (passphrase redemandée, avance rapide), Roll back décrit puis
// appliqué (état « Rolled back », site en retard), version restaurée depuis l'historique,
// réapplication par Update site ; historique, audit, jeton exigé.
func TestUpdateAndRollbackPanel(t *testing.T) {
	w := newWizardEnv(t)
	const pass = "correct horse battery"
	keyID := w.genKey(t, "deploy", pass, true)
	site := w.connectClone(t, keyID, pass)
	read := func() string { b, _ := os.ReadFile(filepath.Join(site, "index.php")); return string(b) }
	var v1 string
	w.db.QueryRow(`SELECT commit_after FROM w3panel_git_operation WHERE kind = 'clone'`).Scan(&v1)

	_, body := w.get(t, "/site/www.example.test/git")
	for _, want := range []string{"data-git-actions", "data-git-rollback-disabled", `name="passphrase" value="" data-passphrase="1"`, `id="passphrase-dialog"`, `action="/site/www.example.test/git/branch/list" data-git-change-branch`, "data-git-disconnect"} {
		if !strings.Contains(body, want) {
			t.Errorf("absent : %q", want)
		}
	}
	tok := w.opsToken(t)
	if r := w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {"faux"}, "passphrase": {pass}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("jeton : %d", r.StatusCode)
	}
	v2 := w.pushRemote(t, "production", "v2", "index.php", "<?php echo 'v2';\n")
	w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {tok}})
	if _, body = w.get(t, "/site/www.example.test/git"); !strings.Contains(body, "passphrase of the SSH key is wrong or missing") || read() != "<?php echo 'v1';\n" {
		t.Fatalf("sans passphrase :\n%s", body)
	}
	w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {tok}, "passphrase": {pass}})
	_, body = w.get(t, "/site/www.example.test/git")
	if !strings.Contains(body, "The site has been updated.") || read() != "<?php echo 'v2';\n" || !strings.Contains(body, "data-git-rollback>") ||
		countRows(t, w, `SELECT COUNT(*) FROM w3panel_git_operation WHERE kind = 'pull' AND result = 'success' AND commit_before = ? AND commit_after = ?`, v1, v2) != 1 ||
		countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE last_pull_commit = ? AND last_pull_at IS NOT NULL`, v2) != 1 ||
		countRows(t, w, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_UPDATE'`) != 1 {
		t.Fatalf("mise à jour :\n%s", body)
	}

	// Roll back : confirmation (versions, commits retirés, fichiers), rien n'est changé avant.
	_, body = w.get(t, "/site/www.example.test/git/rollback")
	for _, want := range []string{`data-git-rollback-confirm="` + v1 + `"`, v1[:12], v2[:12], "1 commit(s) of the branch production will be removed", `<li><bdi dir="ltr">index.php</bdi></li>`} {
		if !strings.Contains(body, want) {
			t.Errorf("confirmation : %q absent", want)
		}
	}
	if read() != "<?php echo 'v2';\n" {
		t.Fatal("aperçu qui change le site")
	}
	if r, _ := w.get(t, "/site/www.example.test/git/rollback?commit=HEAD~1"); r.StatusCode != http.StatusFound {
		t.Fatalf("version mal formée : %d", r.StatusCode)
	}
	w.post(t, "/site/www.example.test/git/rollback", url.Values{"_token": {tok}, "commit": {v1}})
	_, body = w.get(t, "/site/www.example.test/git")
	if !strings.Contains(body, "The site has been rolled back.") || read() != "<?php echo 'v1';\n" || !strings.Contains(body, "data-git-rolledback") ||
		!strings.Contains(body, "data-git-behind") || !strings.Contains(body, `data-git-restore="`+v2+`"`) ||
		countRows(t, w, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_ROLLBACK'`) != 1 {
		t.Fatalf("retour arrière :\n%s", body)
	}
	// Version restaurée depuis l'historique (v2), puis retour à v1 et Update site qui réapplique.
	if _, body = w.get(t, "/site/www.example.test/git/rollback?commit="+v2); !strings.Contains(body, "1 commit(s) of the branch production will be applied") {
		t.Fatalf("restauration depuis l'historique :\n%s", body)
	}
	w.post(t, "/site/www.example.test/git/rollback", url.Values{"_token": {tok}, "commit": {v2}})
	if read() != "<?php echo 'v2';\n" || countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE state = 'connected'`) != 1 {
		t.Fatal("restauration de v2")
	}
	w.post(t, "/site/www.example.test/git/rollback", url.Values{"_token": {tok}, "commit": {v1}})
	w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {tok}, "passphrase": {pass}})
	if _, body = w.get(t, "/site/www.example.test/git"); read() != "<?php echo 'v2';\n" || strings.Contains(body, "data-git-rolledback") {
		t.Fatalf("réapplication :\n%s", body)
	}

	// Fichier suivi modifié sur le serveur : refus expliqué, rien n'est touché.
	os.WriteFile(filepath.Join(site, "index.php"), []byte("<?php echo 'hotfix';\n"), 0o640)
	w.pushRemote(t, "production", "v3", "index.php", "<?php echo 'v3';\n")
	w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {tok}, "passphrase": {pass}})
	if _, body = w.get(t, "/site/www.example.test/git"); !strings.Contains(body, "Files tracked by Git have been changed on the server") || read() != "<?php echo 'hotfix';\n" {
		t.Fatalf("dépôt modifié :\n%s", body)
	}
	os.WriteFile(filepath.Join(site, "index.php"), []byte("<?php echo 'v2';\n"), 0o640)

	// Verrou du site tenu par une autre opération : refus, rien n'est lancé.
	sitelock.Dir = t.TempDir()
	t.Cleanup(func() { sitelock.Dir = "/var/lib/w3panel/site-locks" })
	unlock, err := sitelock.Lock(context.Background(), "example", 0) // verrou par le compte (G-358)
	if err != nil {
		t.Fatal(err)
	}
	w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {tok}, "passphrase": {pass}})
	unlock()
	if _, body = w.get(t, "/site/www.example.test/git"); !strings.Contains(body, "Another operation is running on this site") || read() != "<?php echo 'v2';\n" {
		t.Fatalf("verrou :\n%s", body)
	}
}

// Lot G4 (G-336) : changement de branche (branches lues après la passphrase), essai d'accès
// (succès, clé retirée chez le fournisseur : « To check »), déconnexion qui garde les fichiers et
// la clé.
func TestBranchTestDisconnectPanel(t *testing.T) {
	w := newWizardEnv(t)
	const pass = "correct horse battery"
	keyID := w.genKey(t, "deploy", pass, true)
	site := w.connectClone(t, keyID, pass)
	tok := w.opsToken(t)
	w.pushRemote(t, "develop", "dev", "dev.php", "<?php\n")

	if _, body := w.get(t, "/site/www.example.test/git/branch"); !strings.Contains(body, "data-git-branch-passphrase") || strings.Contains(body, "data-git-branches") {
		t.Fatalf("passphrase d'abord :\n%s", body)
	}
	_, body := w.postBody(t, "/site/www.example.test/git/branch/list", url.Values{"_token": {tok}, "passphrase": {pass}})
	if !strings.Contains(body, `<option value="develop">develop</option>`) || !strings.Contains(body, `<option value="production" selected>production (current)</option>`) {
		t.Fatalf("branches :\n%s", body)
	}
	w.post(t, "/site/www.example.test/git/branch", url.Values{"_token": {tok}, "branch": {"develop"}, "passphrase": {pass}})
	_, body = w.get(t, "/site/www.example.test/git")
	if !strings.Contains(body, "The tracked branch has been changed.") || !strings.Contains(body, `data-git-active-branch>develop<`) ||
		countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE branch = 'develop'`) != 1 || countRows(t, w, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_BRANCH'`) != 1 {
		t.Fatalf("changement de branche :\n%s", body)
	}
	if _, err := os.Stat(filepath.Join(site, "dev.php")); err != nil {
		t.Fatal("fichiers de develop absents")
	}
	w.post(t, "/site/www.example.test/git/branch", url.Values{"_token": {tok}, "branch": {"--force"}, "passphrase": {pass}})
	if _, body = w.get(t, "/site/www.example.test/git"); !strings.Contains(body, "This branch does not exist") {
		t.Fatalf("branche refusée :\n%s", body)
	}

	w.post(t, "/site/www.example.test/git/test", url.Values{"_token": {tok}, "keyId": {keyID}, "passphrase": {pass}})
	if _, body = w.get(t, "/site/www.example.test/git"); !strings.Contains(body, "The repository is reachable.") {
		t.Fatalf("essai d'accès :\n%s", body)
	}
	os.WriteFile(w.authorized, nil, 0o644)
	w.post(t, "/site/www.example.test/git/test", url.Values{"_token": {tok}, "keyId": {keyID}, "passphrase": {pass}})
	if _, body = w.get(t, "/site/www.example.test/git"); !strings.Contains(body, "public key of this site has not been added") || !strings.Contains(body, "data-git-check") {
		t.Fatalf("clé retirée :\n%s", body)
	}

	w.post(t, "/site/www.example.test/git/disconnect", url.Values{"_token": {tok}})
	_, body = w.get(t, "/site/www.example.test/git")
	if !strings.Contains(body, `data-git-state="disconnected"`) || !strings.Contains(body, "Its directory and files have not been changed") ||
		!strings.Contains(body, `data-git-operation="disconnect"`) || !strings.Contains(body, `data-git-key="deploy"`) ||
		countRows(t, w, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_DISCONNECT'`) != 1 {
		t.Fatalf("déconnexion :\n%s", body)
	}
	if _, err := os.Stat(filepath.Join(site, ".git")); err != nil {
		t.Fatal("dépôt touché par la déconnexion")
	}
	if r := w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {tok}}); r.StatusCode != http.StatusFound {
		t.Fatalf("site non relié : %d", r.StatusCode)
	}
}
