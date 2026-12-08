package git_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/modules/git"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/siteshell"
)

// directShell : commandes lancées directement (sh -e -c) dans le dossier de travail de la ligne
// de systemd-run, sous le compte des essais.
func directShell(ctx context.Context, argv, _ []string, out *siteshell.TailBuffer) (int, error) {
	dir := ""
	for _, a := range argv {
		if d, ok := strings.CutPrefix(a, "--working-directory="); ok {
			dir = d
		}
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", "-e", "-c", argv[len(argv)-1])
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, out, out
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

// commandsEnv : site relié (dépôt public cloné dans app/), commandes lancées par directShell.
func commandsEnv(t *testing.T) (*wizardEnv, string) {
	t.Helper()
	if os.Getuid() < 1000 {
		t.Skip("compte des essais sous 1000 : siteshell refuse")
	}
	w := newWizardEnv(t)
	w.sys.reg.Get("git").(*git.Module).Shell = directShell
	keyID := w.genKey(t, "deploy", "", true)
	return w, w.connectClone(t, keyID, "")
}

// loginAs : autre utilisateur (rôle donné ; un client est rattaché au site d'essai), connecté
// dans son propre navigateur.
func (w *wizardEnv) loginAs(t *testing.T, name, role string) *env {
	t.Helper()
	h, _ := auth.HashPassword("other123!")
	res, err := w.db.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'C', 'D', ?, ?, ?, 0, ?, 1)`, name, name+"@example.test", h, role, strings.ToUpper(name)+"SECRETSECRET")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	if role == account.RoleUser {
		if _, err := w.db.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, id, w.env.site); err != nil {
			t.Fatal(err)
		}
	}
	e := *w.env
	jar, _ := cookiejar.New(nil)
	e.c = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	_, body := e.get(t, "/login")
	tok := regexp.MustCompile(`name="_csrf_token"\s+value="([^"]+)"`).FindStringSubmatch(body)
	resp, err := e.c.PostForm(e.srv.URL+"/login", url.Values{"userName": {name}, "password": {"other123!"}, "_csrf_token": {tok[1]}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return &e
}

// waitCommands : attend la n-ième opération « commands » de l'historique (arrière-plan).
func waitCommands(t *testing.T, w *wizardEnv, n int) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if countRows(t, w, `SELECT COUNT(*) FROM w3panel_git_operation WHERE kind = 'commands'`) >= n && git.CommandsRunning(w.env.site).IsZero() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("commandes n° %d jamais finies", n)
}

// G-403 : commandes après la mise à jour, depuis le panneau : écrites par l'administrateur
// (bornes, audit), lancées en arrière-plan dans le dossier du dépôt après une mise à jour qui
// applique des commits seulement (ni « déjà à jour », ni retour arrière), sortie et échec dans
// l'historique, autres opérations refusées tant qu'elles tournent.
func TestCommandsAfterUpdatePanel(t *testing.T) {
	w, site := commandsEnv(t)
	_, body := w.get(t, "/site/www.example.test/git")
	if !strings.Contains(body, "data-git-commands-form") || !strings.Contains(body, `maxlength="4096"`) {
		t.Fatalf("formulaire absent :\n%s", body)
	}
	tok := w.opsToken(t)
	if r := w.post(t, "/site/www.example.test/git/commands", url.Values{"_token": {"faux"}, "commands": {"id"}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("jeton : %d", r.StatusCode)
	}
	w.post(t, "/site/www.example.test/git/commands", url.Values{"_token": {tok}, "commands": {strings.Repeat("id\n", 51)}})
	if _, body = w.get(t, "/site/www.example.test/git"); !strings.Contains(body, "50 lines at most") {
		t.Fatalf("51 lignes :\n%s", body)
	}
	cmds := "pwd\r\nprintf '\\033[32mvert\\033[0m\\n10%%\\r100%%\\n'\r\necho fini > built.txt  "
	w.post(t, "/site/www.example.test/git/commands", url.Values{"_token": {tok}, "commands": {cmds}})
	_, body = w.get(t, "/site/www.example.test/git")
	if !strings.Contains(body, "The commands after update have been saved.") || !strings.Contains(body, "echo fini &gt; built.txt</textarea>") ||
		countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE commands = ?`, "pwd\nprintf '\\033[32mvert\\033[0m\\n10%%\\r100%%\\n'\necho fini > built.txt") != 1 ||
		countRows(t, w, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_COMMANDS'`) != 1 {
		t.Fatalf("enregistrement :\n%s", body)
	}

	// Déjà à jour : rien n'est lancé.
	w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {tok}})
	if _, err := os.Stat(filepath.Join(site, "built.txt")); err == nil {
		t.Fatal("commandes lancées sans commit appliqué")
	}
	w.pushRemote(t, "production", "v2", "index.php", "<?php echo 'v2';\n")
	w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {tok}})
	waitCommands(t, w, 1)
	_, body = w.get(t, "/site/www.example.test/git")
	if !strings.Contains(body, "The commands after update are running") {
		t.Fatalf("message de la mise à jour :\n%s", body)
	}
	if b, _ := os.ReadFile(filepath.Join(site, "built.txt")); string(b) != "fini\n" {
		t.Fatalf("built.txt : %q", b)
	}
	var result, msg, after string
	w.db.QueryRow(`SELECT result, message, commit_after FROM w3panel_git_operation WHERE kind = 'commands'`).Scan(&result, &msg, &after)
	head, _ := exec.Command("git", "-C", site, "rev-parse", "HEAD").Output()
	if result != "success" || msg != site+"\nvert\n100%" || after != strings.TrimSpace(string(head)) ||
		countRows(t, w, `SELECT COUNT(*) FROM event WHERE event_name = 'GIT_COMMANDS_RUN'`) != 1 || !strings.Contains(body, "data-git-commands-output") {
		t.Fatalf("historique : %s %q %s\n%s", result, msg, after, body)
	}

	// Échec : code de sortie et sortie dans l'historique ; la mise à jour reste faite.
	w.post(t, "/site/www.example.test/git/commands", url.Values{"_token": {tok}, "commands": {"echo avant\nexit 3\necho jamais"}})
	w.pushRemote(t, "production", "v3", "index.php", "<?php echo 'v3';\n")
	w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {tok}})
	waitCommands(t, w, 2)
	w.db.QueryRow(`SELECT result, message FROM w3panel_git_operation WHERE kind = 'commands' ORDER BY id DESC LIMIT 1`).Scan(&result, &msg)
	if b, _ := os.ReadFile(filepath.Join(site, "index.php")); result != "failure" || msg != "exit code 3\navant" || string(b) != "<?php echo 'v3';\n" {
		t.Fatalf("échec : %s %q %q", result, msg, b)
	}

	// Retour arrière : rien n'est lancé.
	w.post(t, "/site/www.example.test/git/rollback", url.Values{"_token": {tok}, "commit": {after}})
	time.Sleep(100 * time.Millisecond)
	if n := countRows(t, w, `SELECT COUNT(*) FROM w3panel_git_operation WHERE kind = 'commands'`); n != 2 {
		t.Fatalf("commandes après un retour arrière : %d", n)
	}

	// Commandes en cours : les autres opérations du site sont refusées.
	done := git.MarkCommandsRunning(w.env.site)
	w.post(t, "/site/www.example.test/git/update", url.Values{"_token": {tok}})
	_, body = w.get(t, "/site/www.example.test/git")
	done()
	if !strings.Contains(body, "The commands after the last update are still running") || !strings.Contains(body, "data-git-commands-running") {
		t.Fatalf("refus pendant les commandes :\n%s", body)
	}

	// Vides : retirées.
	w.post(t, "/site/www.example.test/git/commands", url.Values{"_token": {tok}, "commands": {" \n "}})
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE commands = ''`) != 1 {
		t.Fatal("commandes non retirées")
	}
}

// G-403 : un client voit les commandes sans pouvoir les changer (403) ; le gestionnaire de
// sites les change.
func TestCommandsRoles(t *testing.T) {
	w, _ := commandsEnv(t)
	tok := w.opsToken(t)
	w.post(t, "/site/www.example.test/git/commands", url.Values{"_token": {tok}, "commands": {"composer install"}})

	client := w.loginAs(t, "client1", account.RoleUser)
	_, body := client.get(t, "/site/www.example.test/git")
	if strings.Contains(body, "data-git-commands-form") || !strings.Contains(body, "data-git-commands-readonly") || !strings.Contains(body, ">composer install</pre>") {
		t.Fatalf("client :\n%s", body)
	}
	ctok := connectTokRe.FindStringSubmatch(body[strings.Index(body, "data-git-update>"):])[1]
	if r := client.post(t, "/site/www.example.test/git/commands", url.Values{"_token": {ctok}, "commands": {"id"}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("client qui écrit : %d", r.StatusCode)
	}
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE commands = 'composer install'`) != 1 {
		t.Fatal("commandes changées par un client")
	}

	manager := w.loginAs(t, "manager1", account.RoleSiteManager)
	_, body = manager.get(t, "/site/www.example.test/git")
	if !strings.Contains(body, "data-git-commands-form") {
		t.Fatalf("gestionnaire :\n%s", body)
	}
	mtok := connectTokRe.FindStringSubmatch(body[strings.Index(body, "data-git-update>"):])[1]
	manager.post(t, "/site/www.example.test/git/commands", url.Values{"_token": {mtok}, "commands": {"npm ci"}})
	if countRows(t, w, `SELECT COUNT(*) FROM w3panel_site_git WHERE commands = 'npm ci'`) != 1 {
		t.Fatal("gestionnaire refusé")
	}
}

// G-403 : API (route réservée aux gestionnaires, commandes dans l'état, mise à jour qui les
// attend) et wpanelctl (--set sur l'entrée standard, --clear, pull qui les attend).
func TestCommandsAPIAndCLI(t *testing.T) {
	w, site := commandsEnv(t)
	for _, rt := range (&git.Module{}).APIRoutes() {
		if rt.Path == "/sites/{site}/git/commands" && rt.Access != "manager" {
			t.Fatalf("accès de la route : %q", rt.Access)
		}
	}
	v, err := w.api(t, "PUT", "/commands", `{"commands":"echo api > api.txt\r\n"}`, nil)
	if err != nil || v.(git.APICommands).Commands != "echo api > api.txt" {
		t.Fatalf("%v %v", v, err)
	}
	if _, err := w.api(t, "PUT", "/commands", `{"commands":"echo \u0000"}`, nil); apiCode(err) != "GIT_INVALID" {
		t.Fatalf("refus : %v", err)
	}
	if v, _ := w.api(t, "GET", "", "", nil); v.(git.APIStatus).Repository.Commands != "echo api > api.txt" {
		t.Fatalf("état : %+v", v)
	}
	w.pushRemote(t, "production", "v2", "index.php", "<?php echo 'v2';\n")
	v, err = w.api(t, "POST", "/update", `{}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(site, "api.txt")); string(b) != "api\n" {
		t.Fatalf("api.txt : %q", b)
	}
	if ch := v.(*gitexec.Change); ch.Commands == nil || ch.Commands.Code != 0 || ch.CommandsRunning {
		t.Fatalf("tâche de mise à jour : %+v", ch)
	}

	d := map[string]string{"domainName": "www.example.test"}
	if code, out := w.cli(t, "site:git:commands", map[string]string{"domainName": "www.example.test", "set": ""}, "echo cli\nfalse\n"); code != 0 || !strings.Contains(out, "have been saved") {
		t.Fatalf("--set : %d %s", code, out)
	}
	if code, out := w.cli(t, "site:git:commands", d, ""); code != 0 || out != "echo cli\nfalse\n" {
		t.Fatalf("affichage : %d %q", code, out)
	}
	w.pushRemote(t, "production", "v3", "index.php", "<?php echo 'v3';\n")
	if code, out := w.cli(t, "site:git:pull", d, ""); code != 1 || !strings.Contains(out, "has been updated") || !strings.Contains(out, "exit code 1\ncli") {
		t.Fatalf("pull : %d %s", code, out)
	}
	if code, out := w.cli(t, "site:git:commands", map[string]string{"domainName": "www.example.test", "clear": ""}, ""); code != 0 || !strings.Contains(out, "No commands") {
		t.Fatalf("--clear : %d %s", code, out)
	}
}
