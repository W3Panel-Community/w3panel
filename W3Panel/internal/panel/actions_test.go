package panel

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
)

// Actions des pages (suppressions, redémarrages, installation d'un certificat, marquage des
// notifications…) : formulaires POST avec jeton depuis G-198 (AG-21). Avant, des liens GET avec
// le jeton dans l'adresse : un clic milieu ou « ouvrir dans un onglet » les exécutait sans la
// confirmation, et le jeton restait dans l'historique.

// actionFormRe : formulaire d'action des gabarits, en ligne autour de son bouton (class
// « contents »), ou à part (id, caché) et relié à son bouton par form="…" (G-290).
var actionFormRe = regexp.MustCompile(`<form (?:id="[^"]+" )?method="post" action="([^"]+)"(?: class="contents"| hidden)><input type="hidden" name="_token" value="([^"]+)">`)

// actionForm rend l'adresse et le jeton du premier formulaire d'action dont l'adresse commence
// par prefix ; vides si aucun.
func actionForm(body, prefix string) (action, token string) {
	for _, m := range actionFormRe.FindAllStringSubmatch(body, -1) {
		if a := html.UnescapeString(m[1]); strings.HasPrefix(a, prefix) {
			return a, m[2]
		}
	}
	return "", ""
}

// action envoie une action en POST avec ce jeton (vide : sans jeton).
func (e *env) action(t *testing.T, path, token string) (*http.Response, string) {
	t.Helper()
	return e.postForm(t, path, url.Values{"_token": {token}})
}

// TestActionsRefuseGET (G-198, AG-21) : chaque action passée en POST répond 405 à un GET, même
// avec un jeton dans l'adresse, avant toute vérification ou exécution.
func TestActionsRefuseGET(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	for _, path := range []string{
		"/admin/notification/mark/read/1", "/admin/notification/mark/unread/1", "/admin/notification/delete/1",
		"/admin/firewall/rule/delete/1", "/admin/database-server/delete/1", "/admin/database-server/set-active/1",
		"/admin/service/restart/nginx", "/admin/instance/restart", "/admin/user/delete/2",
		"/site/www.example.test/certificate/install?uid=x", "/site/www.example.test/certificate/delete/x",
		"/site/www.example.test/database/delete/db", "/site/www.example.test/database/user/delete/u",
		"/admin/remote-backup/delete", "/admin/remote-backup/create", "/site/www.example.test/cache/purge",
		"/site/www.example.test/user/ssh/delete/bob", "/site/www.example.test/user/sftp/delete/bob",
		"/site/www.example.test/user/ftp/delete/bob", "/site/www.example.test/cron-job/delete/1",
		"/site/www.example.test/security/blocked/ip/delete/1", "/site/www.example.test/security/blocked/bot/delete/1",
	} {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		if resp, _ := e.get(t, path+sep+"token=x&_token=x"); resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("GET %s : %d, attendu 405", path, resp.StatusCode)
		}
	}
}
