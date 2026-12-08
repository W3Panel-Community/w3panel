package panel

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/adminer"
	"w3panel/internal/databases"
	"w3panel/internal/fastcgi"
	"w3panel/internal/secret"
)

// adminerSetup : site avec base « shopdb » et utilisateur « shopuser » (mot de passe chiffré),
// faux PHP-FPM qui renvoie les paramètres reçus.
func (e *env) adminerSetup(t *testing.T) {
	t.Helper()
	c, _ := secret.New([]byte("adminer-test-secret"))
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now}
	e.seedSite(t)
	encRoot, _ := c.Encrypt("root-pw")
	encUser, _ := c.Encrypt("shop-pw-7")
	e.p.DB.Exec(`UPDATE database_server SET password = ?`, encRoot)
	e.p.DB.Exec(`UPDATE database_user SET password = ? WHERE user_name = 'shopuser'`, encUser)

	sock := filepath.Join(t.TempDir(), "fpm.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go fcgi.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env := fcgi.ProcessEnv(r)
		env["HTTP_COOKIE"] = r.Header.Get("Cookie")
		body, _ := io.ReadAll(r.Body)
		env["BODY"], env["METHOD"], env["LENGTH"] = string(body), r.Method, strconv.FormatInt(r.ContentLength, 10)
		_ = json.NewEncoder(w).Encode(env)
	}))
	e.p.Adminer = &adminer.Gateway{Client: &fastcgi.Client{Network: "unix", Addr: sock, DialTimeout: time.Second}, Script: "/usr/share/w3panel/adminer/index.php"}
}

func (e *env) adminerEnv(t *testing.T) map[string]string {
	t.Helper()
	resp, body := e.get(t, "/adminer/?server=127.0.0.1%3A3306")
	if resp.StatusCode != 200 {
		t.Fatalf("/adminer/ : %d %s", resp.StatusCode, body)
	}
	env := map[string]string{}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatal(err)
	}
	return env
}

func TestAdminerRoutes(t *testing.T) {
	e := setup(t)
	e.adminerSetup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")

	// Connexion au panneau exigée (le PHP laissait /pma public).
	for _, path := range []string{"/pma", "/adminer/", "/pma/www.example.test/shopuser"} {
		if resp, _ := e.get(t, path); resp.StatusCode != 302 || resp.Header.Get("Location") != "/login" {
			t.Errorf("%s anonyme : %d %s", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	e.login(t, "admin", "admin123!")

	// Formulaire : serveur actif, aucun identifiant, cookies d'Adminer effacés.
	resp, _ := e.get(t, "/pma")
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/adminer/?server=127.0.0.1%3A3306" {
		t.Fatalf("/pma : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), "\n"), "adminer_sid=; Path=/adminer/; Max-Age=0") {
		t.Errorf("cookies d'Adminer non effacés : %v", resp.Header.Values("Set-Cookie"))
	}
	env := e.adminerEnv(t)
	if env["W3PANEL_ADMINER_SERVER"] != "127.0.0.1:3306" || env["W3PANEL_ADMINER_USER"] != "" || env["W3PANEL_ADMINER_PASSWORD"] != "" {
		t.Fatalf("formulaire : %v", env)
	}
	if strings.Contains(env["HTTP_COOKIE"], "w3panel_session") {
		t.Error("cookie de session du panneau transmis à PHP")
	}

	// « Manage » : connexion automatique ; le mot de passe ne figure pas dans l'URL.
	resp, _ = e.get(t, "/pma/www.example.test/shopuser")
	loc := resp.Header.Get("Location")
	if resp.StatusCode != 302 || loc != "/adminer/?server=127.0.0.1%3A3306&username=shopuser&db=shopdb" {
		t.Fatalf("Manage : %d %s", resp.StatusCode, loc)
	}
	env = e.adminerEnv(t)
	if env["W3PANEL_ADMINER_USER"] != "shopuser" || env["W3PANEL_ADMINER_PASSWORD"] != "shop-pw-7" || env["W3PANEL_ADMINER_DB"] != "shopdb" {
		t.Fatalf("connexion automatique : %v", env)
	}

	// Utilisateur inconnu ou d'un autre site : retour à la liste des sites.
	for _, path := range []string{"/pma/www.example.test/nobody", "/pma/other.example.test/shopuser"} {
		if resp, _ := e.get(t, path); resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
			t.Errorf("%s : %d %s", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// Revérification à chaque requête : utilisateur SQL supprimé → plus d'identifiants.
	e.p.DB.Exec(`DELETE FROM database_user WHERE user_name = 'shopuser'`)
	if env = e.adminerEnv(t); env["W3PANEL_ADMINER_USER"] != "" || env["W3PANEL_ADMINER_PASSWORD"] != "" {
		t.Fatalf("utilisateur supprimé encore transmis : %v", env)
	}

	// Seul le point d'entrée est relayé.
	if resp, _ := e.get(t, "/adminer/adminer.php"); resp.StatusCode != 404 {
		t.Errorf("/adminer/adminer.php : %d", resp.StatusCode)
	}
	if resp, _ := e.get(t, "/adminer"); resp.StatusCode != 301 || resp.Header.Get("Location") != "/adminer/" {
		t.Errorf("/adminer : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// Un compte ROLE_USER ne peut pas viser l'utilisateur SQL d'un site qui ne lui est pas
// attribué ; la connexion automatique d'un administrateur cesse si le site devient inaccessible.
func TestAdminerSiteAccess(t *testing.T) {
	e := setup(t)
	e.adminerSetup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "QRSTUVWXYZ234567")

	// Administrateur en connexion automatique, puis rétrogradé (aucun site attribué) : les
	// identifiants cessent d'être transmis dès la requête suivante.
	e.login(t, "admin", "admin123!")
	e.get(t, "/pma/www.example.test/shopuser")
	if env := e.adminerEnv(t); env["W3PANEL_ADMINER_USER"] != "shopuser" {
		t.Fatalf("connexion automatique : %v", env)
	}
	e.p.DB.Exec(`UPDATE user SET role = ? WHERE user_name = 'admin'`, account.RoleUser)
	// Plus d'identifiants, et plus de formulaire libre pour un non-administrateur (AM-9).
	if resp, _ := e.get(t, "/adminer/?server=127.0.0.1%3A3306"); resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
		t.Fatalf("site devenu inaccessible : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	e.login(t, "bob", "bob12345!")
	if resp, _ := e.get(t, "/pma/www.example.test/shopuser"); resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
		t.Fatalf("ROLE_USER sans le site : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, _ := e.get(t, "/adminer/?server=127.0.0.1%3A3306"); resp.StatusCode != 302 {
		t.Fatalf("Adminer ouvert à un compte sans accès : %d", resp.StatusCode)
	}
	// AM-9 : /pma (formulaire libre vers le serveur actif) réservé aux administrateurs.
	if resp, _ := e.get(t, "/pma"); resp.StatusCode != 302 || strings.Contains(resp.Header.Get("Location"), "adminer") {
		t.Fatalf("/pma ouvert au rôle Utilisateur : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// /pma/logout reste public (comme le PHP) et efface les cookies.
	resp, _ := e.get(t, "/pma/logout")
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/" || !strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), "\n"), "adminer_key=;") {
		t.Fatalf("/pma/logout : %d %v", resp.StatusCode, resp.Header)
	}
}

func TestAdminerDisabled(t *testing.T) {
	e := setup(t)
	e.adminerSetup(t)
	e.p.Adminer = nil
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	if resp, _ := e.get(t, "/pma"); resp.Header.Get("Location") != "/" {
		t.Errorf("/pma sans Adminer : %s", resp.Header.Get("Location"))
	}
	resp, err := e.c.Get(e.srv.URL + "/adminer/")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("/adminer/ sans Adminer : %d", resp.StatusCode)
	}
}

// AM-9 : un utilisateur de site garde « Manage » (connexion automatique à sa base), mais pas
// le formulaire libre d'Adminer.
func TestAdminerManageForAssignedUser(t *testing.T) {
	e := setup(t)
	e.adminerSetup(t)
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "QRSTUVWXYZ234567")
	var uid, sid int64
	e.p.DB.QueryRow(`SELECT id FROM user WHERE user_name = 'bob'`).Scan(&uid)
	e.p.DB.QueryRow(`SELECT id FROM site WHERE domain_name = 'www.example.test'`).Scan(&sid)
	if _, err := e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, uid, sid); err != nil {
		t.Fatal(err)
	}
	e.login(t, "bob", "bob12345!")
	if resp, _ := e.get(t, "/pma"); strings.Contains(resp.Header.Get("Location"), "adminer") {
		t.Fatalf("/pma : %s", resp.Header.Get("Location"))
	}
	resp, _ := e.get(t, "/pma/www.example.test/shopuser")
	if resp.StatusCode != 302 || !strings.HasPrefix(resp.Header.Get("Location"), "/adminer/?") {
		t.Fatalf("Manage : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if env := e.adminerEnv(t); env["W3PANEL_ADMINER_USER"] != "shopuser" || env["W3PANEL_ADMINER_DB"] != "shopdb" {
		t.Fatalf("connexion automatique : %v", env)
	}
	e.get(t, "/pma/logout")
	if resp, _ := e.get(t, "/adminer/?server=127.0.0.1%3A3306"); resp.StatusCode != 302 {
		t.Fatalf("formulaire libre après déconnexion d'Adminer : %d", resp.StatusCode)
	}
}

// Formulaires d'Adminer (déconnexion, requête SQL…) : le corps arrive intact à PHP-FPM. Le
// panneau ne lit pas le champ « locale » d'un envoi destiné à Adminer : la lecture consommait
// le corps, et Adminer recevait un POST vide (« Données POST trop grandes »).
func TestAdminerPostBodyReachesPHP(t *testing.T) {
	e := setup(t)
	e.adminerSetup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	e.get(t, "/pma")
	for _, form := range []string{"logout=Logout&token=123456%3Aabcdef", "locale=fr&query=SELECT+1&token=x"} {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/adminer/?server=127.0.0.1%3A3306", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := e.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		env := map[string]string{}
		if err := json.Unmarshal(b, &env); err != nil {
			t.Fatalf("%q : %d %s", form, resp.StatusCode, b)
		}
		if env["METHOD"] != "POST" || env["BODY"] != form || env["LENGTH"] != fmt.Sprint(len(form)) {
			t.Errorf("%q : méthode %q, corps %q, longueur %q", form, env["METHOD"], env["BODY"], env["LENGTH"])
		}
	}
}
