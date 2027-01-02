package adminer

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"w3panel/internal/fastcgi"
)

// phpFPM : PHP-FPM local avec mysqli pour le SAPI fpm (même choix que w3panel-setup), ou "".
func phpFPM() (bin, version string) {
	bins, _ := filepath.Glob("/usr/sbin/php-fpm[0-9]*")
	sort.Sort(sort.Reverse(sort.StringSlice(bins)))
	for _, b := range bins {
		v := strings.TrimPrefix(filepath.Base(b), "php-fpm")
		if ok, _ := filepath.Glob("/etc/php/" + v + "/fpm/conf.d/*mysqli.ini"); len(ok) > 0 {
			return b, v
		}
	}
	return "", ""
}

// startFPM lance le PHP-FPM du paquet (packaging/adminer/php-fpm.conf, chemins déplacés dans
// des dossiers temporaires) sous l'utilisateur courant, avec l'extension et Adminer livrés.
func startFPM(t *testing.T) (g *Gateway, state string) {
	t.Helper()
	if testing.Short() {
		t.Skip("intégration PHP-FPM ignorée en mode -short")
	}
	bin, _ := phpFPM()
	if bin == "" {
		t.Skip("PHP-FPM avec mysqli absent")
	}
	root := t.TempDir()
	script, state, run := filepath.Join(root, "share"), filepath.Join(root, "state"), filepath.Join(root, "run")
	for _, d := range []string{script, state + "/sessions", state + "/tmp", run} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"index.php", "adminer.php"} {
		b, err := os.ReadFile(filepath.Join("../../packaging/adminer", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(script, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	conf, err := os.ReadFile("../../packaging/adminer/php-fpm.conf")
	if err != nil {
		t.Fatal(err)
	}
	c := strings.NewReplacer("/usr/share/w3panel/adminer", script, "/var/lib/w3panel-adminer", state, "/run/w3panel-adminer", run,
		"error_log = /proc/self/fd/2", "error_log = "+filepath.Join(root, "fpm.log")).Replace(string(conf))
	confFile := filepath.Join(root, "fpm.conf")
	if err := os.WriteFile(confFile, []byte(c), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--nodaemonize", "--fpm-config", confFile)
	// Groupe de processus propre : le maître et ses workers sont arrêtés ensemble.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	})
	sock := filepath.Join(run, "php-fpm.sock")
	for i := 0; ; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if i > 100 {
			log, _ := os.ReadFile(filepath.Join(root, "fpm.log"))
			t.Fatalf("PHP-FPM n'a pas démarré : %s", log)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return &Gateway{Client: &fastcgi.Client{Network: "unix", Addr: sock, DialTimeout: time.Second},
		Script: filepath.Join(script, "index.php"), Timeout: 20 * time.Second}, state
}

func mysqlListening() bool {
	c, err := net.DialTimeout("tcp", "127.0.0.1:3306", time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func TestAdminerWithRealPHPFPM(t *testing.T) {
	g, state := startFPM(t)
	const allowed = "127.0.0.1:3306"

	// Appel direct de PHP-FPM, sans le paramètre posé par le panneau : refusé.
	resp, err := g.Client.Do(context.Background(), map[string]string{
		"REQUEST_METHOD": "GET", "SERVER_PROTOCOL": "HTTP/1.1", "REQUEST_URI": "/adminer/", "SCRIPT_FILENAME": g.Script,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Status != 403 {
		t.Errorf("appel direct : %d", resp.Status)
	}

	// Formulaire : serveur imposé et non modifiable, ni connexion permanente, ni contrôle de
	// version vers adminer.org (script du navigateur).
	w := httptest.NewRecorder()
	g.Serve(w, httptest.NewRequest("GET", "https://panel.test:8443"+LoginURL(DriverMySQL, allowed), nil), Request{Server: allowed, ClientIP: "198.51.100.7", HTTPS: true})
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "<input type='hidden' name='auth[server]' value='"+allowed+"'>") {
		t.Fatalf("formulaire : %d\n%s", w.Code, body)
	}
	for _, bad := range []string{"auth[permanent]", "partial(verifyVersion", "adminer.org/version", "<input name='auth[server]'"} {
		if strings.Contains(body, bad) {
			t.Errorf("formulaire : %q présent", bad)
		}
	}
	if !strings.Contains(w.Header().Get("Set-Cookie"), "path=/adminer/") {
		t.Errorf("cookie d'Adminer hors de /adminer/ : %q", w.Header().Get("Set-Cookie"))
	}

	// Un seul pilote (G-052) : toute autre clé de pilote est refusée (le build complet
	// contient SQLite, qui ouvrirait des fichiers locaux) ; pilote PostgreSQL imposé : la clé
	// MySQL est refusée et le formulaire porte « pgsql ».
	for _, tc := range []struct{ driver, uri string }{
		{DriverMySQL, "/adminer/?sqlite=&username=&db=%2Fetc%2Fpasswd"},
		{DriverMySQL, "/adminer/?pgsql=" + allowed},
		{DriverPostgreSQL, "/adminer/?server=" + allowed},
		{DriverPostgreSQL, "/adminer/?mssql=" + allowed},
	} {
		w := httptest.NewRecorder()
		g.Serve(w, httptest.NewRequest("GET", "https://panel.test:8443"+tc.uri, nil), Request{Driver: tc.driver, Server: allowed, ClientIP: "198.51.100.7", HTTPS: true})
		if w.Code != 403 {
			t.Errorf("pilote %s, %s : %d", tc.driver, tc.uri, w.Code)
		}
	}
	w = httptest.NewRecorder()
	g.Serve(w, httptest.NewRequest("GET", "https://panel.test:8443"+LoginURL(DriverPostgreSQL, "127.0.0.1:5432"), nil), Request{Driver: DriverPostgreSQL, Server: "127.0.0.1:5432", ClientIP: "198.51.100.7", HTTPS: true})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<input type='hidden' name='auth[driver]' value='pgsql'>") {
		t.Errorf("formulaire PostgreSQL : %d", w.Code)
	}

	// Connexion automatique : Adminer se connecte avec l'utilisateur transmis par le panneau.
	// Utilisateur inexistant : le serveur refuse (aucune modification de la base), et le
	// message prouve que ce sont bien ces identifiants qui ont été utilisés.
	const secret = "Pw-must-not-leak-9f3c"
	target := &Target{User: "w3panel_no_such_user", Password: secret, Database: "nodb"}
	w = httptest.NewRecorder()
	g.Serve(w, httptest.NewRequest("GET", "https://panel.test:8443"+AutoLoginURL(DriverMySQL, allowed, *target), nil), Request{Server: allowed, Target: target, ClientIP: "198.51.100.7", HTTPS: true})
	body = w.Body.String()
	if strings.Contains(body, secret) {
		t.Fatal("mot de passe renvoyé au navigateur")
	}
	if mysqlListening() {
		if !strings.Contains(body, "w3panel_no_such_user") || !strings.Contains(body, "Access denied") {
			t.Errorf("connexion automatique non tentée avec les identifiants du panneau :\n%s", body)
		}
	}
	sessions, _ := filepath.Glob(filepath.Join(state, "sessions", "*"))
	if len(sessions) == 0 {
		t.Error("aucune session PHP écrite")
	}
	for _, f := range sessions {
		if b, _ := os.ReadFile(f); strings.Contains(string(b), secret) {
			t.Errorf("mot de passe écrit dans la session PHP %s", f)
		}
	}

	// Autre serveur glissé dans l'URL : pas de connexion automatique ni de tentative vers cet
	// hôte (adresse de documentation, injoignable : une tentative bloquerait).
	start := time.Now()
	w = httptest.NewRecorder()
	evil := AutoLoginURL(DriverMySQL, "203.0.113.1:3306", *target)
	g.Serve(w, httptest.NewRequest("GET", "https://panel.test:8443"+evil, nil), Request{Server: allowed, Target: target, ClientIP: "198.51.100.7", HTTPS: true})
	if time.Since(start) > 5*time.Second || strings.Contains(w.Body.String(), "203.0.113.1") && strings.Contains(w.Body.String(), "Access denied") {
		t.Errorf("serveur imposé contourné (%v) :\n%s", time.Since(start), w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "name='auth[server]' value='"+allowed+"'") {
		t.Errorf("formulaire attendu sur le serveur autorisé :\n%s", w.Body.String())
	}

	// Connexion manuelle avec un autre serveur saisi dans le formulaire : Adminer se connecte
	// quand même au serveur autorisé (refus immédiat de MariaDB, aucune tentative vers l'hôte
	// saisi, injoignable). L'hôte du refus n'est pas vérifié : « localhost » sur une machine,
	// l'adresse du pont réseau quand MariaDB tourne dans un conteneur (service de la CI).
	if !mysqlListening() {
		return
	}
	jar := map[string]string{}
	do := func(method, uri string, form url.Values) *httptest.ResponseRecorder {
		var r *http.Request
		if form != nil {
			r = httptest.NewRequest(method, "https://panel.test:8443"+uri, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			r = httptest.NewRequest(method, "https://panel.test:8443"+uri, nil)
		}
		for k, v := range jar {
			r.AddCookie(&http.Cookie{Name: k, Value: v})
		}
		w := httptest.NewRecorder()
		g.Serve(w, r, Request{Server: allowed, ClientIP: "198.51.100.8", HTTPS: true})
		for _, c := range w.Result().Cookies() {
			jar[c.Name] = c.Value
		}
		return w
	}
	w = do("GET", LoginURL(DriverMySQL, allowed), nil)
	m := regexp.MustCompile(`name='token' value='([^']+)'`).FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatalf("jeton absent du formulaire :\n%s", w.Body.String())
	}
	w = do("POST", LoginURL(DriverMySQL, allowed), url.Values{"auth[driver]": {"server"}, "auth[server]": {"203.0.113.1:3306"},
		"auth[username]": {"w3panel_no_such_user"}, "auth[password]": {"x"}, "auth[db]": {""}, "token": {m[1]}})
	loc := w.Header().Get("Location")
	if w.Code/100 != 3 || loc == "" {
		t.Fatalf("connexion : %d %s\n%s", w.Code, loc, w.Body.String())
	}
	u, _ := url.Parse(loc)
	start = time.Now()
	w = do("GET", Prefix+"?"+u.RawQuery, nil)
	if time.Since(start) > 5*time.Second || !strings.Contains(w.Body.String(), "Access denied for user &#039;w3panel_no_such_user&#039;@") {
		t.Errorf("serveur saisi utilisé au lieu du serveur autorisé (%v) :\n%s", time.Since(start), w.Body.String())
	}
}

// SEC2-03 (G-508) : serveur de la machine joint par son socket (Request.Connect), pas par l'adresse
// affichée. Le faux serveur compte les connexions et les ferme aussitôt.
func TestAdminerUsesLocalSocket(t *testing.T) {
	g, _ := startFPM(t)
	_, v := phpFPM()
	dir, err := os.MkdirTemp("", "sql") // chemin court : un socket Unix tient en 108 octets
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	pgsql, _ := filepath.Glob("/etc/php/" + v + "/fpm/conf.d/*pgsql.ini")
	for _, c := range []struct {
		driver, server, sock, connect string
		skip                          bool
	}{
		{DriverMySQL, "127.0.0.1:3306", dir + "/mysqld.sock", ":" + dir + "/mysqld.sock", false},
		{DriverPostgreSQL, "127.0.0.1:5432", dir + "/.s.PGSQL.5432", dir + ":5432", len(pgsql) == 0},
	} {
		if c.skip {
			t.Logf("%s : extension PHP absente", c.driver)
			continue
		}
		ln, err := net.Listen("unix", c.sock)
		if err != nil {
			t.Fatal(err)
		}
		accepted := make(chan bool, 16)
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				accepted <- true
				conn.Close()
			}
		}()
		target := &Target{User: "w3panel_no_such_user", Password: "Pw-must-not-leak-508", Database: "nodb"}
		w := httptest.NewRecorder()
		g.Serve(w, httptest.NewRequest("GET", "https://panel.test:8443"+AutoLoginURL(c.driver, c.server, *target), nil),
			Request{Driver: c.driver, Server: c.server, Connect: c.connect, Target: target, ClientIP: "198.51.100.7", HTTPS: true})
		ln.Close()
		if len(accepted) == 0 {
			t.Errorf("%s : socket non utilisé (%d)\n%s", c.driver, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), target.Password) {
			t.Errorf("%s : mot de passe renvoyé au navigateur", c.driver)
		}
	}
}

// startSQLiteFPM lance le PHP-FPM de l'Adminer SQLite d'un site (packaging/adminer/sqlite-fpm.conf,
// chemins déplacés dans des dossiers temporaires) ; home tient lieu de dossier du site.
func startSQLiteFPM(t *testing.T, home string) *Gateway {
	t.Helper()
	if testing.Short() {
		t.Skip("intégration PHP-FPM ignorée en mode -short")
	}
	bin, v := phpFPM()
	if bin == "" {
		t.Skip("PHP-FPM avec mysqli absent")
	}
	if ok, _ := filepath.Glob("/etc/php/" + v + "/fpm/conf.d/*sqlite3.ini"); len(ok) == 0 {
		t.Skip("extension sqlite3 absente du PHP-FPM " + v)
	}
	root := t.TempDir()
	script, run, tmp := filepath.Join(root, "share"), filepath.Join(root, "run"), filepath.Join(root, "tmp")
	for _, d := range []string{script, run + "/site", tmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"index.php", "adminer.php"} {
		b, err := os.ReadFile(filepath.Join("../../packaging/adminer", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(script, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	conf, err := os.ReadFile("../../packaging/adminer/sqlite-fpm.conf")
	if err != nil {
		t.Fatal(err)
	}
	// Compte du panneau : wpanel n'existe pas sur le poste, nobody en tient lieu (l'ACL de la
	// socket est donc réellement posée par PHP-FPM) ; dossiers propres à l'essai.
	if !strings.Contains(string(conf), "\nlisten.acl_users = wpanel\n") {
		t.Fatal("sqlite-fpm.conf : listen.acl_users = wpanel attendu")
	}
	c := strings.NewReplacer("/usr/share/w3panel/adminer", script, "/run/w3panel-adminer-sqlite", run,
		"/home/${LP_ACCOUNT}", home, "= /tmp", "= "+tmp, ":/tmp\n", ":"+tmp+"\n",
		"listen.acl_users = wpanel\n", "listen.acl_users = nobody\n",
		"error_log = syslog", "error_log = "+filepath.Join(root, "fpm.log")).Replace(string(conf))
	confFile := filepath.Join(root, "fpm.conf")
	if err := os.WriteFile(confFile, []byte(c), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--nodaemonize", "--fpm-config", confFile)
	cmd.Env = append(os.Environ(), "LP_ACCOUNT=site")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	})
	sock := filepath.Join(run, "site", "php-fpm.sock")
	for i := 0; ; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if i > 100 {
			log, _ := os.ReadFile(filepath.Join(root, "fpm.log"))
			t.Fatalf("PHP-FPM n'a pas démarré : %s", log)
		}
		time.Sleep(50 * time.Millisecond)
	}
	checkSocketACL(t, sock)
	// Client de base injoignable : seule la socket de la requête doit servir.
	return &Gateway{Client: &fastcgi.Client{Network: "unix", Addr: filepath.Join(root, "absent.sock"), DialTimeout: time.Second},
		Script: filepath.Join(script, "index.php"), Timeout: 20 * time.Second}
}

// checkSocketACL (ARC2-012) : droits réels de la socket posés par PHP-FPM avec le pool du
// paquet. Le propriétaire (le compte du site) et le compte nommé (le panneau) seulement : ni le
// groupe du site, ni un groupe nommé, ni les autres comptes. Lu dans l'attribut de l'ACL
// (system.posix_acl_access : version sur 4 octets, puis des entrées étiquette, droits,
// identifiant sur 2, 2 et 4 octets).
func checkSocketACL(t *testing.T, sock string) {
	t.Helper()
	const (
		tagUserObj, tagUser, tagGroupObj, tagGroup, tagMask, tagOther = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
		readWrite                                                     = 0x4 | 0x2
	)
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Skipf("compte nobody : %v", err)
	}
	buf := make([]byte, 1024)
	n, err := syscall.Getxattr(sock, "system.posix_acl_access", buf)
	if err != nil {
		t.Fatalf("ACL de la socket absente (listen.acl_users sans effet) : %v", err)
	}
	if n < 4 || (n-4)%8 != 0 || binary.LittleEndian.Uint32(buf[:4]) != 2 {
		t.Fatalf("ACL de la socket illisible : % x", buf[:n])
	}
	var named []string
	for e := buf[4:n]; len(e) >= 8; e = e[8:] {
		tag, perm, id := binary.LittleEndian.Uint16(e[0:2]), binary.LittleEndian.Uint16(e[2:4]), binary.LittleEndian.Uint32(e[4:8])
		switch tag {
		case tagUserObj, tagMask:
			if perm&readWrite != readWrite {
				t.Errorf("socket : entrée %#x sans lecture ni écriture (%#o)", tag, perm)
			}
		case tagUser:
			named = append(named, strconv.FormatUint(uint64(id), 10))
			if perm&readWrite != readWrite {
				t.Errorf("socket : compte %d sans lecture ni écriture (%#o)", id, perm)
			}
		case tagGroupObj, tagOther:
			if perm != 0 {
				t.Errorf("socket ouverte au groupe du site ou aux autres comptes : entrée %#x, droits %#o", tag, perm)
			}
		case tagGroup:
			t.Errorf("socket ouverte à un groupe nommé (%d, droits %#o)", id, perm)
		default:
			t.Errorf("ACL de la socket : entrée inconnue %#x", tag)
		}
	}
	if len(named) != 1 || named[0] != nobody.Uid {
		t.Errorf("socket : comptes nommés %v, attendu le seul compte du panneau (%s)", named, nobody.Uid)
	}
}

// Adminer SQLite d'un site : la base liée s'ouvre sans mot de passe ; aucun autre fichier,
// ni création, renommage ou suppression de fichier ; pilote SQLite seul ; ailleurs (Adminer
// des serveurs SQL), SQLite reste refusé (TestAdminerWithRealPHPFPM).
func TestAdminerSQLiteWithRealPHPFPM(t *testing.T) {
	home := t.TempDir()
	db := filepath.Join(home, "app.sqlite3")
	if out, err := exec.Command("php", "-r", `$d = new SQLite3($argv[1]); $d->exec("CREATE TABLE lp_items (id INTEGER PRIMARY KEY, name TEXT)");`, db).CombinedOutput(); err != nil {
		t.Skipf("base d'essai : %v %s", err, out)
	}
	other := filepath.Join(home, "other.db")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	g := startSQLiteFPM(t, home)
	sock := filepath.Join(filepath.Dir(g.Client.Addr), "run", "site", "php-fpm.sock")
	target := &Target{User: "site", Database: db}
	req := Request{Driver: DriverSQLite, Target: target, Socket: sock, ClientIP: "198.51.100.7", HTTPS: true}
	get := func(uri string, req Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		g.Serve(w, httptest.NewRequest("GET", "https://panel.test:8443"+uri, nil), req)
		return w
	}

	w := get(AutoLoginURL(DriverSQLite, "", *target), req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "lp_items") {
		t.Fatalf("base liée : %d\n%s", w.Code, w.Body.String())
	}
	// Sans base choisie : retour sur la base liée.
	w = get(Prefix+"?sqlite=&username=site", req)
	if loc := w.Header().Get("Location"); w.Code != 302 || !strings.Contains(loc, "db="+url.QueryEscape(db)) {
		t.Errorf("sans base : %d %q", w.Code, loc)
	}
	for _, uri := range []string{
		AutoLoginURL(DriverSQLite, "", Target{User: "site", Database: other}),
		Prefix + "?sqlite=&username=site&db=" + url.QueryEscape("/etc/passwd"),
		Prefix + "?sqlite=&username=site&db=" + url.QueryEscape(db) + "&database=",
		Prefix + "?server=127.0.0.1:3306&username=site",
	} {
		if w := get(uri, req); w.Code != 403 {
			t.Errorf("%s : %d", uri, w.Code)
		}
	}
	// Paramètres du panneau incomplets ou autre pilote : refus.
	for _, bad := range []Request{
		{Driver: DriverMySQL, Server: "127.0.0.1:3306", Target: target, Socket: sock},
		{Driver: DriverSQLite, Socket: sock},
		{Driver: DriverSQLite, Target: &Target{User: "site"}, Socket: sock},
	} {
		if w := get(AutoLoginURL(DriverSQLite, "", *target), bad); w.Code != 403 {
			t.Errorf("%+v : %d", bad, w.Code)
		}
	}
	// Autre utilisateur dans l'URL : pas de connexion automatique (SQLite sans mot de passe
	// refusé par Adminer).
	if w := get(AutoLoginURL(DriverSQLite, "", Target{User: "intrus", Database: db}), req); strings.Contains(w.Body.String(), "lp_items") {
		t.Error("base ouverte pour un autre utilisateur que celui du panneau")
	}
}
