package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/hostadmin"
	"w3panel/internal/system"
	"w3panel/internal/web"
)

func TestBasicAuthGuard(t *testing.T) {
	file := filepath.Join(t.TempDir(), "credentials")
	g := &BasicAuthGuard{File: file, Limiter: auth.NewLimiter()}
	h := g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	do := func(path, user, pass string) int {
		r := httptest.NewRequest("GET", path, nil)
		if user != "" {
			r.SetBasicAuth(user, pass)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if do("/", "", "") != 200 {
		t.Fatal("fichier absent : accès refusé")
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret"), 4)
	os.WriteFile(file, []byte("admin:"+string(hash)), 0o640)
	if do("/", "", "") != 401 || do("/", "admin", "faux") != 401 || do("/", "admin", "secret") != 200 || do("/", "admin", "secret") != 200 {
		t.Fatal("contrôle des identifiants")
	}
	if do("/.well-known/acme-challenge/x", "", "") != 200 || do("/x/.well-known/y", "", "") != 401 {
		t.Fatal("exception .well-known")
	}
	// Fichier remplacé : l'en-tête mis en cache n'est plus accepté.
	time.Sleep(10 * time.Millisecond)
	hash2, _ := bcrypt.GenerateFromPassword([]byte("autre"), 4)
	os.WriteFile(file, []byte("admin:"+string(hash2)+"\n"), 0o640)
	if do("/", "admin", "secret") != 401 || do("/", "admin", "autre") != 200 {
		t.Fatal("cache non invalidé")
	}
	// Fichier illisible : échec fermé.
	os.Chmod(file, 0)
	if os.Getuid() != 0 {
		if code := do("/", "admin", "inconnu"); code != 503 {
			t.Fatalf("fichier illisible : %d", code)
		}
	}
	os.Chmod(file, 0o640)
	// Échecs répétés : blocage.
	blocked := false
	for i := 0; i < 30 && !blocked; i++ {
		blocked = do("/", "admin", "faux") == 429
	}
	if !blocked {
		t.Fatal("aucune limitation des échecs")
	}
}

// Une adresse IPv6 compte pour son /64 : des échecs depuis des adresses différentes d'un même /64
// le bloquent, même pour un mot de passe juste ; un autre /64 passe.
func TestBasicAuthGuardIPv6(t *testing.T) {
	file := filepath.Join(t.TempDir(), "credentials")
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret"), 4)
	os.WriteFile(file, []byte("admin:"+string(hash)), 0o640)
	g := &BasicAuthGuard{File: file, Limiter: auth.NewLimiter()}
	h := web.New(web.Options{Log: slog.New(slog.DiscardHandler), Register: func(mux *http.ServeMux) {
		mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	}, Wrap: func(mux http.Handler) http.Handler { return g.Wrap(mux) }})
	do := func(ip, pass string) int {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "[" + ip + "]:1234"
		r.SetBasicAuth("admin", pass)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < g.Limiter.Max; i++ {
		if code := do(fmt.Sprintf("2001:db8:0:1::%x", i+1), "faux"); code != 401 {
			t.Fatalf("essai %d : %d", i+1, code)
		}
	}
	if code := do("2001:db8:0:1::ffff", "secret"); code != 429 {
		t.Errorf("même /64 : %d", code)
	}
	if code := do("2001:db8:0:2::1", "secret"); code != 200 {
		t.Errorf("autre /64 : %d", code)
	}
}

func TestAdminInstancePages(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	dir := t.TempDir()
	conf := filepath.Join(dir, "proftpd.conf")
	os.WriteFile(conf, []byte("MasqueradeAddress 1.1.1.1\n"), 0o644)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"systemctl is-active": {Result: system.Result{Stdout: []byte("active\n")}}}}
	var rebootLater func()
	e.p.Host = &hostadmin.Service{Run: fake, PHPDir: dir, BasicAuthFile: filepath.Join(dir, "credentials"), BcryptCost: 4,
		After: func(_ time.Duration, f func()) { rebootLater = f }}
	// Fuseau de la machine : présélectionné tant que le réglage n'est pas enregistré (L182, G-063).
	e.p.Host.LocaltimeFile = filepath.Join(dir, "localtime")
	os.Symlink("../usr/share/zoneinfo/Europe/Berlin", e.p.Host.LocaltimeFile)
	e.login(t, "admin", "admin123!")

	_, body := e.get(t, "/admin/services")
	restartURL, token := actionForm(body, "/admin/service/restart/nginx")
	if restartURL == "" || !strings.Contains(body, "Redis Server") || strings.Contains(body, "Varnish") {
		t.Fatal("liste des services")
	}
	e.action(t, "/admin/service/restart/ssh", token)
	e.action(t, restartURL, token)
	restarts := 0
	for _, n := range fake.Names() {
		if strings.HasPrefix(n, "systemctl restart") {
			restarts++
			if n != "systemctl restart nginx" {
				t.Fatalf("service redémarré : %s", n)
			}
		}
	}
	if restarts != 1 || eventCount(e, hostadmin.EventServiceRestart) != 1 {
		t.Fatal("redémarrage du service")
	}

	// Réglages : adresse ProFTPD puis fuseau.
	_, body = e.get(t, "/admin/instance/settings")
	// Bouton « Redémarrer le serveur » : icône marche/arrêt, ici et sur /admin/services.
	_, servicesPage := e.get(t, "/admin/services")
	for page, b := range map[string]string{"settings": body, "services": servicesPage} {
		if !strings.Contains(b, `M5.636 5.636a9 9 0 1 0 12.728 0M12 3v9`) {
			t.Errorf("%s : icône marche/arrêt absente du bouton Reboot", page)
		}
	}
	ftpTok, instTok := formToken(t, body, "admin_proftpd_settings"), formToken(t, body, "admin_instance_settings")
	var berlin string
	e.p.DB.QueryRow(`SELECT id FROM timezone WHERE name = 'Europe/Berlin'`).Scan(&berlin)
	if !strings.Contains(body, `<option value="`+berlin+`" selected="selected">Europe/Berlin</option>`) {
		t.Fatal("fuseau de la machine non présélectionné (L182)")
	}
	resp, body := e.postForm(t, "/admin/instance/settings", url.Values{"admin_proftpd_settings[_token]": {ftpTok}, "admin_proftpd_settings[masqueradeAddress]": {"1.2.3.4/x;e"}})
	if resp.StatusCode != 200 || !strings.Contains(body, "This value is not valid.") {
		t.Fatal("adresse invalide acceptée")
	}
	if resp := e.post(t, "/admin/instance/settings", url.Values{"admin_proftpd_settings[_token]": {ftpTok}, "admin_proftpd_settings[masqueradeAddress]": {"8.8.4.4"}}); resp.Header.Get("Location") != "/admin/instance/settings" {
		t.Fatalf("adresse : %d", resp.StatusCode)
	}
	if v, _ := e.p.configValue(t.Context(), "masquerade_address"); v != "8.8.4.4" {
		t.Fatalf("config : %q", v)
	}
	var tzID string
	e.p.DB.QueryRow(`SELECT id FROM timezone WHERE name = 'Europe/Paris'`).Scan(&tzID)
	if resp := e.post(t, "/admin/instance/settings", url.Values{"admin_instance_settings[_token]": {instTok}, "admin_instance_settings[timezone]": {tzID}}); resp.Header.Get("Location") != "/admin/instance/settings" {
		t.Fatalf("fuseau : %d", resp.StatusCode)
	}
	if v, _ := e.p.configValue(t.Context(), "timezone"); v != "Europe/Paris" || !slices.Contains(fake.Names(), "timedatectl set-timezone") {
		t.Fatalf("fuseau : %q", v)
	}
	if _, body := e.get(t, "/admin/instance/settings"); !strings.Contains(body, `<option value="`+tzID+`" selected="selected">Europe/Paris</option>`) {
		t.Fatal("fuseau non sélectionné")
	}

	// Redémarrage : jeton exigé, planifié puis exécuté.
	if resp, _ := e.action(t, "/admin/instance/restart", "faux"); resp.StatusCode != 403 || rebootLater != nil {
		t.Fatal("redémarrage sans jeton")
	}
	rebootURL, rebootTok := actionForm(body, "/admin/instance/restart")
	if rebootURL == "" {
		t.Fatal("bouton de redémarrage absent")
	}
	if resp, _ := e.action(t, rebootURL, rebootTok); resp.Header.Get("Location") != "/admin/services" || rebootLater == nil {
		t.Fatal("redémarrage non planifié")
	}
	rebootLater()
	if !slices.Contains(fake.Names(), "systemctl reboot") || eventCount(e, hostadmin.EventReboot) != 1 {
		t.Fatal("redémarrage non lancé")
	}

	// Basic auth : sous-onglet de Paramètres > Général (G-476), plus dans Sécurité ; ancienne
	// adresse redirigée.
	if resp, _ := e.get(t, "/admin/basic-auth"); resp.StatusCode != 301 || resp.Header.Get("Location") != "/admin/settings/basic-auth" {
		t.Errorf("ancienne adresse : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	for _, page := range []string{"/admin/settings", "/admin/settings/basic-auth"} {
		if _, body := e.get(t, page); !strings.Contains(body, "data-general-views") || !strings.Contains(body, `href="/admin/settings/basic-auth"`) {
			t.Errorf("%s : sous-onglets", page)
		}
	}
	if _, body := e.get(t, "/admin/firewall"); strings.Contains(body, "basic-auth") {
		t.Error("onglet encore dans Sécurité")
	}
	// Activation, puis désactivation avec jeton seulement.
	_, body = e.get(t, "/admin/settings/basic-auth")
	if resp := e.post(t, "/admin/settings/basic-auth", url.Values{"admin_basic_auth[_token]": {formToken(t, body, "admin_basic_auth")},
		"admin_basic_auth[userName]": {"gardien"}, "admin_basic_auth[password]": {"motdepasse"}}); resp.Header.Get("Location") != "/admin/settings/basic-auth" {
		t.Fatalf("activation : %d", resp.StatusCode)
	}
	var written string
	for _, c := range fake.Snapshot() {
		if strings.HasPrefix(c.Name, "écriture de credentials") {
			written = string(c.Stdin)
		}
	}
	if !hostadmin.VerifyLine(written, "gardien", "motdepasse") {
		t.Fatalf("identifiants écrits : %q", written)
	}
	os.WriteFile(filepath.Join(dir, "credentials"), []byte(written), 0o640)
	_, body = e.get(t, "/admin/settings/basic-auth")
	if !strings.Contains(body, `id="basic-auth-switch" checked`) {
		t.Fatal("statut activé non affiché")
	}
	dt := regexp.MustCompile(`data-post-on-uncheck="/admin/settings/basic-auth/disable" data-token="([^"]+)"`).FindStringSubmatch(body)
	resp, out := e.postForm(t, "/admin/settings/basic-auth/disable", url.Values{})
	if !strings.Contains(out, "errorMessage") || slices.Contains(fake.Names(), "rm") {
		t.Fatalf("désactivation sans jeton : %d %s", resp.StatusCode, out)
	}
	if dt == nil {
		t.Fatal("jeton de désactivation absent")
	}
	disableTok := dt[1]
	if _, out := e.postForm(t, "/admin/settings/basic-auth/disable", url.Values{"_token": {disableTok}}); strings.TrimSpace(out) != "{}" || !slices.Contains(fake.Names(), "rm") {
		t.Fatalf("désactivation : %s", out)
	}
}

// Redémarrage depuis la page (G-055) : JSON avec l'état relu, erreur traduite, service inconnu
// en 404, aucun message flash laissé pour la page suivante ; page : point rond et spinner.
func TestServiceRestartJSON(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	dir := t.TempDir()
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"systemctl is-active": {Result: system.Result{Stdout: []byte("active\n")}}}}
	e.p.Host = &hostadmin.Service{Run: fake, PHPDir: dir}
	e.login(t, "admin", "admin123!")

	_, body := e.get(t, "/admin/services")
	for _, want := range []string{`data-service-restart data-confirm-event`, `size-2 shrink-0 rounded-full bg-green-500`, `data-service-state="busy"`, `animate-spin`, `data-service-error hidden`} {
		if !strings.Contains(body, want) {
			t.Errorf("page des services : %q absent", want)
		}
	}
	if strings.Contains(body, "rounded-none bg-green-500") || strings.Contains(body, "rounded-none bg-amber-500") {
		t.Error("état : carré au lieu d'un point")
	}
	restartURL, token := actionForm(body, "/admin/service/restart/nginx")
	if restartURL == "" {
		t.Fatal("bouton de redémarrage")
	}
	call := func(path string) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(url.Values{"_token": {token}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		resp, err := e.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var v map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
			t.Fatalf("%s : réponse non JSON (%d)", path, resp.StatusCode)
		}
		return resp.StatusCode, v
	}
	if code, v := call(restartURL); code != 200 || v["ok"] != true || v["running"] != true {
		t.Fatalf("redémarrage : %d %v", code, v)
	}
	if eventCount(e, hostadmin.EventServiceRestart) != 1 {
		t.Error("événement de redémarrage absent")
	}
	if code, v := call("/admin/service/restart/ssh"); code != 404 || v["ok"] != false {
		t.Errorf("service inconnu : %d %v", code, v)
	}
	fake.Responses["systemctl restart nginx"] = system.FakeResponse{Err: errors.New("échec simulé")}
	if code, v := call(restartURL); code != 500 || v["ok"] != false || !strings.Contains(fmt.Sprint(v["message"]), "échec simulé") {
		t.Errorf("échec : %d %v", code, v)
	}
	if _, body := e.get(t, "/admin/services"); strings.Contains(body, "Service will restart shortly.") || strings.Contains(body, "échec simulé") {
		t.Error("message flash laissé par un appel en arrière-plan")
	}
}

// G-119 : bouton « Stop » du Redis commun sur Serveur > Services, seulement s'il tourne ;
// jeton CSRF exigé ; systemctl disable --now redis-server en root ; audit ; non-administrateur
// refusé sans commande lancée.
func TestSharedRedisStop(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	sam := e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	active := system.FakeResponse{Result: system.Result{Stdout: []byte("active\n")}}
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"systemctl is-active": active}}
	e.p.Host = &hostadmin.Service{Run: fake, PHPDir: t.TempDir()}
	e.p.System = fake
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/admin/services")
	if strings.Count(body, "data-shared-redis-stop") != 1 || !strings.Contains(body, `action="/admin/service/redis-shared/stop"`) {
		t.Fatal("bouton d'arrêt du Redis commun absent")
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body[strings.Index(body, "data-shared-redis-stop"):])[1]
	fake.Calls = nil
	if resp, _ := e.postForm(t, "/admin/service/redis-shared/stop", url.Values{"_token": {"faux"}}); resp.StatusCode != http.StatusForbidden || len(fake.Snapshot()) != 0 {
		t.Fatalf("sans jeton : %d", resp.StatusCode)
	}
	resp, _ := e.postForm(t, "/admin/service/redis-shared/stop", url.Values{"_token": {tok}})
	if resp.Header.Get("Location") != "/admin/services" {
		t.Fatalf("arrêt : %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	var stop *system.Cmd
	for _, c := range fake.Snapshot() {
		if c.Name == "systemctl disable --now" {
			stop = &c
		}
	}
	if stop == nil || stop.Program != system.ProgRoot || strings.Join(stop.Args, " ") != "service disable-now redis-server" || stop.As != system.AsRoot {
		t.Fatalf("commande : %+v", fake.Snapshot())
	}
	if eventCount(e, EventSharedRedisStop) != 1 {
		t.Error("audit absent")
	}
	if _, b := e.get(t, "/admin/services"); !strings.Contains(b, "The shared Redis server has been stopped") {
		t.Error("message de réussite absent")
	}
	// Redis commun arrêté : pas de bouton.
	fake.Responses["systemctl is-active"] = system.FakeResponse{Result: system.Result{Stdout: []byte("inactive\n")}}
	if _, b := e.get(t, "/admin/services"); strings.Contains(b, "data-shared-redis-stop") {
		t.Error("bouton affiché, Redis commun arrêté")
	}
	// Gestionnaire de sites : refusé, rien lancé.
	e.login(t, "sam", "sam12345!")
	fake.Calls = nil
	if resp, _ := e.postForm(t, "/admin/service/redis-shared/stop", url.Values{"_token": {forgedToken(t, e, sam, sharedRedisStopCSRF)}}); resp.StatusCode == http.StatusFound && resp.Header.Get("Location") == "/admin/services" {
		t.Error("arrêt accepté pour un gestionnaire de sites")
	}
	for _, c := range fake.Snapshot() {
		if c.Name == "systemctl disable --now" {
			t.Fatal("commande lancée pour un gestionnaire de sites")
		}
	}
}
