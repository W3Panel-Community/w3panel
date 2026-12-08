package pagecache

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Contrôleurs du cache de pages de nginx (todo_cache-nginx.md, lot C3), essayés derrière le
// serveur web intégré de PHP : en ligne de commande, PHP n'enregistre aucun en-tête. Un serveur
// d'essai tient le rôle de l'adresse de purge du vhost. Ignoré sans php.

const ctlToken = "0123456789abcdef0123456789abcdef"

// ctlPage : page d'essai. Paramètres : st (statut), private, cookie, dnc (DONOTCACHEPAGE),
// session, hook (actions de WordPress déclenchées comme le fait WordPress), purge.
const ctlPage = `<?php
function fire($hook, array $args) {
    foreach ($GLOBALS['wp_filter'][$hook][10] ?? [] as $cb) {
        call_user_func_array($cb['function'], array_slice($args, 0, $cb['accepted_args']));
    }
}
if (isset($_GET['private'])) { header('Cache-Control: private, max-age=0'); }
if (isset($_GET['cookie'])) { setcookie('c', '1'); }
if (isset($_GET['dnc'])) { define('DONOTCACHEPAGE', true); }
if (isset($_GET['session'])) { session_start(); }
foreach (array_filter(explode(',', $_GET['hook'] ?? '')) as $h) {
    $post = (object) ['post_type' => 'revision' === $h ? 'revision' : 'post'];
    switch ($h) {
        case 'publish': fire('transition_post_status', ['publish', 'draft', $post]); break;
        case 'unpublish': fire('transition_post_status', ['draft', 'publish', $post]); break;
        case 'draft': fire('transition_post_status', ['draft', 'draft', $post]); break;
        case 'revision': fire('transition_post_status', ['publish', 'publish', $post]); break;
        case 'menu': fire('wp_update_nav_menu', [3]); break;
        case 'comment0': fire('comment_post', [5, 0, []]); break;
        case 'comment1': fire('comment_post', [5, 1, []]); break;
    }
}
if (isset($_GET['purge'])) { echo wpanel_cache_purge() ? 'purgé' : 'refusé'; }
if (isset($_GET['st'])) { http_response_code((int) $_GET['st']); }
echo "page\n";
`

// purgeServer : adresse de purge d'essai (jeton vérifié comme le vhost) ; requêtes notées.
type purgeServer struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []*http.Request
}

func newPurgeServer(t *testing.T) *purgeServer {
	p := &purgeServer{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.reqs = append(p.reqs, r.Clone(r.Context()))
		p.mu.Unlock()
		if r.Header.Get("X-Wpanel-Purge-Token") != ctlToken {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *purgeServer) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.reqs)
}

// phpSite lance « php -S » avec le contrôleur en auto_prepend_file et ses réglages ; rend
// l'adresse du site et le dossier (journal PHP).
func phpSite(t *testing.T, controller string, settings map[string]any, purgeURL string) (string, string) {
	t.Helper()
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("php absent")
	}
	dir := t.TempDir()
	ctl, www := filepath.Join(dir, "ctl"), filepath.Join(dir, "www")
	os.MkdirAll(ctl, 0o755)
	os.MkdirAll(filepath.Join(www, "admin"), 0o755)
	src, err := os.ReadFile(filepath.Join("..", "..", "resources", "page-cache", "controller", controller, "controller.php"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(ctl, "controller.php"), src, 0o644)
	js, _ := json.Marshal(settings)
	os.WriteFile(filepath.Join(ctl, "settings.json"), js, 0o644)
	os.WriteFile(filepath.Join(dir, "prepend.php"), []byte(fmt.Sprintf("<?php define('WPANEL_PAGE_CACHE_PURGE_URL', %q); require %q;\n", purgeURL, filepath.Join(ctl, "controller.php"))), 0o644)
	os.WriteFile(filepath.Join(www, "page.php"), []byte(ctlPage), 0o644)
	os.WriteFile(filepath.Join(www, "admin", "page.php"), []byte(ctlPage), 0o644)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	cmd := exec.Command(php, "-S", addr, "-t", www, "-d", "auto_prepend_file="+filepath.Join(dir, "prepend.php"),
		"-d", "session.save_path="+dir, "-d", "error_reporting=-1", "-d", "display_errors=0", "-d", "log_errors=1",
		"-d", "error_log="+filepath.Join(dir, "php.log"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	base := "http://" + addr
	for i := 0; ; i++ {
		if resp, err := http.Get(base + "/page.php?pret"); err == nil {
			resp.Body.Close()
			break
		}
		if i == 100 {
			t.Fatal("php -S ne répond pas")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return base, dir
}

func ctlGet(t *testing.T, method, u string) (string, string) {
	t.Helper()
	req, _ := http.NewRequest(method, u, nil)
	if method == http.MethodPost {
		req.Body = io.NopCloser(strings.NewReader("a=1"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.Header.Get("X-Accel-Expires"), string(body)
}

func ctlSettings(over map[string]any) map[string]any {
	s := map[string]any{"enabled": true, "cacheLifetime": "604800", "excludes": []string{"^/admin/"}, "excludedParams": []string{"noCache"},
		"purgeToken": ctlToken, "domain": "www.example.com"}
	for k, v := range over {
		s[k] = v
	}
	return s
}

// Pages gardées par nginx : seulement celles qui peuvent l'être, au statut final ; aucun
// avertissement de PHP (E_ALL, dépréciations comprises).
func TestPageCacheControllers(t *testing.T) {
	for _, ctl := range []string{"wordpress", "generic"} {
		p := newPurgeServer(t)
		base, dir := phpSite(t, ctl, ctlSettings(nil), p.URL+"/.wpanel-cache-purge/*")
		for _, tc := range []struct {
			name, method, path, want string
		}{
			{"page", "GET", "/page.php", "604800"},
			{"404", "GET", "/page.php?st=404", "604800"},
			{"301", "GET", "/page.php?st=301", "604800"},
			{"500 (WordPress pendant le démarrage de MariaDB)", "GET", "/page.php?st=500", ""},
			{"503", "GET", "/page.php?st=503", ""},
			{"302", "GET", "/page.php?st=302", ""},
			{"adresse exclue", "GET", "/admin/page.php", ""},
			{"paramètre exclu", "GET", "/page.php?noCache=1", ""},
			{"POST", "POST", "/page.php", ""},
			{"Cache-Control private", "GET", "/page.php?private=1", ""},
			{"cookie posé", "GET", "/page.php?cookie=1", ""},
			{"DONOTCACHEPAGE", "GET", "/page.php?dnc=1", ""},
		} {
			if got, _ := ctlGet(t, tc.method, base+tc.path); got != tc.want {
				t.Errorf("%s, %s : X-Accel-Expires %q, %q attendu", ctl, tc.name, got, tc.want)
			}
		}
		if ctl == "generic" {
			if got, _ := ctlGet(t, "GET", base+"/page.php?session=1"); got != "" {
				t.Errorf("generic, session PHP ouverte : X-Accel-Expires %q", got)
			}
		}
		if got, body := ctlGet(t, "GET", base+"/page.php?purge=1"); !strings.HasPrefix(body, "purgé") || got == "" {
			t.Errorf("%s : wpanel_cache_purge() : %q", ctl, body)
		}
		if n := p.count(); n != 1 {
			t.Fatalf("%s : %d purge(s), 1 attendue", ctl, n)
		}
		r := p.reqs[0]
		if r.Host != "www.example.com" || r.Header.Get("X-Wpanel-Purge-Token") != ctlToken || r.URL.Path != "/.wpanel-cache-purge/*" || r.Method != http.MethodGet {
			t.Errorf("%s : purge %s %s, Host %q, jeton %q", ctl, r.Method, r.URL.Path, r.Host, r.Header.Get("X-Wpanel-Purge-Token"))
		}
		if log, _ := os.ReadFile(filepath.Join(dir, "php.log")); len(log) != 0 {
			t.Errorf("%s : messages de PHP :\n%s", ctl, log)
		}
	}
}

// WordPress : purge du site entier, une fois par requête, quand un contenu public change ; rien
// pour un brouillon, une révision ou un commentaire en attente. Generic : aucune action
// déclarée.
func TestPageCacheControllerWordPressPurges(t *testing.T) {
	for _, ctl := range []string{"wordpress", "generic"} {
		p := newPurgeServer(t)
		base, dir := phpSite(t, ctl, ctlSettings(nil), p.URL+"/.wpanel-cache-purge/*")
		want := 0
		for _, tc := range []struct {
			hooks string
			purge bool
		}{
			{"publish", true},
			{"unpublish", true},
			{"publish,menu,comment1", true}, // une seule purge pour la requête
			{"menu", true},
			{"comment1", true},
			{"draft", false},
			{"revision", false},
			{"comment0", false},
		} {
			ctlGet(t, "GET", base+"/page.php?hook="+url.QueryEscape(tc.hooks))
			if tc.purge && ctl == "wordpress" {
				want++
			}
			if n := p.count(); n != want {
				t.Fatalf("%s, %s : %d purge(s), %d attendue(s)", ctl, tc.hooks, n, want)
			}
		}
		if log, _ := os.ReadFile(filepath.Join(dir, "php.log")); len(log) != 0 {
			t.Errorf("%s : messages de PHP :\n%s", ctl, log)
		}
	}
}

// Réglages : cache coupé ou durée nulle, rien n'est gardé ; jeton invalide, aucune purge envoyée
// (message dans le journal du site) ; jeton refusé par nginx, purge rendue comme refusée.
func TestPageCacheControllerSettings(t *testing.T) {
	p := newPurgeServer(t)
	for name, over := range map[string]map[string]any{
		"cache coupé": {"enabled": false},
		"durée nulle": {"cacheLifetime": "0"},
	} {
		base, _ := phpSite(t, "wordpress", ctlSettings(over), p.URL+"/.wpanel-cache-purge/*")
		if got, _ := ctlGet(t, "GET", base+"/page.php"); got != "" {
			t.Errorf("%s : X-Accel-Expires %q", name, got)
		}
	}
	base, dir := phpSite(t, "wordpress", ctlSettings(map[string]any{"purgeToken": "zz"}), p.URL+"/.wpanel-cache-purge/*")
	if _, body := ctlGet(t, "GET", base+"/page.php?purge=1"); !strings.HasPrefix(body, "refusé") || p.count() != 0 {
		t.Errorf("jeton invalide : %q, %d purge(s) envoyée(s)", body, p.count())
	}
	if log, _ := os.ReadFile(filepath.Join(dir, "php.log")); !strings.Contains(string(log), "purge du cache de pages impossible") {
		t.Errorf("jeton invalide : journal %q", log)
	}
	base, _ = phpSite(t, "wordpress", ctlSettings(map[string]any{"purgeToken": strings.Repeat("ab", 16)}), p.URL+"/.wpanel-cache-purge/*")
	if _, body := ctlGet(t, "GET", base+"/page.php?purge=1"); !strings.HasPrefix(body, "refusé") || p.count() != 1 {
		t.Errorf("jeton refusé par nginx : %q, %d purge(s)", body, p.count())
	}
}
