package panel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api/apikey"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/store"
)

// apiKeysSetup ouvre une base d'API temporaire pour la page des clés.
func apiKeysSetup(t *testing.T, e *env) *apikey.Store {
	t.Helper()
	db, err := store.Open(context.Background(), store.Options{Path: filepath.Join(t.TempDir(), "api.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := apikey.Migrate(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	e.p.APIKeys = &apikey.Store{DB: db}
	return e.p.APIKeys
}

// TestAdminAPIKeys : l'administrateur crée, voit et révoque des clés d'API ; le jeton n'est
// affiché qu'une fois, jamais stocké ni journalisé en clair, et il ouvre bien l'API.
func TestAdminAPIKeys(t *testing.T) {
	e := setup(t)
	keys := apiKeysSetup(t, e)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	resp, body := e.get(t, "/admin/api-keys")
	if resp.StatusCode != 200 || !strings.Contains(body, `id="api-key-create-form"`) || !strings.Contains(body, `value="vhosts:write"`) {
		t.Fatalf("page : %d", resp.StatusCode)
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	if r, _ := e.postForm(t, "/admin/api-keys", url.Values{"name": {"front"}, "scopes": {"sites:read"}, "allowed_ips": {"203.0.113.10"}, "_token": {"faux"}}); r.StatusCode != 403 {
		t.Fatalf("jeton CSRF faux : %d", r.StatusCode)
	}
	r, body := e.postForm(t, "/admin/api-keys", url.Values{"name": {"front"}, "scopes": {"sites:read", "jobs:read"}, "allowed_ips": {"203.0.113.10\n10.0.0.0/8"}, "_token": {tok}})
	m := regexp.MustCompile(`id="api-key-token">(lpk_[0-9a-f]{12}_[A-Za-z0-9_-]{43})<`).FindStringSubmatch(body)
	if r.StatusCode != 200 || m == nil || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("création : %d", r.StatusCode)
	}
	token := m[1]
	k, err := keys.Authenticate(context.Background(), token)
	if err != nil || k.Name != "front" || strings.Join(k.Scopes, " ") != "jobs:read sites:read" || apikey.FormatAllowedIPs(k.AllowedIPs) != "203.0.113.10, 10.0.0.0/8" {
		t.Fatalf("clé créée : %+v %v", k, err)
	}
	var stored, events int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'API_KEY_CREATE' AND event_data NOT LIKE ?`, "%"+token[17:]+"%").Scan(&events)
	keys.DB.QueryRow(`SELECT COUNT(*) FROM api_key WHERE secret_hash LIKE ?`, "%"+token[17:]+"%").Scan(&stored)
	if events != 1 || stored != 0 {
		t.Fatalf("événement %d, secret en clair %d", events, stored)
	}
	_, body = e.get(t, "/admin/api-keys")
	if strings.Contains(body, token) || !strings.Contains(body, ">front<") {
		t.Fatal("jeton réaffiché, ou clé absente de la liste")
	}
	// Gabarit de la nouvelle interface (Tailwind) : une clé par accordéon (G-113), formulaire
	// stylé, portées en badges (la page s'affichait sans style avec les classes de l'ancienne interface).
	for _, want := range []string{`<details class="group" data-api-key="front">`, `<span class="badge badge-green shrink-0">Active</span>`, `class="form-modern" id="api-key-create-form"`, `<dialog id="api-key-dialog"`, `data-dialog-open="api-key-dialog"`,
		`<span class="badge badge-primary font-mono">jobs:read</span>`, `<input class="input py-1.5 font-mono text-xs" type="text" id="api-key-ips-front" name="allowed_ips"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page des clés : %s absent", want)
		}
	}
	// Erreurs : nom invalide, aucune portée, doublon, aucune adresse IP (obligatoire),
	// adresse invalide, toutes les adresses.
	for _, v := range []url.Values{
		{"name": {"Pas Bon"}, "scopes": {"sites:read"}, "allowed_ips": {"203.0.113.10"}},
		{"name": {"vide"}, "allowed_ips": {"203.0.113.10"}},
		{"name": {"front"}, "scopes": {"sites:read"}, "allowed_ips": {"203.0.113.10"}},
		{"name": {"sans-ip"}, "scopes": {"sites:read"}},
		{"name": {"ip-fausse"}, "scopes": {"sites:read"}, "allowed_ips": {"999.1.1.1"}},
		{"name": {"partout"}, "scopes": {"sites:read"}, "allowed_ips": {"0.0.0.0/0"}},
	} {
		v.Set("_token", tok)
		r, page := e.postForm(t, "/admin/api-keys", v)
		if r.StatusCode != 422 {
			t.Errorf("%v : %d", v, r.StatusCode)
		}
		// Création refusée : fenêtre rouverte avec l'erreur et la saisie.
		if d := dialogPart(t, page, "api-key-dialog"); !strings.Contains(d, "data-dialog-show") || !strings.Contains(d, "alert-danger") || !strings.Contains(d, `value="`+v.Get("name")+`"`) {
			t.Errorf("%v : fenêtre non rouverte avec l'erreur", v)
		}
	}
	// Adresses autorisées modifiées ; une liste vide est refusée (clé inchangée).
	if r, _ := e.postForm(t, "/admin/api-keys/ips", url.Values{"name": {"front"}, "allowed_ips": {"192.0.2.0/24, 198.51.100.7"}, "_token": {tok}}); r.StatusCode != 302 {
		t.Fatalf("modification des adresses : %d", r.StatusCode)
	}
	e.postForm(t, "/admin/api-keys/ips", url.Values{"name": {"front"}, "allowed_ips": {""}, "_token": {tok}})
	if k, _ := keys.Authenticate(context.Background(), token); apikey.FormatAllowedIPs(k.AllowedIPs) != "192.0.2.0/24, 198.51.100.7" {
		t.Fatalf("adresses : %q", apikey.FormatAllowedIPs(k.AllowedIPs))
	}
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'API_KEY_UPDATE'`).Scan(&events)
	if events != 1 {
		t.Fatalf("%d modification(s) journalisée(s)", events)
	}
	// Régénération (G-178) : nouveau jeton affiché une fois, l'ancien refusé aussitôt ; nom,
	// portées et adresses gardés ; validité choisie ; journalisée sans le secret.
	if !strings.Contains(body, `action="/admin/api-keys/renew"`) {
		t.Error("bouton de régénération absent")
	}
	if r, _ := e.postForm(t, "/admin/api-keys/renew", url.Values{"name": {"front"}, "validity": {"90"}, "_token": {"faux"}}); r.StatusCode != 403 {
		t.Fatalf("régénération, jeton CSRF faux : %d", r.StatusCode)
	}
	if _, err := keys.Authenticate(context.Background(), token); err != nil {
		t.Fatalf("clé changée par un envoi refusé : %v", err)
	}
	r, body = e.postForm(t, "/admin/api-keys/renew", url.Values{"name": {"front"}, "validity": {"90"}, "_token": {tok}})
	m = regexp.MustCompile(`id="api-key-token">(lpk_[0-9a-f]{12}_[A-Za-z0-9_-]{43})<`).FindStringSubmatch(body)
	if r.StatusCode != 200 || m == nil || m[1] == token || r.Header.Get("Cache-Control") != "no-store" || !strings.Contains(body, "data-api-key-renewed") {
		t.Fatalf("régénération : %d", r.StatusCode)
	}
	if _, err := keys.Authenticate(context.Background(), token); err == nil {
		t.Fatal("ancien jeton encore accepté après régénération")
	}
	old := token
	token = m[1]
	k, err = keys.Authenticate(context.Background(), token)
	if err != nil || k.Name != "front" || token[:16] != old[:16] || strings.Join(k.Scopes, " ") != "jobs:read sites:read" || apikey.FormatAllowedIPs(k.AllowedIPs) != "192.0.2.0/24, 198.51.100.7" ||
		k.ExpiresAt == nil || k.ExpiresAt.Sub(e.p.Now()) < 89*24*time.Hour || k.ExpiresAt.Sub(e.p.Now()) > 91*24*time.Hour {
		t.Fatalf("clé régénérée : %+v %v", k, err)
	}
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'API_KEY_RENEW' AND event_data NOT LIKE ?`, "%"+token[17:]+"%").Scan(&events)
	if events != 1 {
		t.Fatalf("%d régénération(s) journalisée(s) sans le secret", events)
	}
	if _, body := e.get(t, "/admin/api-keys"); strings.Contains(body, token) {
		t.Fatal("jeton régénéré réaffiché")
	}
	// Validité inconnue ou clé inconnue : rien ne change.
	for _, v := range []url.Values{{"name": {"front"}, "validity": {"42"}}, {"name": {"inconnue"}, "validity": {"365"}}} {
		v.Set("_token", tok)
		if r, _ := e.postForm(t, "/admin/api-keys/renew", v); r.StatusCode != 302 {
			t.Errorf("%v : %d", v, r.StatusCode)
		}
	}
	if _, err := keys.Authenticate(context.Background(), token); err != nil {
		t.Fatalf("jeton changé par un envoi refusé : %v", err)
	}
	// Révocation.
	if r, _ := e.postForm(t, "/admin/api-keys/revoke", url.Values{"name": {"front"}, "_token": {tok}}); r.StatusCode != 302 || r.Header.Get("Location") != "/admin/api-keys" {
		t.Fatalf("révocation : %d", r.StatusCode)
	}
	if _, err := keys.Authenticate(context.Background(), token); err == nil {
		t.Fatal("clé révoquée encore acceptée")
	}
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'API_KEY_REVOKE'`).Scan(&events)
	if events != 1 {
		t.Fatal("révocation non journalisée")
	}
	// Clé révoquée : plus de régénération possible.
	if r, _ := e.postForm(t, "/admin/api-keys/renew", url.Values{"name": {"front"}, "validity": {"365"}, "_token": {tok}}); r.StatusCode != 302 {
		t.Fatalf("régénération d'une clé révoquée : %d", r.StatusCode)
	}
	if _, err := keys.Authenticate(context.Background(), token); err == nil {
		t.Fatal("clé révoquée rouverte par une régénération")
	}
}

// TestAPIKeysAdminOnly : le gestionnaire de sites et le rôle Utilisateur n'accèdent ni à la
// page ni à la création des clés.
func TestAPIKeysAdminOnly(t *testing.T) {
	e := setup(t)
	keys := apiKeysSetup(t, e)
	e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	for _, u := range [][2]string{{"sam", "sam12345!"}, {"bob", "bob12345!"}} {
		e.login(t, u[0], u[1])
		if resp, body := e.get(t, "/admin/api-keys"); resp.StatusCode == 200 && strings.Contains(body, "api-key-create-form") {
			t.Errorf("%s : page des clés affichée", u[0])
		}
		e.postForm(t, "/admin/api-keys", url.Values{"name": {"pirate-" + u[0]}, "scopes": {"admin"}, "allowed_ips": {"192.0.2.1"}, "_token": {"x"}})
		if _, body := e.get(t, "/sites"); strings.Contains(body, `href="/admin/api-keys"`) {
			t.Errorf("%s : lien vers les clés dans le menu", u[0])
		}
	}
	if list, _ := keys.List(context.Background()); len(list) != 0 {
		t.Fatalf("%d clé(s) créée(s) sans être administrateur", len(list))
	}
	// Régénération refusée hors administrateur (G-178) : le jeton existant reste valable.
	token, _, err := keys.CreateForUser(context.Background(), "front", "", "", []string{"sites:read"}, mustIPs(t, "192.0.2.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range [][2]string{{"sam", "sam12345!"}, {"bob", "bob12345!"}} {
		e.login(t, u[0], u[1])
		if r, body := e.postForm(t, "/admin/api-keys/renew", url.Values{"name": {"front"}, "validity": {"365"}, "_token": {"x"}}); strings.Contains(body, "lpk_") || r.StatusCode == 200 {
			t.Errorf("%s : régénération acceptée (%d)", u[0], r.StatusCode)
		}
	}
	if _, err := keys.Authenticate(context.Background(), token); err != nil {
		t.Fatalf("clé régénérée sans être administrateur : %v", err)
	}
}

// Fin de validité d'une clé (audit de l'API, API-2), posée par « w3panel-api keys create ou
// renew --expires-in » : affichée dans la page ; une clé arrivée à sa fin est marquée expirée.
func TestAdminAPIKeysExpiry(t *testing.T) {
	e := setup(t)
	keys := apiKeysSetup(t, e)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	ips, _ := apikey.ParseAllowedIPs("203.0.113.10")
	soon := e.p.Now().Add(2 * time.Hour)
	if _, _, err := keys.CreateExpiring(context.Background(), "courte", "", []string{"sites:read"}, ips, &soon); err != nil {
		t.Fatal(err)
	}
	if _, _, err := keys.Create(context.Background(), "longue", []string{"sites:read"}, ips); err != nil {
		t.Fatal(err)
	}
	_, body := e.get(t, "/admin/api-keys")
	if strings.Count(body, "data-key-expires") != 1 || strings.Contains(body, "data-key-expired") {
		t.Fatalf("avant la fin : %d dates, expirée affichée : %v", strings.Count(body, "data-key-expires"), strings.Contains(body, "data-key-expired"))
	}
	*e.now = soon.Add(time.Minute)
	if _, body = e.get(t, "/admin/api-keys"); strings.Count(body, "data-key-expired") != 1 {
		t.Fatal("clé arrivée à sa fin non marquée expirée")
	}
}

// Création depuis la page (audit de l'API, API-1 et API-2) : la clé est rattachée à
// l'utilisateur choisi (par défaut l'administrateur qui la crée) et valable un an par défaut.
func TestAdminAPIKeysUserAndValidity(t *testing.T) {
	e := setup(t)
	keys := apiKeysSetup(t, e)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.addUser(t, "alice", "alice123!", account.RoleUser, false, "QQQQQQQQQQQQQQQQ")
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/admin/api-keys")
	for _, want := range []string{`<option value="admin" selected>`, `<option value="alice">`, `<option value="365" selected>`, `<option value="never">`} {
		if !strings.Contains(body, want) {
			t.Fatalf("formulaire : %q absent", want)
		}
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	create := func(name string, extra url.Values) int {
		v := url.Values{"name": {name}, "scopes": {"sites:read"}, "allowed_ips": {"203.0.113.10"}, "_token": {tok}}
		for k, vals := range extra {
			v[k] = vals
		}
		r, _ := e.postForm(t, "/admin/api-keys", v)
		return r.StatusCode
	}
	if create("defaut", nil) != 200 || create("pour-alice", url.Values{"user": {"alice"}, "validity": {"90"}}) != 200 ||
		create("sans-fin", url.Values{"user": {""}, "validity": {"never"}}) != 200 {
		t.Fatal("création refusée")
	}
	if create("inconnu", url.Values{"user": {"personne"}}) != 422 || create("duree", url.Values{"validity": {"12"}}) != 422 {
		t.Fatal("utilisateur inconnu ou durée inconnue acceptés")
	}
	list, _ := keys.List(context.Background())
	got := map[string]*apikey.Key{}
	for _, k := range list {
		got[k.Name] = k
	}
	days := func(k *apikey.Key) int { return int(k.ExpiresAt.Sub(e.p.Now()).Hours()/24 + 0.5) }
	if len(got) != 3 || got["defaut"].UserName != "admin" || days(got["defaut"]) != 365 ||
		got["pour-alice"].UserName != "alice" || days(got["pour-alice"]) != 90 ||
		got["sans-fin"].UserName != "" || got["sans-fin"].ExpiresAt != nil {
		t.Fatalf("clés : %+v %+v %+v", got["defaut"], got["pour-alice"], got["sans-fin"])
	}
	if _, body = e.get(t, "/admin/api-keys"); !strings.Contains(body, `data-key-user="alice"`) || !strings.Contains(body, `data-key-user=""`) {
		t.Error("utilisateur de la clé non affiché")
	}
}

// mustIPs : adresses autorisées d'une clé, pour les essais.
func mustIPs(t *testing.T, raw string) []netip.Prefix {
	t.Helper()
	ips, err := apikey.ParseAllowedIPs(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ips
}

// fakeDNS : résolution des essais, modifiable.
type fakeDNS map[string][]string

func (f fakeDNS) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := f[host]
	if !ok {
		return nil, errors.New("introuvable")
	}
	out := make([]net.IPAddr, len(ips))
	for i, s := range ips {
		out[i] = net.IPAddr{IP: net.ParseIP(s)}
	}
	return out, nil
}

// 0.6.1 : un domaine dans les adresses autorisées est résolu en IPv4 et IPv6 à l'enregistrement,
// affiché avec ses adresses et résolu de nouveau à la demande ; un nom relayé par Cloudflare est
// refusé ; le bouton « Ajouter mon adresse » propose le réseau du navigateur.
func TestAPIKeyDomainAllowed(t *testing.T) {
	e := setup(t)
	keys := apiKeysSetup(t, e)
	dns := fakeDNS{"api.monserveur.fr": {"203.0.113.10", "2001:db8::10"}, "local.monserveur.fr": {"127.0.0.1"}, "meme.monserveur.fr": {"198.51.100.7"}}
	e.p.Resolver = dns
	// Plages de Cloudflare connues (sans elles, un nom ne peut pas être contrôlé : G-207).
	cfFile := filepath.Join(t.TempDir(), "cloudflare-ips.conf")
	os.WriteFile(cfFile, []byte("allow 173.245.48.0/20;\n"), 0o644)
	e.p.Cloudflare = &sitesecurity.Cloudflare{File: cfFile}
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/admin/api-keys")
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	if !strings.Contains(body, `data-append-to="api_key_allowed_ips" data-append-value="127.0.0.1"`) {
		t.Error("bouton « Ajouter mon adresse » absent")
	}
	r, body := e.postForm(t, "/admin/api-keys", url.Values{"name": {"serveur"}, "scopes": {"sites:read"}, "allowed_ips": {"198.51.100.7\napi.monserveur.fr"}, "_token": {tok}})
	m := regexp.MustCompile(`id="api-key-token">(lpk_[^<]+)<`).FindStringSubmatch(body)
	if r.StatusCode != 200 || m == nil {
		t.Fatalf("création : %d", r.StatusCode)
	}
	k, err := keys.Authenticate(context.Background(), m[1])
	if err != nil || apikey.FormatAllowedIPs(k.AllowedIPs) != "198.51.100.7, 203.0.113.10, 2001:db8::10" || k.AllowedInput() != "198.51.100.7, api.monserveur.fr" {
		t.Fatalf("clé : %+v %v", k, err)
	}
	_, body = e.get(t, "/admin/api-keys")
	if !strings.Contains(body, `value="198.51.100.7, api.monserveur.fr"`) || !strings.Contains(body, `api.monserveur.fr</span> → <span class="font-mono">203.0.113.10, 2001:db8::10`) ||
		!strings.Contains(body, `data-api-key-resolve="serveur"`) {
		t.Fatal("noms et adresses résolues absents de la page")
	}
	// Le serveur change d'adresse : « Résoudre de nouveau » remplace celles du nom, garde le reste.
	dns["api.monserveur.fr"] = []string{"203.0.113.20"}
	if r, _ := e.postForm(t, "/admin/api-keys/resolve", url.Values{"name": {"serveur"}, "_token": {tok}}); r.StatusCode != 302 {
		t.Fatalf("résolution : %d", r.StatusCode)
	}
	if k, _ := keys.Authenticate(context.Background(), m[1]); apikey.FormatAllowedIPs(k.AllowedIPs) != "198.51.100.7, 203.0.113.20" {
		t.Fatalf("après nouvelle résolution : %s", apikey.FormatAllowedIPs(k.AllowedIPs))
	}
	// Nom introuvable : refusé, rien ne change.
	e.postForm(t, "/admin/api-keys/ips", url.Values{"name": {"serveur"}, "allowed_ips": {"inconnu.example.fr"}, "_token": {tok}})
	if k, _ := keys.Authenticate(context.Background(), m[1]); apikey.FormatAllowedIPs(k.AllowedIPs) != "198.51.100.7, 203.0.113.20" {
		t.Fatal("adresses changées par un nom introuvable")
	}
	// G-207 (AG-19) : nom qui désigne une adresse locale (127.0.0.1) refusé, rien ne change.
	e.postForm(t, "/admin/api-keys/ips", url.Values{"name": {"serveur"}, "allowed_ips": {"local.monserveur.fr"}, "_token": {tok}})
	if k, _ := keys.Authenticate(context.Background(), m[1]); apikey.FormatAllowedIPs(k.AllowedIPs) != "198.51.100.7, 203.0.113.20" {
		t.Fatal("nom vers 127.0.0.1 accepté")
	}
	// Adresse saisie à la main, aussi désignée par un nom : gardée quand le nom change d'adresse.
	e.postForm(t, "/admin/api-keys/ips", url.Values{"name": {"serveur"}, "allowed_ips": {"198.51.100.7 meme.monserveur.fr"}, "_token": {tok}})
	dns["meme.monserveur.fr"] = []string{"203.0.113.30"}
	e.postForm(t, "/admin/api-keys/resolve", url.Values{"name": {"serveur"}, "_token": {tok}})
	if k, _ := keys.Authenticate(context.Background(), m[1]); apikey.FormatAllowedIPs(k.AllowedIPs) != "198.51.100.7, 203.0.113.30" || k.AllowedInput() != "198.51.100.7, meme.monserveur.fr" {
		t.Fatalf("adresse saisie perdue à la nouvelle résolution : %s / %s", apikey.FormatAllowedIPs(k.AllowedIPs), k.AllowedInput())
	}
	// Plages de Cloudflare inconnues : un nom n'est plus accepté (contrôle impossible).
	os.WriteFile(cfFile, nil, 0o644)
	_, out := e.postForm(t, "/admin/api-keys/ips", url.Values{"name": {"serveur"}, "allowed_ips": {"api.monserveur.fr"}, "_token": {tok}})
	if k, _ := keys.Authenticate(context.Background(), m[1]); apikey.FormatAllowedIPs(k.AllowedIPs) != "198.51.100.7, 203.0.113.30" {
		t.Fatalf("nom accepté sans plages de Cloudflare : %s", out)
	}
}

// G-277 (constats API N-05 à N-12 du lot 6) : clé limitée à 127.0.0.1 : avertissement à la création et à la modification
// des adresses ; rien pour une clé ouverte à une adresse extérieure.
func TestAPIKeyLoopbackWarning(t *testing.T) {
	e := setup(t)
	apiKeysSetup(t, e)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/admin/api-keys")
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	if _, body := e.postForm(t, "/admin/api-keys", url.Values{"name": {"local"}, "scopes": {"sites:read"}, "allowed_ips": {"127.0.0.1"}, "_token": {tok}}); !strings.Contains(body, "data-api-key-loopback") {
		t.Fatal("création : avertissement absent")
	}
	if _, body := e.postForm(t, "/admin/api-keys", url.Values{"name": {"dehors"}, "scopes": {"sites:read"}, "allowed_ips": {"203.0.113.10"}, "_token": {tok}}); strings.Contains(body, "data-api-key-loopback") {
		t.Fatal("création : avertissement pour une adresse extérieure")
	}
	e.postForm(t, "/admin/api-keys/ips", url.Values{"name": {"dehors"}, "allowed_ips": {"127.0.0.1, ::1"}, "_token": {tok}})
	if _, body := e.get(t, "/admin/api-keys"); !strings.Contains(body, "every site account and program of the server can reach the API") {
		t.Fatal("modification : avertissement absent")
	}
}
