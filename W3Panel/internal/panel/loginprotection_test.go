package panel

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/loginprotection"
	"w3panel/internal/system"
	"w3panel/internal/web"
)

// sshdDefaults : sortie de « w3panel-root sshd effective » aux valeurs par défaut.
const sshdDefaults = "maxauthtries 4\npersourcepenalties authfail:300 max:3600 noauth:1 crash:90 refuseconnection:10 grace-exceeded:10 max-sources4:65536 max-sources6:65536 overflow:permissive overflow6:permissive min:15\npersourcepenaltyexemptlist none\n"

// lpClientIP : adresse sous laquelle le panneau voit le client des essais. Le serveur d'essai
// ne reçoit que des connexions de la boucle locale, qui ne peut pas être une exception (G-401) : il
// est mis en mode proxy et chaque requête porte cette adresse dans X-Forwarded-For.
const lpClientIP = "192.0.2.200"

// forwardedFor : transport qui annonce l'adresse du client à un serveur en mode proxy.
type forwardedFor string

func (f forwardedFor) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", string(f))
	return http.DefaultTransport.RoundTrip(r)
}

// lpFixture : panneau avec un administrateur connecté depuis lpClientIP ; sshd simulé aux
// réglages par défaut, sans blocage ; ProFTPD installé, un site en FTP en clair, aucun
// bannissement.
func lpFixture(t *testing.T) *env {
	t.Helper()
	e := setupWith(t, nil, func(o *web.Options) { o.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")} })
	e.c.Transport = forwardedFor(lpClientIP)
	e.p.System = &system.Fake{Responses: map[string]system.FakeResponse{
		system.SSHDEffective().Name: {Result: system.Result{Stdout: []byte(sshdDefaults)}},
		system.ProftpdBans().Name:   {Result: system.Result{Stdout: []byte("ftpdctl: No bans\n")}},
	}}
	e.p.ProFTPDState = func() (bool, bool) { return true, true }
	// Réglages lus comme au démarrage (app.go) : valeurs par défaut durcies.
	if err := loginprotection.Load(t.Context(), e.p.DB, e.p.Accounts.Limiter, e.p.LoginExceptions); err != nil {
		t.Fatal(err)
	}
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	e.login(t, "admin", "admin123!")
	return e
}

// lpToken : jeton CSRF de Login Protection lu dans une page.
func lpToken(t *testing.T, e *env) string {
	t.Helper()
	_, body := e.get(t, loginProtectionPage)
	return tokenIn(t, body)
}

// Sécurité > Login Protection (G-397) : onglet dans la barre de Sécurité, trois sous-onglets,
// ligne du panneau et sa fenêtre aux valeurs durcies, bandeau tant que l'adresse de
// l'administrateur n'est pas une exception ; pages fermées à un utilisateur ordinaire.
func TestLoginProtectionPages(t *testing.T) {
	e := lpFixture(t)
	resp, body := e.get(t, loginProtectionPage)
	if resp.StatusCode != 200 {
		t.Fatalf("statut %d", resp.StatusCode)
	}
	for _, want := range []string{`href="/admin/security/login-protection" aria-current="page"`, // onglet de Sécurité
		`href="/admin/security/login-protection/exceptions"`, `href="/admin/security/login-protection/blocked"`,
		`data-lp-service="panel"`, `data-dialog-open="lp-panel-dialog"`, `id="lp-panel-dialog"`,
		`name="attempts" value="5" min="3" max="20"`, `name="window" value="15" min="1" max="1440"`, `name="block" value="60"`,
		`data-lp-not-exempt`, `name="address" value="192.0.2.200"`, `name="back" value="services"`} {
		if !strings.Contains(body, want) {
			t.Errorf("services : %s absent", want)
		}
	}
	if _, body := e.get(t, "/admin/firewall"); !strings.Contains(body, `href="/admin/security/login-protection"`) {
		t.Error("onglet absent de la barre de Sécurité")
	}
	for _, path := range []string{"/exceptions", "/blocked"} {
		if resp, body := e.get(t, loginProtectionPage+path); resp.StatusCode != 200 || !strings.Contains(body, `href="`+loginProtectionPage+path+`" aria-current="page"`) {
			t.Errorf("%s : %d", path, resp.StatusCode)
		}
	}
	e.addUser(t, "carol", "carol1234!", account.RoleUser, false, "CCCCCCCCCCCCCCCC")
	c := e.otherClient()
	c.login(t, "carol", "carol1234!")
	for _, path := range []string{"", "/exceptions", "/blocked"} {
		if resp, _ := c.get(t, loginProtectionPage+path); resp.StatusCode != 302 {
			t.Errorf("%s ouvert à ROLE_USER : %d", path, resp.StatusCode)
		}
	}
	if resp := c.post(t, loginProtectionPage+"/panel", url.Values{"_token": {"x"}, "attempts": {"20"}, "window": {"1"}, "block": {"1"}}); resp.StatusCode == 302 && resp.Header.Get("Location") == loginProtectionPage {
		t.Error("réglage permis à ROLE_USER")
	}
}

// Réglages du panneau : jeton exigé, bornes contrôlées, valeurs enregistrées et appliquées
// aussitôt au limiteur, journal d'audit, retour aux valeurs par défaut.
func TestLoginProtectionPanelSettings(t *testing.T) {
	e := lpFixture(t)
	token := lpToken(t, e)
	if resp := e.post(t, loginProtectionPage+"/panel", url.Values{"_token": {"faux"}, "attempts": {"4"}, "window": {"10"}, "block": {"30"}}); resp.StatusCode != 403 {
		t.Fatalf("jeton faux : %d", resp.StatusCode)
	}
	resp := e.post(t, loginProtectionPage+"/panel", url.Values{"_token": {token}, "attempts": {"2"}, "window": {"10"}, "block": {"30"}})
	if resp.Header.Get("Location") != loginProtectionPage || eventCount(e, EventLoginProtectionPanel) != 0 {
		t.Fatal("valeur hors bornes acceptée")
	}
	if _, body := e.get(t, loginProtectionPage); !strings.Contains(body, "The number of attempts must be between 3 and 20.") {
		t.Error("message de borne absent")
	}
	e.post(t, loginProtectionPage+"/panel", url.Values{"_token": {token}, "attempts": {"4"}, "window": {"10"}, "block": {"30"}})
	if got, _ := loginprotection.LoadPanel(t.Context(), e.p.DB); got != (loginprotection.Panel{Attempts: 4, WindowMinutes: 10, BlockMinutes: 30}) {
		t.Fatalf("enregistré : %+v", got)
	}
	if e.p.Accounts.Limiter.BlockDuration() != 30*time.Minute || eventCount(e, EventLoginProtectionPanel) != 1 {
		t.Fatal("limiteur non réglé ou audit absent")
	}
	if _, body := e.get(t, loginProtectionPage); !strings.Contains(body, `name="attempts" value="4"`) || !strings.Contains(body, `name="block" value="30"`) {
		t.Error("valeurs non relues")
	}
	e.post(t, loginProtectionPage+"/panel", url.Values{"_token": {token}, "reset": {"1"}})
	if got, _ := loginprotection.LoadPanel(t.Context(), e.p.DB); got != loginprotection.DefaultPanel || e.p.Accounts.Limiter.BlockDuration() != time.Hour {
		t.Fatalf("défauts : %+v", got)
	}
}

// Exceptions : saisie contrôlée, ajout de sa propre adresse par le bandeau, exception
// appliquée aussitôt (plus de blocage depuis elle), confirmation renforcée pour sa propre
// adresse, retrait.
func TestLoginProtectionExceptions(t *testing.T) {
	e := lpFixture(t)
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	token := lpToken(t, e)
	for _, bad := range []string{"example.com", "0.0.0.0/0", "1.2.3.4\nMatch all"} {
		e.post(t, loginProtectionPage+"/exceptions/add", url.Values{"_token": {token}, "address": {bad}})
	}
	if l, _ := loginprotection.LoadExceptions(t.Context(), e.p.DB); len(l) != 0 || eventCount(e, EventLoginProtectionExceptionAdd) != 0 {
		t.Fatalf("saisie invalide enregistrée : %+v", l)
	}
	e.post(t, loginProtectionPage+"/exceptions/add", url.Values{"_token": {token}, "address": {"203.0.113.77/24"}, "note": {"bureau"}})
	resp := e.post(t, loginProtectionPage+"/exceptions/add", url.Values{"_token": {token}, "address": {"192.0.2.200"}, "back": {"services"}})
	if resp.Header.Get("Location") != loginProtectionPage || eventCount(e, EventLoginProtectionExceptionAdd) != 2 {
		t.Fatalf("ajout par le bandeau : %s", resp.Header.Get("Location"))
	}
	_, body := e.get(t, loginProtectionPage+"/exceptions")
	for _, want := range []string{`data-lp-exception="203.0.113.0/24"`, ">bureau<", `data-lp-exception="192.0.2.200/32"`, "Your address", "covers your current address", `data-append-to="lp_exception_address" data-append-value="192.0.2.200"`} {
		if !strings.Contains(body, want) {
			t.Errorf("exceptions : %s absent", want)
		}
	}
	if strings.Contains(body, "data-lp-not-exempt") {
		t.Error("bandeau resté alors que l'adresse est une exception")
	}
	// Adresse en exception : 10 échecs ne bloquent pas.
	c := e.otherClient()
	for i := 0; i < 10; i++ {
		c.login(t, "bob", "faux")
	}
	if len(e.p.Accounts.BlockedAddresses(e.p.Now())) != 0 {
		t.Fatal("exception bloquée")
	}
	e.post(t, loginProtectionPage+"/exceptions/delete", url.Values{"_token": {token}, "address": {"192.0.2.200/32"}})
	if l, _ := loginprotection.LoadExceptions(t.Context(), e.p.DB); len(l) != 1 || e.p.LoginExceptions.Contains("192.0.2.200") || eventCount(e, EventLoginProtectionExceptionDelete) != 1 {
		t.Fatalf("retrait : %+v", l)
	}
	for i := 0; i < 5; i++ {
		c.login(t, "bob", "faux")
	}
	if bl := e.p.Accounts.BlockedAddresses(e.p.Now()); len(bl) != 1 || bl[0].Address != "192.0.2.200" {
		t.Fatalf("adresse non bloquée après retrait de l'exception : %+v", bl)
	}
}

// Client vu en 127.0.0.1 (tunnel SSH, proxy local non déclaré) : ni bandeau ni icône « mon
// adresse », et la boucle locale est refusée comme exception. Tous les processus du serveur,
// ceux des sites compris, partagent cette adresse : l'exempter ôtait toute limite aux essais
// faits depuis un site (G-401).
func TestLoginProtectionLocalAddress(t *testing.T) {
	e := lpFixture(t)
	local := e.otherClient()
	local.c.Transport = nil // connexion directe : le panneau voit la boucle locale
	local.login(t, "admin", "admin123!")
	for _, path := range []string{"", "/exceptions", "/blocked"} {
		_, body := local.get(t, loginProtectionPage+path)
		if strings.Contains(body, "data-lp-not-exempt") || strings.Contains(body, "data-append-value") {
			t.Errorf("%q : la boucle locale est proposée comme exception", path)
		}
	}
	token := lpToken(t, local)
	for _, a := range []string{"127.0.0.1", "::1", "127.0.0.0/8", "::ffff:127.0.0.1"} {
		local.post(t, loginProtectionPage+"/exceptions/add", url.Values{"_token": {token}, "address": {a}})
	}
	if l, _ := loginprotection.LoadExceptions(t.Context(), e.p.DB); len(l) != 0 || e.p.LoginExceptions.Contains("127.0.0.1") {
		t.Fatalf("boucle locale enregistrée : %+v", l)
	}
	if _, body := local.get(t, loginProtectionPage+"/exceptions"); !strings.Contains(body, "The local address of the server cannot be an exception") {
		t.Error("message de refus absent")
	}
	// Débloquer avec « ajouter aux exceptions » : bouton absent pour la boucle locale, et la demande
	// envoyée quand même est refusée sans rien débloquer (ARC2-072).
	block := func(addr string) {
		for range 5 {
			e.p.Accounts.Limiter.Reserve(e.p.Now(), auth.Key{Name: "login-ip:" + addr})
		}
	}
	block("127.0.0.1")
	block("198.51.100.7")
	_, body := local.get(t, loginProtectionPage+"/blocked")
	if strings.Count(body, "data-lp-blocked=") != 2 || strings.Count(body, `name="add" value="1"`) != 1 {
		t.Fatalf("adresses bloquées :\n%s", body)
	}
	local.post(t, loginProtectionPage+"/blocked/unblock", url.Values{"_token": {token}, "service": {"panel"}, "address": {"127.0.0.1"}, "add": {"1"}})
	if l, _ := loginprotection.LoadExceptions(t.Context(), e.p.DB); len(l) != 0 || e.p.LoginExceptions.Contains("127.0.0.1") {
		t.Fatalf("boucle locale enregistrée par le déblocage : %+v", l)
	}
	if _, body := local.get(t, loginProtectionPage+"/blocked"); !strings.Contains(body, "The local address of the server cannot be an exception") || !strings.Contains(body, `"panel:127.0.0.1"`) {
		t.Error("refus : message absent ou adresse débloquée")
	}
	// Débloquer seulement : toujours permis.
	local.post(t, loginProtectionPage+"/blocked/unblock", url.Values{"_token": {token}, "service": {"panel"}, "address": {"127.0.0.1"}})
	if _, body := local.get(t, loginProtectionPage+"/blocked"); strings.Contains(body, `"panel:127.0.0.1"`) {
		t.Error("boucle locale toujours bloquée")
	}
}

// Adresses bloquées : plus récentes d'abord, 20 par page puis « afficher plus », recherche,
// déblocage (et ajout aux exceptions) ; message de blocage à la durée réglée.
func TestLoginProtectionBlocked(t *testing.T) {
	e := lpFixture(t)
	if _, body := e.get(t, loginProtectionPage+"/blocked"); !strings.Contains(body, "No blocked address.") {
		t.Fatal("liste vide")
	}
	l := e.p.Accounts.Limiter
	base := e.p.Now().Add(-30 * time.Minute)
	for i := 0; i < 25; i++ {
		at := base.Add(time.Duration(i) * time.Minute)
		for j := 0; j < 5; j++ {
			l.Reserve(at, auth.Key{Name: fmt.Sprintf("login-ip:198.51.100.%d", i+1)})
		}
	}
	_, body := e.get(t, loginProtectionPage+"/blocked")
	if n := strings.Count(body, "data-lp-blocked="); n != 20 {
		t.Fatalf("%d lignes, 20 attendues", n)
	}
	if strings.Index(body, `"panel:198.51.100.25"`) > strings.Index(body, `"panel:198.51.100.24"`) || strings.Contains(body, `"panel:198.51.100.5"`) {
		t.Error("ordre : les plus récentes d'abord")
	}
	if !strings.Contains(body, `href="/admin/security/login-protection/blocked?n=40"`) {
		t.Error("lien « afficher plus » absent")
	}
	if _, body := e.get(t, loginProtectionPage+"/blocked?n=40"); strings.Count(body, "data-lp-blocked=") != 25 || strings.Contains(body, "data-lp-more") {
		t.Error("afficher plus")
	}
	if _, body := e.get(t, loginProtectionPage+"/blocked?q=100.2"); strings.Count(body, "data-lp-blocked=") != 7 { // .2, .20 à .25
		t.Errorf("recherche : %d", strings.Count(body, "data-lp-blocked="))
	}
	if _, body := e.get(t, loginProtectionPage+"/blocked?q=203.0"); !strings.Contains(body, "No address matches the search.") {
		t.Error("recherche sans résultat")
	}
	token := lpToken(t, e)
	e.post(t, loginProtectionPage+"/blocked/unblock", url.Values{"_token": {token}, "service": {"panel"}, "address": {"198.51.100.25"}})
	e.post(t, loginProtectionPage+"/blocked/unblock", url.Values{"_token": {token}, "service": {"panel"}, "address": {"198.51.100.24"}, "add": {"1"}})
	e.post(t, loginProtectionPage+"/blocked/unblock", url.Values{"_token": {token}, "service": {"ssh"}, "address": {"198.51.100.23"}})
	if n := len(e.p.Accounts.BlockedAddresses(e.p.Now())); n != 23 || eventCount(e, EventLoginProtectionUnblock) != 2 {
		t.Fatalf("après déblocage : %d bloquées, %d événements", n, eventCount(e, EventLoginProtectionUnblock))
	}
	if !e.p.LoginExceptions.Contains("198.51.100.24") || e.p.LoginExceptions.Contains("198.51.100.25") {
		t.Error("ajout aux exceptions")
	}
	// Connexion bloquée : le message suit la durée réglée (1 heure par défaut).
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	c := e.otherClient()
	for i := 0; i < 6; i++ {
		c.login(t, "bob", "faux")
	}
	if _, body := c.get(t, "/login"); !strings.Contains(body, "60 minutes") {
		t.Error("durée du blocage absente du message")
	}
	if _, body := e.get(t, loginProtectionPage); !strings.Contains(body, `href="/admin/security/login-protection/blocked">24<`) {
		t.Error("compte des bloquées dans Services")
	}
}

// SSH / SFTP (G-398) : état d'après sshd -T (actif, modifié à la main, inconnu), blocages lus
// dans le journal, réglages appliqués par w3panel-root avant d'être enregistrés (refus de
// sshd : rien d'enregistré), exceptions reposées pour sshd, effacement des blocages.
func TestLoginProtectionSSH(t *testing.T) {
	e := lpFixture(t)
	fake := e.p.System.(*system.Fake)
	now := e.p.Now().UTC()
	stamp := func(d time.Duration) string { return now.Add(d).Format("2006-01-02T15:04:05-07:00") }
	fake.Responses[system.SSHDPenalties().Name] = system.FakeResponse{Result: system.Result{Stdout: []byte(
		stamp(-2*time.Minute) + " host sshd-session[9]: Failed password for bob from 192.0.2.9 port 4 ssh2\n" +
			stamp(-90*time.Minute) + " host sshd-session[8]: Failed password for bob from 192.0.2.8 port 4 ssh2\n")}}
	_, body := e.get(t, loginProtectionPage)
	for _, want := range []string{`data-lp-service="ssh"`, `data-dialog-open="lp-ssh-dialog"`, `id="lp-ssh-dialog"`, `name="enabled" value="1" checked`,
		`name="tries" value="4" min="3" max="10"`, `name="penalty" value="5" min="1" max="60"`, `name="max" value="60"`,
		`href="/admin/security/login-protection/blocked">1<`} {
		if !strings.Contains(body, want) {
			t.Errorf("services : %s absent", want)
		}
	}
	if i := strings.Index(body, `data-lp-service="ssh"`); i < 0 || !strings.Contains(body[i:i+strings.Index(body[i:], "</tr>")], ">Active<") {
		t.Error("SSH : état actif attendu")
	}
	_, body = e.get(t, loginProtectionPage+"/blocked")
	if !strings.Contains(body, `data-lp-blocked="ssh:192.0.2.9"`) || strings.Contains(body, "192.0.2.8") || !strings.Contains(body, "data-lp-clear-ssh") {
		t.Fatal("blocage SSH absent de la liste")
	}
	if i := strings.Index(body, `data-lp-blocked="ssh:192.0.2.9"`); strings.Contains(body[i:i+strings.Index(body[i:], "</tr>")], `title="Unblock"`) {
		t.Error("SSH : déblocage d'une seule adresse proposé")
	}

	token := lpToken(t, e)
	// Refus de sshd -t : rien d'enregistré.
	fake.Responses[system.SSHDLimits(true, 3, 600, 7200, "").Name] = system.FakeResponse{Err: fmt.Errorf("réglages refusés par sshd -t")}
	e.post(t, loginProtectionPage+"/ssh", url.Values{"_token": {token}, "enabled": {"1"}, "tries": {"3"}, "penalty": {"10"}, "max": {"120"}})
	if got, _ := loginprotection.LoadSSH(t.Context(), e.p.DB); got != loginprotection.DefaultSSH || eventCount(e, EventLoginProtectionSSH) != 0 {
		t.Fatalf("réglage refusé enregistré : %+v", got)
	}
	delete(fake.Responses, system.SSHDLimits(true, 3, 600, 7200, "").Name)
	// Hors bornes : rien d'appliqué.
	fake.Calls = nil
	e.post(t, loginProtectionPage+"/ssh", url.Values{"_token": {token}, "enabled": {"1"}, "tries": {"4"}, "penalty": {"30"}, "max": {"10"}})
	if len(fake.Snapshot()) != 0 {
		t.Fatalf("réglage hors bornes appliqué : %v", fake.Names())
	}
	// Désactivé, 3 essais : appliqué puis enregistré.
	e.post(t, loginProtectionPage+"/ssh", url.Values{"_token": {token}, "tries": {"3"}, "penalty": {"10"}, "max": {"120"}})
	calls := fake.Snapshot()
	if len(calls) != 1 || strings.Join(calls[0].Args, " ") != strings.Join(system.SSHDLimits(false, 3, 600, 7200, "").Args, " ") {
		t.Fatalf("commande : %+v", calls)
	}
	if got, _ := loginprotection.LoadSSH(t.Context(), e.p.DB); got != (loginprotection.SSH{MaxAuthTries: 3, PenaltyMinutes: 10, MaxMinutes: 120}) || eventCount(e, EventLoginProtectionSSH) != 1 {
		t.Fatalf("enregistré : %+v", got)
	}
	// sshd -T rend encore les anciennes valeurs : « modifié à la main ».
	if _, body := e.get(t, loginProtectionPage); !strings.Contains(body, "Modified by hand") {
		t.Error("écart avec les valeurs en vigueur non signalé")
	}
	// Exception ajoutée : reposée pour sshd avec les réglages enregistrés.
	fake.Calls = nil
	e.post(t, loginProtectionPage+"/exceptions/add", url.Values{"_token": {token}, "address": {"203.0.113.0/24"}})
	e.post(t, loginProtectionPage+"/blocked/unblock", url.Values{"_token": {token}, "service": {"ssh"}, "address": {"192.0.2.9"}, "add": {"1"}})
	// Chaque changement : sshd puis ProFTPD.
	calls = fake.Snapshot()
	if len(calls) != 4 || strings.Join(calls[2].Args, " ") != strings.Join(system.SSHDLimits(false, 3, 600, 7200, "203.0.113.0/24,192.0.2.9").Args, " ") {
		t.Fatalf("exceptions pour sshd : %+v", calls)
	}
	// Échec de sshd : l'exception reste enregistrée, avertissement.
	fake.Responses[system.SSHDLimits(false, 3, 600, 7200, "203.0.113.0/24").Name] = system.FakeResponse{Err: fmt.Errorf("sshd absent")}
	e.post(t, loginProtectionPage+"/exceptions/delete", url.Values{"_token": {token}, "address": {"192.0.2.9/32"}})
	if l, _ := loginprotection.LoadExceptions(t.Context(), e.p.DB); len(l) != 1 {
		t.Fatalf("retrait : %+v", l)
	}
	if _, body := e.get(t, loginProtectionPage+"/exceptions"); !strings.Contains(body, "SSH could not be updated") {
		t.Error("avertissement absent")
	}
	delete(fake.Responses, system.SSHDLimits(false, 3, 600, 7200, "203.0.113.0/24").Name)
	// Effacement des blocages SSH.
	fake.Calls = nil
	e.post(t, loginProtectionPage+"/blocked/clear-ssh", url.Values{"_token": {token}})
	if n := fake.Names(); len(n) != 1 || n[0] != system.SSHDClearPenalties().Name || eventCount(e, EventLoginProtectionSSHClear) != 1 {
		t.Fatalf("effacement : %v", n)
	}
	// sshd illisible : état inconnu, page servie.
	fake.Responses[system.SSHDEffective().Name] = system.FakeResponse{Err: fmt.Errorf("sshd absent")}
	if resp, body := e.get(t, loginProtectionPage); resp.StatusCode != 200 || !strings.Contains(body, ">Unknown<") {
		t.Error("état inconnu")
	}
	// Retour aux valeurs par défaut.
	e.post(t, loginProtectionPage+"/ssh", url.Values{"_token": {token}, "reset": {"1"}})
	if got, _ := loginprotection.LoadSSH(t.Context(), e.p.DB); got != loginprotection.DefaultSSH {
		t.Fatalf("défauts : %+v", got)
	}
}

// ftpBansOut : sortie de « ftpdctl ban info -v » relevée sur une VM : la même adresse bannie
// sur le port 2121 (FTP) et sur le port 21 (FTPS), une autre sur le port 21.
const ftpBansOut = `ftpdctl: Banned Hosts:
ftpdctl:   162.19.181.174
ftpdctl:     Reason: MaxLoginAttempts autoban at Fri Dec 04 23:38:58 2026
ftpdctl:     Expires: Sat Dec 05 00:08:58 2026 (in 1793 seconds)
ftpdctl:     <VirtualHost>: W3Panel (0.0.0.0#2121)
ftpdctl:   162.19.181.174
ftpdctl:     Reason: MaxLoginAttempts autoban at Fri Dec 04 23:38:59 2026
ftpdctl:     Expires: Sat Dec 05 00:08:59 2026 (in 1794 seconds)
ftpdctl:     <VirtualHost>: Debian (0.0.0.0#21)
ftpdctl:   2001:db8::7
ftpdctl:     Reason: MaxLoginAttempts autoban at Fri Dec 04 23:30:00 2026
ftpdctl:     Expires: Sat Dec 05 00:30:00 2026 (in 3000 seconds)
ftpdctl:     <VirtualHost>: Debian (0.0.0.0#21)
`

// FTPS et FTP (G-399) : deux lignes (bannissements comptés par serveur), une seule fenêtre de
// réglages ; FTP « non utilisé » sans site en FTP en clair, « non installé » sans ProFTPD ;
// réglages appliqués par w3panel-root avant d'être enregistrés ; bannissements dans la
// liste, levés par « proftpd permit » ; exceptions reposées pour ProFTPD ; protection
// désactivée : ProFTPD n'est pas interrogé.
func TestLoginProtectionFTP(t *testing.T) {
	e := lpFixture(t)
	fake := e.p.System.(*system.Fake)
	fake.Responses[system.ProftpdBans().Name] = system.FakeResponse{Result: system.Result{Stdout: []byte(ftpBansOut)}}
	row := func(body, key string) string {
		i := strings.Index(body, `data-lp-service="`+key+`"`)
		if i < 0 {
			t.Fatalf("ligne %s absente", key)
		}
		return body[i : i+strings.Index(body[i:], "</tr>")]
	}
	_, body := e.get(t, loginProtectionPage)
	for _, want := range []string{`id="lp-ftp-dialog"`, `action="/admin/security/login-protection/ftp"`, `id="lp_ftp_enabled" name="enabled" value="1" checked`,
		`id="lp_ftp_attempts" name="attempts" value="5" min="3" max="20"`, `id="lp_ftp_window" name="window" value="10" min="1" max="1440"`, `id="lp_ftp_block" name="block" value="60"`} {
		if !strings.Contains(body, want) {
			t.Errorf("services : %s absent", want)
		}
	}
	if r := row(body, "ftps"); !strings.Contains(r, `data-dialog-open="lp-ftp-dialog"`) || !strings.Contains(r, ">Active<") || !strings.Contains(r, `/blocked">2<`) {
		t.Errorf("ligne FTPS : %s", r)
	}
	if r := row(body, "ftp"); !strings.Contains(r, `data-dialog-open="lp-ftp-dialog"`) || !strings.Contains(r, ">Active<") || !strings.Contains(r, `/blocked">1<`) {
		t.Errorf("ligne FTP : %s", r)
	}
	e.p.ProFTPDState = func() (bool, bool) { return true, false }
	_, body = e.get(t, loginProtectionPage)
	if r := row(body, "ftp"); !strings.Contains(r, ">Not used<") || !strings.Contains(row(body, "ftps"), ">Active<") {
		t.Errorf("FTP sans site en clair : %s", r)
	}
	e.p.ProFTPDState = func() (bool, bool) { return false, false }
	fake.Calls = nil
	_, body = e.get(t, loginProtectionPage)
	if !strings.Contains(row(body, "ftps"), ">Not installed<") || !strings.Contains(row(body, "ftp"), ">Not installed<") || slices.Contains(fake.Names(), system.ProftpdBans().Name) {
		t.Errorf("sans ProFTPD : %v", fake.Names())
	}
	e.p.ProFTPDState = func() (bool, bool) { return true, true }

	_, body = e.get(t, loginProtectionPage+"/blocked")
	for _, want := range []string{`data-lp-blocked="ftps:162.19.181.174"`, `data-lp-blocked="ftp:162.19.181.174"`, `data-lp-blocked="ftps:2001:db8::7"`} {
		if !strings.Contains(body, want) {
			t.Errorf("adresses bloquées : %s absent", want)
		}
	}
	if i := strings.Index(body, `data-lp-blocked="ftp:162.19.181.174"`); !strings.Contains(body[i:i+strings.Index(body[i:], "</tr>")], `title="Unblock"`) {
		t.Error("FTP : déblocage d'une adresse absent")
	}

	token := lpToken(t, e)
	limits := system.ProftpdLimits(true, 5, 600, 3600, "").Name
	// Hors bornes : rien d'appliqué. Refus de w3panel-root : rien d'enregistré.
	fake.Calls = nil
	e.post(t, loginProtectionPage+"/ftp", url.Values{"_token": {token}, "enabled": {"1"}, "attempts": {"2"}, "window": {"10"}, "block": {"60"}})
	if len(fake.Snapshot()) != 0 {
		t.Fatalf("réglage hors bornes appliqué : %v", fake.Names())
	}
	fake.Responses[limits] = system.FakeResponse{Err: fmt.Errorf("réglages refusés par proftpd -t")}
	e.post(t, loginProtectionPage+"/ftp", url.Values{"_token": {token}, "enabled": {"1"}, "attempts": {"4"}, "window": {"5"}, "block": {"120"}})
	if got, _ := loginprotection.LoadFTP(t.Context(), e.p.DB); got != loginprotection.DefaultFTP || eventCount(e, EventLoginProtectionFTP) != 0 {
		t.Fatalf("réglage refusé enregistré : %+v", got)
	}
	delete(fake.Responses, limits)
	fake.Calls = nil
	e.post(t, loginProtectionPage+"/ftp", url.Values{"_token": {token}, "enabled": {"1"}, "attempts": {"4"}, "window": {"5"}, "block": {"120"}})
	calls := fake.Snapshot()
	if len(calls) != 1 || strings.Join(calls[0].Args, " ") != "proftpd limits on 4 300 7200" {
		t.Fatalf("commande : %+v", calls)
	}
	if got, _ := loginprotection.LoadFTP(t.Context(), e.p.DB); got != (loginprotection.FTP{Enabled: true, Attempts: 4, WindowMinutes: 5, BlockMinutes: 120}) || eventCount(e, EventLoginProtectionFTP) != 1 {
		t.Fatalf("enregistré : %+v", got)
	}

	// Déblocage : « proftpd permit » ; échec : pas d'événement.
	fake.Calls = nil
	e.post(t, loginProtectionPage+"/blocked/unblock", url.Values{"_token": {token}, "service": {"ftp"}, "address": {"162.19.181.174"}})
	if calls := fake.Snapshot(); len(calls) != 1 || strings.Join(calls[0].Args, " ") != "proftpd permit 162.19.181.174" || eventCount(e, EventLoginProtectionUnblock) != 1 {
		t.Fatalf("déblocage : %+v", calls)
	}
	permit, _ := system.ProftpdPermit("2001:db8::7")
	fake.Responses[permit.Name] = system.FakeResponse{Err: fmt.Errorf("ftpdctl permit : code 1")}
	e.post(t, loginProtectionPage+"/blocked/unblock", url.Values{"_token": {token}, "service": {"ftps"}, "address": {"2001:db8::7"}})
	if eventCount(e, EventLoginProtectionUnblock) != 1 {
		t.Error("déblocage raté journalisé")
	}
	delete(fake.Responses, permit.Name)
	// Déblocage avec ajout aux exceptions : permit, puis sshd et ProFTPD reçoivent la liste.
	fake.Calls = nil
	e.post(t, loginProtectionPage+"/blocked/unblock", url.Values{"_token": {token}, "service": {"ftps"}, "address": {"2001:db8::7"}, "add": {"1"}})
	calls = fake.Snapshot()
	if len(calls) != 3 || strings.Join(calls[2].Args, " ") != "proftpd limits on 4 300 7200 2001:db8::7" {
		t.Fatalf("exception pour ProFTPD : %+v", calls)
	}
	// ProFTPD refuse la liste : l'exception reste enregistrée, avertissement.
	fake.Responses[limits] = system.FakeResponse{Err: fmt.Errorf("ProFTPD n'a pas redémarré")}
	e.post(t, loginProtectionPage+"/exceptions/add", url.Values{"_token": {token}, "address": {"203.0.113.0/24"}})
	if l, _ := loginprotection.LoadExceptions(t.Context(), e.p.DB); len(l) != 2 {
		t.Fatalf("exceptions : %+v", l)
	}
	if _, body := e.get(t, loginProtectionPage+"/exceptions"); !strings.Contains(body, "FTP could not be updated") || strings.Contains(body, "SSH could not be updated") {
		t.Error("avertissement FTP absent")
	}
	delete(fake.Responses, limits)

	// Désactivée : lignes « Disabled », ProFTPD non interrogé, liste sans FTP.
	e.post(t, loginProtectionPage+"/ftp", url.Values{"_token": {token}, "attempts": {"4"}, "window": {"5"}, "block": {"120"}})
	fake.Calls = nil
	_, body = e.get(t, loginProtectionPage)
	if !strings.Contains(row(body, "ftps"), ">Disabled<") || !strings.Contains(row(body, "ftp"), ">Disabled<") {
		t.Error("désactivée : état")
	}
	if _, body := e.get(t, loginProtectionPage+"/blocked"); strings.Contains(body, `data-lp-blocked="ftp`) || slices.Contains(fake.Names(), system.ProftpdBans().Name) {
		t.Errorf("désactivée : ProFTPD interrogé : %v", fake.Names())
	}
	// Bannissements illisibles : état inconnu, page servie. Retour aux valeurs par défaut.
	e.post(t, loginProtectionPage+"/ftp", url.Values{"_token": {token}, "reset": {"1"}})
	if got, _ := loginprotection.LoadFTP(t.Context(), e.p.DB); got != loginprotection.DefaultFTP {
		t.Fatalf("défauts : %+v", got)
	}
	fake.Responses[system.ProftpdBans().Name] = system.FakeResponse{Err: fmt.Errorf("ftpdctl ban info : code 1")}
	if resp, body := e.get(t, loginProtectionPage); resp.StatusCode != 200 || !strings.Contains(row(body, "ftps"), ">Unknown<") {
		t.Error("état inconnu")
	}
	if resp, _ := e.get(t, loginProtectionPage+"/blocked"); resp.StatusCode != 200 {
		t.Errorf("adresses bloquées : %d", resp.StatusCode)
	}
}

// IPv6 : le panneau bloque un /64 entier. La liste le montre, une adresse entière le retrouve, il
// se débloque tel qu'il est affiché et s'ajoute ainsi aux exceptions ; un réseau n'est pas accepté
// pour un autre service, ni un autre préfixe.
func TestLoginProtectionBlockedIPv6(t *testing.T) {
	e := lpFixture(t)
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	c := e.otherClient()
	block := func() {
		t.Helper()
		for i := 0; i < 5; i++ {
			c.c.Transport = forwardedFor(fmt.Sprintf("2001:db8::%x", i+1))
			c.login(t, "bob", "faux")
		}
		if bl := e.p.Accounts.BlockedAddresses(e.p.Now()); len(bl) != 1 || bl[0].Address != "2001:db8::/64" {
			t.Fatalf("bloquées : %+v", bl)
		}
	}
	block()
	for _, q := range []string{"", "2001:db8::42", "2001:DB8::"} {
		if _, body := e.get(t, loginProtectionPage+"/blocked?q="+url.QueryEscape(q)); !strings.Contains(body, `data-lp-blocked="panel:2001:db8::/64"`) {
			t.Errorf("recherche %q : /64 absent", q)
		}
	}
	if _, body := e.get(t, loginProtectionPage+"/blocked?q=2001:db8:0:1::1"); strings.Contains(body, "data-lp-blocked=") {
		t.Error("recherche d'un autre /64 : ligne trouvée")
	}
	token := lpToken(t, e)
	unblock := func(service, address, add string) {
		e.post(t, loginProtectionPage+"/blocked/unblock", url.Values{"_token": {token}, "service": {service}, "address": {address}, "add": {add}})
	}
	unblock("panel", "2001:db8::/48", "1")
	unblock("ftps", "2001:db8::/64", "1")
	unblock("ssh", "2001:db8::/64", "1")
	if eventCount(e, EventLoginProtectionUnblock) != 0 || eventCount(e, EventLoginProtectionExceptionAdd) != 0 || len(e.p.Accounts.BlockedAddresses(e.p.Now())) != 1 {
		t.Fatal("réseau accepté à tort")
	}
	unblock("panel", "2001:db8::/64", "")
	if eventCount(e, EventLoginProtectionUnblock) != 1 || len(e.p.Accounts.BlockedAddresses(e.p.Now())) != 0 {
		t.Fatal("/64 non débloqué")
	}
	block()
	unblock("panel", "2001:db8::/64", "1")
	if !e.p.LoginExceptions.Contains("2001:db8::42") || e.p.LoginExceptions.Contains("2001:db8:0:1::1") || len(e.p.Accounts.BlockedAddresses(e.p.Now())) != 0 {
		t.Error("déblocage avec ajout aux exceptions")
	}
}
