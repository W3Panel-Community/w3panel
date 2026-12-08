package panel

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/firewall"
	"w3panel/internal/form"
	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/siteusers"
	"w3panel/internal/system"
)

// Onglet Paramètres > SSH / FTP et comptes SFTP des sites (G-130).

// sshSettingsToken : jeton du formulaire de l'onglet.
func sshSettingsToken(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("jeton absent :\n%s", body)
	}
	return m[1]
}

func TestSSHSettingsTab(t *testing.T) {
	e, run := accountsEnv(t)
	_, body := e.get(t, "/admin/settings/ssh")
	if !strings.Contains(body, `href="/admin/settings/ssh" aria-current="page"`) || strings.Contains(body, `name="min_name_length"`) ||
		!strings.Contains(body, `name="min_password_length" value="12" min="12" max="32"`) {
		t.Fatalf("onglet :\n%s", body)
	}
	// FTPS (demande du 22 nov. 2026) : onglet renommé, plus de réglage général (G-188), état de la
	// machine (le poste d'essai n'a pas le module TLS de ProFTPD).
	if !strings.Contains(body, `>SSH / FTP</a>`) || strings.Contains(body, `name="ftps_required"`) || !strings.Contains(body, `data-ftps-state="no-module"`) {
		t.Fatalf("FTPS :\n%s", body)
	}
	tok := sshSettingsToken(t, body)
	// Hors bornes, non numérique : refusé, rien d'enregistré ni de lancé.
	for _, bad := range []url.Values{{"min_password_length": {"11"}}, {"min_password_length": {"33"}}, {"min_password_length": {"douze"}}} {
		bad.Set("_token", tok)
		resp, body := e.postForm(t, "/admin/settings/ssh", bad)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, "This value is not in the allowed range.") || len(withoutStatusReads(run.Snapshot())) != 0 {
			t.Errorf("%v accepté : %d", bad, resp.StatusCode)
		}
	}
	// Jeton faux : 403.
	if resp, _ := e.postForm(t, "/admin/settings/ssh", url.Values{"_token": {"faux"}, "min_password_length": {"16"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("jeton faux : %d", resp.StatusCode)
	}
	// Valeurs valables : réglages enregistrés, audit ; sshd n'est plus touché (le mot de passe se
	// règle par site depuis G-244, la case globale n'existe plus).
	if strings.Contains(body, `name="password_auth"`) {
		t.Fatal("case globale du mot de passe encore affichée")
	}
	// min_name_length envoyé par une ancienne page : ignoré (G-272).
	resp, _ := e.postForm(t, "/admin/settings/ssh", url.Values{"_token": {tok}, "min_name_length": {"8"}, "min_password_length": {"16"}, "password_auth": {"1"}})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/admin/settings/ssh" || eventCount(e, EventSSHSettings) != 1 {
		t.Fatalf("enregistrement : %d", resp.StatusCode)
	}
	for _, c := range run.Snapshot() {
		if c.Program == system.ProgRoot && strings.HasPrefix(strings.Join(c.Args, " "), "sshd config") {
			t.Fatalf("fichier de sshd réécrit : %v", run.Names())
		}
	}
	if st, _ := e.p.siteUsersService().Settings(t.Context()); st != (siteusers.Settings{MinPasswordLength: 16}) {
		t.Fatalf("réglages : %+v", st)
	}
}

func TestSFTPAccountPages(t *testing.T) {
	e, run := accountsEnv(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, _ := ssh.NewPublicKey(pub)
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " bob@poste"
	// Compte SFTP d'avant G-240 (la création n'existe plus) : créé par le service, par clé.
	seedAccount(t, e, siteusers.SFTP, siteusers.Input{UserName: "bob-sftp", Password: "injected-password-1", SSHKeys: key})
	for _, c := range run.Snapshot() {
		if strings.Contains(string(c.Stdin), "injected-password-1") || (c.Program == system.ProgRoot && strings.HasPrefix(strings.Join(c.Args, " "), "account password")) {
			t.Fatal("mot de passe posé alors qu'il n'est pas permis")
		}
	}
	// Mot de passe SFTP interdit (défaut) : pas de champ de mot de passe à la modification ; un
	// mot de passe envoyé quand même n'est ni posé ni montré.
	_, body := e.get(t, "/site/www.example.test/user/sftp/edit/bob-sftp")
	if strings.Contains(body, `name="site_sftp_user_edit[password]"`) || !strings.Contains(body, `name="site_sftp_user_edit[sshKeys]"`) {
		t.Fatalf("formulaire :\n%s", body)
	}
	e.postForm(t, "/site/www.example.test/user/sftp/edit/bob-sftp", url.Values{"site_sftp_user_edit[password]": {"injected-password-1"}, "site_sftp_user_edit[sshKeys]": {key},
		"site_sftp_user_edit[_token]": {formToken(t, body, "site_sftp_user_edit")}})
	// Informations de connexion : mot de passe non permis, jamais montré même envoyé.
	_, body = e.get(t, "/site/www.example.test/user/sftp/edit/bob-sftp")
	if !strings.Contains(body, "Connection Details") || strings.Contains(body, "injected-password-1") || !strings.Contains(body, "SSH key only") {
		t.Fatalf("informations de connexion SFTP :\n%s", body)
	}
	_, body = e.get(t, "/site/www.example.test/users")
	if !strings.Contains(body, `data-legacy-account="sftp"`) || !strings.Contains(body, `href="/site/www.example.test/user/sftp/edit/bob-sftp"`) || !strings.Contains(body, "SSH key") {
		t.Fatalf("liste :\n%s", body)
	}
	// Modification : clés gardées ; nom en lecture seule.
	_, body = e.get(t, "/site/www.example.test/user/sftp/edit/bob-sftp")
	if !strings.Contains(body, `readonly="readonly"`) || strings.Contains(body, `name="site_sftp_user_edit[password]"`) {
		t.Fatalf("modification :\n%s", body)
	}
	// Suppression (jeton « user-delete ») : compte et clés retirés.
	_, list := e.get(t, "/site/www.example.test/users")
	delURL, delTok := actionForm(list, "/site/www.example.test/user/sftp/delete/bob-sftp")
	if delURL == "" {
		t.Fatal("bouton de suppression absent")
	}
	run.Calls = nil
	if resp, _ := e.action(t, delURL, delTok); resp.StatusCode != http.StatusFound || eventCount(e, "SITE_SFTP_USER_DELETE") != 1 {
		t.Fatalf("suppression : %d", resp.StatusCode)
	}
	removed := false
	for _, c := range run.Snapshot() {
		removed = removed || strings.Join(c.Args, " ") == "file remove "+rootop.SFTPKeysDir+"/bob-sftp"
	}
	if !removed {
		t.Fatalf("clés non retirées : %v", run.Names())
	}
	// Longueur du mot de passe rappelée sur les formulaires de modification SSH et FTP.
	seedAccount(t, e, siteusers.SSH, siteusers.Input{UserName: "carl-ssh", Password: "password1234"})
	seedAccount(t, e, siteusers.FTP, siteusers.Input{UserName: "carl-ftp", Password: "password1234", HomeDirectory: "/home/example/htdocs/public"})
	for _, kind := range []string{"ssh", "ftp"} {
		if _, body := e.get(t, "/site/www.example.test/user/"+kind+"/edit/carl-"+kind); !strings.Contains(body, "Password: 12 to 72 characters.") {
			t.Errorf("%s : longueurs non rappelées", kind)
		}
	}
}

// Les erreurs d'un formulaire de compte sont traduites (G-130) ; un message absent du
// catalogue reste tel quel.
func TestAccountViolationsTranslated(t *testing.T) {
	frm := form.New("site_sftp_user", "/x")
	frm.Add(&form.Field{Name: "sshKeys", Kind: form.Textarea, Label: "SSH Keys"})
	applyAccountViolations(frm, siteusers.Violations{"sshKeys": {siteusers.MsgKeyRequired, "clé 1 : type refusé"}}, func(s string) string {
		if s == siteusers.MsgKeyRequired {
			return "Au moins une clé SSH est requise"
		}
		return s
	})
	if got := frm.Field("sshKeys").Errors; len(got) != 2 || got[0] != "Au moins une clé SSH est requise" || got[1] != "clé 1 : type refusé" {
		t.Fatalf("erreurs : %v", got)
	}
}

// Accès par site (G-188) : tableau de tous les sites, une seule case « SSH/SFTP » (demande du
// 25 nov. 2026) ; la décocher ferme SSH et SFTP et bloque les comptes existants, la recocher les
// débloque ; FTP en clair met les comptes FTP dans le groupe dédié.
func TestSiteAccessTable(t *testing.T) {
	e, run := accountsEnv(t)
	e.p.DB.Exec(`INSERT INTO ssh_user (site_id, created_at, updated_at, user_name) SELECT id, '2024-01-01', '2024-01-01', 'bob-ssh' FROM site WHERE domain_name = 'www.example.test'`)
	e.p.DB.Exec(`INSERT INTO ftp_user (site_id, created_at, updated_at, user_name, home_directory) SELECT id, '2024-01-01', '2024-01-01', 'bob-ftp', '/home/example/htdocs' FROM site WHERE domain_name = 'www.example.test'`)
	_, body := e.get(t, "/admin/settings/ssh")
	m := regexp.MustCompile(`name="present_(\d+)" value="1"`).FindStringSubmatch(body)
	if m == nil || !strings.Contains(body, `data-site-access-row="www.example.test"`) || !strings.Contains(body, `name="sshsftp_`+m[1]+`" id="sshsftp_`+m[1]+`" value="1" aria-label="SSH/SFTP www.example.test" checked`) ||
		strings.Contains(body, `name="ssh_`+m[1]+`"`) || strings.Contains(body, `name="sftp_`+m[1]+`"`) ||
		!strings.Contains(body, `name="password_`+m[1]+`" value="1" data-disable-unless="sshsftp_`+m[1]+`"`) || strings.Contains(body, `aria-label="Password (SSH/SFTP) www.example.test" checked`) ||
		!strings.Contains(body, `type="radio" class="peer sr-only" name="ftp_`+m[1]+`" value="ftps" checked>`) || !strings.Contains(body, `class="table-modern"`) || strings.Contains(body, `<select name="ftp_`) {
		t.Fatalf("tableau :\n%s", body)
	}
	id := m[1]
	forms := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindAllStringSubmatch(body, -1)
	tok := forms[len(forms)-1][1]
	post := func(v url.Values) *http.Response {
		v.Set("_token", tok)
		v.Set("present_"+id, "1")
		resp, _ := e.postForm(t, "/admin/settings/ssh/access", v)
		return resp
	}
	// Jeton faux : 403, rien de lancé.
	if resp, _ := e.postForm(t, "/admin/settings/ssh/access", url.Values{"_token": {"faux"}, "present_" + id: {"1"}, "ftp_" + id: {"off"}}); resp.StatusCode != http.StatusForbidden || len(withoutStatusReads(run.Snapshot())) != 0 {
		t.Fatalf("jeton faux : %d", resp.StatusCode)
	}
	// Mode FTP inconnu : refusé, rien de lancé.
	post(url.Values{"sshsftp_" + id: {"1"}, "ftp_" + id: {"sftp"}})
	if len(withoutStatusReads(run.Snapshot())) != 0 {
		t.Fatalf("mode inconnu appliqué : %v", run.Names())
	}
	// Case SSH/SFTP décochée, FTP en clair : SSH et SFTP fermés, compte SSH bloqué, compte FTP dans
	// le groupe du FTP en clair, audit.
	resp := post(url.Values{"ftp_" + id: {"ftp"}})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/admin/settings/ssh" || eventCount(e, EventSiteAccess) != 1 {
		t.Fatalf("enregistrement : %d", resp.StatusCode)
	}
	calls := strings.Join(rootArgs(run), "|")
	if !strings.Contains(calls, "account lock bob-ssh") || !strings.Contains(calls, "account ftp-plain bob-ftp yes") || strings.Contains(calls, "bob-ftp no") {
		t.Fatalf("appels : %s", calls)
	}
	a, _ := e.p.siteUsersService().SiteAccess(t.Context(), mustAtoi(t, id))
	if a != (siteusers.Access{FTP: siteusers.FTPModePlain}) {
		t.Fatalf("accès : %+v", a)
	}
	// Site sans changement : rien de relancé ni d'inscrit.
	run.Calls = nil
	post(url.Values{"ftp_" + id: {"ftp"}})
	if len(withoutStatusReads(run.Snapshot())) != 0 || eventCount(e, EventSiteAccess) != 1 {
		t.Fatalf("relancé sans changement : %v", run.Names())
	}
	// Page du site : SSH/SFTP fermé, bloc des comptes SSH d'avant absent (demande du 22 nov. 2026 :
	// « ne pas mettre les blocs ssh ou sftp quand l'option n'est pas disponible ») ; bloc FTP
	// présent ; plus aucun lien de création (G-240), et la page de création n'existe plus.
	_, body = e.get(t, "/site/www.example.test/users")
	if strings.Contains(body, `data-legacy-account="ssh"`) || strings.Contains(body, "/new\"") || strings.Contains(body, "bob-ssh") ||
		!strings.Contains(body, `data-legacy-account="ftp"`) || !strings.Contains(body, "bob-ftp") || strings.Contains(body, "data-blocked") {
		t.Fatalf("page du site :\n%s", body)
	}
	if resp, _ := e.get(t, "/site/www.example.test/user/ssh/new"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("page de création SSH : %d", resp.StatusCode)
	}
	if len(withoutStatusReads(run.Snapshot())) != 0 {
		t.Fatalf("commande lancée : %v", run.Names())
	}
	// Recochée, FTPS : SSH et SFTP rouverts, compte SSH débloqué, compte FTP sorti du groupe.
	post(url.Values{"sshsftp_" + id: {"1"}, "ftp_" + id: {"ftps"}})
	calls = strings.Join(rootArgs(run), "|")
	if !strings.Contains(calls, "account unlock bob-ssh") || !strings.Contains(calls, "account ftp-plain bob-ftp no") {
		t.Fatalf("réouverture : %s", calls)
	}
	if a, _ := e.p.siteUsersService().SiteAccess(t.Context(), mustAtoi(t, id)); a != (siteusers.Access{SSH: true, SFTP: true, FTP: siteusers.FTPModeFTPS}) {
		t.Fatalf("accès rouvert : %+v", a)
	}
	if _, body = e.get(t, "/site/www.example.test/users"); !strings.Contains(body, `data-legacy-account="ssh"`) || !strings.Contains(body, "bob-ssh") {
		t.Fatalf("SSH/SFTP rouvert :\n%s", body)
	}
	// SSH/SFTP décoché : mot de passe désactivé aussi, même envoyé (demande du 25 nov. 2026) ; la
	// case du mot de passe est grisée.
	post(url.Values{"password_" + id: {"1"}, "ftp_" + id: {"ftps"}})
	if a, _ := e.p.siteUsersService().SiteAccess(t.Context(), mustAtoi(t, id)); a != (siteusers.Access{FTP: siteusers.FTPModeFTPS}) {
		t.Fatalf("mot de passe sans SSH/SFTP : %+v", a)
	}
	if _, body = e.get(t, "/admin/settings/ssh"); !strings.Contains(body, `data-disable-unless="sshsftp_`+id+`" aria-label="Password (SSH/SFTP) www.example.test" disabled>`) {
		t.Fatalf("case du mot de passe non grisée :\n%s", body)
	}
}

// rootArgs : arguments des appels de w3panel-root.
func rootArgs(run *system.Fake) []string {
	var out []string
	for _, c := range run.Snapshot() {
		if c.Program == system.ProgRoot {
			out = append(out, strings.Join(c.Args, " "))
		}
	}
	return out
}

func mustAtoi(t *testing.T, s string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Bloc de l'accès par défaut des nouveaux sites (demande du 22 nov. 2026) : affiché, jeton
// contrôlé, enregistré avec audit, rien de lancé, sites existants inchangés.
func TestSiteAccessDefaultBlock(t *testing.T) {
	e, run := accountsEnv(t)
	_, body := e.get(t, "/admin/settings/ssh")
	// Défaut d'usine depuis G-241 : SSH et SFTP ouverts (pour le compte du site, le seul qu'il
	// ait), FTP fermé. Avant : FTPS seulement.
	if !strings.Contains(body, `>SSH / FTP</a>`) || !strings.Contains(body, `data-site-access-default`) || !strings.Contains(body, `name="default_ftp" value="off" checked>`) ||
		!strings.Contains(body, `name="default_sshsftp" value="1" checked`) || strings.Contains(body, `name="default_ssh"`) {
		t.Fatalf("bloc :\n%s", body)
	}
	tok := sshSettingsToken(t, body)
	if resp, _ := e.postForm(t, "/admin/settings/ssh/default", url.Values{"_token": {"faux"}, "default_sshsftp": {"1"}, "default_ftp": {"ftp"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("jeton faux : %d", resp.StatusCode)
	}
	e.postForm(t, "/admin/settings/ssh/default", url.Values{"_token": {tok}, "default_ftp": {"sftp"}})
	if eventCount(e, EventSiteAccessDefault) != 0 {
		t.Fatal("mode inconnu enregistré")
	}
	resp, _ := e.postForm(t, "/admin/settings/ssh/default", url.Values{"_token": {tok}, "default_ftp": {"ftps"}})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/admin/settings/ssh" || eventCount(e, EventSiteAccessDefault) != 1 || len(withoutStatusReads(run.Snapshot())) != 0 {
		t.Fatalf("enregistrement : %d, %v", resp.StatusCode, run.Names())
	}
	// Case SSH/SFTP décochée : ni SSH ni SFTP pour les nouveaux sites.
	if a, _ := e.p.siteUsersService().DefaultSiteAccess(t.Context()); a != (siteusers.Access{FTP: siteusers.FTPModeFTPS}) {
		t.Fatalf("défaut : %+v", a)
	}
	_, body = e.get(t, "/admin/settings/ssh")
	if strings.Contains(body, `name="default_sshsftp" value="1" checked`) || !strings.Contains(body, `name="default_ftp" value="ftps" checked>`) {
		t.Fatalf("défaut réaffiché :\n%s", body)
	}
	// Recochée : SSH et SFTP.
	e.postForm(t, "/admin/settings/ssh/default", url.Values{"_token": {tok}, "default_sshsftp": {"1"}, "default_ftp": {"ftps"}})
	if a, _ := e.p.siteUsersService().DefaultSiteAccess(t.Context()); a != (siteusers.Access{SSH: true, SFTP: true, FTP: siteusers.FTPModeFTPS}) {
		t.Fatalf("défaut recoché : %+v", a)
	}
	// Le site existant garde son réglage (SSH, SFTP, FTPS).
	st, _ := site.Repo{DB: e.p.DB}.ByDomain(t.Context(), "www.example.test")
	if a, err := e.p.siteUsersService().SiteAccess(t.Context(), st.ID); err != nil || a != (siteusers.Access{SSH: true, SFTP: true, FTP: siteusers.FTPModeFTPS}) {
		t.Fatalf("site existant changé : %+v %v", a, err)
	}
}

// G-201 (AG-06) : un site passé en FTP en clair ouvre dans le pare-feu de W3Panel (s'il a des
// règles) le port à part du FTP en clair, en IPv4 et en IPv6 ; port identique à celui de la
// configuration de ProFTPD ; pare-feu sans règle (UFW inactif) : rien d'ajouté.
func TestPlainFTPPortOpened(t *testing.T) {
	if firewall.PlainFTPPort != rootop.FTPPlainPort {
		t.Fatalf("port du pare-feu %s, de ProFTPD %s", firewall.PlainFTPPort, rootop.FTPPlainPort)
	}
	for _, withRules := range []bool{true, false} {
		e, run := accountsEnv(t)
		e.p.Firewall = &firewall.Service{DB: e.p.DB, Run: run, Now: time.Now}
		if !withRules {
			e.p.DB.Exec(`DELETE FROM firewall_rule`) // la base neuve porte les règles par défaut
		}
		_, body := e.get(t, "/admin/settings/ssh")
		id := regexp.MustCompile(`name="present_(\d+)" value="1"`).FindStringSubmatch(body)[1]
		forms := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindAllStringSubmatch(body, -1)
		e.postForm(t, "/admin/settings/ssh/access", url.Values{"_token": {forms[len(forms)-1][1]}, "present_" + id: {"1"}, "ftp_" + id: {"ftp"}})
		var n int
		e.p.DB.QueryRow(`SELECT COUNT(*) FROM firewall_rule WHERE port_range = ? AND source IN ('0.0.0.0/0', '::/0')`, firewall.PlainFTPPort).Scan(&n)
		if want := map[bool]int{true: 2, false: 0}[withRules]; n != want {
			t.Errorf("règles du port %s (pare-feu avec règles : %v) : %d, attendu %d", firewall.PlainFTPPort, withRules, n, want)
		}
	}
}

// Ports du FTP fermés par UFW (24 nov. 2026) : alerte du bloc des accès par défaut (FTP permis
// par défaut), icône et info-bulle sur la ligne d'un site qui a le FTP, alerte de l'onglet
// pare-feu ; rien quand les règles ouvrent les ports ou qu'UFW est inactif (seulement le
// risque d'activation).
func TestFTPPortsAlerts(t *testing.T) {
	e, run := accountsEnv(t)
	run.Responses["ufw status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("Status: active\n")}}
	// FTPS permis par défaut (réglage de l'administrateur ; fermé d'usine depuis G-241).
	if err := e.p.siteUsersService().SaveDefaultSiteAccess(t.Context(), siteusers.Access{SSH: true, SFTP: true, FTP: siteusers.FTPModeFTPS}); err != nil {
		t.Fatal(err)
	}
	// Règles par défaut de la base neuve : ni 21 ni ports passifs.
	_, body := e.get(t, "/admin/settings/ssh")
	for _, want := range []string{"data-ftp-ports-default", "21, 49152-65534", `data-ftp-ports-site="www.example.test"`, `id="ftp-ports-`, "the FTP clients of this site cannot connect"} {
		if !strings.Contains(body, want) {
			t.Fatalf("page SSH / FTP, absent : %q\n%s", want, body)
		}
	}
	_, body = e.get(t, "/admin/firewall")
	if !strings.Contains(body, `data-ftp-ports-firewall="ftps"`) || !strings.Contains(body, "1 site(s) have FTPS access") {
		t.Fatalf("onglet pare-feu :\n%s", body)
	}
	// FTP par défaut désactivé : plus d'alerte du bloc, l'icône du site reste.
	_, body = e.get(t, "/admin/settings/ssh")
	tok := sshSettingsToken(t, body)
	e.postForm(t, "/admin/settings/ssh/default", url.Values{"_token": {tok}, "default_ftp": {"off"}})
	if _, body = e.get(t, "/admin/settings/ssh"); strings.Contains(body, "data-ftp-ports-default") || !strings.Contains(body, `data-ftp-ports-site="www.example.test"`) {
		t.Fatalf("défaut désactivé :\n%s", body)
	}
	// Règle « FTP » ouverte à tous (ports passifs compris) : plus rien.
	for _, src := range []string{"0.0.0.0/0", "::/0"} {
		for _, port := range []string{"20-21", "49152-65534"} {
			e.p.DB.Exec(`INSERT INTO firewall_rule (created_at, updated_at, port_range, source, description) VALUES (datetime('now'), datetime('now'), ?, ?, 'FTP')`, port, src)
		}
	}
	if _, body = e.get(t, "/admin/settings/ssh"); strings.Contains(body, "data-ftp-ports-site") {
		t.Fatal("icône avec les ports ouverts")
	}
	if _, body = e.get(t, "/admin/firewall"); strings.Contains(body, "data-ftp-ports-firewall") {
		t.Fatal("alerte du pare-feu avec les ports ouverts")
	}
	// UFW inactif, règles sans le FTP : seulement le risque d'activation.
	e.p.DB.Exec(`DELETE FROM firewall_rule WHERE description = 'FTP'`)
	run.Responses["ufw status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("Status: inactive\n")}}
	if _, body = e.get(t, "/admin/firewall"); !strings.Contains(body, `data-ftp-ports-firewall="inactive"`) || strings.Contains(body, `data-ftp-ports-firewall="ftps"`) {
		t.Fatalf("UFW inactif :\n%s", body)
	}
}

// withoutStatusReads : commandes lancées, sans la lecture du statut d'UFW faite à l'affichage des pages
// SSH / FTP et pare-feu (alertes des ports du FTP, 24 nov. 2026).
func withoutStatusReads(cmds []system.Cmd) []system.Cmd {
	var out []system.Cmd
	for _, c := range cmds {
		if c.Name != "ufw status" {
			out = append(out, c)
		}
	}
	return out
}

// G-244 : colonne « Mot de passe » du tableau des accès (mot de passe SSH/SFTP par site) et case
// du bloc des accès par défaut ; retrait appliqué même si un compte du site n'a pas de clé, avec
// un avertissement qui le nomme (demande du 25 nov. 2026).
func TestSitePasswordColumn(t *testing.T) {
	e, run := accountsEnv(t)
	_, body := e.get(t, "/admin/settings/ssh")
	id := regexp.MustCompile(`name="present_(\d+)" value="1"`).FindStringSubmatch(body)[1]
	if !strings.Contains(body, `<th scope="col">SSH/SFTP</th>`) || !strings.Contains(body, `name="default_password" value="1"`) {
		t.Fatalf("colonnes :\n%s", body)
	}
	tok := sshSettingsToken(t, body)
	save := func(password bool) {
		v := url.Values{"_token": {tok}, "present_" + id: {"1"}, "sshsftp_" + id: {"1"}, "ftp_" + id: {"ftps"}}
		if password {
			v.Set("password_"+id, "1")
		}
		e.postForm(t, "/admin/settings/ssh/access", v)
	}
	save(true)
	st, _ := site.Repo{DB: e.p.DB}.ByDomain(t.Context(), "www.example.test")
	if a, _ := e.p.siteUsersService().SiteAccess(t.Context(), st.ID); !a.Password {
		t.Fatal("mot de passe non permis après l'enregistrement")
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = ? ORDER BY id DESC LIMIT 1`, EventSiteAccess).Scan(&ev)
	if !strings.Contains(ev, `"password":true`) || !strings.Contains(ev, `"previousPassword":false`) {
		t.Fatalf("audit : %s", ev)
	}
	if _, body = e.get(t, "/admin/settings/ssh"); !strings.Contains(body, `name="password_`+id+`" value="1" data-disable-unless="sshsftp_`+id+`" aria-label="Password (SSH/SFTP) www.example.test" checked`) {
		t.Fatal("case non cochée après l'enregistrement")
	}
	// Compte SFTP d'avant sans clé : retrait appliqué quand même (demande du 25 nov. 2026), le
	// compte est nommé dans un avertissement.
	e.p.DB.Exec(`INSERT INTO w3panel_sftp_user (site_id, created_at, updated_at, user_name, ssh_keys, password_set) VALUES (?, '2024-01-01', '2024-01-01', 'pw-only', NULL, 1)`, st.ID)
	run.Calls = nil
	save(false)
	if a, _ := e.p.siteUsersService().SiteAccess(t.Context(), st.ID); a.Password {
		t.Fatal("mot de passe gardé pour un compte sans clé")
	}
	if _, body = e.get(t, "/admin/settings/ssh"); !strings.Contains(body, "www.example.test: password login turned off: these accounts have no SSH key and can no longer connect: pw-only. Add a key to restore access.") {
		t.Fatalf("avertissement absent :\n%s", body)
	}
	// Accès par défaut des nouveaux sites : case enregistrée.
	e.postForm(t, "/admin/settings/ssh/default", url.Values{"_token": {tok}, "default_sshsftp": {"1"}, "default_password": {"1"}, "default_ftp": {"off"}})
	if a, _ := e.p.siteUsersService().DefaultSiteAccess(t.Context()); !a.Password || !a.SSH || !a.SFTP {
		t.Fatalf("défaut : %+v", a)
	}
}
