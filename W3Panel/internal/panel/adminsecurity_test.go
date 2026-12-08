package panel

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/databases"
	"w3panel/internal/firewall"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/secret"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/system"
)

func TestAdminFirewallPages(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	fake := &system.Fake{}
	// sshd_config absent : port SSH 22 (jamais celui de la machine qui lance le test).
	e.p.Firewall = &firewall.Service{DB: e.p.DB, Run: fake, Now: time.Now, SSHConfig: filepath.Join(t.TempDir(), "sshd_config")}
	e.login(t, "admin", "admin123!")

	_, body := e.get(t, "/admin/firewall")
	if !strings.Contains(body, ">SSH/SFTP</a>") || !strings.Contains(body, "ipv6") {
		t.Fatal("liste des règles initiales")
	}
	_, body = e.get(t, "/admin/firewall/rule/add")
	if !strings.Contains(body, `<option value="127.0.0.1">My IP</option>`) {
		t.Fatalf("source « My IP » : %s", regexp.MustCompile(`(?s)<select id="admin_firewall_rule_add_sourceChoice".*?</select>`).FindString(body))
	}
	tok := formToken(t, body, "admin_firewall_rule_add")
	post := func(v url.Values) (int, string, string) {
		v.Set("admin_firewall_rule_add[_token]", tok)
		resp, body := e.postForm(t, "/admin/firewall/rule/add", v)
		return resp.StatusCode, resp.Header.Get("Location"), body
	}
	// Injection dans la source (passait le contrôle PHP) et plage invalide : refusées sans commande.
	code, _, body := post(url.Values{"admin_firewall_rule_add[type]": {"custom"}, "admin_firewall_rule_add[portRange]": {"70000"},
		"admin_firewall_rule_add[sourceChoice]": {""}, "admin_firewall_rule_add[source]": {"1.2.3.4/24;touch /tmp/pwn"}})
	if code != 200 || strings.Count(body, "This value is not valid.") < 2 || len(withoutStatusReads(fake.Snapshot())) != 0 {
		t.Fatalf("validation : %d, %d commandes", code, len(withoutStatusReads(fake.Snapshot())))
	}
	code, loc, _ := post(url.Values{"admin_firewall_rule_add[type]": {"3306"}, "admin_firewall_rule_add[portRange]": {"3306"},
		"admin_firewall_rule_add[sourceChoice]": {""}, "admin_firewall_rule_add[source]": {"192.0.2.7/24"}, "admin_firewall_rule_add[description]": {"Base"}})
	if loc != "/admin/firewall" {
		t.Fatalf("ajout : %d", code)
	}
	var id int64
	e.p.DB.QueryRow(`SELECT id FROM firewall_rule WHERE port_range = '3306' AND source = '192.0.2.0/24' AND description = 'Base'`).Scan(&id)
	if id == 0 || eventCount(e, firewall.EventCreate) != 1 {
		t.Fatal("règle ou événement absent")
	}
	// G-082 : appliqué par différence, sans reset ; UFW inactif (le faux ufw status ne dit pas
	// « active ») : activé à la fin.
	names := fake.Names()
	for len(names) > 0 && names[0] == "ufw status" { // lectures de l'affichage (ports du FTP)
		names = names[1:]
	}
	if names[0] != "ufw --dry-run allow" || slices.Contains(names, "ufw reset") || names[len(names)-2] != "ufw status" || names[len(names)-1] != "ufw enable" {
		t.Fatalf("commandes : %v", names)
	}

	// Modification.
	editURL := "/admin/firewall/rule/edit/" + itoa(id)
	_, body = e.get(t, editURL)
	if !strings.Contains(body, `<option value="3306" selected="selected">MYSQL</option>`) {
		t.Fatal("préréglage de la règle non sélectionné")
	}
	resp := e.post(t, editURL, url.Values{"admin_firewall_rule_edit[_token]": {formToken(t, body, "admin_firewall_rule_edit")},
		"admin_firewall_rule_edit[type]": {"custom"}, "admin_firewall_rule_edit[portRange]": {"3307"}, "admin_firewall_rule_edit[sourceChoice]": {""},
		"admin_firewall_rule_edit[source]": {"2001:db8::1"}})
	if resp.Header.Get("Location") != "/admin/firewall" {
		t.Fatalf("modification : %d", resp.StatusCode)
	}
	var pr, src string
	e.p.DB.QueryRow(`SELECT port_range, source FROM firewall_rule WHERE id = ?`, id).Scan(&pr, &src)
	if pr != "3307" || src != "2001:db8::1" {
		t.Fatalf("règle modifiée : %s %s", pr, src)
	}

	// Refus d'UFW : message d'erreur, base inchangée.
	fake.Responses = map[string]system.FakeResponse{"ufw --dry-run allow": {Err: errors.New("exit status 1"), Result: system.Result{Stderr: []byte("ERROR: Bad port")}}}
	_, body = e.get(t, editURL)
	resp = e.post(t, editURL, url.Values{"admin_firewall_rule_edit[_token]": {formToken(t, body, "admin_firewall_rule_edit")},
		"admin_firewall_rule_edit[type]": {"custom"}, "admin_firewall_rule_edit[portRange]": {"9000"}, "admin_firewall_rule_edit[sourceChoice]": {""},
		"admin_firewall_rule_edit[source]": {"2001:db8::1"}})
	e.p.DB.QueryRow(`SELECT port_range FROM firewall_rule WHERE id = ?`, id).Scan(&pr)
	if resp.StatusCode != 200 || pr != "3307" {
		t.Fatalf("échec d'UFW : %d %s", resp.StatusCode, pr)
	}
	fake.Responses = nil

	// Règle en double (G-082) : refusée sur le champ, sans toucher à UFW.
	_, body = e.get(t, "/admin/firewall/rule/add")
	tok = formToken(t, body, "admin_firewall_rule_add")
	before := len(withoutStatusReads(fake.Snapshot()))
	code, _, body = post(url.Values{"admin_firewall_rule_add[type]": {"custom"}, "admin_firewall_rule_add[portRange]": {"3307"},
		"admin_firewall_rule_add[sourceChoice]": {""}, "admin_firewall_rule_add[source]": {"2001:db8::1"}})
	if code != 200 || !strings.Contains(body, "This value already exists.") || len(withoutStatusReads(fake.Snapshot())) != before+1 {
		t.Fatalf("doublon : %d, %d commandes", code, len(withoutStatusReads(fake.Snapshot()))-before)
	}

	// Garde-fou (G-082) : la dernière règle SSH ne peut pas être supprimée.
	var ssh []int64
	rows, _ := e.p.DB.Query(`SELECT id FROM firewall_rule WHERE port_range = '22' ORDER BY id`)
	for rows.Next() {
		var i int64
		rows.Scan(&i)
		ssh = append(ssh, i)
	}
	rows.Close()
	if len(ssh) != 2 {
		t.Fatalf("règles SSH initiales : %v", ssh)
	}
	for n, sid := range ssh {
		_, body = e.get(t, "/admin/firewall")
		delURL, tok := actionForm(body, "/admin/firewall/rule/delete/"+itoa(sid))
		if delURL == "" {
			t.Fatal("bouton de suppression absent")
		}
		e.action(t, delURL, tok)
		_, body = e.get(t, "/admin/firewall")
		r, _ := e.p.Firewall.Get(context.Background(), sid)
		if last := n == len(ssh)-1; last != (r != nil) || last != strings.Contains(body, "would close port 22 (SSH) to every address") {
			t.Fatalf("suppression de la règle SSH %d/%d : gardée %v", n+1, len(ssh), r != nil)
		}
	}

	// Suppression : jeton exigé.
	if resp, _ := e.action(t, "/admin/firewall/rule/delete/"+itoa(id), "faux"); resp.StatusCode != 403 {
		t.Fatal("suppression sans jeton")
	}
	_, body = e.get(t, "/admin/firewall")
	delURL, tok := actionForm(body, "/admin/firewall/rule/delete/"+itoa(id))
	if delURL == "" {
		t.Fatal("bouton de suppression absent")
	}
	e.action(t, delURL, tok)
	if r, _ := e.p.Firewall.Get(context.Background(), id); r != nil || eventCount(e, firewall.EventDelete) != 2 { // la première règle SSH, puis celle-ci
		t.Fatal("règle non supprimée")
	}
}

func TestAdminDatabaseServerPages(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	c, _ := secret.New([]byte("app-secret"))
	var probed []mysqladmin.Server
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now, Probe: func(_ context.Context, s mysqladmin.Server) (string, string, error) {
		probed = append(probed, s)
		if s.Password != "bon-mot-de-passe" {
			return "", "", errors.New("Access denied")
		}
		return "MariaDB", "10.11", nil
	}}
	enc, _ := c.Encrypt("bon-mot-de-passe")
	if _, err := e.p.DB.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 1, 'MySQL', '8.0', '127.0.0.1', 'root', ?, 3306)`, enc); err != nil {
		t.Fatal(err)
	}
	e.login(t, "admin", "admin123!")

	_, body := e.get(t, "/admin/database-server/add")
	tok := formToken(t, body, "admin_database_server")
	add := func(host, port, pass string) (int, string, string) {
		resp, body := e.postForm(t, "/admin/database-server/add", url.Values{"admin_database_server[_token]": {tok}, "admin_database_server[host]": {host},
			"admin_database_server[port]": {port}, "admin_database_server[userName]": {"admin"}, "admin_database_server[password]": {pass}})
		return resp.StatusCode, resp.Header.Get("Location"), body
	}
	if code, _, body := add("db .example", "99999", "x"); code != 200 || strings.Count(body, "This value is not valid.") < 2 || len(probed) != 0 {
		t.Fatal("hôte et port invalides acceptés")
	}
	if _, _, body := add("db.example.test", "3307", "faux"); !strings.Contains(body, databases.MsgCredentials) || strings.Contains(body, `value="faux"`) {
		t.Fatal("identifiants refusés non signalés")
	}
	if _, loc, _ := add("db.example.test", "3307", "bon-mot-de-passe"); loc != "/admin/database-servers" {
		t.Fatal("ajout")
	}
	var id int64
	var stored, engine string
	var active, def bool
	e.p.DB.QueryRow(`SELECT id, password, engine, is_active, is_default FROM database_server WHERE host = 'db.example.test'`).Scan(&id, &stored, &engine, &active, &def)
	if plain, _ := c.Decrypt(stored); plain != "bon-mot-de-passe" || engine != "MariaDB" || active || def {
		t.Fatalf("serveur enregistré : %s %v %v", engine, active, def)
	}
	if _, _, body := add("db.example.test", "3307", "bon-mot-de-passe"); !strings.Contains(body, "This value already exists.") {
		t.Fatal("doublon hôte + utilisateur accepté")
	}

	// Activation : jeton exigé, connexion d'essai, un seul serveur actif.
	if resp, _ := e.action(t, "/admin/database-server/set-active/"+itoa(id), ""); resp.StatusCode != 403 {
		t.Fatal("activation sans jeton")
	}
	_, body = e.get(t, "/admin/database-servers")
	activeURL, tk := actionForm(body, "/admin/database-server/set-active/"+itoa(id))
	if activeURL == "" {
		t.Fatal("bouton d'activation absent")
	}
	e.action(t, activeURL, tk)
	var actives int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM database_server WHERE is_active = 1 AND id = ?`, id).Scan(&active)
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM database_server WHERE is_active = 1`).Scan(&actives)
	if !active || actives != 1 || eventCount(e, databases.EventServerChange) != 1 {
		t.Fatal("activation")
	}

	// Modification du serveur par défaut : il le reste.
	_, body = e.get(t, "/admin/database-server/edit/1")
	if strings.Contains(body, "bon-mot-de-passe") || !strings.Contains(body, `value="127.0.0.1"`) || !strings.Contains(body, `placeholder="••••••••sse"`) {
		t.Fatal("formulaire de modification")
	}
	resp := e.post(t, "/admin/database-server/edit/1", url.Values{"admin_database_server_edit[_token]": {formToken(t, body, "admin_database_server_edit")},
		"admin_database_server_edit[host]": {"127.0.0.1"}, "admin_database_server_edit[port]": {"3306"}, "admin_database_server_edit[userName]": {"root"},
		"admin_database_server_edit[password]": {"bon-mot-de-passe"}})
	e.p.DB.QueryRow(`SELECT is_default FROM database_server WHERE id = 1`).Scan(&def)
	if resp.Header.Get("Location") != "/admin/database-servers" || !def {
		t.Fatal("serveur par défaut modifié")
	}

	// Suppression : serveur actif ignoré ; serveur portant des bases refusé ; sinon supprimé.
	_, body = e.get(t, "/admin/database-servers")
	activeURL, tk = actionForm(body, "/admin/database-server/set-active/1")
	e.action(t, activeURL, tk) // le serveur 1 redevient actif
	e.p.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache) VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'a.test', 'public', 'atest', 0, '', 0, 0)`)
	e.p.DB.Exec(`INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (1, ?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'base')`, id)
	e.action(t, "/admin/database-server/delete/"+itoa(id), tk)
	if s, _ := e.p.Databases.GetServer(context.Background(), id); s == nil {
		t.Fatal("serveur portant des bases supprimé")
	}
	if _, body := e.get(t, "/admin/database-servers"); !strings.Contains(body, databases.ErrServerInUse.Error()) {
		t.Fatal("refus non signalé")
	}
	e.p.DB.Exec(`DELETE FROM "database"`)
	e.action(t, "/admin/database-server/delete/1", tk)
	e.action(t, "/admin/database-server/delete/"+itoa(id), tk)
	if s, _ := e.p.Databases.GetServer(context.Background(), 1); s == nil {
		t.Fatal("serveur actif supprimé")
	}
	if s, _ := e.p.Databases.GetServer(context.Background(), id); s != nil || eventCount(e, databases.EventServerDelete) != 1 {
		t.Fatal("serveur non supprimé")
	}
}

// G-107 : filtrage HTTP et HTTPS sur les plages de Cloudflare depuis la page du pare-feu :
// état et plages affichés, jeton exigé, activation (UFW, option, audit, règles marquées),
// désactivation ; refusé au gestionnaire de sites même avec un jeton valide (zone admin).
func TestAdminFirewallCloudflare(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	sam := e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	ips := filepath.Join(t.TempDir(), "ips")
	os.WriteFile(ips, []byte("allow 173.245.48.0/20;\nallow 2400:cb00::/32;\ndeny all;\n"), 0o644)
	e.p.Cloudflare = &sitesecurity.Cloudflare{File: ips}
	fake := &system.Fake{}
	e.p.Firewall = &firewall.Service{DB: e.p.DB, Run: fake, Now: time.Now, SSHConfig: filepath.Join(t.TempDir(), "sshd_config"), CloudflareRanges: e.p.Cloudflare.Ranges}
	enabled := func() bool { on, _ := e.p.Firewall.CloudflareOnly(context.Background()); return on }
	tokenRe := regexp.MustCompile(`action="/admin/firewall/cloudflare">\s*<input type="hidden" name="_token" value="([^"]+)"`)

	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/admin/firewall")
	tok := tokenRe.FindStringSubmatch(body)
	if tok == nil || !strings.Contains(body, "Cloudflare IP ranges known: 2") || strings.Contains(body, "Cloudflare only</span>") {
		t.Fatal("section Cloudflare")
	}
	if resp := e.post(t, "/admin/firewall/cloudflare", url.Values{"_token": {"faux"}, "enable": {"1"}}); resp.StatusCode != 403 || enabled() || len(withoutStatusReads(fake.Snapshot())) != 0 {
		t.Fatalf("sans jeton : %d", resp.StatusCode)
	}
	if resp := e.post(t, "/admin/firewall/cloudflare", url.Values{"_token": {tok[1]}, "enable": {"1"}}); resp.Header.Get("Location") != "/admin/firewall" || !enabled() {
		t.Fatalf("activation : %d", resp.StatusCode)
	}
	var cmds []string
	for _, c := range fake.Snapshot() {
		cmds = append(cmds, strings.Join(c.Args, " "))
	}
	if !slices.Contains(cmds, "firewall allow tcp 173.245.48.0/20 443") || !slices.Contains(cmds, "firewall delete tcp 0.0.0.0/0 443") ||
		!strings.Contains(wafEvent(t, e, firewall.EventCloudflareOnly), `"enabled":"1"`) {
		t.Fatalf("UFW ou audit : %v", cmds)
	}
	_, body = e.get(t, "/admin/firewall")
	if !strings.Contains(body, "Cloudflare only</span>") || !strings.Contains(body, `name="enable" value="0"`) {
		t.Fatal("règles non marquées après activation")
	}

	// Gestionnaire de sites : refusé, même avec un jeton valide pour sa session.
	e.login(t, "sam", "sam12345!")
	e.post(t, "/admin/firewall/cloudflare", url.Values{"_token": {forgedToken(t, e, sam, firewallCloudflareToken)}, "enable": {"0"}})
	if !enabled() {
		t.Fatal("option coupée par un gestionnaire de sites")
	}

	e.login(t, "admin", "admin123!")
	_, body = e.get(t, "/admin/firewall")
	if resp := e.post(t, "/admin/firewall/cloudflare", url.Values{"_token": {tokenRe.FindStringSubmatch(body)[1]}, "enable": {"0"}}); resp.Header.Get("Location") != "/admin/firewall" || enabled() {
		t.Fatal("désactivation")
	}
}

// Ajout d'une règle dans une fenêtre de la page des règles : fermée au chargement ; ajout
// refusé (saisie invalide, garde-fou) : page des règles réaffichée avec la fenêtre ouverte, la
// saisie et les messages dedans ; réussite : retour à la liste ; page d'ajout seule gardée.
func TestAdminFirewallAddDialog(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	fake := &system.Fake{}
	e.p.Firewall = &firewall.Service{DB: e.p.DB, Run: fake, Now: time.Now, SSHConfig: filepath.Join(t.TempDir(), "sshd_config")}
	e.login(t, "admin", "admin123!")
	dialogPart := func(body string) string {
		i := strings.Index(body, `<dialog id="firewall-rule-dialog"`)
		if i < 0 {
			t.Fatal("fenêtre d'ajout absente")
		}
		return body[i : i+strings.Index(body[i:], "</dialog>")]
	}

	_, body := e.get(t, "/admin/firewall")
	d := dialogPart(body)
	if !strings.Contains(body, `data-dialog-open="firewall-rule-dialog"`) || strings.Contains(d, "data-dialog-show") || !strings.Contains(d, `name="admin_firewall_rule_add[portRange]"`) {
		t.Fatal("fenêtre : bouton, état fermé ou champs")
	}
	tok := formToken(t, body, "admin_firewall_rule_add")
	post := func(v url.Values) (*http.Response, string) {
		v.Set("admin_firewall_rule_add[_token]", tok)
		return e.postForm(t, "/admin/firewall/rule/add", v)
	}
	// Saisie invalide : page des règles, fenêtre ouverte, saisie et erreur dans la fenêtre.
	resp, body := post(url.Values{"admin_firewall_rule_add[type]": {"custom"}, "admin_firewall_rule_add[portRange]": {"70000"},
		"admin_firewall_rule_add[sourceChoice]": {""}, "admin_firewall_rule_add[source]": {"192.0.2.0/24"}})
	d = dialogPart(body)
	if resp.StatusCode != 200 || !strings.Contains(d, "data-dialog-show") || !strings.Contains(d, "This value is not valid.") || !strings.Contains(d, `value="192.0.2.0/24"`) ||
		!strings.Contains(body, ">SSH/SFTP</a>") || len(withoutStatusReads(fake.Snapshot())) != 0 {
		t.Fatalf("saisie invalide : %d", resp.StatusCode)
	}
	// Garde-fou : sans aucune règle (tout ouvert), une première règle MySQL fermerait le port du
	// panneau et SSH ; le message est dans la fenêtre rouverte.
	e.p.DB.Exec(`DELETE FROM firewall_rule`)
	_, body = post(url.Values{"admin_firewall_rule_add[type]": {"3306"}, "admin_firewall_rule_add[portRange]": {"3306"},
		"admin_firewall_rule_add[sourceChoice]": {""}, "admin_firewall_rule_add[source]": {"192.0.2.7"}})
	if d = dialogPart(body); !strings.Contains(d, "data-dialog-show") || !strings.Contains(d, "This change would close port") || !strings.Contains(d, `value="192.0.2.7"`) {
		t.Fatal("garde-fou : message ou saisie absent de la fenêtre")
	}
	// Réussite : retour à la liste, fenêtre fermée.
	e.p.DB.Exec(`INSERT INTO firewall_rule (created_at, updated_at, port_range, source) VALUES ('2026-11-18 00:00:00', '2026-11-18 00:00:00', '22', '0.0.0.0/0'), ('2026-11-18 00:00:00', '2026-11-18 00:00:00', '8443', '0.0.0.0/0')`)
	if resp, _ := post(url.Values{"admin_firewall_rule_add[type]": {"3306"}, "admin_firewall_rule_add[portRange]": {"3306"},
		"admin_firewall_rule_add[sourceChoice]": {""}, "admin_firewall_rule_add[source]": {"192.0.2.7"}}); resp.Header.Get("Location") != "/admin/firewall" {
		t.Fatalf("ajout : %d", resp.StatusCode)
	}
	if _, body = e.get(t, "/admin/firewall"); strings.Contains(dialogPart(body), "data-dialog-show") || !strings.Contains(body, "Rule has been added.") {
		t.Fatal("après l'ajout : fenêtre ouverte ou message absent")
	}
	// Page d'ajout seule (lien direct, sans JavaScript).
	if resp, body := e.get(t, "/admin/firewall/rule/add"); resp.StatusCode != 200 || strings.Contains(body, `<dialog id="firewall-rule-dialog"`) || !strings.Contains(body, `name="admin_firewall_rule_add[portRange]"`) {
		t.Fatal("page d'ajout seule")
	}
}

// G-118 : bloc « HTTP and HTTPS from Cloudflare only » sous la liste des règles, replié derrière
// un bouton (<details> fermé au chargement), état visible sur le bouton, formulaire dedans.
func TestAdminFirewallCloudflareCollapsed(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	e.p.Firewall = &firewall.Service{DB: e.p.DB, Run: &system.Fake{}, Now: time.Now, SSHConfig: filepath.Join(t.TempDir(), "sshd_config")}
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/admin/firewall")
	rules, block := strings.Index(body, `<h2 class="card-title">Rules</h2>`), strings.Index(body, `<details class="group" data-firewall-cloudflare>`)
	if rules < 0 || block < 0 || block < rules {
		t.Fatalf("bloc Cloudflare absent ou avant les règles (%d, %d)", rules, block)
	}
	part := body[block : block+strings.Index(body[block:], "</details>")]
	summary := part[:strings.Index(part, "</summary>")]
	if !strings.Contains(summary, "HTTP and HTTPS from Cloudflare only") || !strings.Contains(summary, `<span class="badge badge-gray">Disabled</span>`) ||
		!strings.Contains(part, `action="/admin/firewall/cloudflare"`) || strings.Contains(part[:strings.Index(part, ">")], " open") {
		t.Fatal("bloc Cloudflare : bouton, état ou formulaire")
	}
}
