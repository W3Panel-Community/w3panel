package panel

import (
	"context"
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/auth"
)

func (e *env) addSite(t *testing.T, domain string) {
	t.Helper()
	if _, err := e.p.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, 'public', ?, 0, '', 0, 0)`, domain, strings.ReplaceAll(domain, ".", "")); err != nil {
		t.Fatal(err)
	}
}

func TestAdminUsersFlow(t *testing.T) {
	e := setup(t)
	me := e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "AAAAAAAAAAAAAAAA")
	e.addSite(t, "b.example.test")
	e.addSite(t, "a.example.test")
	e.login(t, "admin", "admin123!")
	ctx := context.Background()
	repo := account.Repo{DB: e.p.DB}

	_, body := e.get(t, "/admin/user/new")
	if !strings.Contains(body, `<option value="ROLE_ADMIN" selected="selected">`) || !strings.Contains(body, `id="admin_user_sites" name="admin_user[sites]" class="d-none"`) {
		t.Fatal("formulaire de création")
	}
	tok := formToken(t, body, "admin_user")
	v := url.Values{"admin_user[_token]": {tok}, "admin_user[userName]": {"Bob.Martin"}, "admin_user[email]": {"admin@example.test"},
		"admin_user[firstName]": {"bob"}, "admin_user[lastName]": {"martin"}, "admin_user[plainPassword]": {""},
		"admin_user[status]": {"1"}, "admin_user[role]": {account.RoleUser}, "admin_user[timezone]": {"3"}, "admin_user[sites]": {"inconnu.test"}}
	// Adresse déjà prise, mot de passe vide, aucun site existant : refusés.
	resp, body := e.postForm(t, "/admin/user/new", v)
	if resp.StatusCode != 200 || !strings.Contains(body, "This value already exists.") || !strings.Contains(body, "This value is too short.") || !strings.Contains(body, "This value is not valid.") {
		t.Fatalf("validation de la création : %d", resp.StatusCode)
	}
	v.Set("admin_user[email]", "bob@example.test")
	v.Set("admin_user[plainPassword]", "motdepasse-bob")
	v.Set("admin_user[sites]", "b.example.test, inconnu.test,a.example.test")
	if resp := e.post(t, "/admin/user/new", v); resp.Header.Get("Location") != "/admin/users" {
		t.Fatalf("création : %d", resp.StatusCode)
	}
	bob, _ := repo.ByUserName(ctx, "bob.martin")
	if bob == nil || bob.FirstName != "Bob" || bob.Role != account.RoleUser || !bob.Active || len(bob.MFASecret) != 16 {
		t.Fatalf("utilisateur créé : %+v", bob)
	}
	if sites, _ := repo.SitesOf(ctx, bob.ID); strings.Join(sites, ",") != "a.example.test,b.example.test" {
		t.Fatalf("sites : %v", sites)
	}
	var data string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'ADMIN_USER_ADD'`).Scan(&data)
	if !strings.Contains(data, `"sites":"a.example.test, b.example.test"`) {
		t.Fatalf("événement : %s", data)
	}

	// Liste : sans l'utilisateur connecté.
	_, body = e.get(t, "/admin/users")
	if !regexp.MustCompile(`href="/admin/user/edit/`+itoa(bob.ID)+`">[^<]*<span[^>]*>[A-Z]*</span>\s*bob\.martin\s*</a>`).MatchString(body) ||
		regexp.MustCompile(`</span>\s*admin\s*</a>`).MatchString(body) || !strings.Contains(body, "a.example.test") {
		t.Fatal("liste des utilisateurs")
	}

	// Modification : passage en Site Manager (sites retirés), nouveau mot de passe, sessions de bob fermées.
	bobClient := e.otherClient()
	bobClient.login(t, "bob.martin", "motdepasse-bob")
	editURL := "/admin/user/edit/" + itoa(bob.ID)
	_, body = e.get(t, editURL)
	if !strings.Contains(body, `value="a.example.test,b.example.test"`) || !strings.Contains(body, `id="site-1" checked`) {
		t.Fatal("formulaire de modification")
	}
	ev := url.Values{"admin_user_edit[_token]": {formToken(t, body, "admin_user_edit")}, "admin_user_edit[userName]": {"bob.martin"},
		"admin_user_edit[email]": {"bob@example.test"}, "admin_user_edit[firstName]": {"Bob"}, "admin_user_edit[lastName]": {"Martin"},
		"admin_user_edit[plainPassword]": {"nouveau-bob-123"}, "admin_user_edit[status]": {"1"}, "admin_user_edit[role]": {account.RoleSiteManager},
		"admin_user_edit[timezone]": {"3"}, "admin_user_edit[sites]": {"a.example.test"}}
	if resp := e.post(t, editURL, ev); resp.Header.Get("Location") != editURL {
		t.Fatalf("modification : %d", resp.StatusCode)
	}
	bob, _ = repo.ByID(ctx, bob.ID)
	if ok, _, _ := auth.VerifyPassword(bob.Password, "nouveau-bob-123"); !ok || bob.Role != account.RoleSiteManager {
		t.Fatalf("modification non enregistrée : %+v", bob)
	}
	if sites, _ := repo.SitesOf(ctx, bob.ID); len(sites) != 0 {
		t.Fatalf("sites d'un Site Manager : %v", sites)
	}
	if resp, _ := bobClient.get(t, "/"); resp.Header.Get("Location") != "/login" {
		t.Fatal("session de bob encore ouverte après changement de mot de passe")
	}
	if eventCount(e, "ADMIN_USER_UPDATE") != 1 {
		t.Fatal("événement de modification absent")
	}

	// Dernier administrateur actif : ne peut ni se rétrograder ni se désactiver.
	myURL := "/admin/user/edit/" + itoa(me)
	_, body = e.get(t, myURL)
	mv := url.Values{"admin_user_edit[_token]": {formToken(t, body, "admin_user_edit")}, "admin_user_edit[userName]": {"admin"},
		"admin_user_edit[email]": {"admin@example.test"}, "admin_user_edit[firstName]": {"Jane"}, "admin_user_edit[lastName]": {"Doe"},
		"admin_user_edit[status]": {"0"}, "admin_user_edit[role]": {account.RoleAdmin}, "admin_user_edit[timezone]": {"1"}}
	if resp, body := e.postForm(t, myURL, mv); resp.StatusCode != 200 || !strings.Contains(body, account.MsgLastAdmin) {
		t.Fatalf("dernier administrateur désactivé : %d", resp.StatusCode)
	}
	if u, _ := repo.ByID(ctx, me); !u.Active || u.Role != account.RoleAdmin {
		t.Fatal("dernier administrateur modifié")
	}

	// Suppression : jeton exigé ; se supprimer soi-même est ignoré ; les clés d'API du compte
	// supprimé sont révoquées (AX-3).
	keys := apiKeysSetup(t, e)
	bobKey, _, err := keys.CreateForUserID(ctx, "cle-bob", "", bob.ID, bob.UserName, []string{"sites:read"}, mustIPs(t, "192.0.2.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	e.action(t, "/admin/user/delete/"+itoa(bob.ID), "faux")
	if u, _ := repo.ByID(ctx, bob.ID); u == nil {
		t.Fatal("suppression sans jeton")
	}
	_, body = e.get(t, editURL)
	delURL, token := actionForm(body, "/admin/user/delete/")
	if delURL == "" || !strings.Contains(body, `<button type="submit" form="user-delete-form"`) || !strings.Contains(body, `<form id="user-delete-form" method="post"`) {
		t.Fatal("bouton de suppression absent ou non relié à son formulaire (G-290)")
	}
	e.action(t, "/admin/user/delete/"+itoa(me), token)
	if u, _ := repo.ByID(ctx, me); u == nil {
		t.Fatal("l'administrateur s'est supprimé lui-même")
	}
	if resp, _ := e.action(t, delURL, token); resp.Header.Get("Location") != "/admin/users" {
		t.Fatal("redirection après suppression")
	}
	if u, _ := repo.ByID(ctx, bob.ID); u != nil || eventCount(e, "ADMIN_USER_DELETE") != 1 {
		t.Fatal("utilisateur non supprimé")
	}
	if _, err := keys.Authenticate(ctx, bobKey); err == nil || eventCount(e, "API_KEY_REVOKE") != 1 {
		t.Fatalf("clé du compte supprimé non révoquée : %v", err)
	}

	// Un utilisateur ordinaire n'accède pas à l'administration.
	e.addUser(t, "carol", "carol1234!", account.RoleUser, false, "CCCCCCCCCCCCCCCC")
	c := e.otherClient()
	c.login(t, "carol", "carol1234!")
	if resp, _ := c.get(t, "/admin/users"); resp.StatusCode != 302 || resp.Header.Get("Location") == "" {
		t.Fatal("zone d'administration ouverte à ROLE_USER")
	}
}

func TestAdminEventsPage(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	*e.now = time.Date(2026, 11, 13, 10, 30, 0, 0, time.UTC)
	for _, q := range []string{
		`INSERT INTO event (created_at, user_name, user_role, event_name, event_data, source_ip_address, user_agent) VALUES ('2026-11-13 09:00:00', 'admin', 'ROLE_ADMIN', 'SITE_ADD', '{"domainName":"a.test","userAgent":"remplacé","list":["x","y"]}', '192.0.2.1', NULL)`,
		`INSERT INTO event (created_at, user_name, user_role, event_name, event_data, source_ip_address, user_agent) VALUES ('2026-11-12 09:00:00', 'admin', 'ROLE_ADMIN', 'OLD_EVENT', NULL, NULL, NULL)`,
	} {
		if _, err := e.p.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	e.login(t, "admin", "admin123!")
	resp, body := e.get(t, "/admin/events")
	if resp.StatusCode != 200 {
		t.Fatalf("statut %d", resp.StatusCode)
	}
	want := "Array\n(\n    [eventTime] => Nov 13, 2026 09:00:00\n    [userName] => admin\n    [eventName] => SITE_ADD\n    [sourceIpAddress] => 192.0.2.1\n    [userAgent] => remplacé\n    [domainName] => a.test\n    [list] => Array\n        (\n            [0] => x\n            [1] => y\n        )\n\n)\n"
	if !regexp.MustCompile(`<pre[^>]*>` + regexp.QuoteMeta(html.EscapeString(want)) + `</pre>`).MatchString(body) {
		t.Fatalf("print_r : %s", regexp.MustCompile(`(?s)<pre[^>]*>.*?</pre>`).FindString(body))
	}
	// Bornes par défaut (-12 h, +1 h) dans les champs datetime-local, à l'heure de l'utilisateur.
	if strings.Contains(body, "OLD_EVENT") || !strings.Contains(body, `name="start" value="2026-11-12T22:30"`) || !strings.Contains(body, `name="end" value="2026-11-13T11:30"`) {
		t.Fatal("bornes par défaut")
	}
	// Bornes explicites (horodatages UNIX) : l'ancien événement apparaît.
	from := time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC).Unix()
	if _, body := e.get(t, "/admin/events?startTime="+itoa(from)+"&endTime="+itoa(from+86400)); !strings.Contains(body, "OLD_EVENT") || strings.Contains(body, ">SITE_ADD<") {
		t.Fatal("bornes explicites")
	}
	// Bornes de la nouvelle interface (start, end : datetime-local, fuseau de l'utilisateur).
	if _, body := e.get(t, "/admin/events?start=2026-11-12T00:00&end=2026-11-12T23:59"); !strings.Contains(body, "OLD_EVENT") || strings.Contains(body, ">SITE_ADD<") ||
		!strings.Contains(body, `name="start" value="2026-11-12T00:00"`) {
		t.Fatal("bornes start/end")
	}
	// Fin avant le début, ou valeur mal formée : bornes par défaut.
	for _, q := range []string{"start=2026-11-12T23:00&end=2026-11-12T01:00", "start=2026-11-12&end=2026-11-13"} {
		if _, body := e.get(t, "/admin/events?"+q); strings.Contains(body, "OLD_EVENT") {
			t.Fatalf("bornes refusées acceptées : %s", q)
		}
	}
	// Horodatage mal formé : bornes par défaut.
	if _, body := e.get(t, "/admin/events?startTime=0"+itoa(from)+"&endTime="+itoa(from+86400)); strings.Contains(body, "OLD_EVENT") {
		t.Fatal("horodatage mal formé accepté")
	}
}

func TestAdminNotifications(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	for i, q := range []string{
		`INSERT INTO notification (created_at, updated_at, hash, severity, subject, message, url, is_read) VALUES ('2026-11-13 08:00:00', '2026-11-13 08:00:00', 'h1', 3, 'Disque plein', 'Plus de place', 'javascript:alert(1)', 0)`,
		`INSERT INTO notification (created_at, updated_at, hash, severity, subject, message, url, is_read) VALUES ('2026-11-13 09:00:00', '2026-11-13 09:00:00', 'h2', 1, 'Info', 'Rien', 'https://example.test/doc', 0)`,
	} {
		if _, err := e.p.DB.Exec(q); err != nil {
			t.Fatal(i, err)
		}
	}
	e.login(t, "admin", "admin123!")
	resp, body := e.get(t, "/admin/notifications")
	if resp.StatusCode != 200 {
		t.Fatalf("statut %d", resp.StatusCode)
	}
	if !regexp.MustCompile(`(?s)aria-label="Notifications">.*?>2</span>`).MatchString(body) {
		t.Fatal("compteur des non lues absent de l'en-tête")
	}
	if strings.Contains(body, "javascript:alert") || !strings.Contains(body, `href="https://example.test/doc"`) || !strings.Contains(body, `data-severity="critical" data-unread`) {
		t.Fatal("liste des notifications")
	}
	unread := func() (n int) {
		e.p.DB.QueryRow(`SELECT COUNT(*) FROM notification WHERE is_read = 0`).Scan(&n)
		return n
	}
	if resp, _ := e.action(t, "/admin/notification/mark/read/1", ""); resp.StatusCode != 403 || unread() != 2 {
		t.Fatal("marquage sans jeton")
	}
	readURL, tok := actionForm(body, "/admin/notification/mark/read/1")
	if readURL == "" {
		t.Fatal("bouton de lecture absent")
	}
	e.action(t, readURL, tok)
	if unread() != 1 {
		t.Fatal("notification non marquée lue")
	}
	e.action(t, "/admin/notification/mark/unread/1", tok)
	if unread() != 2 {
		t.Fatal("notification non marquée non lue")
	}
	e.action(t, "/admin/notification/delete/2", tok)
	if _, body := e.get(t, "/admin/notifications"); strings.Contains(body, ">Info<") || !strings.Contains(body, "Notification has been deleted.") {
		t.Fatal("suppression")
	}
}
