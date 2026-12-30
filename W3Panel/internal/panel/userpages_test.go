package panel

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/instance"
)

// otherClient : second navigateur (autre jar de cookies) sur le même serveur.
func (e *env) otherClient() *env {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: e.c.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &env{srv: e.srv, c: c, p: e.p, now: e.now}
}

func TestUserSettings(t *testing.T) {
	e := setup(t)
	id := e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	e.login(t, "admin", "admin123!")
	other := e.otherClient()
	other.login(t, "admin", "admin123!")

	_, body := e.get(t, "/settings")
	if !strings.Contains(body, `id="user_settings_userName" name="user_settings[userName]" required="required" class="form-control form-control-lg" disabled="disabled" value="admin"`) {
		t.Fatalf("champ identifiant : %s", regexp.MustCompile(`<input[^>]*userName[^>]*>`).FindString(body))
	}
	tok := formToken(t, body, "user_settings")
	base := url.Values{"user_settings[_token]": {tok}, "user_settings[firstName]": {"jean"}, "user_settings[lastName]": {"dupont"},
		"user_settings[timezone]": {"2"}, "user_settings[userName]": {"pirate"}}

	// Adresse d'un autre compte, mot de passe trop court : refusés.
	v := url.Values{}
	for k, vals := range base {
		v[k] = vals
	}
	v.Set("user_settings[email]", "bob@example.test")
	v.Set("user_settings[plainPassword]", "court")
	resp, body := e.postForm(t, "/settings", v)
	if resp.StatusCode != 200 || !strings.Contains(body, "This value already exists.") || !strings.Contains(body, "This value is too short.") {
		t.Fatalf("validation : %d", resp.StatusCode)
	}

	// Enregistrement sans mot de passe : hachage inchangé, autres sessions conservées.
	before, _ := account.Repo{DB: e.p.DB}.ByID(context.Background(), id)
	v.Set("user_settings[email]", "jean@example.test")
	v.Set("user_settings[plainPassword]", "")
	if resp := e.post(t, "/settings", v); resp.Header.Get("Location") != "/settings" {
		t.Fatalf("enregistrement : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	u, _ := account.Repo{DB: e.p.DB}.ByID(context.Background(), id)
	if u.UserName != "admin" || u.FirstName != "Jean" || u.LastName != "Dupont" || u.Email != "jean@example.test" || u.TimezoneID.Int64 != 2 || u.Password != before.Password {
		t.Fatalf("compte enregistré : %+v", u)
	}
	if resp, _ := other.get(t, "/"); resp.StatusCode != 200 {
		t.Fatal("autre session fermée sans changement de mot de passe")
	}
	// G-271 (LP-AUDIT-162) : changement d'adresse journalisé, pas de mot de passe.
	if got := accountEvents(t, e); got != "USER_EMAIL_CHANGE" {
		t.Fatalf("événements : %s", got)
	}
	if _, body := e.get(t, "/settings"); !strings.Contains(body, "The account information has been saved.") {
		t.Fatal("message de confirmation absent")
	}

	// Nouveau mot de passe sans le mot de passe actuel, ou avec un faux : refusé (AF-24).
	v.Set("user_settings[plainPassword]", "nouveau-mot-de-passe")
	for current, msg := range map[string]string{"": "This value should not be blank.", "faux-mot-de-passe": "This value should be the user&#39;s current password."} {
		v.Set("user_settings[currentPassword]", current)
		resp, body := e.postForm(t, "/settings", v)
		if resp.StatusCode != 200 || !strings.Contains(body, msg) {
			t.Fatalf("mot de passe actuel %q : %d, message %q absent", current, resp.StatusCode, msg)
		}
		if strings.Contains(body, "faux-mot-de-passe") {
			t.Fatal("mot de passe actuel renvoyé dans la page")
		}
		if u, _ := (account.Repo{DB: e.p.DB}).ByID(context.Background(), id); u.Password != before.Password {
			t.Fatal("mot de passe changé sans le mot de passe actuel")
		}
	}

	// Nouveau mot de passe : enregistré haché, autre session fermée, session courante gardée.
	v.Set("user_settings[currentPassword]", "admin123!")
	if resp := e.post(t, "/settings", v); resp.Header.Get("Location") != "/settings" {
		t.Fatalf("changement de mot de passe : %d", resp.StatusCode)
	}
	u, _ = account.Repo{DB: e.p.DB}.ByID(context.Background(), id)
	if ok, _, _ := auth.VerifyPassword(u.Password, "nouveau-mot-de-passe"); !ok {
		t.Fatal("mot de passe non enregistré")
	}
	if resp, _ := other.get(t, "/"); resp.Header.Get("Location") != "/login" {
		t.Fatalf("autre session encore ouverte : %d", resp.StatusCode)
	}
	if resp, _ := e.get(t, "/"); resp.StatusCode != 200 {
		t.Fatal("session courante fermée")
	}
	if got := accountEvents(t, e); got != "USER_EMAIL_CHANGE,USER_PASSWORD_CHANGE" {
		t.Fatalf("événements : %s", got)
	}
}

// accountEvents : événements USER_* du journal d'audit, du plus ancien au plus récent.
func accountEvents(t *testing.T, e *env) string {
	t.Helper()
	rows, err := e.p.DB.Query(`SELECT event_name FROM event WHERE event_name LIKE 'USER\_%' ESCAPE '\' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		names = append(names, n)
	}
	return strings.Join(names, ",")
}

var secretRe = regexp.MustCompile(`the code: ([A-Z2-7]{16})`)

func TestEnableDisableMFA(t *testing.T) {
	e := setup(t)
	id := e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "AAAAAAAAAAAAAAAA")
	e.login(t, "admin", "admin123!")
	other := e.otherClient()
	other.login(t, "admin", "admin123!")

	if _, body := e.get(t, "/security"); !strings.Contains(body, `href="/security/enable/mfa"`) {
		t.Fatal("lien d'activation absent")
	}
	_, body := e.get(t, "/security/enable/mfa")
	m := secretRe.FindStringSubmatch(body)
	if m == nil || m[1] == "AAAAAAAAAAAAAAAA" {
		t.Fatalf("secret d'enrôlement : %v", m)
	}
	secret := m[1]
	img := regexp.MustCompile(`<img[^>]* width="220" height="220"[^>]* src="data:image/svg\+xml;base64,([^"]+)">`).FindStringSubmatch(body)
	if img == nil {
		t.Fatal("QR code absent")
	}
	if svg, err := base64.StdEncoding.DecodeString(img[1]); err != nil || !strings.HasPrefix(string(svg), "<svg") {
		t.Fatalf("QR code illisible : %v", err)
	}
	// Le secret reste le même d'un affichage à l'autre.
	if _, body := e.get(t, "/security/enable/mfa"); secretRe.FindStringSubmatch(body)[1] != secret {
		t.Fatal("secret changé entre deux affichages")
	}
	tok := formToken(t, body, "user_security_mfa_code")
	post := func(code string) (*http.Response, string) {
		return e.postForm(t, "/security/enable/mfa", url.Values{"user_security_mfa_code[_token]": {tok}, "user_security_mfa_code[mfaCode]": {code}})
	}
	if _, body := post(""); !strings.Contains(body, "This value should not be null.") {
		t.Fatal("code vide accepté")
	}
	if _, body := post("000000"); !strings.Contains(body, "This value is not valid.") {
		t.Fatal("code faux accepté")
	}
	code, _ := auth.TOTPCode(secret, auth.TimeSlice(*e.now))
	if resp, _ := post(code); resp.Header.Get("Location") != "/security" {
		t.Fatalf("activation : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	u, _ := account.Repo{DB: e.p.DB}.ByID(context.Background(), id)
	if !u.MFA || !strings.HasPrefix(u.MFASecret, "enc:") || strings.Contains(u.MFASecret, secret) {
		t.Fatalf("MFA en base : %v %s", u.MFA, u.MFASecret)
	}
	// Le code d'activation ne sert pas une seconde fois (anti-rejeu partagé avec la connexion).
	var last int64
	if err := e.p.DB.QueryRow(`SELECT last_time_slice FROM w3panel_mfa_state WHERE user_id = ?`, id).Scan(&last); err != nil || last != auth.TimeSlice(*e.now) {
		t.Fatalf("pas TOTP non enregistré : %d %v", last, err)
	}
	if resp, _ := other.get(t, "/"); resp.Header.Get("Location") != "/login" {
		t.Fatal("autre session encore ouverte après activation")
	}
	if resp, _ := e.get(t, "/security/enable/mfa"); resp.Header.Get("Location") != "/security" {
		t.Fatal("réenrôlement possible alors que le MFA est actif")
	}

	// Désactivation (AF-24) : lien vers un formulaire qui redemande le mot de passe actuel.
	if _, body := e.get(t, "/security"); !strings.Contains(body, `href="/user/security/disable/mfa"`) {
		t.Fatal("lien de désactivation absent")
	}
	_, body = e.get(t, "/user/security/disable/mfa")
	dtok := formToken(t, body, "user_security_disable_mfa")
	disable := func(token, password string) (*http.Response, string) {
		return e.postForm(t, "/user/security/disable/mfa", url.Values{"user_security_disable_mfa[_token]": {token}, "user_security_disable_mfa[currentPassword]": {password}})
	}
	for name, try := range map[string][2]string{
		"jeton faux":           {"faux", "admin123!"},
		"sans mot de passe":    {dtok, ""},
		"mauvais mot de passe": {dtok, "faux-mot-de-passe"},
	} {
		disable(try[0], try[1])
		if u, _ := (account.Repo{DB: e.p.DB}).ByID(context.Background(), id); !u.MFA {
			t.Fatalf("%s : MFA désactivé", name)
		}
	}
	if _, body := disable(dtok, "faux-mot-de-passe"); !strings.Contains(body, "This value should be the user&#39;s current password.") {
		t.Fatal("message du mot de passe actuel absent")
	}
	// L'ancien lien GET avec jeton ne désactive plus rien.
	e.get(t, "/user/security/disable/mfa?token=x")
	if u, _ := (account.Repo{DB: e.p.DB}).ByID(context.Background(), id); !u.MFA {
		t.Fatal("MFA désactivé par un GET")
	}
	if resp, _ := disable(dtok, "admin123!"); resp.Header.Get("Location") != "/security" {
		t.Fatalf("désactivation : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if u, _ := (account.Repo{DB: e.p.DB}).ByID(context.Background(), id); u.MFA {
		t.Fatal("MFA toujours actif")
	}
	if resp, _ := e.get(t, "/user/security/disable/mfa"); resp.Header.Get("Location") != "/security" {
		t.Fatal("page de désactivation affichée alors que le MFA est inactif")
	}
	if got := accountEvents(t, e); got != "USER_MFA_ENABLE,USER_MFA_DISABLE" {
		t.Fatalf("événements : %s", got)
	}
	// Nouvel enrôlement : nouveau secret.
	if _, body := e.get(t, "/security/enable/mfa"); secretRe.FindStringSubmatch(body)[1] == secret {
		t.Fatal("secret réutilisé")
	}
}

func TestAnnouncementRead(t *testing.T) {
	e := setup(t)
	me := e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	add := func(user int64, subject string) int64 {
		res, err := e.p.DB.Exec(`INSERT INTO announcement (user_id, created_at, updated_at, hash, subject, url, is_read) VALUES (?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'h', ?, 'https://example.test/', 0)`, user, subject)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	mine1, _, theirs := add(me, "Un"), add(me, "Deux"), add(bob, "Trois")
	unread := func(user int64) (n int) {
		e.p.DB.QueryRow(`SELECT COUNT(*) FROM announcement WHERE user_id = ? AND is_read = 0`, user).Scan(&n)
		return n
	}
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/")
	if !strings.Contains(body, `data-announcement-id="`) {
		t.Fatal("annonce non affichée")
	}
	// Jeton : attribut data-token de la bannière (l'expression accepte encore le script de
	// l'ancienne mise en page, retirée en F8).
	tok := regexp.MustCompile(`(?:'_token': '|data-token=")([^'"]+)`).FindStringSubmatch(body)
	if tok == nil {
		t.Fatal("jeton de l'annonce absent")
	}
	e.post(t, "/announcement/read", url.Values{"announcementId": {itoa(mine1)}})
	if unread(me) != 2 {
		t.Fatal("annonce lue sans jeton")
	}
	e.post(t, "/announcement/read", url.Values{"announcementId": {itoa(theirs)}, "_token": {tok[1]}})
	if unread(me) != 2 || unread(bob) != 1 {
		t.Fatal("annonce d'un autre utilisateur traitée")
	}
	if resp := e.post(t, "/announcement/read", url.Values{"announcementId": {itoa(mine1)}, "_token": {tok[1]}}); resp.StatusCode != 200 {
		t.Fatalf("statut %d", resp.StatusCode)
	}
	if unread(me) != 0 || unread(bob) != 1 {
		t.Fatalf("non lues : %d %d", unread(me), unread(bob))
	}
}

func TestDashboard(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	*e.now = time.Date(2026, 11, 13, 10, 2, 10, 0, time.UTC)
	e.p.Instance = func(context.Context) (instance.Info, error) {
		return instance.Info{Hostname: "srv1", OSName: "Debian", OSVersion: "12.7", Cores: 4, MemoryBytes: 8 << 30, IPv4: "203.0.114.7"}, nil
	}
	e.p.DiskTotal = func(path string) int64 {
		if path == "/home" {
			return 100 << 30
		}
		return 50 << 30
	}
	for _, q := range []string{
		`INSERT INTO instance_cpu (created_at, value) VALUES ('2026-11-13 09:57:00', 40), ('2026-11-13 09:58:00', 51)`,
		`INSERT INTO instance_memory (created_at, value) VALUES ('2026-11-13 10:00:00', 70)`,
		`INSERT INTO instance_disk_usage (created_at, disk, value) VALUES ('2026-11-13 09:40:00', '/', 33)`,
		`INSERT INTO instance_load_average (created_at, period, value) VALUES ('2026-11-13 09:59:00', 1, 1.234), ('2026-11-13 09:59:00', 5, 2.5)`,
	} {
		if _, err := e.p.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	e.login(t, "admin", "admin123!")
	resp, body := e.get(t, "/dashboard")
	if resp.StatusCode != 200 {
		t.Fatalf("statut %d", resp.StatusCode)
	}
	for _, want := range []string{
		"Debian 12.7", `data-copy="srv1"`, `data-copy="203.0.114.7"`, "4 Cores, 8 GB Memory", ">4 CPU</span>", ">8 GB</span>",
		`<option value="1" selected>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("tableau de bord : %q absent", want)
		}
	}
	// Graphiques (nouvelle interface) : données dans les attributs data-* (json_attr).
	charts := dashboardCharts(t, body)
	if len(charts) != 4 {
		t.Fatalf("%d graphiques, 4 attendus", len(charts))
	}
	cats := `["09:30","09:35","09:40","09:45","09:50","09:55","10:00"]`
	for i, want := range []struct{ series, max, unit string }{
		{`[{"data":[0,0,0,0,0,0,45],"name":"CPU Usage"}]`, "100", "%"},
		{`[{"data":[0,0,0,0,0,0,70],"name":"Memory Usage"}]`, "100", "%"},
		{`[{"data":[0,0,33,33,0,0,0],"name":"/ (50 GB)"},{"data":[0,0,0,0,0,0,0],"name":"/home (100 GB)"}]`, "100", "%"},
		{`[{"data":[0,0,0,0,0,0,1.23],"name":"1 Minute"},{"data":[0,0,0,0,0,0,2.5],"name":"5 Minutes"},{"data":[0,0,0,0,0,0,0],"name":"15 Minutes"}]`, "2.5", ""},
	} {
		c := charts[i]
		if c["series"] != want.series || c["categories"] != cats || c["max"] != want.max || c["unit"] != want.unit {
			t.Errorf("graphique %d : %v", i, c)
		}
	}
	// Plage de 12 heures, valeur inconnue ramenée à 30 minutes.
	if _, body := e.get(t, "/dashboard?timeRange=5"); dashboardCharts(t, body)[0]["categories"] != `["22:00","00:00","02:00","04:00","06:00","08:00","10:00"]` {
		t.Error("plage de 12 heures")
	}
	if _, body := e.get(t, "/dashboard?timeRange=2abc"); !strings.Contains(body, `<option value="1" selected>`) {
		t.Error("valeur inconnue non ramenée à 30 minutes")
	}
}

// dashboardCharts : attributs data-series, data-categories, data-max, data-unit de chaque
// graphique, décodés (HTML) et normalisés (JSON compact, clés triées).
func dashboardCharts(t *testing.T, body string) []map[string]string {
	t.Helper()
	re := regexp.MustCompile(`data-chart data-series="([^"]*)" data-categories="([^"]*)" data-max="([^"]*)" data-unit="([^"]*)"`)
	var out []map[string]string
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		norm := func(s string) string {
			var v any
			if err := json.Unmarshal([]byte(html.UnescapeString(s)), &v); err != nil {
				t.Fatalf("JSON illisible : %v", err)
			}
			var b bytes.Buffer
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(false)
			enc.Encode(v)
			return strings.TrimSpace(b.String())
		}
		out = append(out, map[string]string{"series": norm(m[1]), "categories": norm(m[2]), "max": html.UnescapeString(m[3]), "unit": m[4]})
	}
	return out
}
