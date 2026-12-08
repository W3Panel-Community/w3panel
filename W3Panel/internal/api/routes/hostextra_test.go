package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api/apikey"
	"w3panel/internal/notify"
)

// Types de sites (docs/doc_api.md ; G-167) : ce que POST /sites accepte sur ce serveur.
func TestHostSiteTypes(t *testing.T) {
	e := accessEnv(t)
	for _, v := range []string{"8.2", "8.4"} {
		os.MkdirAll(filepath.Join(e.deps.Services.Ops.PHPRoot, v, "fpm", "pool.d"), 0o755)
	}
	bin := t.TempDir()
	for _, f := range []string{"python3.12", "python3.13", "python3", "pythonx"} {
		os.WriteFile(filepath.Join(bin, f), nil, 0o755)
	}
	e.deps.Services.Sites.BinDir = bin
	var types []SiteType
	e.data("GET", "/api/v1/host/site-types", e.token(apikey.ScopeSitesRead), "", 200, &types)
	if len(types) != 5 {
		t.Fatalf("%+v", types)
	}
	by := map[string]SiteType{}
	for _, st := range types {
		by[st.Type] = st
		// Chaque champ propre au type est annoncé, avec les deux champs communs ; siteUserPassword,
		// ignoré depuis G-216, n'est plus annoncé.
		for _, f := range append([]string{"domainName", "siteUser"}, siteTypes[st.Type]...) {
			want := "required"
			if f == "appListen" || f == "appPort" {
				want = "optional" // socket par défaut (G-214)
			}
			if st.Fields[f] != want {
				t.Errorf("%s : champ %s %q", st.Type, f, st.Fields[f])
			}
		}
		if len(st.Fields) != 2+len(siteTypes[st.Type]) || st.Fields["siteUserPassword"] != "" {
			t.Errorf("%s : champs %v", st.Type, st.Fields)
		}
	}
	php, node, py := by["php"], by["nodejs"], by["python"]
	if strings.Join(php.PHPVersions, ",") != "8.4,8.2" || php.VhostTemplates != "/api/v1/host/vhost-templates" || php.Versions != nil || php.AppPort != nil {
		t.Fatalf("php : %+v", php)
	}
	if len(node.Versions) < 3 || node.Versions[0] != "26" || node.AppPort == nil || *node.AppPort != (PortRange{1, 65535}) {
		t.Fatalf("nodejs : %+v", node)
	}
	if strings.Join(py.Versions, ",") != "3.13,3.12" || py.AppPort == nil {
		t.Fatalf("python : %+v", py)
	}
	if by["static"].Versions != nil || by["static"].PHPVersions != nil || by["reverse-proxy"].ReverseProxyURL == "" {
		t.Fatalf("static ou reverse-proxy : %+v %+v", by["static"], by["reverse-proxy"])
	}
	// Version de PHP retirée des versions proposées (Réglages > PHP) : plus annoncée.
	e.panel.Exec(`INSERT INTO config ("key", value) VALUES ('php_versions_disabled', '8.2')`)
	var one SiteType
	e.data("GET", "/api/v1/host/site-types/php", e.admin, "", 200, &one)
	if strings.Join(one.PHPVersions, ",") != "8.4" {
		t.Fatalf("versions proposées : %+v", one.PHPVersions)
	}
	if status, env := e.call("GET", "/api/v1/host/site-types/ruby", e.admin, ""); status != 404 || errCode(env) != "SITE_TYPE_NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Gestionnaire : oui ; Utilisateur, qui ne crée pas de site : non.
	e.data("GET", "/api/v1/host/site-types", e.userToken("marc"), "", 200, nil)
	if status, env := e.call("GET", "/api/v1/host/site-types", e.userToken("alice"), ""); status != 403 || errCode(env) != "INSUFFICIENT_ROLE" {
		t.Fatalf("%d %s", status, env["error"])
	}
}

// Journal d'audit (docs/doc_api.md ; G-167) : événements du panneau, requêtes de l'API,
// période, filtres ; portée à part.
func TestHostEvents(t *testing.T) {
	e := newEnv(t)
	fixed := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	e.deps.Now = func() time.Time { return fixed }
	rec := func(name, user string, at time.Time, data map[string]any) {
		t.Helper()
		if err := account.RecordEvent(context.Background(), e.panel, account.Event{Name: name, UserName: user, Data: data, IP: "203.0.113.9", UserAgent: "Mozilla", Time: at}); err != nil {
			t.Fatal(err)
		}
	}
	rec("LOGIN", "ada", fixed.Add(-13*time.Hour), nil)
	rec("SITE_DELETE", "ada", fixed.Add(-2*time.Hour), map[string]any{"site": "old.example.test"})
	rec("LOGIN", "bob", fixed.Add(-time.Hour), nil)
	// Journal de l'API : deux requêtes dans la période.
	for i, at := range []time.Time{fixed.Add(-90 * time.Minute), fixed.Add(-30 * time.Minute)} {
		if _, err := e.deps.APIDB.Exec(`INSERT INTO api_audit (created_at, key_id, key_name, method, path, status, ip, duration_ms, request_id) VALUES (?, 'k1', ?, 'GET', '/api/v1/sites', 200, '198.51.100.7', 12, ?)`,
			at.Format("2006-01-02 15:04:05"), []string{"front", "back"}[i], "req"+strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	tok := e.token(apikey.ScopeEventsRead)
	// Portée à part : ni host:read ni sites:read ne la donnent.
	for _, other := range []string{e.token(apikey.ScopeHostRead, apikey.ScopeHostWrite), e.token(apikey.ScopeSitesRead)} {
		if status, env := e.call("GET", "/api/v1/host/events", other, ""); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
			t.Fatalf("%d %s", status, env["error"])
		}
	}
	// get : événements d'une requête, décodés dans une liste neuve.
	get := func(query string) []Event {
		t.Helper()
		var list []Event
		e.data("GET", "/api/v1/host/events"+query, tok, "", 200, &list)
		return list
	}
	var events []Event
	status, env := e.call("GET", "/api/v1/host/events", tok, "")
	json.Unmarshal(env["data"], &events)
	// Par défaut : le panneau, les 12 dernières heures, du plus récent au plus ancien.
	if status != 200 || len(events) != 2 || events[0].Name != "LOGIN" || events[0].UserName != "bob" || events[1].Name != "SITE_DELETE" || events[0].Source != "panel" ||
		events[0].IP != "203.0.113.9" || events[0].UserAgent != "Mozilla" || !events[1].CreatedAt.Equal(fixed.Add(-2*time.Hour)) || !strings.Contains(string(env["meta"]), `"total":2`) {
		t.Fatalf("%d %s %s", status, env["data"], env["meta"])
	}
	if data, _ := events[1].Data.(map[string]any); data["site"] != "old.example.test" || events[0].Data != nil {
		t.Fatalf("données : %+v %+v", events[1].Data, events[0].Data)
	}
	// Période, auteur, nom.
	if l := get("?from=2026-11-20T00:00:00Z&to=2026-11-21T08:30:00Z"); len(l) != 2 || l[0].Name != "SITE_DELETE" || l[1].UserName != "ada" || l[1].Name != "LOGIN" {
		t.Fatalf("période : %+v", l)
	}
	if l := get("?user=bob"); len(l) != 1 || l[0].UserName != "bob" {
		t.Fatalf("auteur : %+v", l)
	}
	if l := get("?name=SITE_DELETE&source=all"); len(l) != 1 || l[0].Name != "SITE_DELETE" {
		t.Fatalf("nom : %+v", l)
	}
	// Journal de l'API seul : ni nom d'événement ni auteur du panneau ; filtre par clé.
	apiOnly := get("?source=api")
	if len(apiOnly) != 2 || apiOnly[0].Source != "api" || apiOnly[0].Method != "GET" || apiOnly[0].KeyName != "back" || apiOnly[0].DurationMs == nil || apiOnly[0].Name != "" ||
		apiOnly[0].UserName != "" || apiOnly[0].Data != nil || apiOnly[0].UserAgent != "" {
		t.Fatalf("api : %+v", apiOnly)
	}
	if back := get("?source=api&user=back"); len(back) != 1 || back[0].KeyName != "back" || back[0].Path != "/api/v1/sites" || back[0].Status != 200 || *back[0].DurationMs != 12 ||
		back[0].RequestID != "req1" || back[0].IP != "198.51.100.7" {
		t.Fatalf("clé : %+v", back)
	}
	// Les deux sources mêlées par date.
	var order []string
	for _, ev := range get("?source=all&to=2026-11-21T09:45:00Z") {
		order = append(order, ev.Source+":"+ev.Name+ev.KeyName)
	}
	if strings.Join(order, " ") != "api:back panel:LOGIN api:front panel:SITE_DELETE" {
		t.Fatalf("sources mêlées : %v", order)
	}
	for _, q := range []string{"?source=sql", "?from=hier", "?to=2026-11-21", "?from=2026-11-21T10:00:00Z&to=2026-11-21T09:00:00Z"} {
		if status, env := e.call("GET", "/api/v1/host/events"+q, tok, ""); status != 422 || errCode(env) != "INVALID_PARAMETER" {
			t.Errorf("%s : %d %s", q, status, env["error"])
		}
	}
}

// Alertes du panneau : liste, filtres, marque de lecture.
func TestHostNotifications(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 21, 9, 0, 0, 0, time.UTC)
	notify.Add(ctx, e.panel, notify.SeverityWarning, "Disque presque plein", "92 %", now)
	notify.Add(ctx, e.panel, notify.SeverityCritical, "Certificat non renouvelé", "shop.example.test", now.Add(time.Minute))
	var list []Notification
	status, env := e.call("GET", "/api/v1/host/notifications", e.token(apikey.ScopeHostRead), "")
	json.Unmarshal(env["data"], &list)
	if status != 200 || len(list) != 2 || list[0].Subject != "Certificat non renouvelé" || list[0].Severity != "critical" || list[0].Read || list[1].Severity != "warning" ||
		list[1].Message != "92 %" || !list[1].CreatedAt.Equal(now) || !strings.Contains(string(env["meta"]), `"total":2`) {
		t.Fatalf("%d %s %s", status, env["data"], env["meta"])
	}
	path := "/api/v1/host/notifications/" + strconv.FormatInt(list[1].ID, 10)
	if status, env := e.call("PATCH", path, e.token(apikey.ScopeHostRead), `{"read":true}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, env := e.call("PATCH", path, e.admin, `{}`); status != 422 || len(errFields(env)["read"]) != 1 {
		t.Fatalf("%d %s", status, env["error"])
	}
	var one Notification
	e.data("PATCH", path, e.token(apikey.ScopeHostWrite), `{"read":true}`, 200, &one)
	if one.ID != list[1].ID || !one.Read || one.Subject != "Disque presque plein" {
		t.Fatalf("%+v", one)
	}
	var unread, critical, read []Notification
	e.data("GET", "/api/v1/host/notifications?read=false", e.admin, "", 200, &unread)
	e.data("GET", "/api/v1/host/notifications?severity=critical,info", e.admin, "", 200, &critical)
	e.data("GET", "/api/v1/host/notifications?read=true", e.admin, "", 200, &read)
	if len(unread) != 1 || unread[0].ID != list[0].ID || len(critical) != 1 || critical[0].Severity != "critical" || len(read) != 1 || read[0].ID != one.ID {
		t.Fatalf("filtres : %+v %+v %+v", unread, critical, read)
	}
	e.data("PATCH", path, e.admin, `{"read":false}`, 200, &one)
	if one.Read {
		t.Fatalf("%+v", one)
	}
	for _, id := range []string{"9999", "abc", "0", "01"} {
		if status, env := e.call("PATCH", "/api/v1/host/notifications/"+id, e.admin, `{"read":true}`); status != 404 || errCode(env) != "NOTIFICATION_NOT_FOUND" {
			t.Errorf("%s : %d %s", id, status, env["error"])
		}
	}
	if status, env := e.call("GET", "/api/v1/host/notifications?severity=grave", e.admin, ""); status != 422 || errCode(env) != "INVALID_FILTER" {
		t.Fatalf("%d %s", status, env["error"])
	}
}

// AX-32 (audit du 22 nov. 2026) : la liste des alertes est bornée aux plus récentes.
func TestHostNotificationsCapped(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 21, 9, 0, 0, 0, time.UTC)
	for i := 0; i <= notify.MaxListed; i++ {
		notify.Add(ctx, e.panel, notify.SeverityWarning, fmt.Sprintf("alerte %d", i), "", now.Add(time.Duration(i)*time.Second))
	}
	var list []Notification
	status, env := e.call("GET", "/api/v1/host/notifications?perPage=1", e.token(apikey.ScopeHostRead), "")
	json.Unmarshal(env["data"], &list)
	if status != 200 || !strings.Contains(string(env["meta"]), fmt.Sprintf(`"total":%d`, notify.MaxListed)) || len(list) != 1 || list[0].Subject != fmt.Sprintf("alerte %d", notify.MaxListed) {
		t.Fatalf("%d %s %s", status, env["data"], env["meta"])
	}
}
