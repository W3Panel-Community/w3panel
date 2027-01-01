package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"w3panel/internal/siteproxy"
)

const proxyDocument = `{"version":1,"groups":[{"id":"g1","name":"Main","scheme":"http","method":"round_robin","backends":[` +
	`{"host":"192.0.2.10","port":8080,"weight":1,"role":"active"},{"host":"192.0.2.11","port":8080,"weight":1,"role":"active"}]}],` +
	`"rules":[{"domain":"","path":"/","group":"g1","preset":"http","rewrite":{"mode":"keep"}}]}`

// G-490 : read_reverse_proxy et update_reverse_proxy. Réservés aux administrateurs et aux
// gestionnaires de sites, en accès complet pour écrire ; aucune adresse de backend nouvelle (hôte,
// port ou protocole) par MCP ; un refus ne change rien ; l'audit porte l'événement de l'API.
func TestReverseProxyTools(t *testing.T) {
	s := siteSetup(t)
	// Site d'un autre type : refus clair.
	if text, isErr, logged := s.toolAs(s.admin, "read_reverse_proxy", nil); !isErr || logged != "invalid_arguments" || !strings.Contains(text, siteproxy.MsgNotProxy) {
		t.Errorf("site PHP : %q %v %q", text, isErr, logged)
	}
	s.db.Exec(`UPDATE site SET type = 'reverse-proxy', reverse_proxy_url = 'http://192.0.2.10:8080' WHERE id = ?`, s.site)
	if _, err := s.db.Exec(`INSERT INTO w3panel_site_proxy (site_id, document, previous, updated_by, created_at, updated_at) VALUES (?, ?, '', 'admin', '2027-01-01 00:00:00', '2027-01-01 00:00:00')`, s.site, proxyDocument); err != nil {
		t.Fatal(err)
	}
	stored := func() string {
		var d string
		if err := s.db.QueryRow(`SELECT document FROM w3panel_site_proxy WHERE site_id = ?`, s.site).Scan(&d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	text, isErr, _ := s.toolAs(s.admin, "read_reverse_proxy", nil)
	var doc map[string]any
	if isErr || json.Unmarshal([]byte(text), &doc) != nil || !strings.Contains(text, "192.0.2.11") {
		t.Fatalf("lecture : %v\n%s", isErr, text)
	}
	if text, isErr, logged := s.toolAs(s.tok, "update_reverse_proxy", map[string]any{"configuration": doc}); !isErr || logged != "unknown_tool" {
		t.Errorf("écriture par un client : %q %q", text, logged)
	}

	edit := func(from, to string) map[string]any {
		raw := strings.Replace(proxyDocument, from, to, 1)
		if raw == proxyDocument {
			t.Fatalf("%q absent du document", from)
		}
		return map[string]any{"configuration": json.RawMessage(raw)}
	}
	for name, tc := range map[string]struct {
		args map[string]any
		want string
	}{
		"adresse nouvelle":   {edit(`"192.0.2.11"`, `"192.0.2.99"`), "a new backend address cannot be given through MCP"},
		"port nouveau":       {edit(`"192.0.2.11","port":8080`, `"192.0.2.11","port":22`), "a new backend address cannot be given through MCP"},
		"boucle locale":      {edit(`"192.0.2.11"`, `"127.0.0.1"`), "a new backend address cannot be given through MCP"},
		"autre protocole":    {edit(`"scheme":"http"`, `"scheme":"https"`), "a new backend address cannot be given through MCP"},
		"méthode inconnue":   {edit(`"round_robin"`, `"fastest"`), "This balancing method is not available."},
		"champ inconnu":      {edit(`"version":1`, `"version":1,"nginx":"x"`), "not valid JSON of the expected form"},
		"sans configuration": {map[string]any{}, "Missing argument: configuration."},
	} {
		before, n := stored(), len(s.rec.cmds)
		if text, isErr, _ := s.toolAs(s.admin, "update_reverse_proxy", tc.args); !isErr || !strings.Contains(text, tc.want) || stored() != before || len(s.rec.cmds) != n {
			t.Errorf("%s : %q %v", name, text, isErr)
		}
	}

	// Même document : rien ne change. Poids et secours : appliqués.
	before := stored()
	if text, isErr, _ := s.toolAs(s.admin, "update_reverse_proxy", map[string]any{"configuration": doc}); isErr || stored() != before {
		t.Fatalf("même document : %q\n%s", text, stored())
	}
	if text, isErr, _ := s.toolAs(s.admin, "update_reverse_proxy", edit(`"192.0.2.11","port":8080,"weight":1,"role":"active"`, `"192.0.2.11","port":8080,"weight":5,"role":"backup"`)); isErr || !strings.Contains(stored(), `"weight":5,"role":"backup"`) {
		t.Fatalf("modification : %q\n%s", text, stored())
	}
	if got := s.rec.names(); !strings.Contains(got, "nginx -t") || !strings.Contains(got, "systemctl reload nginx") {
		t.Errorf("commandes : %s", got)
	}
	var by string
	var events int
	s.db.QueryRow(`SELECT updated_by FROM w3panel_site_proxy WHERE site_id = ?`, s.site).Scan(&by)
	s.db.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = ?`, siteproxy.EventDocument).Scan(&events)
	if by != "mcp:admin" || events != 2 || eventProxyDocument != siteproxy.EventDocument {
		t.Errorf("auteur %q, %d événements", by, events)
	}
}
