package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

// testTools : outils d'essai (les vrais viennent au lot M3).
func testTools() []Tool {
	schema := map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}}
	return []Tool{
		{Name: "echo", Description: "Echo.", InputSchema: schema, Handle: func(_ context.Context, c *Client, args json.RawMessage) (string, string, error) {
			var a struct{ Path string }
			if err := json.Unmarshal(args, &a); err != nil {
				return "", "", &ToolError{Code: "invalid_arguments", Message: "Invalid arguments."}
			}
			return "site=" + c.Site.Domain + " path=" + a.Path, a.Path, nil
		}},
		{Name: "refuse", Description: "Refuse.", InputSchema: schema, Handle: func(context.Context, *Client, json.RawMessage) (string, string, error) {
			return "", "", &ToolError{Code: "not_found", Message: "The file does not exist.", Path: "/absent.txt"}
		}},
		{Name: "fail", Description: "Fail.", InputSchema: schema, Handle: func(context.Context, *Client, json.RawMessage) (string, string, error) {
			return "", "/x", errors.New("/home/example/htdocs/x : détail interne")
		}},
	}
}

func protocolEnv(t *testing.T) (*env, string) {
	t.Helper()
	e := setup(t)
	e.mod.tools = testTools()
	e.enable()
	return e, e.create(e.login("client"), "laptop", 30)
}

type rpcReply struct {
	ID     json.RawMessage
	Result map[string]any
	Error  *struct {
		Code    int
		Message string
	}
}

func decode(t *testing.T, body string) rpcReply {
	t.Helper()
	var r rpcReply
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("réponse illisible : %v\n%s", err, body)
	}
	return r
}

// Méthodes : initialize (version négociée, capacités, consignes), ping, tools/list, tools/call
// (succès, refus de l'outil, échec sans détail interne, outil inconnu, paramètres faux), méthode
// inconnue ; notifications et réponses du client : 202 sans corps ; jamais de session.
func TestProtocolMethods(t *testing.T) {
	e, tok := protocolEnv(t)

	for want, asked := range map[string]string{"2025-06-18": "2025-06-18", "2025-03-26": "2025-03-26", "2025-11-25": "1999-01-01"} {
		resp, body := e.rpc(tok, "/mcp", `{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"`+asked+`","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
		r := decode(t, body)
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("Mcp-Session-Id") != "" || string(r.ID) != `"a"` ||
			r.Result["protocolVersion"] != want || !strings.Contains(r.Result["instructions"].(string), domain) ||
			r.Result["capabilities"].(map[string]any)["tools"] == nil || r.Result["serverInfo"].(map[string]any)["name"] != "w3panel" {
			t.Fatalf("initialize %s : %d %s", asked, resp.StatusCode, body)
		}
	}
	for _, msg := range []string{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`, `{"jsonrpc":"2.0","id":7,"result":{}}`} {
		if resp, body := e.rpc(tok, "/mcp", msg); resp.StatusCode != http.StatusAccepted || body != "" {
			t.Fatalf("%s : %d %q", msg, resp.StatusCode, body)
		}
	}
	if resp, body := e.rpc(tok, "/mcp", ping, "MCP-Protocol-Version", "2025-06-18"); resp.StatusCode != 200 || strings.TrimSpace(body) != `{"jsonrpc":"2.0","id":1,"result":{}}` {
		t.Fatalf("ping : %d %s", resp.StatusCode, body)
	}
	_, body := e.rpc(tok, "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	tools := decode(t, body).Result["tools"].([]any)
	if len(tools) != 3 || tools[0].(map[string]any)["name"] != "echo" || tools[0].(map[string]any)["inputSchema"] == nil {
		t.Fatalf("tools/list : %s", body)
	}
	call := func(name, args string) rpcReply {
		t.Helper()
		resp, body := e.rpc(tok, "/mcp", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
		if resp.StatusCode != 200 {
			t.Fatalf("tools/call %s : %d %s", name, resp.StatusCode, body)
		}
		return decode(t, body)
	}
	text := func(r rpcReply) (string, bool) {
		c := r.Result["content"].([]any)[0].(map[string]any)
		return c["text"].(string), r.Result["isError"].(bool)
	}
	if got, isErr := text(call("echo", `{"path":"/index.php"}`)); got != "site="+domain+" path=/index.php" || isErr {
		t.Fatalf("echo : %q %v", got, isErr)
	}
	if got, isErr := text(call("refuse", `{}`)); got != "The file does not exist." || !isErr {
		t.Fatalf("refus : %q %v", got, isErr)
	}
	if got, isErr := text(call("fail", `{}`)); got != "The operation failed." || !isErr {
		t.Fatalf("échec : %q %v", got, isErr)
	}
	if got, _ := text(call("echo", `null`)); got != "site="+domain+" path=" {
		t.Fatalf("arguments absents : %q", got)
	}
	if r := call("absent", `{}`); r.Error == nil || r.Error.Code != codeInvalidParams {
		t.Fatalf("outil inconnu : %+v", r)
	}
	for _, msg := range []string{`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{}}`, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":"x"}`} {
		if _, body := e.rpc(tok, "/mcp", msg); decode(t, body).Error.Code != codeInvalidParams {
			t.Fatalf("%s : %s", msg, body)
		}
	}
	if _, body := e.rpc(tok, "/mcp", `{"jsonrpc":"2.0","id":5,"method":"resources/list"}`); decode(t, body).Error.Code != codeMethodNotFound {
		t.Fatalf("méthode inconnue : %s", body)
	}
	// Messages invalides : 400 et erreur JSON-RPC.
	for msg, code := range map[string]int{
		`{`: codeParse, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`: codeInvalidRequest, `{"jsonrpc":"1.0","id":1,"method":"ping"}`: codeInvalidRequest,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`: codeInvalidRequest, `{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}`: codeInvalidRequest,
	} {
		resp, body := e.rpc(tok, "/mcp", msg)
		if r := decode(t, body); resp.StatusCode != http.StatusBadRequest || r.Error == nil || r.Error.Code != code || (string(r.ID) != "null" && !strings.Contains(msg, `"1.0"`)) {
			t.Errorf("%s : %d %s", msg, resp.StatusCode, body)
		}
	}

	// Journal : appels d'outils seulement, sans jeton ni contenu ; résultats et chemins.
	rows, err := e.db.Query(`SELECT tool, path, result, token_name, user_name, ip FROM w3panel_mcp_log ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var tool, path, result, name, user, ip string
		rows.Scan(&tool, &path, &result, &name, &user, &ip)
		got = append(got, strings.Join([]string{tool, path, result, name, user, ip}, "|"))
	}
	rows.Close()
	want := []string{"echo|/index.php|ok|laptop|client|127.0.0.1", "refuse|/absent.txt|not_found|laptop|client|127.0.0.1", "fail|/x|error|laptop|client|127.0.0.1",
		"echo||ok|laptop|client|127.0.0.1", "absent||unknown_tool|laptop|client|127.0.0.1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("journal :\n%s", strings.Join(got, "\n"))
	}
	if e.count(`SELECT COUNT(*) FROM w3panel_mcp_log WHERE instr(token_public_id || path || tool, ?) > 0`, tok[len(tok)-43:]) != 0 {
		t.Fatal("secret dans le journal")
	}
}

// Transport : POST seul (GET et DELETE : 405), corps JSON, origine, version du protocole, taille.
func TestProtocolTransport(t *testing.T) {
	e, tok := protocolEnv(t)
	for _, method := range []string{"GET", "DELETE", "PUT"} {
		req, _ := http.NewRequest(method, e.srv.URL+"/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil || resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "POST" {
			t.Fatalf("%s : %v %v", method, resp, err)
		}
		resp.Body.Close()
	}
	if resp, _ := e.rpc(tok, "/mcp", ping, "Content-Type", "text/plain"); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("type : %d", resp.StatusCode)
	}
	if resp, _ := e.rpc(tok, "/mcp", ping, "Content-Type", "application/json; charset=utf-8"); resp.StatusCode != 200 {
		t.Fatalf("type avec paramètre : %d", resp.StatusCode)
	}
	host := strings.TrimPrefix(e.srv.URL, "http://")
	for origin, want := range map[string]int{"https://evil.example": http.StatusForbidden, "null": http.StatusForbidden, "http://" + host: 200, "https://" + host: 200} {
		if resp, _ := e.rpc(tok, "/mcp", ping, "Origin", origin); resp.StatusCode != want {
			t.Errorf("origine %s : %d", origin, resp.StatusCode)
		}
	}
	if resp, _ := e.rpc(tok, "/mcp", ping, "MCP-Protocol-Version", "2024-01-01"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("version inconnue : %d", resp.StatusCode)
	}
	big := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"` + strings.Repeat("a", maxBody) + `"}}`
	if resp, _ := e.rpc(tok, "/mcp", big); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("corps trop gros : %d", resp.StatusCode)
	}
}

// Limites (D8) : 120 appels par minute et par jeton, un autre jeton n'est pas touché ;
// 20 jetons refusés par adresse en 10 minutes, puis l'adresse est refusée 15 minutes, même avec
// un jeton juste.
func TestProtocolLimits(t *testing.T) {
	e, tok := protocolEnv(t)
	other := e.create(e.login("admin"), "other", 7)
	for i := 0; i < callsPerMinute; i++ {
		if r := e.call(tok, ""); r.StatusCode != 200 {
			t.Fatalf("appel %d : %d", i+1, r.StatusCode)
		}
	}
	if r := e.call(tok, ""); r.StatusCode != http.StatusTooManyRequests || r.Header.Get("Retry-After") == "" {
		t.Fatalf("appel %d : %d", callsPerMinute+1, r.StatusCode)
	}
	if r := e.call(other, ""); r.StatusCode != 200 {
		t.Fatalf("autre jeton : %d", r.StatusCode)
	}
	e.clock.Add(time.Minute)
	if r := e.call(tok, ""); r.StatusCode != 200 {
		t.Fatalf("minute suivante : %d", r.StatusCode)
	}
	bad := tok[:len(tok)-1] + "x"
	for i := 0; i < failuresMax; i++ {
		if r := e.call(bad, ""); r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("refus %d : %d", i+1, r.StatusCode)
		}
	}
	if r := e.call(other, ""); r.StatusCode != http.StatusTooManyRequests || r.Header.Get("Retry-After") != "901" {
		t.Fatalf("adresse bloquée : %d %q", r.StatusCode, r.Header.Get("Retry-After"))
	}
	e.clock.Add(blockFor)
	if r := e.call(other, ""); r.StatusCode != 200 {
		t.Fatalf("après le blocage : %d", r.StatusCode)
	}
}

// ipCell : cellule de l'adresse d'un appel dans l'historique.
const ipCell = `<td class="whitespace-nowrap font-mono text-xs">203.0.113.7</td>`

// Onglet : historique des appels, chemin entier dans une info-bulle, adresse montrée au client
// pour ses jetons seulement ; pas de colonne d'adresse tant qu'elle est toujours locale ; lignes de
// plus de 90 jours effacées.
func TestProtocolHistoryTab(t *testing.T) {
	e, tok := protocolEnv(t)
	admin := e.login("admin")
	tokAdmin := e.create(admin, "admin-laptop", 7)
	e.rpc(tok, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"path":"/client.txt"}}}`)
	e.rpc(tokAdmin, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"path":"/admin.txt"}}}`)
	if _, body := e.get(admin, tabURL(domain)); strings.Contains(body, `<th scope="col">IP Address</th>`) || strings.Contains(body, "127.0.0.1</td>") {
		t.Fatal("colonne de l'adresse montrée alors que tous les appels sont locaux")
	}
	e.db.Exec(`UPDATE w3panel_mcp_log SET ip = '203.0.113.7'`)
	tip := func(body, path string) bool {
		m := regexp.MustCompile(`data-tooltip-target="(mcp-path-\d+)"[^>]*>` + path + `</span>`).FindStringSubmatch(body)
		return m != nil && regexp.MustCompile(`<div id="`+m[1]+`" role="tooltip"[^>]*>`+path+`<div`).MatchString(body)
	}
	_, body := e.get(admin, tabURL(domain))
	if !tip(body, "/client.txt") || !tip(body, "/admin.txt") || !strings.Contains(body, `<th scope="col">IP Address</th>`) || strings.Count(body, ipCell) != 2 {
		t.Fatalf("historique, administrateur :\n%s", body)
	}
	_, body = e.get(e.login("client"), tabURL(domain))
	if !tip(body, "/admin.txt") || strings.Count(body, ipCell) != 1 {
		t.Fatalf("historique, client : adresse de l'administrateur montrée ou ligne absente")
	}
	e.clock.Add(91 * 24 * time.Hour)
	if _, body = e.get(admin, tabURL(domain)); !strings.Contains(body, "No operation yet.") {
		t.Fatal("lignes de plus de 90 jours montrées")
	}
	e.rpc(tok, "/mcp", ping)
	(&Journal{DB: e.db, Now: e.clock.Now}).Add(context.Background(), e.site, Entry{Tool: "x", Result: "ok"})
	if e.count(`SELECT COUNT(*) FROM w3panel_mcp_log`) != 1 {
		t.Fatal("lignes de plus de 90 jours gardées")
	}
}
