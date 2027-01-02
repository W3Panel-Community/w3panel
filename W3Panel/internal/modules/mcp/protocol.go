package mcp

// Protocole MCP (lot M2, D2 : écrit ici, sans dépendance) : transport « Streamable HTTP » sans
// état. Chaque requête HTTP porte un message JSON-RPC 2.0 par POST et reçoit sa réponse en JSON
// (jamais de flux SSE, jamais de session : Mcp-Session-Id n'est pas donné). Méthodes :
// initialize, ping, tools/list, tools/call ; notifications et réponses du client : 202, sans
// corps. Lots JSON-RPC (tableaux) refusés : retirés de la spécification au 2025-06-18.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
)

// Versions du protocole acceptées, la plus récente d'abord.
var protocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

// Un client qui n'envoie pas l'en-tête MCP-Protocol-Version est supposé en 2025-03-26 (règle de
// la spécification) : accepté, rien ne dépend de la version ici.

// Codes d'erreur JSON-RPC.
const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
)

// Tool : outil exposé au client (lot M3). Handle rend le résultat (texte) et le chemin à
// journaliser ; une erreur *ToolError devient un résultat d'outil isError (message pour
// l'assistant, code pour le journal), toute autre erreur une erreur générique. Outils : tools.go.
type Tool struct {
	Name        string
	Description string
	InputSchema map[string]any
	Handle      func(ctx context.Context, c *Client, args json.RawMessage) (text, path string, err error)
	// Managers : outil réservé à l'administrateur et au gestionnaire de sites (vhost) ; absent
	// de la liste des autres jetons, et refusé comme un outil inconnu (G-425).
	Managers bool
	// ReadOnly : l'outil ne change rien (fichiers, bases, réglages) ; permis à tous les jetons
	// (G-427), il porte l'annotation readOnlyHint.
	ReadOnly bool
	// Write : l'outil change les fichiers du site ou les lignes d'une base ; permis aux jetons
	// en lecture et écriture et en accès complet (G-463). Un outil qui n'est marqué ni ReadOnly
	// ni Write est réservé à l'accès complet.
	Write bool
}

// allowed : outil permis au jeton du client (accès du jeton, rôle du propriétaire).
func (t Tool) allowed(c *Client) bool {
	if t.Managers && !c.manager() {
		return false
	}
	switch c.access() {
	case AccessFull:
		return true
	case AccessWrite:
		return t.ReadOnly || t.Write
	}
	return t.ReadOnly
}

// ToolError : refus ou échec d'un outil, dit à l'assistant (message sans chemin du système).
type ToolError struct {
	Code    string // journal : « not_found », « too_large »…
	Message string
	Path    string // chemin relatif à journaliser
}

func (e *ToolError) Error() string { return e.Message }

// message : message JSON-RPC reçu. ID absent : notification ; Method vide : réponse du client.
type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func errorResponse(id json.RawMessage, code int, msg string) *response {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return &response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
}

// toolList : outils exposés (ceux des essais s'ils sont posés).
func (m *Module) toolList() []Tool {
	if m.tools != nil {
		return m.tools
	}
	return slices.Concat(fileTools(), siteTools(), settingsTools(), proxyTools())
}

// clientTools : outils permis au jeton.
func (m *Module) clientTools(c *Client) []Tool {
	var out []Tool
	for _, t := range m.toolList() {
		if t.allowed(c) {
			out = append(out, t)
		}
	}
	return out
}

// toolCall : appel d'outil à journaliser.
type toolCall struct {
	tool, path, result string
}

// handle traite un message ; nil : rien à répondre (notification ou réponse du client, 202).
// call : appel d'outil fait (nil sinon), pour le journal.
func (m *Module) handle(ctx context.Context, c *Client, body []byte) (resp *response, call *toolCall) {
	trimmed := trimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		return errorResponse(nil, codeInvalidRequest, "Batches are not supported."), nil
	}
	var msg message
	if err := json.Unmarshal(body, &msg); err != nil {
		return errorResponse(nil, codeParse, "Parse error."), nil
	}
	if msg.JSONRPC != "2.0" {
		return errorResponse(msg.ID, codeInvalidRequest, "Invalid request."), nil
	}
	if len(msg.ID) == 0 {
		// Notification (notifications/initialized, notifications/cancelled…) : rien à faire.
		return nil, nil
	}
	if msg.Method == "" {
		// Réponse du client à une requête du serveur : le serveur n'en envoie aucune.
		return nil, nil
	}
	if string(msg.ID) == "null" || (msg.ID[0] != '"' && (msg.ID[0] < '0' || msg.ID[0] > '9') && msg.ID[0] != '-') {
		return errorResponse(nil, codeInvalidRequest, "Invalid request id."), nil
	}
	ok := func(result any) *response { return &response{JSONRPC: "2.0", ID: msg.ID, Result: result} }
	switch msg.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		version := protocolVersions[0]
		if slices.Contains(protocolVersions, p.ProtocolVersion) {
			version = p.ProtocolVersion
		}
		return ok(map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "w3panel", "version": "1"},
			"instructions":    instructions(c),
		}), nil
	case "ping":
		return ok(map[string]any{}), nil
	case "tools/list":
		tools := []any{}
		for _, t := range m.clientTools(c) {
			tool := map[string]any{"name": t.Name, "description": t.Description, "inputSchema": t.InputSchema}
			if t.ReadOnly {
				tool["annotations"] = map[string]any{"readOnlyHint": true}
			}
			tools = append(tools, tool)
		}
		return ok(map[string]any{"tools": tools}), nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil || p.Name == "" {
			return errorResponse(msg.ID, codeInvalidParams, "Invalid params."), nil
		}
		tools := m.clientTools(c)
		i := slices.IndexFunc(tools, func(t Tool) bool { return t.Name == p.Name })
		if i < 0 {
			return errorResponse(msg.ID, codeInvalidParams, "Unknown tool: "+truncate(p.Name, 64)), &toolCall{tool: truncate(p.Name, 64), result: "unknown_tool"}
		}
		if len(p.Arguments) == 0 || string(p.Arguments) == "null" {
			p.Arguments = json.RawMessage("{}")
		}
		text, path, err := tools[i].Handle(ctx, c, p.Arguments)
		call = &toolCall{tool: p.Name, path: path, result: "ok"}
		var te *ToolError
		switch {
		case errors.As(err, &te):
			if te.Path != "" {
				call.path = te.Path
			}
			call.result = te.Code
			return ok(toolResult(te.Message, true)), call
		case err != nil:
			call.result = "error"
			return ok(toolResult("The operation failed.", true)), call
		}
		return ok(toolResult(text, false)), call
	}
	return errorResponse(msg.ID, codeMethodNotFound, "Method not found."), nil
}

// instructions : ce que le jeton permet, dit au client à l'initialisation.
func instructions(c *Client) string {
	// Vhost : lu par tout jeton, modifié par un jeton à accès complet, dans les limites du
	// contrôle fermé du cœur (G-506).
	vhost := "The vhost template of the site can be read."
	if c.access() == AccessFull {
		vhost = "The vhost template of the site can be read and changed (update_vhost), within limits: its {{…}} placeholders, listen, server_name and the targets of fastcgi_pass and proxy_pass stay as they are, " +
			"and only a closed list of directives can be added; the previous vhost is copied before each change."
	}
	// access : ce que permet un jeton en lecture et écriture ou en accès complet (G-463).
	var databases, settings string
	switch c.access() {
	case AccessFull:
		databases = "The databases of the site can be listed, created, read, changed (execute_sql for the rows, change_tables for the tables) and deleted; " +
			"the database is always backed up before a change or a deletion. "
		settings = "the Node.js version (PHP and Node.js sites) and the Redis of the site can be changed; the PHP and Python versions can only be read. "
	case AccessWrite:
		databases = "The databases of the site can be listed and read, and their rows changed (execute_sql, after a backup). " +
			"This token cannot create, change or delete tables, databases or database users, nor change the settings of the site: that needs a token with full access, created by the user in the panel. Do not work around it with a script. "
		settings = "these can only be read. "
	default:
		return "Website " + c.Site.Domain + " only. This token is read-only: the files, databases, logs and settings of the site can be read, nothing can be changed. " +
			"File paths are relative to the directory of the site; \"/\" is its root. query_database runs one read statement with an account that can only read. " +
			"get_site_info gives the type of the site, its domains, its PHP, Node.js or Python version and its Redis. " +
			vhost + " No command, other site or panel setting can be reached."
	}
	return "Website " + c.Site.Domain + " only. File paths are relative to the directory of the site; \"/\" is its root. " +
		"The website itself cannot be deleted: its root directory, the directory it serves and that directory's parents cannot be deleted, " +
		"renamed or moved; permissions can only be lowered, one entry at a time. " +
		databases + "The nginx and PHP-FPM logs of the site can be read. " +
		"get_site_info gives the type of the site, its domains, its PHP, Node.js or Python version and its Redis; " +
		settings + vhost + " No command, other site or panel setting can be reached."
}

func toolResult(text string, isError bool) map[string]any {
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": isError}
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || b[0] == '\n' || b[0] == '\r') {
		b = b[1:]
	}
	return b
}

// truncate : s coupé à n octets au plus, sur une limite de caractère UTF-8.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
