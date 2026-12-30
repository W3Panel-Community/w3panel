// Package mcp : module MCP de W3Panel (docs/todo_module-mcp.md). Il donne à un client MCP
// (Claude Code, Cursor…) l'accès aux fichiers d'un seul site, par un jeton propre à ce site,
// comme le gestionnaire de fichiers et sans aucun droit d'administration. Le panneau n'appelle
// aucun fournisseur d'IA : c'est le client qui se connecte à /mcp. Le module ne parle au cœur que
// par le contrat internal/module ; le cœur ne l'importe jamais (cmd/w3panel/modules_mcp.go
// l'assemble, « go build -tags w3panel_nomcp » l'exclut).
//
// Lot M1 : jetons (table, onglet MCP Access, contrôle à chaque requête de /mcp). Lot M2 :
// protocole (protocol.go), limites (limits.go), journal (journal.go). Lot M3 : outils de
// fichiers (tools.go).
package mcp

import (
	_ "embed"
	"sync"
	"time"

	"w3panel/internal/module"
)

// Name : nom du module (et adresse du point d'entrée, /mcp).
const Name = "mcp"

//go:embed migrations/0001_tokens.sql
var migration0001 string

//go:embed migrations/0002_log.sql
var migration0002 string

//go:embed migrations/0003_read_only.sql
var migration0003 string

//go:embed migrations/0004_access.sql
var migration0004 string

// Module : module MCP.
type Module struct {
	// Now : horloge (nil : time.Now) ; essais.
	Now func() time.Time

	mu sync.Mutex
	// host : contrôles du cœur reçus par Endpoint (compte, accès au site, case du module) ; aussi
	// lus par l'onglet pour l'état « inactif » d'un jeton.
	host module.EndpointHost
	// reveals : jetons créés, montrés une fois (panel.go).
	reveals map[string]reveal
	// limits : appels par jeton et refus par adresse (limits.go, D8).
	limits limiter
	// tools : outils exposés à la place de ceux du lot M3 (essais) ; nil : fileTools().
	tools []Tool
}

func init() { module.Register(&Module{}) }

func (m *Module) Name() string  { return Name }
func (m *Module) Title() string { return "MCP" }
func (m *Module) Description() string {
	return "Access to the files of a site from an AI assistant (Claude Code, Cursor…) through the MCP protocol, with a token valid for this site only."
}

// Requirements : aucun programme (tout est dans le panneau).
func (m *Module) Requirements() []module.Requirement { return nil }

func (m *Module) Migrations() []module.Migration {
	return []module.Migration{{Version: 1, Name: "tokens", SQL: migration0001}, {Version: 2, Name: "log", SQL: migration0002},
		{Version: 3, Name: "read_only", SQL: migration0003}, {Version: 4, Name: "access", SQL: migration0004}}
}

// SiteTabs : onglet MCP Access de chaque site.
func (m *Module) SiteTabs() []module.Tab {
	return []module.Tab{{Key: "mcp", Label: "MCP Access", Icon: "link", Page: "mcp"}}
}

func (m *Module) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Module) setHost(h module.EndpointHost) {
	m.mu.Lock()
	m.host = h
	m.mu.Unlock()
}

func (m *Module) endpointHost() module.EndpointHost {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.host
}
