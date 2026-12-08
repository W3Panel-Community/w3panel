// Package console : module Console de W3Panel (docs/todo_console.md). Il ouvre un terminal
// Bash dans le navigateur, sous le compte Linux d'un site, jamais en root. Il ne parle au cœur
// que par le contrat internal/module ; le cœur ne l'importe jamais (cmd/<binaire>/modules_console.go
// l'assemble, « go build -tags w3panel_noconsole » l'exclut).
//
// Lot C1 (G-351) : enregistrement, exigences, opérations root « open » (bash dans une unité
// transitoire confinée du site, par systemd-run --pty) et « stop » (arrêt d'une unité de
// console). Les sessions, le WebSocket et l'onglet viennent avec les lots C2 et C3.
package console

import (
	"w3panel/internal/module"
)

// Name : nom du module.
const Name = "console"

// Module : module Console.
type Module struct {
	// Exec remplace w3panel-root par systemd-run (op open) ; Run lance une commande et rend
	// son code (op stop). nil : appels réels ; essais.
	Exec func(argv, env []string) error
	Run  func(argv, env []string) (int, error)

	// sessions : sessions ouvertes du panneau (lot C2).
	sessions Manager
}

// Sessions : registre des sessions ouvertes.
func (m *Module) Sessions() *Manager { return &m.sessions }

func init() { module.Register(&Module{}) }

func (m *Module) Name() string  { return Name }
func (m *Module) Title() string { return "Console" }
func (m *Module) Description() string {
	return "Bash terminal of a site in the browser, under the Linux account of the site (never root), in a confined unit."
}

// Requirements : systemd-run (paquet systemd) et bash.
func (m *Module) Requirements() []module.Requirement {
	return []module.Requirement{{Program: ProgSystemdRun, Package: "systemd"}, {Program: ProgBash, Package: "bash"}}
}

// Migrations : aucune table pour l'instant (sessions en mémoire du panneau, journal d'audit du
// cœur).
func (m *Module) Migrations() []module.Migration { return nil }

// RootOps : « w3panel-root module console open|stop ».
func (m *Module) RootOps() map[string]module.RootOp {
	return map[string]module.RootOp{"open": m.rootOpen, "stop": m.rootStop}
}
