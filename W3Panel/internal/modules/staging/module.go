// Package staging : module Staging de W3Panel (G-451, todo_deploiement-git-staging.md). Il ajoute à
// un site de production un onglet avec deux boutons : créer un Staging, l'actualiser depuis la
// production. La copie va toujours de la production vers le Staging.
//
// Le module ne crée ni ne copie rien lui-même : le cœur lui prête ces opérations
// (module.StagingHost, internal/sitestaging). Il tient l'onglet, les droits, le lien entre les deux
// sites et le suivi des opérations. Il ne dépend pas du module Git et ne lance aucune commande git.
package staging

import (
	_ "embed"

	"w3panel/internal/module"
)

// Name : nom du module.
const Name = "staging"

//go:embed migrations/0001_staging.sql
var migration0001 string

// Module : module Staging.
type Module struct {
	host module.StagingHost
	ops  running
}

func init() { module.Register(&Module{}) }

func (m *Module) Name() string  { return Name }
func (m *Module) Title() string { return "Staging" }
func (m *Module) Description() string {
	return "Copy a site to a separate staging site, with its own domain, account and databases, then refresh it from production."
}

// Requirements : aucun programme de plus que ceux de W3Panel.
func (m *Module) Requirements() []module.Requirement { return nil }

func (m *Module) Migrations() []module.Migration {
	return []module.Migration{{Version: 1, Name: "staging", SQL: migration0001}}
}

// SiteTabs : onglet Staging ; un proxy inverse n'a rien à copier.
func (m *Module) SiteTabs() []module.Tab {
	return []module.Tab{{Key: Name, Label: "Staging", Icon: "copy", Page: Name, Types: []string{"php", "static", "nodejs", "python"}}}
}

// RegisterStaging reçoit les opérations du cœur, avant RegisterPanel.
func (m *Module) RegisterStaging(h module.StagingHost) { m.host = h }
