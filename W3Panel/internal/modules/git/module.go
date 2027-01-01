// Package git : module Git de W3Panel (docs/todo_module-git.md). Il relie un dossier d'un
// site à un dépôt distant et met le site à jour depuis ce dépôt. Il ne parle au cœur que par le
// contrat internal/module ; le cœur ne l'importe jamais (cmd/<binaire>/modules_git.go
// l'assemble).
//
// Lot G1 (G-333) : enregistrement, tables, opération root « run » (lecture d'un dépôt sous le
// compte du site), journal des opérations, onglet Git en lecture.
package git

import (
	"context"
	_ "embed"
	"io"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/siteshell"
)

// Name : nom du module.
const Name = "git"

//go:embed migrations/0001_git.sql
var migration0001 string

//go:embed migrations/0002_known_hosts.sql
var migration0002 string

//go:embed migrations/0003_commands.sql
var migration0003 string

//go:embed migrations/0004_publication.sql
var migration0004 string

// Module : module Git.
type Module struct {
	// Runner : exécution de git côté root (nil : systemd-run) ; Resolver : résolution des noms
	// (nil : DNS du système) ; essais.
	Runner   gitexec.Runner
	Resolver gitexec.Resolver
	// Shell : lancement des commandes après la mise à jour (nil : systemd-run ; essais).
	Shell siteshell.Exec
}

func init() { module.Register(&Module{}) }

func (m *Module) Name() string  { return Name }
func (m *Module) Title() string { return "Git" }
func (m *Module) Description() string {
	return "Connect a site to a Git repository (GitHub, GitLab, Bitbucket or your own server), then update the site from it."
}

// Requirements : git et le client SSH (paquets git et openssh-client, recommandés par le paquet
// de W3Panel).
func (m *Module) Requirements() []module.Requirement {
	return []module.Requirement{{Program: gitexec.ProgGit, Package: "git"}, {Program: "/usr/bin/ssh", Package: "openssh-client"}}
}

func (m *Module) Migrations() []module.Migration {
	return []module.Migration{{Version: 1, Name: "git", SQL: migration0001}, {Version: 2, Name: "known_hosts", SQL: migration0002},
		{Version: 3, Name: "commands", SQL: migration0003}, {Version: 4, Name: "publication", SQL: migration0004}}
}

// SiteTabs : onglet Git de chaque site, sauf un reverse proxy, qui n'a pas de fichiers (G-478).
func (m *Module) SiteTabs() []module.Tab {
	return []module.Tab{{Key: "git", Label: "Git", Icon: "branch", Page: "git", Types: []string{"php", "static", "nodejs", "python"}}}
}

// RootOps : « w3panel-root module git run » (gitexec.Serve).
func (m *Module) RootOps() map[string]module.RootOp {
	return map[string]module.RootOp{
		"run": func(h module.RootHost, args []string, stdin io.Reader, stdout, _ io.Writer) (int, error) {
			if len(args) != 0 {
				return module.RootRefused, gitexec.ErrRefused
			}
			r := m.Runner
			if r == nil {
				r = gitexec.SystemdRunner{}
			}
			return gitexec.Serve(context.Background(), h, gitexec.Ops{Runner: r, Resolver: m.Resolver, Shell: m.Shell}, stdin, stdout)
		},
	}
}
