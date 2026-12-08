package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"w3panel/internal/vhosttpl"
)

var rootAndWpanel = []string{ProfileRoot, ProfileWpanel}

// ignoredListTemplates : VhostTemplatesListCommand::IGNORED_TEMPLATES.
var ignoredListTemplates = map[string]bool{"nodejs": true, "python": true, "reverseproxy": true, "static": true}

// vhostCommands déclare les commandes des modèles de vhost.
func vhostCommands() []*Command {
	name := []Option{{Name: "name", Required: true}}
	return []*Command{
		{Name: "vhost-templates:import", Description: "wpanelctl vhost-templates:import", Profiles: rootAndWpanel, Options: []Option{{Name: "delay"}}, Run: vhostImport},
		{Name: "vhost-templates:list", Description: "wpanelctl vhost-templates:list", Profiles: rootAndWpanel, Run: vhostList},
		{Name: "vhost-template:add", Description: "wpanelctl vhost-template:add --name='My Application' --file=/tmp/template.tpl", Profiles: root,
			Options: []Option{{Name: "name", Required: true}, {Name: "file", Required: true}}, Run: vhostAdd},
		{Name: "vhost-template:delete", Description: "wpanelctl vhost-template:delete --name='My Application'", Profiles: root, Options: name, Run: vhostDelete},
		{Name: "vhost-template:view", Description: "wpanelctl vhost-template:view --name='My Application'", Profiles: root, Options: name, Run: vhostView},
	}
}

// vhostImport : modèles système lus dans le dossier local (app.vhost_templates_dir) au lieu
// du dépôt git de l'éditeur ; --delay est accepté sans effet (l'attente aléatoire étalait la
// charge sur ce dépôt).
func vhostImport(ctx context.Context, e *Env, _ *Input) int {
	n, err := vhosttpl.Import(ctx, e.DB, e.VhostTemplatesDir, e.Now())
	if err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>%d Vhost Templates have been imported.</info>", n))
	return 0
}

// vhostList : commande vhost-templates:list.
func vhostList(ctx context.Context, e *Env, _ *Input) int {
	list, err := vhosttpl.List(ctx, e.DB)
	if err != nil {
		return e.Error(err.Error())
	}
	if len(list) == 0 {
		return 0
	}
	var rows [][]string
	for _, t := range list {
		if t.Name != "" && !ignoredListTemplates[strings.ToLower(t.Name)] {
			rows = append(rows, []string{t.Name, t.RootDirectory, t.TypeLabel()})
		}
	}
	Table(e.Out, []string{"Name", "Root Directory", "Type"}, rows)
	return 0
}

// vhostAdd : fichier local seulement (le PHP acceptait aussi une URL http(s), lue sans
// vérification du certificat).
func vhostAdd(ctx context.Context, e *Env, in *Input) int {
	name := strings.TrimSpace(in.Opt("name"))
	file := strings.TrimSpace(in.Opt("file"))
	var content string
	if b, err := os.ReadFile(file); err == nil {
		content = string(b)
	}
	if err := vhosttpl.Add(ctx, e.DB, name, content, e.Now()); err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>Vhost Template \"%s\" has been added.</info>", name))
	return 0
}

// vhostDelete : commande vhost-template:delete.
func vhostDelete(ctx context.Context, e *Env, in *Input) int {
	name := strings.TrimSpace(in.Opt("name"))
	if err := vhosttpl.Delete(ctx, e.DB, name); err != nil {
		if errors.Is(err, vhosttpl.ErrNotFound) {
			return e.Error(fmt.Sprintf("Vhost Template \"%s\" does not exist.", name))
		}
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>Vhost Template \"%s\" has been deleted.</info>", name))
	return 0
}

// vhostView : commande vhost-template:view.
func vhostView(ctx context.Context, e *Env, in *Input) int {
	name := strings.TrimSpace(in.Opt("name"))
	t, err := vhosttpl.Get(ctx, e.DB, name)
	if err != nil {
		if errors.Is(err, vhosttpl.ErrNotFound) {
			return e.Error(fmt.Sprintf("Vhost Template \"%s\" does not exist.", name))
		}
		return e.Error(err.Error())
	}
	fmt.Fprintln(e.Out, t.Template) // writeln : texte brut (pas de balises à retirer)
	return 0
}
