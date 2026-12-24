package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"w3panel/internal/extmodule"
	"w3panel/internal/system"
)

// Modules externes officiels, côté wpanelctl (todo_modules-officiels.md, lot O2) : commandes de
// développement et de dépannage, avant la page Modules (lot O3). Tous les contrôles qui
// comptent sont refaits par « w3panel-root extmodule » ; un paquet sans catalogue signé n'y
// est accepté que si /etc/w3panel/extmodule-allow-unsigned existe (fichier de root).

// extModuleTimeout : délai d'une opération root sur un module (paquet de 64 Mio au plus).
const extModuleTimeout = 5 * time.Minute

func extModuleCommands() []*Command {
	name := Option{Name: "name", Required: true}
	pkg := []Option{{Name: "file", Required: true}, {Name: "index"}, {Name: "signature"}, {Name: "allow-unsigned", Flag: true}}
	return []*Command{
		{Name: "module:external:install", Description: "wpanelctl module:external:install --file=/tmp/w3panel-mod-demo_1.0.0_amd64.tar.gz --index=index.json --signature=index.json.sig",
			Comment:  "Without --index and --signature, --allow-unsigned is required and the server must hold /etc/w3panel/extmodule-allow-unsigned (development only)",
			Profiles: root, Options: pkg, Run: extModuleInstall},
		{Name: "module:external:update", Description: "wpanelctl module:external:update --file=/tmp/w3panel-mod-demo_1.1.0_amd64.tar.gz --index=index.json --signature=index.json.sig",
			Comment:  "The data of the module is saved first; the previous version is kept for module:external:rollback",
			Profiles: root, Options: pkg, Run: extModuleInstall},
		{Name: "module:external:rollback", Description: "wpanelctl module:external:rollback --name=demo", Comment: "Back to the previous version and to the data saved before the update",
			Profiles: root, Options: []Option{name}, Run: extModuleSimple("rollback")},
		{Name: "module:external:remove", Description: "wpanelctl module:external:remove --name=demo", Comment: "Data is kept unless --purge is given; sites are never touched",
			Profiles: root, Options: []Option{name, {Name: "purge", Flag: true}}, Run: extModuleSimple("remove")},
		{Name: "module:external:start", Description: "wpanelctl module:external:start --name=demo", Profiles: root, Options: []Option{name}, Run: extModuleSimple("start")},
		{Name: "module:external:stop", Description: "wpanelctl module:external:stop --name=demo", Profiles: root, Options: []Option{name}, Run: extModuleSimple("stop")},
		{Name: "module:external:logs", Description: "wpanelctl module:external:logs --name=demo --lines=200", Profiles: root,
			Options: []Option{name, {Name: "lines", Default: "200", HasDef: true}}, Run: extModuleSimple("logs")},
	}
}

// extModuleRoot : « w3panel-root extmodule <args> ».
func (e *Env) extModuleRoot(ctx context.Context, args []string, stdin []byte) ([]byte, error) {
	if e.Ops == nil || e.Ops.Run == nil {
		return nil, errors.New("root operations are not available")
	}
	res, err := e.Ops.Run.Run(ctx, system.Cmd{Name: "extmodule " + args[0], Program: system.ProgRoot,
		Args: append([]string{"extmodule"}, args...), As: system.AsRoot, Stdin: stdin, Timeout: extModuleTimeout})
	return res.Stdout, err
}

// builtinModuleNames : modules compilés, refusés comme identifiants de modules externes.
func (e *Env) builtinModuleNames() []string {
	var names []string
	for _, m := range e.modules().All() {
		names = append(names, m.Name())
	}
	return names
}

// readLimited lit un fichier de max octets au plus.
func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: more than %d bytes", path, max)
	}
	return b, nil
}

// extModuleInstall : module:external:install et module:external:update. Le paquet est lu ici
// pour connaître son identifiant et sa version ; root le revérifie en entier.
func extModuleInstall(ctx context.Context, e *Env, in *Input) int {
	op := "install"
	if in.cmd.Name == "module:external:update" {
		op = "update"
	}
	pkg, err := readLimited(strings.TrimSpace(in.Opt("file")), extmodule.MaxPackageSize)
	if err != nil {
		return e.Error(fmt.Sprintf("Cannot read the package: %s", err))
	}
	p, err := extmodule.Inspect(bytes.NewReader(pkg), e.builtinModuleNames()...)
	if err != nil {
		return e.Error(fmt.Sprintf("Invalid package: %s", err))
	}
	indexPath, sigPath := strings.TrimSpace(in.Opt("index")), strings.TrimSpace(in.Opt("signature"))
	var index, sig []byte
	switch {
	case indexPath != "" && sigPath != "":
		if index, err = readLimited(indexPath, extmodule.MaxIndexSize); err == nil {
			sig, err = readLimited(sigPath, 4096)
		}
		if err != nil {
			return e.Error(fmt.Sprintf("Cannot read the index: %s", err))
		}
	case indexPath != "" || sigPath != "":
		return e.Error("--index and --signature go together.")
	case !in.Has("allow-unsigned"):
		return e.Error("No signed index given: --index and --signature, or --allow-unsigned (development only).")
	}
	m := p.Manifest
	if _, err := e.extModuleRoot(ctx, []string{op, m.ID, m.Version}, extmodule.EncodeFrame(index, sig, pkg)); err != nil {
		return e.Error(fmt.Sprintf("An error has occurred: \"%s\"", err))
	}
	if op == "update" {
		e.Println(fmt.Sprintf("Module \"%s\" has been updated to version %s.", m.ID, m.Version))
	} else {
		e.Println(fmt.Sprintf("Module \"%s\" %s has been installed.", m.ID, m.Version))
	}
	return 0
}

// extModuleSimple : opérations sans paquet (rollback, remove, start, stop, logs).
func extModuleSimple(op string) func(context.Context, *Env, *Input) int {
	return func(ctx context.Context, e *Env, in *Input) int {
		id := strings.TrimSpace(in.Opt("name"))
		if err := extmodule.ValidID(id, e.builtinModuleNames()...); err != nil {
			return e.Error(fmt.Sprintf("Invalid module name: %s", err))
		}
		args := []string{op, id}
		switch {
		case op == "remove" && in.Has("purge"):
			args = append(args, "--purge")
		case op == "logs":
			args = append(args, strings.TrimSpace(in.Opt("lines")))
		}
		out, err := e.extModuleRoot(ctx, args, nil)
		if err != nil {
			return e.Error(fmt.Sprintf("An error has occurred: \"%s\"", err))
		}
		switch op {
		case "logs":
			fmt.Fprint(e.Out, string(out)) // journal tel quel, sans retouche des balises
		case "remove":
			if in.Has("purge") {
				e.Println(fmt.Sprintf("Module \"%s\" has been removed with its data.", id))
			} else {
				e.Println(fmt.Sprintf("Module \"%s\" has been removed. Its data is kept.", id))
			}
		default:
			e.Println(fmt.Sprintf("Module \"%s\": %s done.", id, op))
		}
		return 0
	}
}
