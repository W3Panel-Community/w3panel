package module

import (
	"fmt"
	"io"
)

// RootRefused : code de sortie d'une demande refusée (même valeur que rootop.CodeRefused).
const RootRefused = 2

// RootDispatch : « w3panel-root module <nom> <op> [args…] », aiguillé vers l'opération root
// enregistrée par le module. Module absent du binaire, sans opération root ou opération
// inconnue : refus. w3panel-root ne lit pas la base : l'état d'activation est contrôlé par
// l'appelant (panneau, API, wpanelctl), seul à lancer ces opérations.
func RootDispatch(reg *Registry, h RootHost, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if reg == nil {
		reg = Default
	}
	if len(args) < 2 {
		return RootRefused, fmt.Errorf("module : usage : module <nom> <opération> [arguments]")
	}
	name, op := args[0], args[1]
	mod := reg.Get(name)
	if mod == nil {
		return RootRefused, fmt.Errorf("module %q absent", name)
	}
	rm, ok := mod.(RootModule)
	if !ok {
		return RootRefused, fmt.Errorf("module %s : aucune opération root", name)
	}
	fn := rm.RootOps()[op]
	if fn == nil {
		return RootRefused, fmt.Errorf("module %s : opération root inconnue %q", name, op)
	}
	return fn(h, args[2:], stdin, stdout, stderr)
}
