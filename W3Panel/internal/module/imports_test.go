package module

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Séparation entre le cœur et les modules (lot M0, §3.1 de todo_module-git.md), lue dans les
// sources :
//   - internal/module n'importe que la bibliothèque standard et internal/store ;
//   - aucun paquet du cœur n'importe un module (w3panel/internal/modules/…) : seuls les
//     fichiers d'assemblage cmd/<binaire>/modules_<nom>.go le font ;
//   - un module n'importe que le contrat, ses propres paquets et quelques paquets feuilles ;
//   - les fichiers d'essai (_test.go) ne sont pas concernés : ils n'entrent dans aucun binaire.
func TestImportBoundaries(t *testing.T) {
	root := filepath.Join("..", "..")
	// proxyconf (G-488) : données d'un reverse proxy, nommées par module.ProxyHost ; retiré avec lui
	// au lot R3 de todo_reverse-proxy-natif.md.
	contractAllowed := map[string]bool{"w3panel/internal/store": true, "w3panel/internal/proxyconf": true}
	moduleAllowed := map[string]bool{
		"w3panel/internal/module": true, "w3panel/internal/store": true, "w3panel/internal/secret": true,
		"w3panel/internal/sitelock": true, "w3panel/internal/validate": true, "w3panel/internal/taskstate": true,
		// Lanceur de commandes sous le compte d'un site (G-403, G-404) : n'importe que le contrat.
		"w3panel/internal/siteshell": true,
		// Clé d'un limiteur par adresse : bibliothèque standard seule.
		"w3panel/internal/addrkey": true,
		// Document et rendu d'un reverse proxy (G-488) : données et fonctions pures.
		"w3panel/internal/proxyconf": true,
	}
	seen := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", "build", "web", "packaging", "docs", "resources":
				return filepath.SkipDir
			}
			return nil
		}
		// Fichiers de production seulement : un essai d'intégration d'un module peut monter le
		// panneau (il n'entre jamais dans un binaire).
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		seen++
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if !strings.HasPrefix(path, "w3panel/") {
				continue
			}
			switch {
			case strings.HasPrefix(rel, "internal/module/"):
				if !contractAllowed[path] {
					t.Errorf("%s : le contrat n'importe que la bibliothèque standard et internal/store, pas %s", rel, path)
				}
			case strings.HasPrefix(rel, "internal/modules/"):
				if !moduleAllowed[path] && !strings.HasPrefix(path, "w3panel/internal/modules/") {
					t.Errorf("%s : un module n'importe que le contrat et des paquets feuilles, pas %s", rel, path)
				}
			case strings.HasPrefix(path, "w3panel/internal/modules/"):
				if !(strings.HasPrefix(rel, "cmd/") && strings.HasPrefix(filepath.Base(rel), "modules_")) {
					t.Errorf("%s : le cœur n'importe jamais un module (%s) ; seuls cmd/<binaire>/modules_<nom>.go le font", rel, path)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 300 {
		t.Fatalf("%d fichiers Go lus seulement", seen)
	}
	if _, err := os.Stat(filepath.Join(root, "internal", "module", "module.go")); err != nil {
		t.Fatal(err)
	}
}
