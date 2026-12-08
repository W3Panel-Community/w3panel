package view

import (
	"fmt"
	"io/fs"
	"regexp"
	"strings"

	"w3panel/internal/frontend"
)

// Gabarits : sources dans W3Panel/web/templates (écrits à la main depuis G-038 ; la
// conversion unique depuis le Twig du PHP, outil retiré en F8, est terminée), compilés par
// Vite et intégrés par internal/frontend.
func templates() (fs.FS, error) { return frontend.Templates() }

// CheckAll analyse tous les gabarits (syntaxe, héritage, inclusions) et les garde en
// cache : appelé au démarrage, une erreur arrête le panneau au lieu de casser une page
// en production. Renvoie le nombre de gabarits.
func (e *Engine) CheckAll() (int, error) {
	var names []string
	err := fs.WalkDir(e.loader.fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			return err
		}
		names = append(names, p)
		return nil
	})
	if err != nil {
		return 0, err
	}
	var errs []string
	for _, name := range names {
		if _, err := e.template(name); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return len(names), fmt.Errorf("%d gabarit(s) invalide(s) :\n  %s", len(errs), strings.Join(errs, "\n  "))
	}
	return len(names), nil
}

// modernBase : mise en page de base de la nouvelle interface (G-038).
const modernBase = "Layout/base.html.twig"

var extendsRe = regexp.MustCompile(`^\s*(?:\{#[\s\S]*?#\}\s*)*\{%-?\s*extends\s+['"]([^'"]+)['"]\s*-?%\}`)

// IsModern indique si le gabarit name étend, directement ou non, Layout/base.html.twig :
// la page est alors servie avec le CSP strict de la nouvelle interface. Résultat gardé
// en cache (les gabarits sont figés dans le binaire).
func (e *Engine) IsModern(name string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.modern == nil {
		e.modern = map[string]bool{}
	}
	if v, ok := e.modern[name]; ok {
		return v
	}
	v := false
	seen := map[string]bool{}
	for cur := name; cur != "" && !seen[cur]; {
		seen[cur] = true
		if cur == modernBase {
			v = true
			break
		}
		b, err := fs.ReadFile(e.loader.fsys, strings.TrimPrefix(cur, "/"))
		if err != nil {
			break
		}
		m := extendsRe.FindSubmatch(b)
		if m == nil {
			break
		}
		cur = string(m[1])
	}
	e.modern[name] = v
	return v
}
