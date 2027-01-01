package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/api/apikey"
	"w3panel/internal/module"
)

// G-484 : un module qui déclare des routes d'API est lié à ce programme (un fichier
// modules_<nom>.go), sans quoi ses routes n'existent pas et ses portées sont refusées à la création
// d'une clé. Le module Advanced Proxy, lié au panneau depuis le lot P0, ne l'était pas ici.
func TestModulesWithAPIRoutesAreLinked(t *testing.T) {
	files, err := filepath.Glob("../../internal/modules/*/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("sources des modules introuvables : %v", err)
	}
	withAPI := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), ") APIRoutes() []module.APIRoute") {
			withAPI[filepath.Base(filepath.Dir(f))] = true
		}
	}
	if !withAPI["git"] || !withAPI["advproxy"] {
		t.Fatalf("modules à routes d'API trouvés : %v", withAPI)
	}
	scopes := strings.Join(apikey.AllScopes(), " ")
	for name := range withAPI {
		am, ok := module.Default.Get(name).(module.APIModule)
		if !ok {
			t.Errorf("module %s : routes d'API déclarées, mais module absent du programme de l'API (cmd/w3panel-api/modules_%s.go)", name, name)
			continue
		}
		for _, sc := range am.Scopes() {
			if !strings.Contains(scopes, sc) {
				t.Errorf("module %s : portée %s inconnue des clés", name, sc)
			}
		}
	}
}
