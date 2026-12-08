package packaging

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// G-127 : avec « set -o pipefail », « commande | grep -q motif » échoue de temps en temps quand
// le motif est trouvé : grep sort au premier résultat, la commande reçoit SIGPIPE et le tube
// prend son code. w3panel-php réactivait ainsi, au hasard, une extension PHP interdite
// (TestPHPScriptExtensions échouait environ une fois sur quatre). Aucun script du paquet en
// pipefail ne doit lire un tube avec grep -q : sortie lue d'abord, puis grep sur elle.
func TestNoGrepQuietInPipefailScripts(t *testing.T) {
	quiet := regexp.MustCompile(`\|\s*grep\s+(-[A-Za-z]*q|--quiet|--silent)`)
	checked := 0
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(path, ".go") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(b)
		if !strings.HasPrefix(text, "#!/bin/bash") || !strings.Contains(text, "pipefail") {
			return nil
		}
		checked++
		for i, line := range strings.Split(text, "\n") {
			if code := strings.TrimSpace(line); !strings.HasPrefix(code, "#") && quiet.MatchString(code) {
				t.Errorf("%s:%d : tube vers grep -q sous pipefail : %s", path, i+1, code)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 5 {
		t.Fatalf("%d scripts en pipefail lus : chemin des scripts changé ?", checked)
	}
}
