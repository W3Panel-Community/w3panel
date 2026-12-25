package packaging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/extmodule"
)

// Le socket des capacités est dans le dossier créé par le service du panneau (G-442).
func TestModcoreRuntimeDirectory(t *testing.T) {
	b, err := os.ReadFile("systemd/w3panel.service")
	if err != nil {
		t.Fatal(err)
	}
	dir := strings.TrimPrefix(filepath.Dir(extmodule.CapabilitiesSocket), "/run/")
	for _, l := range []string{"\nRuntimeDirectory=" + dir + "\n", "\nRuntimeDirectoryMode=0755\n"} {
		if !strings.Contains(string(b), l) {
			t.Errorf("w3panel.service : %q absent", strings.TrimSpace(l))
		}
	}
}
