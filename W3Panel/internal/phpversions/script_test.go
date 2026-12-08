package phpversions

import (
	"os"
	"testing"
)

func readScript(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../packaging/libexec/w3panel-php")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
