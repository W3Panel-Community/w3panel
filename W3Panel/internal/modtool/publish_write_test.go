package modtool

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Une écriture impossible (disque plein) est signalée et ne remplace pas le fichier en ligne :
// l'erreur de Write était perdue, un paquet tronqué pouvait être publié. Le disque plein est
// imité par ulimit -f (1 bloc) dans un autre processus, SIGXFSZ ignoré.
func TestWriteAtomicReportsFailedWrite(t *testing.T) {
	if path := os.Getenv("MODTOOL_WRITE_TO"); path != "" {
		if err := writeAtomic(path, bytes.Repeat([]byte("x"), 1<<20)); err == nil {
			t.Fatal("écriture tronquée acceptée")
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "paquet.tar.gz")
	if err := os.WriteFile(path, []byte("ancien"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", `trap '' XFSZ; ulimit -f 1; exec "$0" -test.run '^TestWriteAtomicReportsFailedWrite$'`, os.Args[0])
	cmd.Env = append(os.Environ(), "MODTOOL_WRITE_TO="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got, _ := os.ReadFile(path); string(got) != "ancien" {
		t.Errorf("fichier en ligne remplacé (%d octets)", len(got))
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("fichier provisoire laissé : %d fichiers", len(entries))
	}
}
