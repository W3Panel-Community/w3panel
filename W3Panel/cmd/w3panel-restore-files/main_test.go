package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

// Arguments et identité : action inconnue, compte réservé ou invalide, compte qui n'est pas
// celui qui lance la commande : refus (code 2) avant toute lecture ou écriture.
func TestRejectsBadArgumentsAndIdentity(t *testing.T) {
	homeRoot = t.TempDir()
	for _, args := range [][]string{nil, {"extract"}, {"copy", "shop"}, {"extract", "root"}, {"swap", "wpanel"}, {"extract", "a;id"},
		{"extract", "../shop"}, {"extract", "w3panel-test-other"}, {"swap", "shop", "x"}, {"rollback", "shop", "x"}, {"rollback", "root"}} {
		var out, errb bytes.Buffer
		if code := run(args, strings.NewReader("x"), &out, &errb); code != 2 {
			t.Errorf("%v : code %d %s", args, code, errb.String())
		}
	}
}

// Sous le compte courant : extraction puis remplacement, comptes rendus en JSON.
func TestExtractAndSwapAsCurrentUser(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("refusé en root par conception")
	}
	cur, err := user.Current()
	if err != nil || !accountRe.MatchString(cur.Username) || reserved[cur.Username] {
		t.Skip("compte courant non utilisable comme compte de site")
	}
	homeRoot = t.TempDir()
	home := filepath.Join(homeRoot, cur.Username)
	os.MkdirAll(filepath.Join(home, "htdocs"), 0o750)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	body := "archivé"
	tw.WriteHeader(&tar.Header{Name: "home/" + cur.Username + "/htdocs/index.php", Typeflag: tar.TypeReg, Mode: 0o640, Size: int64(len(body))})
	tw.Write([]byte(body))
	tw.Close()
	var out, errb bytes.Buffer
	if code := run([]string{"extract", cur.Username}, &buf, &out, &errb); code != 0 {
		t.Fatalf("extract : %d %s", code, errb.String())
	}
	var rep struct{ Entries int }
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.Entries != 1 {
		t.Fatalf("compte rendu : %s", out.String())
	}
	out.Reset()
	if code := run([]string{"swap", cur.Username}, nil, &out, &errb); code != 0 {
		t.Fatalf("swap : %d %s", code, errb.String())
	}
	if !strings.Contains(out.String(), `"replaced":["htdocs"]`) {
		t.Fatalf("compte rendu : %s", out.String())
	}
	if b, _ := os.ReadFile(filepath.Join(home, "htdocs/index.php")); string(b) != body {
		t.Fatalf("fichier : %q", b)
	}
	// OPS-04 (G-374) : échange défait, ancien fichier remis.
	out.Reset()
	if code := run([]string{"rollback", cur.Username}, nil, &out, &errb); code != 0 || !strings.Contains(out.String(), `"put_back":["htdocs"]`) {
		t.Fatalf("rollback : %d %s %s", code, out.String(), errb.String())
	}
	if _, err := os.Stat(filepath.Join(home, "htdocs/index.php")); !os.IsNotExist(err) {
		t.Fatal("fichier archivé resté après le retour arrière")
	}
	// Archive refusée : code 1, message sur la sortie d'erreur.
	errb.Reset()
	if code := run([]string{"extract", cur.Username}, strings.NewReader("pas une archive"), &out, &errb); code != 1 || errb.Len() == 0 {
		t.Fatalf("archive invalide : %d %s", code, errb.String())
	}
}
