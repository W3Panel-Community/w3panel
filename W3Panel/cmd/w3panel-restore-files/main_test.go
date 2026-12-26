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

// Copie vers un Staging (G-451) : archive lue sous un compte, extraite, mise en place, puis retour
// arrière. Le mot de passe SQL donné dans la demande n'apparaît dans aucune sortie.
func TestStagingCommands(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("refusé en root par conception")
	}
	cur, err := user.Current()
	if err != nil || !accountRe.MatchString(cur.Username) || reserved[cur.Username] {
		t.Skip("compte courant non utilisable comme compte de site")
	}
	homeRoot = t.TempDir()
	home := filepath.Join(homeRoot, cur.Username)
	write := func(p, body string) {
		t.Helper()
		p = filepath.Join(home, p)
		os.MkdirAll(filepath.Dir(p), 0o750)
		if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	const secret = "Mot-de-passe-SQL-1"
	write("htdocs/example.com/index.php", "production")
	write("htdocs/example.com/.env", "x")
	write("htdocs/example.com/config.php", "p='"+secret+"'")
	write("htdocs/staging.example.com/index.php", "ancien")
	os.MkdirAll(filepath.Join(home, ".w3panel-staging"), 0o700)
	cmd := func(want int, stdin string, args ...string) string {
		t.Helper()
		var out, errb bytes.Buffer
		if code := run(args, strings.NewReader(stdin), &out, &errb); code != want {
			t.Fatalf("%v : code %d : %s", args, code, errb.String())
		}
		if strings.Contains(out.String()+errb.String(), secret) {
			t.Fatalf("%v : mot de passe dans la sortie", args)
		}
		return out.String()
	}
	u := cur.Username
	req := `{"folder":"example.com","secrets":["` + secret + `"],"target_user":"` + u + `","target_folder":"staging.example.com"}`
	if out := cmd(0, req, "staging-scan", u); !strings.Contains(out, ".env") {
		t.Fatalf("examen : %s", out)
	}
	archive := cmd(0, req, "staging-pack", u)
	if out := cmd(0, archive, "staging-unpack", u, "staging.example.com"); !strings.Contains(out, "config.php") {
		t.Fatalf("fichier non signalé : %s", out)
	}
	read := func() string {
		b, _ := os.ReadFile(filepath.Join(home, "htdocs/staging.example.com/index.php"))
		return string(b)
	}
	if read() != "ancien" {
		t.Fatal("Staging modifié avant la mise en place")
	}
	cmd(0, "", "staging-swap", u, "staging.example.com")
	if read() != "production" {
		t.Fatalf("%q", read())
	}
	for _, p := range []string{".env", "config.php"} {
		if _, err := os.Stat(filepath.Join(home, "htdocs/staging.example.com", p)); !os.IsNotExist(err) {
			t.Errorf("%s copié", p)
		}
	}
	cmd(0, "", "staging-rollback", u, "staging.example.com")
	if read() != "ancien" {
		t.Fatalf("retour arrière : %q", read())
	}
	cmd(1, archive[:len(archive)/2], "staging-unpack", u, "staging.example.com") // archive coupée
	cmd(1, `{"inconnu":1}`, "staging-pack", u)
	cmd(1, "", "staging-swap", u, "../x")
	for _, args := range [][]string{{"staging-pack", u, "x"}, {"staging-unpack", u}, {"staging-swap", u}, {"staging-swap", u, "a", "b", "c"}, {"staging-sql", u, "a"}, {"staging-rollback", u}, {"staging-scan", "root"}} {
		cmd(2, "", args...)
	}
}
