package filemanager

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"w3panel/internal/system"
)

var ctx = context.Background()

// localRunner exécute réellement les commandes, sous l'utilisateur courant (sans sudo),
// et note l'identité demandée.
type localRunner struct {
	mu  sync.Mutex
	as  []string
	cmd []system.Cmd
}

func (l *localRunner) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	l.mu.Lock()
	l.as = append(l.as, c.As)
	l.cmd = append(l.cmd, c)
	l.mu.Unlock()
	cmd := exec.CommandContext(ctx, c.Program, c.Args...)
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	res := system.Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	if c.MaxOutput > 0 && len(res.Stdout) > c.MaxOutput {
		res.Stdout, res.Truncated = res.Stdout[:c.MaxOutput], true
	}
	if cmd.ProcessState != nil {
		res.Code = cmd.ProcessState.ExitCode()
	}
	if err != nil && cmd.ProcessState == nil {
		return res, &system.Error{Name: c.Name, Code: -1, Err: err}
	}
	ok := []int{0}
	if len(c.OKCodes) > 0 {
		ok = c.OKCodes
	}
	for _, code := range ok {
		if res.Code == code {
			return res, nil
		}
	}
	return res, &system.Error{Name: c.Name, Code: res.Code}
}

func setup(t *testing.T) (*Manager, Jail, *localRunner, string) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "web")
	os.MkdirAll(filepath.Join(home, "htdocs", "site"), 0o755)
	os.WriteFile(filepath.Join(home, "htdocs", "site", "index.php"), []byte("<?php echo 1;"), 0o644)
	os.WriteFile(filepath.Join(home, "htdocs", "site", "File10.txt"), []byte("10"), 0o644)
	os.WriteFile(filepath.Join(home, "htdocs", "site", "file2.txt"), []byte("2"), 0o644)
	// Site voisin dont le nom prolonge celui du site (défaut de préfixe du PHP).
	os.MkdirAll(filepath.Join(root, "web2"), 0o755)
	os.WriteFile(filepath.Join(root, "web2", "secret.txt"), []byte("secret"), 0o600)
	os.WriteFile(filepath.Join(root, "outside.txt"), []byte("outside"), 0o644)
	os.Symlink(filepath.Join(root, "outside.txt"), filepath.Join(home, "evil-link"))
	os.Symlink(filepath.Join(root, "web2"), filepath.Join(home, "evil-dir"))
	run := &localRunner{}
	return &Manager{Run: run, MaxTransfer: 1 << 20}, Jail{User: "web", Home: home}, run, root
}

func TestPureHelpers(t *testing.T) {
	if _, err := Components("/a/../b"); err == nil {
		t.Error(".. accepté")
	}
	if c, _ := Components("//a/./b/"); !reflect.DeepEqual(c, []string{"a", "b"}) {
		t.Error(c)
	}
	if IsWithin("/home/web", "/home/web2/x") || !IsWithin("/home/web", "/home/web/x") || !IsWithin("/home/web", "/home/web") {
		t.Error("IsWithin")
	}
	for _, bad := range []string{"", ".", "..", "a/b", "a\nb"} {
		if _, err := ValidateName(bad); err == nil {
			t.Errorf("nom %q accepté", bad)
		}
	}
	for _, bad := range []string{"u+s", "-R 777", "7777x", "88", "12345"} {
		if _, err := ValidateMode(bad); err == nil {
			t.Errorf("mode %q accepté", bad)
		}
	}
	if CopyName("a.tar.gz", false) != "a.tar_copy.gz" || CopyName("dir", true) != "dir_copy" || CopyName(".env", false) != ".env_copy" {
		t.Error("CopyName")
	}
	names := []string{"file10", "File2", "file1"}
	sort.Slice(names, func(i, j int) bool { return NaturalLess(names[i], names[j]) })
	if !reflect.DeepEqual(names, []string{"file1", "File2", "file10"}) {
		t.Error(names)
	}
	if got := ContentDisposition(`a"b;é.txt`, false); got != `attachment; filename="a_b__.txt"; filename*=UTF-8''a%22b%3B%C3%A9.txt` {
		t.Error(got)
	}
	if HTMLUnescape(HTMLEscape(`<a href="x">&'`)) != `<a href="x">&'` {
		t.Error("échappement")
	}
	if typ, inline := DownloadType("x.html"); typ != "text/plain; charset=utf-8" || !inline {
		t.Error("HTML servi autrement qu'en texte")
	}
}

func TestListingAndConfinement(t *testing.T) {
	m, j, run, _ := setup(t)
	files, err := m.Files(ctx, j, "/htdocs/site", "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Value)
	}
	if !reflect.DeepEqual(names, []string{"file2.txt", "File10.txt", "index.php"}) || files[2].ID != "/htdocs/site/index.php" || *files[2].Ext != "php" {
		t.Fatalf("%v %+v", names, files[2])
	}
	folders, _ := m.Folders(ctx, j, "/")
	var fnames []string
	for _, f := range folders {
		fnames = append(fnames, f.Value)
	}
	if !reflect.DeepEqual(fnames, []string{"evil-dir", "htdocs"}) {
		t.Fatalf("%v", fnames)
	}
	for _, id := range []string{"../web2/secret.txt", "/evil-link", "/evil-dir/secret.txt", "/htdocs/../../web2/secret.txt"} {
		if _, err := m.Read(ctx, j, id); err == nil {
			t.Errorf("%s lu hors de la racine", id)
		}
	}
	if _, err := m.Files(ctx, j, "/evil-dir", ""); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("liste d'un lien vers l'extérieur : %v", err)
	}
	for _, as := range run.as {
		if as != "web" {
			t.Fatalf("commande lancée sous %q", as)
		}
	}
	if found, _ := m.Files(ctx, j, "/", "FILE"); len(found) != 2 || found[0].ID != "/htdocs/site/file2.txt" {
		t.Fatalf("recherche : %+v", found)
	}
}

func TestReadWriteAndTransferLimit(t *testing.T) {
	m, j, _, _ := setup(t)
	bin := []byte{0, 1, 2, 255, '\n'}
	if _, err := m.Write(ctx, j, "/htdocs/site/index.php", bin); err != nil {
		t.Fatal(err)
	}
	c, err := m.Read(ctx, j, "/htdocs/site/index.php")
	if err != nil || !bytes.Equal(c.Data, bin) || c.Name != "index.php" {
		t.Fatalf("%v %v", c, err)
	}
	m.MaxTransfer = 3
	if _, err := m.Read(ctx, j, "/htdocs/site/index.php"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("limite : %v", err)
	}
	if _, err := m.Write(ctx, j, "/evil-link", []byte("x")); err == nil {
		t.Fatal("écriture à travers un lien vers l'extérieur")
	}
}

func TestEntryOperations(t *testing.T) {
	m, j, _, root := setup(t)
	site := filepath.Join(j.Home, "htdocs", "site")
	if _, err := m.MakeDir(ctx, j, "/htdocs/site", "sub"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.MakeFile(ctx, j, "/htdocs/site", "sub"); !errors.Is(err, ErrAlreadyExists) {
		t.Fatal("nom pris accepté")
	}
	e, err := m.MakeFile(ctx, j, "/htdocs/site/sub", "a & b.txt")
	if err != nil || e.Value != "a &amp; b.txt" {
		t.Fatalf("%+v %v", e, err)
	}
	if r, err := m.Rename(ctx, j, "/htdocs/site/sub/a &amp; b.txt", "c.txt"); err != nil || r.ID != "/htdocs/site/sub/c.txt" {
		t.Fatalf("renommage d'un identifiant échappé : %+v %v", r, err)
	}
	if _, err := m.Rename(ctx, j, "/htdocs/site/file2.txt", "File10.txt"); !errors.Is(err, ErrAlreadyExists) {
		t.Fatal("renommage écrasant accepté")
	}
	if e, err := m.Copy(ctx, j, "/htdocs/site/file2.txt", "/htdocs/site/sub"); err != nil || e.ID != "/htdocs/site/sub/file2_copy.txt" {
		t.Fatalf("%+v %v", e, err)
	}
	if _, err := m.Move(ctx, j, "/htdocs/site/sub", "/htdocs/site/sub"); !errors.Is(err, ErrInvalidPath) {
		t.Fatal("dossier déplacé en lui-même")
	}
	if _, err := m.Move(ctx, j, "/htdocs/site/File10.txt", "/htdocs/site/sub"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(site, "sub", "File10.txt")); err != nil {
		t.Fatal("déplacement")
	}
	if r, err := m.Permissions(ctx, j, "/htdocs/site/sub", "750"); err != nil || *r.Permissions != "750" {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(site, "sub", "c.txt")); st.Mode().Perm() != 0o750 {
		t.Fatalf("droits : %v", st.Mode())
	}
	// Suppression d'un lien : le lien disparaît, pas sa cible.
	if _, err := m.Delete(ctx, j, "/evil-link"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "outside.txt")); err != nil {
		t.Fatal("cible d'un lien supprimée")
	}
	if _, err := m.Delete(ctx, j, "/"); !errors.Is(err, ErrInvalidPath) {
		t.Fatal("racine supprimable")
	}
	if _, err := m.Delete(ctx, j, "/htdocs/site/sub"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(site, "sub")); !os.IsNotExist(err) {
		t.Fatal("dossier non supprimé")
	}
}

func TestUpload(t *testing.T) {
	m, j, _, _ := setup(t)
	e, err := m.Upload(ctx, j, "/htdocs/site", "dir/deep/up.bin", []byte("data"))
	if err != nil || e.ID != "/htdocs/site/dir/deep/up.bin" {
		t.Fatalf("%+v %v", e, err)
	}
	if b, _ := os.ReadFile(filepath.Join(j.Home, "htdocs/site/dir/deep/up.bin")); string(b) != "data" {
		t.Fatal("contenu")
	}
	for _, rel := range []string{"../x", "a/../../x", "", "/"} {
		if _, err := m.Upload(ctx, j, "/htdocs/site", rel, []byte("x")); err == nil {
			t.Errorf("%q accepté", rel)
		}
	}
	if _, err := m.Upload(ctx, j, "/evil-dir", "x.txt", []byte("x")); err == nil {
		t.Fatal("envoi à travers un lien vers l'extérieur")
	}
}

func TestArchives(t *testing.T) {
	if _, err := os.Stat(system.ProgBsdtar); err != nil {
		t.Skip("bsdtar absent (paquet libarchive-tools)")
	}
	m, j, _, _ := setup(t)
	if _, err := m.Compress(ctx, j, []string{"/htdocs/site/index.php", "/../web2/secret.txt"}, "/"); err == nil {
		t.Fatal("fichier extérieur ajouté à une archive")
	}
	if _, err := m.Compress(ctx, j, []string{"/htdocs/site/index.php", "/htdocs/site/file2.txt"}, "/"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Extract(ctx, j, "/archive.zip", "out"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(j.Home, "out", "file2.txt")); string(b) != "2" {
		t.Fatal("extraction")
	}
	if _, err := m.Extract(ctx, j, "/htdocs/site/file2.txt", "x"); !errors.Is(err, ErrUnsupportedArchive) {
		t.Fatal("type d'archive")
	}
}

func TestGzipExtract(t *testing.T) {
	m, j, _, _ := setup(t)
	cmd := exec.Command("gzip", "-k", filepath.Join(j.Home, "htdocs/site/file2.txt"))
	if err := cmd.Run(); err != nil {
		t.Skip("gzip absent")
	}
	if p, err := m.Extract(ctx, j, "/htdocs/site/file2.txt.gz", "unz"); err != nil || p != "/htdocs/site" {
		t.Fatal(p, err)
	}
	if b, _ := os.ReadFile(filepath.Join(j.Home, "htdocs/site/unz/file2.txt")); strings.TrimSpace(string(b)) != "2" {
		t.Fatal("gunzip")
	}
}

// countRunner remplace le comptage des fichiers par find (un point par fichier) par files
// points, coupés à MaxOutput comme le vrai exécuteur, et simule bsdtar ; le reste passe
// par localRunner.
type countRunner struct {
	*localRunner
	files int
}

func (c *countRunner) Run(ctx context.Context, cmd system.Cmd) (system.Result, error) {
	switch {
	case cmd.Program == system.ProgFind && slices.Contains(cmd.Args, "-printf"):
		out := []byte(strings.Repeat(".", c.files))
		res := system.Result{Stdout: out}
		if cmd.MaxOutput > 0 && len(out) > cmd.MaxOutput {
			res.Stdout, res.Truncated = out[:cmd.MaxOutput], true
		}
		return res, nil
	case cmd.Program == system.ProgBsdtar:
		return system.Result{}, nil
	}
	return c.localRunner.Run(ctx, cmd)
}

// Q5 : MaxFilesToCompress fichiers sont admis (le message annonce un maximum de 100 000),
// un de plus est refusé ; un très grand nombre aussi, malgré la sortie coupée.
func TestCompressFileLimit(t *testing.T) {
	m, j, run, _ := setup(t)
	for _, tc := range []struct {
		files   int
		refused bool
	}{
		{MaxFilesToCompress - 1, false},
		{MaxFilesToCompress, false},
		{MaxFilesToCompress + 1, true},
		{3 * MaxFilesToCompress, true},
	} {
		m.Run = &countRunner{localRunner: run, files: tc.files}
		_, err := m.Compress(ctx, j, []string{"/htdocs/site/index.php"}, "/")
		if refused := errors.Is(err, ErrTooManyFiles); refused != tc.refused || (!tc.refused && err != nil) {
			t.Errorf("%d fichiers : %v", tc.files, err)
		}
	}
}

// fakeScanner : antivirus des envois (G-223) ; signale le contenu « EICAR ».
type fakeScanner struct{ users []string }

func (f *fakeScanner) ScanUpload(_ context.Context, user string, content []byte) string {
	f.users = append(f.users, user)
	if string(content) == "EICAR" {
		return "Eicar-Test-Signature"
	}
	return ""
}

// Envoi détecté par l'antivirus : refusé avant toute écriture (ni fichier ni sous-dossier),
// signature rendue ; envoi sain écrit ; analyse sous l'identité du site.
func TestUploadScanned(t *testing.T) {
	m, j, _, _ := setup(t)
	sc := &fakeScanner{}
	m.Scanner = sc
	_, err := m.Upload(ctx, j, "/htdocs/site", "neuf/shell.php", []byte("EICAR"))
	var inf *InfectedError
	if !errors.As(err, &inf) || inf.Signature != "Eicar-Test-Signature" || !errors.Is(err, ErrInfected) {
		t.Fatalf("envoi détecté : %v", err)
	}
	if _, err := os.Stat(filepath.Join(j.Home, "htdocs/site/neuf")); !os.IsNotExist(err) {
		t.Fatal("sous-dossier créé pour un envoi refusé")
	}
	if _, err := m.Upload(ctx, j, "/htdocs/site", "sain.txt", []byte("sain")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(j.Home, "htdocs/site/sain.txt")); string(b) != "sain" || !slices.Equal(sc.users, []string{j.User, j.User}) {
		t.Fatalf("envoi sain : %q %v", b, sc.users)
	}
}

// G-416 : remplacer un fichier qui est un lien n'écrit que si la cible existe et reste dans la
// racine ; un lien cassé est refusé (dd créerait sa cible, où qu'elle soit). Stat et List
// décrivent les entrées sans suivre les liens (Link) et disent le type de leur cible (Dir).
func TestUploadThroughLinksAndInfo(t *testing.T) {
	m, j, _, root := setup(t)
	before, _ := os.ReadFile(filepath.Join(root, "outside.txt"))
	if _, err := m.Upload(ctx, j, "/", "evil-link", []byte("pwned")); err != ErrInvalidPath {
		t.Fatalf("lien vers l'extérieur : %v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(root, "outside.txt")); string(after) != string(before) {
		t.Fatal("cible extérieure écrite")
	}
	os.Symlink(filepath.Join(root, "created-outside.txt"), filepath.Join(j.Home, "dangling"))
	if _, err := m.Upload(ctx, j, "/", "dangling", []byte("pwned")); err != ErrNotFound {
		t.Fatalf("lien cassé : %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "created-outside.txt")); err == nil {
		t.Fatal("cible d'un lien cassé créée")
	}
	os.Symlink(filepath.Join(j.Home, "htdocs", "site", "file2.txt"), filepath.Join(j.Home, "inside-link"))
	if _, err := m.Upload(ctx, j, "/", "inside-link", []byte("new")); err != nil {
		t.Fatalf("lien intérieur : %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(j.Home, "htdocs", "site", "file2.txt")); string(b) != "new" {
		t.Fatalf("cible d'un lien intérieur : %q", b)
	}

	info, err := m.Stat(ctx, j, "/inside-link")
	if err != nil || !info.Link || info.Dir || info.Name != "inside-link" || info.ID != "/inside-link" {
		t.Fatalf("Stat du lien : %+v %v", info, err)
	}
	if info, err = m.Stat(ctx, j, "/htdocs/site/index.php"); err != nil || info.Link || info.Dir || info.Size != 13 || info.Mode != "0644" {
		t.Fatalf("Stat du fichier : %+v %v", info, err)
	}
	if info, err = m.Stat(ctx, j, "/"); err != nil || !info.Dir || info.Name != "/" {
		t.Fatalf("Stat de la racine : %+v %v", info, err)
	}
	if _, err = m.Stat(ctx, j, "/absent"); err != ErrNotFound {
		t.Fatalf("Stat d'une entrée absente : %v", err)
	}
	list, err := m.List(ctx, j, "/htdocs/site")
	if err != nil || len(list) != 3 || list[0].Name != "file2.txt" || list[2].Name != "index.php" || list[0].ID != "/htdocs/site/file2.txt" {
		t.Fatalf("List : %+v %v", list, err)
	}
	if _, err := m.List(ctx, j, "/htdocs/site/index.php"); err != ErrNotFound {
		t.Fatalf("List d'un fichier : %v", err)
	}
	if _, err := m.List(ctx, j, "/evil-dir"); err != ErrInvalidPath {
		t.Fatalf("List par un lien vers un autre site : %v", err)
	}
}
