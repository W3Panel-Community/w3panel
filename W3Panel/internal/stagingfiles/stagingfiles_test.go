package stagingfiles

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

const secret = "Prod-Secret-42x"

// tree écrit des fichiers sous dir ; « -> cible » : lien symbolique ; nom fini par « / » : dossier.
func tree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		switch target, link := strings.CutPrefix(body, "-> "); {
		case strings.HasSuffix(name, "/"):
			err = os.MkdirAll(p, 0o755)
		case link:
			err = os.Symlink(target, p)
		default:
			err = os.WriteFile(p, []byte(body), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// list rend « chemin=contenu » pour chaque fichier et lien de dir, trié.
func list(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.Type()&os.ModeSymlink != 0 {
			l, _ := os.Readlink(p)
			out = append(out, rel+"=-> "+l)
			return nil
		}
		b, err := os.ReadFile(p)
		out = append(out, rel+"="+string(b))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type homes struct{ prod, staging string }

func newHomes(t *testing.T) homes {
	h := homes{t.TempDir(), t.TempDir()}
	tree(t, h.prod, map[string]string{"htdocs/example.com/": ""})
	tree(t, h.staging, map[string]string{"htdocs/staging.example.com/index.php": "hello"})
	return h
}

func (h homes) live() string { return filepath.Join(h.staging, "htdocs/staging.example.com") }

func request(excludes ...string) Request {
	return Request{Folder: "example.com", Excludes: excludes, Secrets: []string{secret}, TargetUser: "staging-example", TargetFolder: "staging.example.com"}
}

// transfer : lecture et extraction, dossier de travail neuf.
func (h homes) transfer(t *testing.T, req Request) (*Report, error) {
	t.Helper()
	os.RemoveAll(WorkDir(h.staging))
	if err := os.Mkdir(WorkDir(h.staging), 0o700); err != nil {
		t.Fatal(err)
	}
	r, w := io.Pipe()
	go func() { w.CloseWithError(Pack(w, h.prod, "example", req)) }()
	rep, err := Unpack(r, h.staging, "staging-example", "staging.example.com")
	r.CloseWithError(errors.New("lecteur parti"))
	return rep, err
}

// production : un site qui porte tout ce qui ne doit pas être copié.
var production = map[string]string{
	"index.php": "<?php", ".env": "DB_PASSWORD=x", ".env.example": "DB_PASSWORD=", ".env.production": "x",
	"api/.env.local": "x", "api/run.php": "api", ".git/config": "git", "lib/pkg/.git/HEAD": "git", ".claude/settings.json": "c",
	"wp-config.php": "conf", "blog/wp-config.php": "conf", "config/db.php": "pass='" + secret + "'", "config/app.php": "app",
	"venv/pyvenv.cfg": "home=/usr", "venv/bin/pip": "#!/home/example/venv", "uploads/2026/a.jpg": "img", "uploads-old/b.jpg": "img",
	"empty/": "", "public/storage": "-> /home/example/htdocs/example.com/uploads", "rel": "-> api/run.php",
	"escape": "-> /etc/passwd", "other": "-> ../../../otheruser/x",
}

// §4 du plan : rien de ce qui est écarté ne passe, à aucun niveau ; le reste arrive.
func TestCopyLeavesOutProtectedEntries(t *testing.T) {
	h := newHomes(t)
	site := filepath.Join(h.prod, "htdocs/example.com")
	tree(t, site, production)
	before := list(t, site)
	rep, err := h.transfer(t, request("uploads"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Swap(h.staging, "staging.example.com", "public"); err != nil {
		t.Fatal(err)
	}
	want := []string{".env.example=DB_PASSWORD=", "api/run.php=api", "config/app.php=app", "index.php=<?php",
		"public/storage=-> /home/staging-example/htdocs/staging.example.com/uploads", "rel=-> api/run.php", "uploads-old/b.jpg=img"}
	if got := list(t, h.live()); !slices.Equal(got, want) {
		t.Fatalf("copie :\n%s\nattendu :\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if fi, err := os.Stat(filepath.Join(h.live(), "empty")); err != nil || !fi.IsDir() {
		t.Fatalf("dossier vide : %v", err)
	}
	if !slices.Equal(rep.Env, []string{".env", ".env.production", "api/.env.local"}) || !slices.Equal(rep.Secrets, []string{"config/db.php"}) || len(rep.Links) != 2 {
		t.Fatalf("compte rendu : %+v", rep)
	}
	if got := list(t, site); !slices.Equal(got, before) {
		t.Fatal("production modifiée")
	}
}

// Actualisation : ce qui n'est pas copié et existe sur le Staging y reste ; le reste est remplacé.
func TestRefreshKeepsStagingEntries(t *testing.T) {
	h := newHomes(t)
	tree(t, filepath.Join(h.prod, "htdocs/example.com"), production)
	tree(t, h.live(), map[string]string{
		".env": "STAGING", "gone/deep/.env": "STAGING2", ".git/HEAD": "s", "wp-config.php": "staging conf", "config/db.php": "staging db",
		"venv/pyvenv.cfg": "s", "venv/bin/pip": "s", "uploads/mine.jpg": "s", "old.php": "supprimé en production", "index.php": "modifié"})
	os.Chmod(filepath.Join(h.live(), "wp-config.php"), 0o600)
	if _, err := h.transfer(t, request("uploads")); err != nil {
		t.Fatal(err)
	}
	if _, err := Swap(h.staging, "staging.example.com", ""); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(list(t, h.live()), "\n")
	for _, w := range []string{".env=STAGING", "gone/deep/.env=STAGING2", ".git/HEAD=s", "wp-config.php=staging conf", "config/db.php=staging db",
		"venv/bin/pip=s", "uploads/mine.jpg=s", "index.php=<?php", "config/app.php=app"} {
		if !slices.Contains(strings.Split(got, "\n"), w) {
			t.Errorf("absent : %s", w)
		}
	}
	if strings.Contains(got, "old.php") || strings.Contains(got, "a.jpg") {
		t.Errorf("reste ou exclusion copiée :\n%s", got)
	}
	if fi, _ := os.Stat(filepath.Join(h.live(), "wp-config.php")); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode de wp-config.php : %v", fi.Mode())
	}
}

// Retour arrière : le Staging revient à l'identique, même relancé ou coupé entre deux renommages.
func TestRollbackRestoresStaging(t *testing.T) {
	h := newHomes(t)
	tree(t, filepath.Join(h.prod, "htdocs/example.com"), production)
	tree(t, h.live(), map[string]string{".env": "STAGING", "a/b.php": "b"})
	before := list(t, h.live())
	check := func(step string) {
		t.Helper()
		for range 2 { // rejouable
			if err := Rollback(h.staging, "staging.example.com"); err != nil {
				t.Fatalf("%s : %v", step, err)
			}
		}
		if got := list(t, h.live()); !slices.Equal(got, before) {
			t.Fatalf("%s : %v", step, got)
		}
	}
	if _, err := h.transfer(t, request()); err != nil {
		t.Fatal(err)
	}
	check("avant l'échange")
	if _, err := Swap(h.staging, "staging.example.com", ""); err != nil {
		t.Fatal(err)
	}
	// Échange non réglé : ni extraction ni nouvel échange n'effacent l'ancien dossier.
	if _, err := Unpack(strings.NewReader(""), h.staging, "staging-example", "staging.example.com"); !errors.Is(err, ErrPending) {
		t.Fatalf("extraction : %v", err)
	}
	if _, err := Swap(h.staging, "staging.example.com", ""); !errors.Is(err, ErrPending) {
		t.Fatalf("échange : %v", err)
	}
	check("après l'échange")
	// Coupure entre les deux renommages : l'ancien dossier est de côté, rien à sa place.
	if err := os.Rename(h.live(), filepath.Join(WorkDir(h.staging), previousName)); err != nil {
		t.Fatal(err)
	}
	check("coupure")
}

// Flux coupé, piégé ou suivi d'un membre de trop : refusé, le site n'est pas touché.
func TestUnpackRefusesBadStreams(t *testing.T) {
	h := newHomes(t)
	tree(t, filepath.Join(h.prod, "htdocs/example.com"), map[string]string{"a.txt": strings.Repeat("a", 5000), "b.txt": "b"})
	var buf bytes.Buffer
	if err := Pack(&buf, h.prod, "example", request()); err != nil {
		t.Fatal(err)
	}
	full := buf.Bytes()
	for name, stream := range map[string][]byte{"vide": nil, "coupé": full[:3000], "sans fin": full[:len(full)-1024], "sans compte rendu": full[:len(full)-3*512-1024],
		"nom piégé": bytes.Replace(full, []byte("site/b.txt"), []byte("../../b.tx"), 1)} {
		os.RemoveAll(WorkDir(h.staging))
		os.Mkdir(WorkDir(h.staging), 0o700)
		if _, err := Unpack(bytes.NewReader(stream), h.staging, "staging-example", "staging.example.com"); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
	if got := list(t, h.live()); !slices.Equal(got, []string{"index.php=hello"}) {
		t.Fatalf("site modifié : %v", got)
	}
}

// Droits plafonnés à 640 et 750, bits spéciaux retirés, exécution gardée.
func TestModes(t *testing.T) {
	h := newHomes(t)
	site := filepath.Join(h.prod, "htdocs/example.com")
	tree(t, site, map[string]string{"open.php": "x", "run.sh": "x", "private.key": "x", "d/x": "x"})
	for name, m := range map[string]os.FileMode{"open.php": 0o666, "run.sh": 0o777 | os.ModeSetuid, "private.key": 0o600, "d": 0o777} {
		os.Chmod(filepath.Join(site, name), m)
	}
	if _, err := h.transfer(t, request()); err != nil {
		t.Fatal(err)
	}
	if _, err := Swap(h.staging, "staging.example.com", ""); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string]os.FileMode{"open.php": 0o640, "run.sh": 0o750, "private.key": 0o600, "d": 0o750} {
		if fi, err := os.Stat(filepath.Join(h.live(), name)); err != nil || fi.Mode()&(os.ModePerm|os.ModeSetuid) != m {
			t.Errorf("%s : %v %v", name, fi.Mode(), err)
		}
	}
}

// Mot de passe à cheval sur deux blocs d'un gros fichier ; gros fichier ordinaire copié entier.
func TestSecretInLargeFile(t *testing.T) {
	h := newHomes(t)
	site := filepath.Join(h.prod, "htdocs/example.com")
	big := bytes.Repeat([]byte("0123456789abcdef"), (memoryFile+4096)/16)
	os.WriteFile(filepath.Join(site, "big.bin"), big, 0o644)
	for i, at := range []int{0, 1<<20 + len(secret) - 5, 2<<20 + 3, len(big) - len(secret)} {
		b := bytes.Clone(big)
		copy(b[at:], secret)
		os.WriteFile(filepath.Join(site, "dump"+string(rune('0'+i))), b, 0o644)
	}
	rep, err := h.transfer(t, request())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Secrets) != 4 || rep.Files != 1 {
		t.Fatalf("%+v", rep)
	}
	if b, _ := os.ReadFile(filepath.Join(WorkDir(h.staging), filesName, "big.bin")); !bytes.Equal(b, big) {
		t.Fatal("gros fichier différent")
	}
}

// Dossiers à exclure : seuls des chemins relatifs simples sont acceptés.
func TestCleanExcludes(t *testing.T) {
	got, err := CleanExcludes([]string{" uploads/ ", "a//b", "./c", "uploads", "", "été/x"})
	if err != nil || !slices.Equal(got, []string{"uploads", "a/b", "c", "été/x"}) {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"/etc", "../x", "a/../b", "a/..", ".", "./", "*.log", "a?", "[ab]", "a\\b", "a\nb", "a\x00", "\xff", strings.Repeat("a", 2000)} {
		if _, err := CleanExcludes([]string{bad}); !errors.Is(err, ErrExclude) {
			t.Errorf("%q accepté", bad)
		}
	}
	many := make([]string, 51)
	for i := range many {
		many[i] = strings.Repeat("d", i+1)
	}
	if _, err := CleanExcludes(many); !errors.Is(err, ErrExclude) {
		t.Error("51 dossiers acceptés")
	}
	if _, err := CleanExcludes(many[:50]); err != nil {
		t.Error(err)
	}
}

// Examen avant la création : fichiers .env, dossiers sur deux niveaux, taille sans les exclusions.
func TestScan(t *testing.T) {
	h := newHomes(t)
	site := filepath.Join(h.prod, "htdocs/example.com")
	tree(t, site, map[string]string{".env": "x", "a/b/c/d.txt": "1234", "a/.env.local": "x", "node_modules/x.js": "123456", "venv/pyvenv.cfg": "", ".git/x": ""})
	rep, err := Scan(h.prod, request("node_modules"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rep.Env, []string{".env", "a/.env.local"}) || !slices.Equal(rep.Folders, []string{"a", "a/b"}) || rep.Files != 1 || rep.Bytes != 4 {
		t.Fatalf("%+v", rep)
	}
	tree(t, site, map[string]string{"pyvenv.cfg": ""})
	if _, err := Scan(h.prod, request()); !errors.Is(err, ErrVenv) {
		t.Fatalf("site dans un environnement virtuel : %v", err)
	}
	for _, folder := range []string{"", "..", "a/b", "-x"} {
		if _, err := Scan(h.prod, Request{Folder: folder}); err == nil {
			t.Errorf("dossier %q accepté", folder)
		}
	}
}

// Entrées spéciales ou illisibles : la copie va au bout sans elles.
func TestSpecialAndUnreadableEntries(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lit tout")
	}
	h := newHomes(t)
	site := filepath.Join(h.prod, "htdocs/example.com")
	tree(t, site, map[string]string{"ok.txt": "ok", "closed.txt": "x", "closed/x": "x"})
	syscall.Mkfifo(filepath.Join(site, "fifo"), 0o600)
	os.Chmod(filepath.Join(site, "closed.txt"), 0)
	os.Chmod(filepath.Join(site, "closed"), 0)
	t.Cleanup(func() { os.Chmod(filepath.Join(site, "closed"), 0o700) })
	rep, err := h.transfer(t, request())
	if err != nil {
		t.Fatal(err)
	}
	if slices.Sort(rep.Unreadable); !slices.Equal(rep.Unreadable, []string{"closed", "closed.txt"}) || rep.Files != 1 {
		t.Fatalf("%+v", rep)
	}
}

// Une place prise par un fichier en production : l'échange est refusé, rien n'est perdu.
func TestSwapRefusesLosingKeptEntry(t *testing.T) {
	h := newHomes(t)
	tree(t, filepath.Join(h.prod, "htdocs/example.com"), map[string]string{"conf": "un fichier"})
	tree(t, h.live(), map[string]string{"conf/.env": "STAGING"})
	before := list(t, h.live())
	if _, err := h.transfer(t, request()); err != nil {
		t.Fatal(err)
	}
	if _, err := Swap(h.staging, "staging.example.com", ""); err == nil {
		t.Fatal("échange accepté")
	}
	if got := list(t, h.live()); !slices.Equal(got, before) {
		t.Fatalf("site modifié : %v", got)
	}
}

func TestStripDefiners(t *testing.T) {
	long := "INSERT INTO t VALUES ('" + strings.Repeat("x", 200<<10) + "/*!50013 DEFINER=`a`@`%` SQL SECURITY DEFINER */');\n"
	in := long + "/*!50003 CREATE*/ /*!50017 DEFINER=`u`@`%`*/ /*!50003 TRIGGER tr BEFORE INSERT */;;\n" +
		"/*!50013 DEFINER=`u`@`localhost` SQL SECURITY DEFINER */\n" + "('/*!50013 DEFINER=`x`@`%` SQL SECURITY */')\nfin sans saut"
	want := long + "/*!50003 CREATE*/ /*!50003 TRIGGER tr BEFORE INSERT */;;\n" + "/*!50013 SQL SECURITY DEFINER */\n" +
		"('/*!50013 DEFINER=`x`@`%` SQL SECURITY */')\nfin sans saut"
	var out bytes.Buffer
	if err := StripDefinersStream(strings.NewReader(in), &out); err != nil || out.String() != want {
		t.Fatalf("%v\n%s", err, out.String()[len(long):])
	}
	for _, n := range []string{"../a.sql.gz", "a.sql", "/x/a.sql.gz"} {
		if err := StripDefiners(t.TempDir(), n, "b.sql.gz"); err == nil {
			t.Errorf("%s accepté", n)
		}
	}
}
