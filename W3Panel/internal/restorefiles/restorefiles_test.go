package restorefiles

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// member : entrée d'une archive fabriquée pour les tests.
type member struct {
	name, body, link string
	typ              byte
	mode             int64
}

// archive construit une archive tar en mémoire.
func archive(t *testing.T, members ...member) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, m := range members {
		h := &tar.Header{Name: m.name, Typeflag: m.typ, Mode: m.mode, Linkname: m.link, ModTime: time.Unix(1_700_000_000, 0)}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Mode == 0 {
			h.Mode = 0o640
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(m.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(m.body))
		}
	}
	tw.Close()
	return &buf
}

// site : dossier personnel de test (/tmp/…/home/shop) avec son contenu actuel.
func site(t *testing.T) (root, home string) {
	t.Helper()
	root = t.TempDir()
	home = filepath.Join(root, "home", "shop")
	for _, d := range []string{"htdocs/shop.test", ".ssh", "logs", "tmp", "backups/databases", "extra"} {
		os.MkdirAll(filepath.Join(home, d), 0o750)
	}
	os.WriteFile(filepath.Join(home, "htdocs/shop.test/index.php"), []byte("actuel"), 0o640)
	os.WriteFile(filepath.Join(home, "htdocs/shop.test/new.php"), []byte("ajouté après la sauvegarde"), 0o640)
	os.WriteFile(filepath.Join(home, ".ssh/authorized_keys"), []byte("clé actuelle"), 0o600)
	os.WriteFile(filepath.Join(home, ".bashrc"), []byte("actuel"), 0o640)
	return root, home
}

// goodArchive : archive telle que w3panel-rclone site la produit.
func goodArchive(t *testing.T) *bytes.Buffer {
	return archive(t,
		member{name: "home/shop/", typ: tar.TypeDir, mode: 0o750},
		member{name: "home/shop/htdocs/", typ: tar.TypeDir, mode: 0o750},
		member{name: "home/shop/htdocs/shop.test/", typ: tar.TypeDir, mode: 0o770},
		member{name: "home/shop/htdocs/shop.test/index.php", body: "archivé", mode: 0o4770},
		member{name: "home/shop/htdocs/shop.test/same.php", typ: tar.TypeLink, link: "home/shop/htdocs/shop.test/index.php"},
		member{name: "home/shop/htdocs/shop.test/current", typ: tar.TypeSymlink, link: "index.php"},
		member{name: "home/shop/htdocs/shop.test/abs", typ: tar.TypeSymlink, link: "/home/shop/htdocs/shop.test/index.php"},
		member{name: "home/shop/htdocs/shop.test/out", typ: tar.TypeSymlink, link: "../../../../etc/passwd"},
		member{name: "home/shop/htdocs/shop.test/etc", typ: tar.TypeSymlink, link: "/etc"},
		member{name: "home/shop/htdocs/shop.test/fifo", typ: tar.TypeFifo},
		member{name: "home/shop/.bashrc", body: "archivé"},
		member{name: "home/shop/.ssh/authorized_keys", body: "clé archivée"},
		member{name: "home/shop/backups/databases/shop-db/2026-11-14/shop-db_1763100000.sql.gz", body: "dump"},
		member{name: "home/shop/site-settings.json", body: `{"domainName":"shop.test"}`},
		member{name: "home/shop/site-vhost", body: "server {}"},
		member{name: "etc/nginx/sites-enabled/shop.test.conf", body: "server {}"},
	)
}

func TestExtractSiteArchive(t *testing.T) {
	_, home := site(t)
	rep, err := Extract(goodArchive(t), home, "shop")
	if err != nil {
		t.Fatal(err)
	}
	files := filepath.Join(home, StagingName, FilesName)
	if b, _ := os.ReadFile(filepath.Join(files, "htdocs/shop.test/index.php")); string(b) != "archivé" {
		t.Fatalf("index.php : %q", b)
	}
	fi, _ := os.Stat(filepath.Join(files, "htdocs/shop.test/index.php"))
	if fi.Mode() != 0o770 {
		t.Errorf("mode %v : setuid conservé ou droits perdus", fi.Mode())
	}
	if fi, _ := os.Stat(filepath.Join(files, "htdocs/shop.test")); fi.Mode().Perm() != 0o770 {
		t.Errorf("mode du dossier : %v", fi.Mode())
	}
	if l, _ := os.Readlink(filepath.Join(files, "htdocs/shop.test/current")); l != "index.php" {
		t.Errorf("lien interne : %q", l)
	}
	if l, _ := os.Readlink(filepath.Join(files, "htdocs/shop.test/abs")); l != "/home/shop/htdocs/shop.test/index.php" {
		t.Errorf("lien absolu dans le site : %q", l)
	}
	a, _ := os.Stat(filepath.Join(files, "htdocs/shop.test/index.php"))
	b, _ := os.Stat(filepath.Join(files, "htdocs/shop.test/same.php"))
	if !os.SameFile(a, b) {
		t.Error("lien physique interne non recréé")
	}
	for _, p := range []string{"htdocs/shop.test/out", "htdocs/shop.test/etc", "htdocs/shop.test/fifo", "site-vhost", "site-settings.json"} {
		if _, err := os.Lstat(filepath.Join(files, p)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s créé", p)
		}
	}
	want := []string{"htdocs/shop.test/out -> ../../../../etc/passwd", "htdocs/shop.test/etc -> /etc", "htdocs/shop.test/fifo (special file)"}
	if strings.Join(rep.Refused, "|") != strings.Join(want, "|") {
		t.Errorf("refusés : %q", rep.Refused)
	}
	if strings.Join(rep.Ignored, "|") != "etc/nginx/sites-enabled/shop.test.conf" || rep.Vhost != "server {}" || rep.Settings != `{"domainName":"shop.test"}` {
		t.Errorf("compte rendu : %+v", rep)
	}
	if strings.Join(rep.Dumps, "|") != "backups/databases/shop-db/2026-11-14/shop-db_1763100000.sql.gz" {
		t.Errorf("dumps : %q", rep.Dumps)
	}
	if fi, _ := os.Stat(filepath.Join(home, StagingName)); fi.Mode().Perm() != 0o700 {
		t.Errorf("dossier de travail : %v", fi.Mode())
	}
	// Le dossier personnel n'est pas touché avant Swap.
	if b, _ := os.ReadFile(filepath.Join(home, "htdocs/shop.test/index.php")); string(b) != "actuel" {
		t.Fatal("fichier actuel modifié par l'extraction")
	}
}

// Archives piégées : refusées sans rien écrire hors du dossier de travail.
func TestExtractRejectsMaliciousArchives(t *testing.T) {
	cases := map[string][]member{
		"chemin absolu":           {{name: "/home/shop/htdocs/x", body: "x"}},
		"remontée":                {{name: "home/shop/../../outside", body: "x"}},
		"remontée au milieu":      {{name: "home/shop/htdocs/../../other/x", body: "x"}},
		"lien puis fichier":       {{name: "home/shop/htdocs/", typ: tar.TypeDir}, {name: "home/shop/htdocs/l", typ: tar.TypeSymlink, link: "/home/shop"}, {name: "home/shop/htdocs/l/pwned", body: "x"}},
		"lien interne puis écrit": {{name: "home/shop/a", typ: tar.TypeSymlink, link: "htdocs"}, {name: "home/shop/a/pwned", body: "x"}},
		"lien physique sortant":   {{name: "home/shop/passwd", typ: tar.TypeLink, link: "etc/passwd"}},
		"lien physique absolu":    {{name: "home/shop/passwd", typ: tar.TypeLink, link: "/etc/passwd"}},
		"lien physique remontant": {{name: "home/shop/passwd", typ: tar.TypeLink, link: "home/shop/../../etc/passwd"}},
		"lien physique vers lien": {{name: "home/shop/l", typ: tar.TypeSymlink, link: "htdocs"}, {name: "home/shop/h", typ: tar.TypeLink, link: "home/shop/l"}},
		"dossier puis fichier":    {{name: "home/shop/d/", typ: tar.TypeDir}, {name: "home/shop/d", body: "x"}},
		"fichier puis dossier":    {{name: "home/shop/f", body: "x"}, {name: "home/shop/f/", typ: tar.TypeDir}},
		"sous un fichier":         {{name: "home/shop/f", body: "x"}, {name: "home/shop/f/x", body: "x"}},
	}
	for name, members := range cases {
		t.Run(name, func(t *testing.T) {
			root, home := site(t)
			_, err := Extract(archive(t, members...), home, "shop")
			if !errors.Is(err, ErrUnsafe) {
				t.Fatalf("erreur %v", err)
			}
			for _, p := range []string{filepath.Join(root, "outside"), filepath.Join(root, "home/other/x"), filepath.Join(home, "htdocs/pwned"), filepath.Join(home, "pwned")} {
				if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s écrit", p)
				}
			}
		})
	}
}

// Une archive sans fichier du site (autre utilisateur, vide) est refusée : rien ne serait
// remplacé, et le site d'un autre ne doit pas être pris pour celui-ci.
func TestExtractEmptyOrOtherSite(t *testing.T) {
	_, home := site(t)
	for _, a := range []*bytes.Buffer{archive(t), archive(t, member{name: "home/other/htdocs/x", body: "x"}), archive(t, member{name: "home/shop/", typ: tar.TypeDir})} {
		if _, err := Extract(a, home, "shop"); !errors.Is(err, ErrEmpty) {
			t.Errorf("erreur %v", err)
		}
	}
	// Archive tronquée, au milieu d'un bloc ou sur une limite de bloc (sans la marque de fin).
	b := goodArchive(t).Bytes()
	for _, n := range []int{len(b)/2 + 100, len(b) / 2 / 512 * 512, len(b) - 1024} {
		if _, err := Extract(bytes.NewReader(b[:n]), home, "shop"); err == nil {
			t.Errorf("archive tronquée à %d/%d octets acceptée", n, len(b))
		}
	}
}

// Un dossier de travail laissé par une restauration interrompue est recréé vide, sans suivre
// un lien posé à sa place.
func TestExtractResetsStaging(t *testing.T) {
	root, home := site(t)
	outside := filepath.Join(root, "outside")
	os.Mkdir(outside, 0o700)
	os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0o600)
	os.Symlink(outside, filepath.Join(home, StagingName))
	if _, err := Extract(goodArchive(t), home, "shop"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Fatal("dossier cible du lien vidé")
	}
	if fi, _ := os.Lstat(filepath.Join(home, StagingName)); !fi.IsDir() {
		t.Fatal("dossier de travail non recréé")
	}
}

func TestSwapReplacesTopLevelEntries(t *testing.T) {
	_, home := site(t)
	if _, err := Extract(goodArchive(t), home, "shop"); err != nil {
		t.Fatal(err)
	}
	rep, err := Swap(home)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rep.Replaced, ",") != ".bashrc,htdocs" || strings.Join(rep.Kept, ",") != ".ssh,backups" {
		t.Fatalf("%+v", rep)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "htdocs/shop.test/index.php")); string(b) != "archivé" {
		t.Errorf("htdocs non remplacé : %q", b)
	}
	if _, err := os.Stat(filepath.Join(home, "htdocs/shop.test/new.php")); !errors.Is(err, os.ErrNotExist) {
		t.Error("fichier ajouté après la sauvegarde resté dans htdocs")
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".ssh/authorized_keys")); string(b) != "clé actuelle" {
		t.Errorf(".ssh remplacé : %q", b)
	}
	for _, d := range []string{"extra", "logs", "tmp", "backups/databases"} {
		if _, err := os.Stat(filepath.Join(home, d)); err != nil {
			t.Errorf("%s retiré", d)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "backups/databases/shop-db")); !errors.Is(err, os.ErrNotExist) {
		t.Error("dumps archivés copiés dans backups (dossier protégé)")
	}
	if b, _ := os.ReadFile(filepath.Join(home, StagingName, PreviousName, "htdocs/shop.test/index.php")); string(b) != "actuel" {
		t.Error("ancienne version non mise de côté")
	}
	// Les dumps restent lisibles dans le dossier de travail pour le rechargement des bases.
	if _, err := os.Stat(filepath.Join(home, StagingName, FilesName, "backups/databases/shop-db/2026-11-14/shop-db_1763100000.sql.gz")); err != nil {
		t.Error(err)
	}
}

// Échec au milieu du remplacement : les entrées déjà remplacées reviennent.
func TestSwapRollsBack(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root contourne les droits")
	}
	_, home := site(t)
	if _, err := Extract(goodArchive(t), home, "shop"); err != nil {
		t.Fatal(err)
	}
	// « zzz », dernière entrée : un dossier sans droit d'écriture ne peut pas changer de
	// dossier parent (son « .. » change), donc files/zzz ne peut pas être mis en place.
	files := filepath.Join(home, StagingName, FilesName)
	os.Mkdir(filepath.Join(files, "zzz"), 0o500)
	defer os.Chmod(filepath.Join(files, "zzz"), 0o700)
	os.MkdirAll(filepath.Join(home, "zzz", "busy"), 0o700)
	if _, err := Swap(home); err == nil {
		t.Fatal("échec non signalé")
	}
	if b, _ := os.ReadFile(filepath.Join(home, "htdocs/shop.test/index.php")); string(b) != "actuel" {
		t.Errorf("htdocs non rétabli : %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".bashrc")); string(b) != "actuel" {
		t.Errorf(".bashrc non rétabli : %q", b)
	}
	if _, err := os.Stat(filepath.Join(home, "zzz/busy")); err != nil {
		t.Error("zzz perdu")
	}
	if b, _ := os.ReadFile(filepath.Join(files, "htdocs/shop.test/index.php")); string(b) != "archivé" {
		t.Errorf("version archivée perdue : %q", b)
	}
}

// G-267 (LP-AUDIT-147) : un chemin exclu de la sauvegarde (absent de l'archive) est remis en
// place depuis l'ancien arbre au lieu de disparaître avec htdocs ; un chemin que l'archive
// apporte est gardé dans sa version archivée ; un motif, un chemin qui remonte ou une entrée de
// premier niveau entière sont ignorés.
func TestSwapPutsBackExcludedPaths(t *testing.T) {
	_, home := site(t)
	uploads := filepath.Join(home, "htdocs/shop.test/uploads")
	os.MkdirAll(uploads, 0o750)
	os.WriteFile(filepath.Join(uploads, "photo.jpg"), []byte("envoi"), 0o640)
	if _, err := Extract(goodArchive(t), home, "shop"); err != nil {
		t.Fatal(err)
	}
	rep, err := Swap(home, "htdocs/shop.test/uploads", "htdocs/shop.test/index.php", "htdocs/*/cache", "../etc", "extra")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(uploads, "photo.jpg")); err != nil || string(b) != "envoi" {
		t.Fatalf("envoi perdu : %q %v", b, err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "htdocs/shop.test/index.php")); string(b) != "archivé" {
		t.Errorf("version archivée remplacée par l'ancienne : %q", b)
	}
	if strings.Join(rep.Excluded, ",") != "htdocs/shop.test/uploads" {
		t.Fatalf("chemins remis : %v", rep.Excluded)
	}
}

// OPS-04 (G-374) : après un échange complet (chemin exclu remis compris), Rollback rend le
// dossier personnel tel qu'avant : entrées d'origine remises, entrées de l'archive rangées dans
// files, chemin exclu rendu à son arbre ; previous et le journal sont retirés ; une seconde
// fois, rien à faire.
func TestRollbackAfterSwap(t *testing.T) {
	_, home := site(t)
	uploads := filepath.Join(home, "htdocs/shop.test/uploads")
	os.MkdirAll(uploads, 0o750)
	os.WriteFile(filepath.Join(uploads, "photo.jpg"), []byte("envoi"), 0o640)
	if _, err := Extract(goodArchive(t), home, "shop"); err != nil {
		t.Fatal(err)
	}
	if _, err := Swap(home, "htdocs/shop.test/uploads"); err != nil {
		t.Fatal(err)
	}
	rep, err := Rollback(home)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rep.PutBack, ",") != "htdocs,.bashrc" || strings.Join(rep.Removed, ",") != "htdocs,.bashrc" {
		t.Errorf("compte rendu : %+v", rep)
	}
	for f, want := range map[string]string{"htdocs/shop.test/index.php": "actuel", "htdocs/shop.test/new.php": "ajouté après la sauvegarde",
		".bashrc": "actuel", "htdocs/shop.test/uploads/photo.jpg": "envoi"} {
		if b, _ := os.ReadFile(filepath.Join(home, f)); string(b) != want {
			t.Errorf("%s : %q", f, b)
		}
	}
	staging := StagingDir(home)
	if b, _ := os.ReadFile(filepath.Join(staging, FilesName, "htdocs/shop.test/index.php")); string(b) != "archivé" {
		t.Errorf("version archivée non rangée : %q", b)
	}
	for _, n := range []string{PreviousName, ManifestName} {
		if _, err := os.Lstat(filepath.Join(staging, n)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s resté", n)
		}
	}
	if rep, err := Rollback(home); err != nil || len(rep.PutBack)+len(rep.Removed) != 0 {
		t.Errorf("seconde fois : %+v %v", rep, err)
	}
}

// OPS-04 (G-374) : échange coupé entre deux renommages (journal écrit, renommage pas fait, ou
// fait à moitié) : Rollback part de l'état réel et remet chaque entrée d'origine.
func TestRollbackAfterCut(t *testing.T) {
	_, home := site(t)
	if _, err := Extract(goodArchive(t), home, "shop"); err != nil {
		t.Fatal(err)
	}
	staging := StagingDir(home)
	previous := filepath.Join(staging, PreviousName)
	os.Mkdir(previous, 0o700)
	// htdocs mis de côté, version archivée pas encore en place ; .bashrc noté mais pas déplacé.
	os.Rename(filepath.Join(home, "htdocs"), filepath.Join(previous, "htdocs"))
	(&manifest{Saved: []string{"htdocs", ".bashrc"}, Added: []string{"htdocs"}}).write(staging)
	if _, err := Rollback(home); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{"htdocs/shop.test/index.php": "actuel", ".bashrc": "actuel"} {
		if b, _ := os.ReadFile(filepath.Join(home, f)); string(b) != want {
			t.Errorf("%s : %q", f, b)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(staging, FilesName, "htdocs/shop.test/index.php")); string(b) != "archivé" {
		t.Errorf("version archivée perdue : %q", b)
	}
	// Coupure avant l'écriture du journal : les entrées trouvées dans previous reviennent.
	os.Mkdir(previous, 0o700)
	os.Rename(filepath.Join(home, ".bashrc"), filepath.Join(previous, ".bashrc"))
	if _, err := Rollback(home); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".bashrc")); string(b) != "actuel" {
		t.Errorf(".bashrc : %q", b)
	}
}

// OPS-04 (G-374) : une restauration non réglée (previous encore là) bloque la suivante : ni
// Extract ni Swap n'effacent ses anciennes entrées ni son journal.
func TestPendingRestoreBlocksTheNext(t *testing.T) {
	_, home := site(t)
	if _, err := Extract(goodArchive(t), home, "shop"); err != nil {
		t.Fatal(err)
	}
	staging := StagingDir(home)
	os.MkdirAll(filepath.Join(staging, PreviousName, "htdocs"), 0o700)
	os.WriteFile(filepath.Join(staging, ManifestName), []byte(`{"saved":["htdocs"]}`), 0o600)
	if _, err := Swap(home); !errors.Is(err, ErrPending) {
		t.Fatalf("Swap : %v", err)
	}
	if _, err := Extract(goodArchive(t), home, "shop"); !errors.Is(err, ErrPending) {
		t.Fatalf("Extract : %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(staging, ManifestName)); string(b) != `{"saved":["htdocs"]}` {
		t.Errorf("journal touché : %s", b)
	}
	if _, err := os.Stat(filepath.Join(staging, PreviousName, "htdocs")); err != nil {
		t.Error("anciennes entrées effacées")
	}
}
