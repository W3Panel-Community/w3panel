package rootop

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// avHost : machine d'essai avec le site « example » (compte de l'utilisateur qui lance les
// tests, pour que ses fichiers lui appartiennent), son compte SSH « exssh » et un autre site
// « other ». Le dossier du site est FSRoot/home/example.
type avHost struct {
	*Host
	home    string
	chowned [][3]int
	clock   time.Time
}

func newAVHost(t *testing.T) *avHost {
	t.Helper()
	uid, gid := os.Getuid(), os.Getgid()
	if !ordinary(uid) || !ordinary(gid) || uid == 4242 || gid == 4343 {
		t.Skipf("essai à lancer sous un compte ordinaire (uid %d, gid %d)", uid, gid)
	}
	dir := t.TempDir()
	passwd, group := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	os.WriteFile(passwd, []byte(fmt.Sprintf("root:x:0:0::/root:/bin/bash\nexample:x:%d:%d::/home/example:/bin/bash\nexssh:x:4242:%d::/home/exssh:/bin/bash\nother:x:4343:4343::/home/other:/bin/bash\n", uid, gid, gid)), 0o644)
	os.WriteFile(group, []byte(fmt.Sprintf("root:x:0:\nexample:x:%d:\nother:x:4343:\nw3panel-sites:x:121:example,exssh,other\n", gid)), 0o644)
	root := filepath.Join(dir, "racine")
	h := &avHost{clock: time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)}
	h.Host = &Host{PasswdFile: passwd, GroupFile: group, FSRoot: root,
		Now:    func() time.Time { return h.clock },
		Fchown: func(fd, uid, gid int) error { h.chowned = append(h.chowned, [3]int{fd, uid, gid}); return nil }}
	h.home = filepath.Join(root, "home/example")
	for _, d := range []string{"htdocs/a.test/up", "tmp", "logs"} {
		if err := os.MkdirAll(filepath.Join(h.home, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	os.MkdirAll(filepath.Join(root, "var/lib/w3panel"), 0o755)
	return h
}

func (h *avHost) write(t *testing.T, rel, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(h.home, rel)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

// run lance « antivirus » et rend son code, sa sortie et son erreur.
func (h *avHost) run(args ...string) (int, string, error) {
	var out bytes.Buffer
	code, err := h.Antivirus(args, &out)
	return code, out.String(), err
}

func (h *avHost) quarantine(t *testing.T, rel string) QuarantineResult {
	t.Helper()
	code, out, err := h.run("quarantine", "example", rel)
	if code != 0 || err != nil {
		t.Fatalf("quarantine %s : code %d, %v", rel, code, err)
	}
	var res QuarantineResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || !quarantineIDRe.MatchString(res.ID) {
		t.Fatalf("réponse %q : %v", out, err)
	}
	return res
}

func (h *avHost) entry(id string) string {
	return filepath.Join(h.FSRoot, DefaultQuarantineDir, "example", id)
}

// Mise en quarantaine puis restauration : le fichier quitte le site, son contenu et ses
// métadonnées sont gardés par root (0700) ; restauré, il retrouve son contenu, son mode, sa date
// et son propriétaire, et l'entrée disparaît.
func TestQuarantineAndRestore(t *testing.T) {
	h := newAVHost(t)
	const rel = "htdocs/a.test/up/shell.php"
	h.write(t, rel, "<?php eval($_POST['x']);", 0o640)
	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	os.Chtimes(filepath.Join(h.home, rel), mtime, mtime)

	res := h.quarantine(t, rel)
	sum := sha256.Sum256([]byte("<?php eval($_POST['x']);"))
	if res.SHA256 != hex.EncodeToString(sum[:]) || res.Size != 24 {
		t.Errorf("réponse : %+v", res)
	}
	if _, err := os.Lstat(filepath.Join(h.home, rel)); !os.IsNotExist(err) {
		t.Fatalf("fichier encore dans le site : %v", err)
	}
	for _, d := range []string{filepath.Join(h.FSRoot, DefaultQuarantineDir), filepath.Join(h.FSRoot, DefaultQuarantineDir, "example"), h.entry(res.ID)} {
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s : %v %v", d, fi.Mode(), err)
		}
	}
	var meta QuarantineMeta
	b, _ := os.ReadFile(filepath.Join(h.entry(res.ID), quarantineMeta))
	json.Unmarshal(b, &meta)
	if meta.Account != "example" || meta.Path != rel || meta.UID != os.Getuid() || meta.Mode != 0o640 || meta.SHA256 != res.SHA256 || !meta.Quarantined.Equal(h.clock) {
		t.Errorf("métadonnées : %+v", meta)
	}
	if data, _ := os.ReadFile(filepath.Join(h.entry(res.ID), quarantineData)); string(data) != "<?php eval($_POST['x']);" {
		t.Errorf("contenu gardé : %q", data)
	}

	if code, _, err := h.run("restore", "example", res.ID); code != 0 || err != nil {
		t.Fatalf("restore : code %d, %v", code, err)
	}
	fi, err := os.Stat(filepath.Join(h.home, rel))
	if err != nil || fi.Mode().Perm() != 0o640 || !fi.ModTime().Equal(mtime) {
		t.Fatalf("restauré : %v %v %v", fi.Mode(), fi.ModTime(), err)
	}
	if data, _ := os.ReadFile(filepath.Join(h.home, rel)); string(data) != "<?php eval($_POST['x']);" {
		t.Errorf("contenu restauré : %q", data)
	}
	if len(h.chowned) != 1 || h.chowned[0][1] != os.Getuid() || h.chowned[0][2] != os.Getgid() {
		t.Errorf("propriétaire : %v", h.chowned)
	}
	if _, err := os.Stat(h.entry(res.ID)); !os.IsNotExist(err) {
		t.Error("entrée gardée après restauration")
	}
	// Seconde restauration : l'entrée n'existe plus.
	if code, _, _ := h.run("restore", "example", res.ID); code != CodeAVMissing {
		t.Errorf("seconde restauration : code %d", code)
	}
}

// Restauration : jamais par-dessus un fichier présent (code 4, rien de changé, entrée gardée) ;
// dossier d'origine supprimé : code 3 ; setuid, setgid et sticky retirés ; propriétaire qui
// n'appartient plus au site : le site ; contenu altéré dans la quarantaine : refus, rien laissé.
func TestQuarantineRestoreRefusals(t *testing.T) {
	h := newAVHost(t)
	const rel = "tmp/x.php"
	h.write(t, rel, "malveillant", 0o755)
	os.Chmod(filepath.Join(h.home, rel), 0o755|os.ModeSetuid|os.ModeSetgid)
	res := h.quarantine(t, rel)

	h.write(t, rel, "nouveau", 0o644)
	if code, _, err := h.run("restore", "example", res.ID); code != CodeAVExists || err == nil {
		t.Fatalf("restauration sur un fichier présent : code %d", code)
	}
	if data, _ := os.ReadFile(filepath.Join(h.home, rel)); string(data) != "nouveau" {
		t.Fatalf("fichier présent écrasé : %q", data)
	}
	if _, err := os.Stat(h.entry(res.ID)); err != nil {
		t.Fatal("entrée perdue après un refus")
	}
	os.Remove(filepath.Join(h.home, rel))

	// Propriétaire d'origine hors du site (métadonnées réécrites) : rendu au site.
	metaPath := filepath.Join(h.entry(res.ID), quarantineMeta)
	var meta QuarantineMeta
	b, _ := os.ReadFile(metaPath)
	json.Unmarshal(b, &meta)
	meta.UID = 0
	b, _ = json.Marshal(meta)
	os.WriteFile(metaPath, b, 0o600)
	if code, _, err := h.run("restore", "example", res.ID); code != 0 || err != nil {
		t.Fatalf("restore : code %d, %v", code, err)
	}
	if fi, _ := os.Stat(filepath.Join(h.home, rel)); fi.Mode() != 0o755 {
		t.Errorf("mode restauré : %v", fi.Mode())
	}
	if len(h.chowned) != 1 || h.chowned[0][1] != os.Getuid() {
		t.Errorf("propriétaire hors du site gardé : %v", h.chowned)
	}

	// Dossier d'origine supprimé.
	const rel2 = "htdocs/a.test/up/y.php"
	h.write(t, rel2, "y", 0o644)
	res2 := h.quarantine(t, rel2)
	os.RemoveAll(filepath.Join(h.home, "htdocs/a.test/up"))
	if code, _, _ := h.run("restore", "example", res2.ID); code != CodeAVMissing {
		t.Errorf("dossier d'origine absent : code %d", code)
	}

	// Contenu altéré : refus, aucun fichier laissé dans le site.
	os.MkdirAll(filepath.Join(h.home, "htdocs/a.test/up"), 0o750)
	os.WriteFile(filepath.Join(h.entry(res2.ID), quarantineData), []byte("z"), 0o600)
	if code, _, err := h.run("restore", "example", res2.ID); code == 0 || err == nil || !strings.Contains(err.Error(), "altéré") {
		t.Errorf("contenu altéré : code %d, %v", code, err)
	}
	if _, err := os.Lstat(filepath.Join(h.home, rel2)); !os.IsNotExist(err) {
		t.Error("fichier altéré laissé dans le site")
	}

	// Entrée d'un autre compte : introuvable sous ce compte.
	if code, _, _ := h.run("restore", "other", res2.ID); code == 0 {
		t.Error("entrée restaurée par un autre site")
	}
}

// Refus avant toute copie : chemins hors de htdocs et tmp ou non canoniques, liens symboliques
// (fichier ou dossier), fichiers à plusieurs liens physiques, tubes, dossiers, comptes qui ne
// sont pas des sites. Rien n'est retiré ni ajouté à la quarantaine.
func TestQuarantineRefusals(t *testing.T) {
	h := newAVHost(t)
	outside := filepath.Join(h.FSRoot, "secret")
	os.WriteFile(outside, []byte("secret"), 0o600)
	h.write(t, "htdocs/a.test/real.php", "x", 0o644)
	h.write(t, "logs/access.log", "x", 0o644)
	os.Symlink(outside, filepath.Join(h.home, "htdocs/a.test/lien.php"))
	os.Symlink(filepath.Dir(outside), filepath.Join(h.home, "htdocs/dossier-lien"))
	os.Symlink(filepath.Join(h.home, "htdocs/a.test"), filepath.Join(h.home, "tmp/vers-site"))
	os.Link(filepath.Join(h.home, "htdocs/a.test/real.php"), filepath.Join(h.home, "tmp/dur.php"))
	syscall.Mkfifo(filepath.Join(h.home, "tmp/tube"), 0o600)

	for _, args := range [][]string{
		{"quarantine", "example", "../secret"},
		{"quarantine", "example", "/etc/passwd"},
		{"quarantine", "example", "htdocs/../logs/access.log"},
		{"quarantine", "example", "logs/access.log"},
		{"quarantine", "example", "htdocs"},
		{"quarantine", "example", "htdocs/"},
		{"quarantine", "example", "htdocs//a.test/real.php"},
		{"quarantine", "example", "htdocs/./a.test/real.php"},
		{"quarantine", "example", "htdocs/a.test/lien.php"},
		{"quarantine", "example", "htdocs/dossier-lien/secret"},
		{"quarantine", "example", "tmp/vers-site/real.php"},
		{"quarantine", "example", "tmp/dur.php"},
		{"quarantine", "example", "tmp/tube"},
		{"quarantine", "example", "htdocs/a.test"},
		{"quarantine", "root", "htdocs/a.test/real.php"},
		{"quarantine", "exssh", "htdocs/a.test/real.php"},
		{"quarantine", "example"},
		{"restore", "example", "../../../etc"},
		{"delete", "example", "ABCDEF"},
		{"purge", "x"},
		{"move", "example", "htdocs/a.test/real.php"},
		{},
	} {
		code, out, err := h.run(args...)
		if code != CodeRefused || err == nil || out != "" {
			t.Errorf("%v : code %d, sortie %q, %v", args, code, out, err)
		}
	}
	if data, _ := os.ReadFile(outside); string(data) != "secret" {
		t.Error("fichier hors du site touché")
	}
	for _, rel := range []string{"htdocs/a.test/real.php", "tmp/dur.php", "logs/access.log"} {
		if _, err := os.Lstat(filepath.Join(h.home, rel)); err != nil {
			t.Errorf("%s retiré : %v", rel, err)
		}
	}
	if entries, _ := os.ReadDir(filepath.Join(h.FSRoot, DefaultQuarantineDir, "example")); len(entries) != 0 {
		t.Errorf("entrées créées : %v", entries)
	}
	// Fichier absent : code 3.
	if code, _, _ := h.run("quarantine", "example", "htdocs/a.test/absent.php"); code != CodeAVMissing {
		t.Errorf("fichier absent : code %d", code)
	}
	if code, _, _ := h.run("quarantine", "example", "htdocs/absent/x.php"); code != CodeAVMissing {
		t.Errorf("dossier absent : code %d", code)
	}
}

// Dossier personnel qui n'appartient pas au compte du site (ou lien) : refus.
func TestQuarantineForeignHome(t *testing.T) {
	h := newAVHost(t)
	h.write(t, "tmp/x.php", "x", 0o644)
	os.Rename(h.home, h.home+".vrai")
	os.Symlink(h.home+".vrai", h.home)
	if code, _, _ := h.run("quarantine", "example", "tmp/x.php"); code == 0 {
		t.Error("dossier du site remplacé par un lien : accepté")
	}
	if _, err := os.Stat(filepath.Join(h.home+".vrai", "tmp/x.php")); err != nil {
		t.Error("fichier retiré à travers un lien")
	}
}

// Suppression définitive et vidage après 30 jours (entrées des sites supprimés comprises) ;
// les noms inattendus de la quarantaine ne sont jamais touchés.
func TestQuarantineDeleteAndPurge(t *testing.T) {
	h := newAVHost(t)
	h.write(t, "tmp/a.php", "a", 0o644)
	h.write(t, "tmp/b.php", "b", 0o644)
	h.write(t, "tmp/c.php", "c", 0o644)
	a := h.quarantine(t, "tmp/a.php")
	if code, _, err := h.run("delete", "example", a.ID); code != 0 || err != nil {
		t.Fatalf("delete : %d %v", code, err)
	}
	if _, err := os.Stat(h.entry(a.ID)); !os.IsNotExist(err) {
		t.Fatal("entrée gardée")
	}
	if code, _, _ := h.run("delete", "example", a.ID); code != CodeAVMissing {
		t.Errorf("seconde suppression : code %d", code)
	}

	old := h.quarantine(t, "tmp/b.php")
	h.clock = h.clock.Add(20 * 24 * time.Hour)
	recent := h.quarantine(t, "tmp/c.php")
	// Entrée d'un site supprimé, ancienne ; nom inattendu.
	gone := filepath.Join(h.FSRoot, DefaultQuarantineDir, "ancien", "0123456789abcdef0123456789abcdef")
	os.MkdirAll(gone, 0o700)
	b, _ := json.Marshal(QuarantineMeta{Account: "ancien", Path: "tmp/x", Quarantined: h.clock.Add(-40 * 24 * time.Hour)})
	os.WriteFile(filepath.Join(gone, quarantineMeta), b, 0o600)
	stray := filepath.Join(h.FSRoot, DefaultQuarantineDir, "example", "notes.txt")
	os.WriteFile(stray, []byte("x"), 0o600)

	h.clock = h.clock.Add(11 * 24 * time.Hour) // b : 31 jours ; c : 11 jours
	code, out, err := h.run("purge")
	if code != 0 || err != nil {
		t.Fatalf("purge : %d %v", code, err)
	}
	if want := "ancien 0123456789abcdef0123456789abcdef\nexample " + old.ID + "\n"; out != want {
		t.Errorf("purge : %q, attendu %q", out, want)
	}
	if _, err := os.Stat(h.entry(old.ID)); !os.IsNotExist(err) {
		t.Error("entrée ancienne gardée")
	}
	if _, err := os.Stat(h.entry(recent.ID)); err != nil {
		t.Error("entrée récente retirée")
	}
	if _, err := os.Stat(filepath.Dir(gone)); !os.IsNotExist(err) {
		t.Error("dossier vide d'un site supprimé gardé")
	}
	if _, err := os.Stat(stray); err != nil {
		t.Error("fichier inattendu retiré")
	}
	// Quarantaine jamais créée : rien à faire.
	h2 := newAVHost(t)
	if code, out, err := h2.run("purge"); code != 0 || err != nil || out != "" {
		t.Errorf("purge sans quarantaine : %d %q %v", code, out, err)
	}
}

// Comptes du site : le site lui-même et ses comptes SSH ou FTP (groupe principal du site) ;
// jamais un autre site ni root. Leurs fichiers sont acceptés et gardent ce propriétaire à la
// restauration (les créer sous un autre UID demanderait root).
func TestQuarantineSiteSubAccount(t *testing.T) {
	h := newAVHost(t)
	a, err := h.load()
	if err != nil {
		t.Fatal(err)
	}
	site, _ := a.site("example")
	if !a.siteMember(site, 4242) || a.siteMember(site, 4343) || a.siteMember(site, 0) {
		t.Fatal("comptes du site")
	}
}
