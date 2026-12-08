package rootop

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// G-244 : « proftpd users » réécrit les fichiers d'utilisateurs et de groupes FTPS de ProFTPD
// depuis la liste du panneau : nom <compte>.ftp, UID, GID et dossier du compte du site, groupes
// à GID propres ; tout le reste est refusé sans rien écrire.
func TestProftpdUsers(t *testing.T) {
	h, calls := newHost(t, 0)
	root := t.TempDir()
	h.FSRoot = root
	h.Chown = func(string, int, int) error { return nil }
	os.MkdirAll(filepath.Join(root, "/etc/proftpd"), 0o755)
	hash, _ := bcrypt.GenerateFromPassword([]byte("Mdp-FTPS-essai-42"), 4)
	hash2, _ := bcrypt.GenerateFromPassword([]byte("Autre-mdp-FTPS-7"), 4)
	in := "example " + string(hash) + " ftps\n\nshop " + string(hash2) + " ftp\n"
	if code, err := h.Proftpd([]string{"users"}, strings.NewReader(in), nil); code != 0 || err != nil {
		t.Fatalf("users : %d %v", code, err)
	}
	pw, _ := os.ReadFile(filepath.Join(root, FTPUsersFile))
	gr, _ := os.ReadFile(filepath.Join(root, FTPGroupsFile))
	want := "example.ftp:" + string(hash) + ":1001:1001::/home/example:/bin/false\nshop.ftp:" + string(hash2) + ":1002:1002::/home/shop:/bin/false\n"
	if string(pw) != want {
		t.Fatalf("utilisateurs :\n%s\nattendu :\n%s", pw, want)
	}
	// GID des vrais groupes système (128, 129 dans le fichier d'essai), jamais celui d'un site.
	// Modes exclusifs : un site en FTPS n'est admis qu'en FTPS (port 21), un site en FTP en clair
	// que sur le port à part.
	if string(gr) != "w3panel-ftps:x:128:example.ftp\nw3panel-ftps-plain:x:129:shop.ftp\n" {
		t.Fatalf("groupes :\n%s", gr)
	}
	for _, f := range []string{FTPUsersFile, FTPGroupsFile} {
		if st, _ := os.Stat(filepath.Join(root, f)); st.Mode().Perm() != 0o600 {
			t.Errorf("%s : %v", f, st.Mode())
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("programme lancé : %+v", *calls)
	}
	// Liste vide : fichiers vidés (plus aucun compte FTPS).
	if code, err := h.Proftpd([]string{"users"}, strings.NewReader(""), nil); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if pw, _ := os.ReadFile(filepath.Join(root, FTPUsersFile)); len(pw) != 0 {
		t.Fatalf("liste vide : %q", pw)
	}
	// Refus : compte présent qui n'est pas celui d'un site, hachage autre que bcrypt, mode
	// inconnu, doublon, ligne mal formée ; rien n'est écrit.
	os.WriteFile(filepath.Join(root, FTPUsersFile), []byte("garde\n"), 0o600)
	for name, bad := range map[string]string{
		"compte SSH d'un site": "bob-ssh " + string(hash) + " ftps\n",
		"compte système":       "root " + string(hash) + " ftps\n",
		"hachage sha512":       "example $6$sel$abcdefghijklmnopqrstuvwxyz ftps\n",
		"hachage en clair":     "example Mdp-FTPS-essai-42 ftps\n",
		"mode inconnu":         "example " + string(hash) + " sftp\n",
		"doublon":              "example " + string(hash) + " ftps\nexample " + string(hash2) + " ftp\n",
		"champ en plus":        "example " + string(hash) + " ftps x\n",
		"deux-points":          "exa:mple " + string(hash) + " ftps\n",
	} {
		if code, err := h.Proftpd([]string{"users"}, strings.NewReader(bad), nil); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%s : accepté (%d %v)", name, code, err)
		}
	}
	if pw, _ := os.ReadFile(filepath.Join(root, FTPUsersFile)); string(pw) != "garde\n" {
		t.Fatalf("fichier écrit malgré un refus : %q", pw)
	}
	// Compte d'un site absent de /etc/passwd (site supprimé, ligne restée en base, LP-AUDIT-144) :
	// ses comptes sont ignorés et dits sur la sortie, ceux des autres sites sont écrits.
	var out strings.Builder
	absent := "absent " + string(hash2) + " ftps\nabsent graphiste " + string(hash2) + " ftps htdocs/x\nexample " + string(hash) + " ftps\n"
	if code, err := h.Proftpd([]string{"users"}, strings.NewReader(absent), &out); code != 0 || err != nil {
		t.Fatalf("compte absent : %d %v", code, err)
	}
	if pw, _ := os.ReadFile(filepath.Join(root, FTPUsersFile)); string(pw) != "example.ftp:"+string(hash)+":1001:1001::/home/example:/bin/false\n" {
		t.Fatalf("compte absent, utilisateurs : %q", pw)
	}
	if out.String() != "ignoré absent.ftp : compte du site absent\nignoré absent.graphiste : compte du site absent\n" {
		t.Fatalf("compte absent, sortie : %q", out.String())
	}
	// Groupes système absents (w3panel-setup pas encore passé) : refusé.
	os.WriteFile(h.GroupFile, []byte(strings.Replace(testGroup, "w3panel-ftps:x:128:\n", "", 1)), 0o644)
	if code, err := h.Proftpd([]string{"users"}, strings.NewReader(in), nil); code != CodeRefused || err == nil || !strings.Contains(err.Error(), "w3panel-setup") {
		t.Fatalf("groupe absent : %d %v", code, err)
	}
	// ProFTPD absent : rien à faire.
	h2, _ := newHost(t, 0)
	h2.FSRoot = t.TempDir()
	if code, err := h2.Proftpd([]string{"users"}, strings.NewReader(in), nil); code != 0 || err != nil {
		t.Fatalf("sans ProFTPD : %d %v", code, err)
	}
}

// Plusieurs comptes FTPS par site (plan des comptes FTPS multiples, lot 1, réalisé : G-246 à G-249) : <compte>.<nom>,
// enfermé dans un dossier de htdocs. Chaque dossier est contrôlé sur le disque ; un dossier
// refusé (absent, lien, fichier, autre propriétaire) n'empêche pas d'écrire les autres comptes et
// se lit sur la sortie standard.
func TestProftpdUsersWithDirectories(t *testing.T) {
	h, _ := newHost(t, 0)
	root := t.TempDir()
	h.FSRoot = root
	h.Chown = func(string, int, int) error { return nil }
	os.MkdirAll(filepath.Join(root, "/etc/proftpd"), 0o755)
	web := filepath.Join(root, "/home/example/htdocs/example.com")
	for _, d := range []string{"medias", "images/2026", "autre-proprio", "dossier-lien-cible"} {
		os.MkdirAll(filepath.Join(web, d), 0o750)
	}
	os.WriteFile(filepath.Join(web, "fichier"), []byte("x"), 0o640)
	os.Symlink("/", filepath.Join(web, "lien-racine"))
	os.Symlink(filepath.Join(web, "dossier-lien-cible"), filepath.Join(web, "lien-milieu"))
	os.MkdirAll(filepath.Join(web, "dossier-lien-cible", "sous"), 0o750)
	h.Owner = func(path string) (int, error) {
		if strings.HasSuffix(path, "/autre-proprio") {
			return 1002, nil
		}
		return 1001, nil
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("Mdp-FTPS-essai-42"), 4)
	h2, _ := bcrypt.GenerateFromPassword([]byte("Autre-mdp-FTPS-7"), 4)
	line := func(name, dir string, hh []byte) string {
		return fmt.Sprintf("example %s %s ftps %s\n", name, hh, dir)
	}
	in := line("ftp", ".", hash) + line("graphiste", "htdocs/example.com/medias", h2) + line("photos", "htdocs/example.com/images/2026", h2) +
		line("absent", "htdocs/example.com/nulle-part", h2) + line("racine", "htdocs/example.com/lien-racine", h2) +
		line("milieu", "htdocs/example.com/lien-milieu/sous", h2) + line("fichier", "htdocs/example.com/fichier", h2) +
		line("proprio", "htdocs/example.com/autre-proprio", h2) + "shop " + string(hash) + " ftp\n"
	var out bytes.Buffer
	if code, err := h.Proftpd([]string{"users"}, strings.NewReader(in), &out); code != 0 || err != nil {
		t.Fatalf("users : %d %v", code, err)
	}
	pw, _ := os.ReadFile(filepath.Join(root, FTPUsersFile))
	want := "example.ftp:" + string(hash) + ":1001:1001::/home/example:/bin/false\n" +
		"example.graphiste:" + string(h2) + ":1001:1001::/home/example/htdocs/example.com/medias:/bin/false\n" +
		"example.photos:" + string(h2) + ":1001:1001::/home/example/htdocs/example.com/images/2026:/bin/false\n" +
		"shop.ftp:" + string(hash) + ":1002:1002::/home/shop:/bin/false\n"
	if string(pw) != want {
		t.Fatalf("utilisateurs :\n%s\nattendu :\n%s", pw, want)
	}
	gr, _ := os.ReadFile(filepath.Join(root, FTPGroupsFile))
	if string(gr) != "w3panel-ftps:x:128:example.ftp,example.graphiste,example.photos\nw3panel-ftps-plain:x:129:shop.ftp\n" {
		t.Fatalf("groupes :\n%s", gr)
	}
	wantOut := "ignoré example.absent : dossier introuvable\n" +
		"ignoré example.racine : lien symbolique dans le chemin\n" +
		"ignoré example.milieu : lien symbolique dans le chemin\n" +
		"ignoré example.fichier : pas un dossier\n" +
		"ignoré example.proprio : dossier qui n'appartient pas au compte du site\n"
	if out.String() != wantOut {
		t.Fatalf("sortie :\n%s\nattendu :\n%s", out.String(), wantOut)
	}
	// Dossier du compte du site remplacé par un lien : ses comptes à dossier sont ignorés.
	os.Rename(filepath.Join(root, "/home/example"), filepath.Join(root, "/home/example-vrai"))
	os.Symlink(filepath.Join(root, "/home/example-vrai"), filepath.Join(root, "/home/example"))
	out.Reset()
	h.Proftpd([]string{"users"}, strings.NewReader(line("graphiste", "htdocs/example.com/medias", h2)), &out)
	if out.String() != "ignoré example.graphiste : lien symbolique dans le chemin\n" {
		t.Fatalf("dossier du compte en lien : %q", out.String())
	}
}

// Refus de format, sans rien écrire : nom, dossier hors de htdocs, caché, « .. », compte
// principal hors de son dossier, autre compte dans le dossier du compte, doublon, plus de 20
// comptes pour un site.
func TestProftpdUsersRefusedLines(t *testing.T) {
	h, _ := newHost(t, 0)
	root := t.TempDir()
	h.FSRoot = root
	os.MkdirAll(filepath.Join(root, "/etc/proftpd"), 0o755)
	os.WriteFile(filepath.Join(root, FTPUsersFile), []byte("garde\n"), 0o600)
	hash, _ := bcrypt.GenerateFromPassword([]byte("Mdp-FTPS-essai-42"), 4)
	hs := string(hash)
	many := ""
	for i := range MaxFTPAccountsPerSite + 1 {
		many += fmt.Sprintf("example c%02d %s ftps htdocs/d%02d\n", i, hs, i)
	}
	for name, bad := range map[string]string{
		"nom d'un caractère":          "example a " + hs + " ftps htdocs/x\n",
		"nom en majuscules":           "example Graphiste " + hs + " ftps htdocs/x\n",
		"nom avec un point":           "example a.b " + hs + " ftps htdocs/x\n",
		"nom trop long":               "example abcdefghijklmnopq " + hs + " ftps htdocs/x\n",
		"nom avec un tiret en tête":   "example -ab " + hs + " ftps htdocs/x\n",
		"principal hors du compte":    "example ftp " + hs + " ftps htdocs/x\n",
		"autre dans le compte":        "example graphiste " + hs + " ftps .\n",
		"hors de htdocs":              "example graphiste " + hs + " ftps logs\n",
		"htdocs lui-même":             "example graphiste " + hs + " ftps htdocs\n",
		"chemin absolu":               "example graphiste " + hs + " ftps /home/example/htdocs/x\n",
		"remontée":                    "example graphiste " + hs + " ftps htdocs/../.ssh\n",
		"dossier caché":               "example graphiste " + hs + " ftps htdocs/.git\n",
		"élément vide":                "example graphiste " + hs + " ftps htdocs//x\n",
		"barre finale":                "example graphiste " + hs + " ftps htdocs/x/\n",
		"deux-points dans le dossier": "example graphiste " + hs + " ftps htdocs/a:b\n",
		"espace dans le dossier":      "example graphiste " + hs + " ftps htdocs/a b\n",
		"doublon":                     "example graphiste " + hs + " ftps htdocs/x\nexample graphiste " + hs + " ftps htdocs/y\n",
		"plus de 20 comptes":          many,
		"quatre champs":               "example graphiste " + hs + " ftps\n",
	} {
		if code, err := h.Proftpd([]string{"users"}, strings.NewReader(bad), nil); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%s : accepté (%d %v)", name, code, err)
		}
	}
	if pw, _ := os.ReadFile(filepath.Join(root, FTPUsersFile)); string(pw) != "garde\n" {
		t.Fatalf("fichier écrit malgré un refus : %q", pw)
	}
	// 20 comptes, compte principal compris : accepté.
	ok := "example ftp " + hs + " ftps .\n"
	for i := range MaxFTPAccountsPerSite - 1 {
		ok += fmt.Sprintf("example c%02d %s ftps htdocs/d%02d\n", i, hs, i)
	}
	if _, err := ParseFTPUsers(strings.NewReader(ok)); err != nil {
		t.Fatalf("20 comptes : %v", err)
	}
}

// « proftpd kick » : seules les sessions du compte nommé sont arrêtées, et seulement si le pid
// lu dans ftpwho est un processus proftpd sous l'UID du site.
func TestProftpdKick(t *testing.T) {
	h, _ := newHost(t, 0)
	root := t.TempDir()
	h.FSRoot = root
	os.MkdirAll(filepath.Join(root, "/etc/proftpd"), 0o755)
	proc := func(pid, comm string) {
		os.MkdirAll(filepath.Join(root, "/proc", pid), 0o755)
		os.WriteFile(filepath.Join(root, "/proc", pid, "comm"), []byte(comm+"\n"), 0o644)
	}
	proc("200", "proftpd") // example.graphiste
	proc("201", "proftpd") // example.graphiste, sous un autre UID : ignoré
	proc("202", "bash")    // pid repris par un autre programme : ignoré
	proc("203", "proftpd") // example.photos : autre compte du même site, gardé
	h.Owner = func(path string) (int, error) {
		if strings.HasSuffix(path, "/201") {
			return 1002, nil
		}
		return 1001, nil
	}
	var killed []int
	h.Kill = func(pid int) error { killed = append(killed, pid); return nil }
	var captured []string
	h.Capture = func(program string, args []string) ([]byte, int, error) {
		captured = append(captured, program+" "+strings.Join(args, " "))
		return []byte("standalone FTP daemon [25220], up for 10 hrs 14 min\n200 example.graphiste [  0m4s]   0m1s idle\n" +
			"201 example.graphiste [  0m4s]   0m1s idle\n202 example.graphiste [  0m4s]   0m1s idle\n203 example.photos [  0m4s]   0m1s idle\n" +
			"Service class                      -   4 users\n"), 0, nil
	}
	var out bytes.Buffer
	if code, err := h.Proftpd([]string{"kick", "example.graphiste"}, nil, &out); code != 0 || err != nil {
		t.Fatalf("kick : %d %v", code, err)
	}
	if fmt.Sprint(killed) != "[200]" || out.String() != "1\n" || fmt.Sprint(captured) != "[/usr/bin/ftpwho -o oneline]" {
		t.Fatalf("arrêtés %v, sortie %q, ftpwho %v", killed, out.String(), captured)
	}
	// Refus : nom mal formé, compte qui n'est pas celui d'un site, compte système.
	for _, bad := range []string{"example", "example.", "example.a", "bob-ssh.graphiste", "root.ftp", "example.Graphiste", "../x.ftp"} {
		if code, err := h.Proftpd([]string{"kick", bad}, nil, nil); code != CodeRefused || err == nil {
			t.Errorf("%q : accepté (%d %v)", bad, code, err)
		}
	}
	if fmt.Sprint(killed) != "[200]" {
		t.Fatalf("session arrêtée par un refus : %v", killed)
	}
}
