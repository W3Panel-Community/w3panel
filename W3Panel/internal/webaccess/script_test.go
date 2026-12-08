package webaccess

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Essais des deux scripts sur de vraies ACL (setfacl et getfacl de la distribution), sous un
// seul compte. Ce qu'ils fixent a été prouvé à la main sur les deux VM au lot 0
// (docs/essai VM du 25 nov. 2026). Sautés sans les outils ou sans ACL.

const webUser = "www-data"

func tools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"bash", "setfacl", "getfacl", "find"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s absent", tool)
		}
	}
	if err := exec.Command("getent", "passwd", webUser).Run(); err != nil {
		t.Skipf("compte %s absent", webUser)
	}
	probe := filepath.Join(t.TempDir(), "p")
	os.WriteFile(probe, nil, 0o600)
	if err := exec.Command("setfacl", "-m", "u:"+webUser+":r--", probe).Run(); err != nil {
		t.Skip("système de fichiers sans ACL")
	}
}

// tree crée un site d'essai dans le modèle actuel (tout en 770, fichiers en 660) : racine
// « public », lien vers « storage/app/public », fichier de configuration, journaux.
func tree(t *testing.T) string {
	t.Helper()
	home := filepath.Join(t.TempDir(), "site")
	for _, d := range []string{"htdocs/app/public/css", "htdocs/app/storage/app/public", "htdocs/app/config", "logs", "tmp"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o770); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"htdocs/app/public/index.php", "htdocs/app/public/css/a.css", "htdocs/app/storage/app/public/img.png", "htdocs/app/config/db.php", "logs/php.log"} {
		if err := os.WriteFile(filepath.Join(home, f), []byte("x"), 0o660); err != nil {
			t.Fatal(err)
		}
	}
	os.Symlink("../storage/app/public", filepath.Join(home, "htdocs/app/public/storage"))
	if out, err := exec.Command("chmod", "-R", "u=rwX,g=rwX,o=", home).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	return home
}

func script(t *testing.T, text string, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{"-c", text, "w3panel-web-access"}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func apply(t *testing.T, home string, strict bool, paths ...string) {
	t.Helper()
	flag := "0"
	if strict {
		flag = "1"
	}
	if out, err := script(t, applyScript, nil, append([]string{webUser, home, flag}, paths...)...); err != nil {
		t.Fatalf("apply : %v\n%s", err, out)
	}
}

func mode(t *testing.T, p string) string {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return strconv.FormatUint(uint64(st.Mode().Perm()), 8)
}

// facl rend les entrées d'accès (ou par défaut) d'un élément, « #effective » compris.
func facl(t *testing.T, p string, def bool) string {
	t.Helper()
	out, err := exec.Command("getfacl", "-p", "-c", p).Output()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(out), "\n") {
		if l != "" && strings.HasPrefix(l, "default:") == def {
			lines = append(lines, strings.Join(strings.Fields(l), " "))
		}
	}
	return strings.Join(lines, ",")
}

// snapshot : toutes les ACL et tous les modes du site.
func snapshot(t *testing.T, home string) string {
	t.Helper()
	acl, err := exec.Command("getfacl", "-R", "-p", home).Output()
	if err != nil {
		t.Fatal(err)
	}
	modes, _ := exec.Command("find", home, "-printf", "%m %p\n").Output()
	lines := strings.Split(string(modes), "\n")
	return string(acl) + strings.Join(lines, "\n")
}

var paths = []string{"htdocs/app/public", "htdocs/app/storage/app/public"}

func TestApplyStrict(t *testing.T) {
	tools(t)
	home := tree(t)
	apply(t, home, true, paths...)
	// Modes : 640 et 750 partout, plus aucun droit pour les autres ni écriture du groupe.
	for rel, want := range map[string]string{"": "750", "htdocs": "750", "htdocs/app/public": "750", "htdocs/app/public/index.php": "640", "htdocs/app/config/db.php": "640", "logs": "750", "logs/php.log": "640"} {
		if got := mode(t, filepath.Join(home, rel)); got != want {
			t.Errorf("%q en %s, attendu %s", rel, got, want)
		}
	}
	// nginx : traversée jusqu'aux chemins publics, lecture dessous, rien ailleurs.
	for rel, want := range map[string]string{
		"":                                      "user::rwx,user:www-data:--x,group::r-x,mask::r-x,other::---",
		"htdocs":                                "user::rwx,user:www-data:--x,group::r-x,mask::r-x,other::---",
		"htdocs/app":                            "user::rwx,user:www-data:--x,group::r-x,mask::r-x,other::---",
		"htdocs/app/public":                     "user::rwx,user:www-data:r-x,group::r-x,mask::r-x,other::---",
		"htdocs/app/public/index.php":           "user::rw-,user:www-data:r--,group::r--,mask::r--,other::---",
		"htdocs/app/storage":                    "user::rwx,user:www-data:--x,group::r-x,mask::r-x,other::---",
		"htdocs/app/storage/app/public":         "user::rwx,user:www-data:r-x,group::r-x,mask::r-x,other::---",
		"htdocs/app/storage/app/public/img.png": "user::rw-,user:www-data:r--,group::r--,mask::r--,other::---",
		"htdocs/app/config":                     "user::rwx,group::r-x,other::---",
		"htdocs/app/config/db.php":              "user::rw-,group::r--,other::---",
		"logs":                                  "user::rwx,group::r-x,other::---",
	} {
		if got := facl(t, filepath.Join(home, rel), false); got != want {
			t.Errorf("%q :\n  %s\n  attendu %s", rel, got, want)
		}
	}
	// ACL par défaut : de base partout, avec nginx sous les chemins publics seulement.
	if got := facl(t, filepath.Join(home, "logs"), true); got != "default:user::rwx,default:group::r-x,default:other::---" {
		t.Errorf("logs, par défaut : %s", got)
	}
	if got := facl(t, filepath.Join(home, "htdocs/app/public/css"), true); got != "default:user::rwx,default:user:www-data:r-x,default:group::r-x,default:mask::r-x,default:other::---" {
		t.Errorf("css, par défaut : %s", got)
	}
	// Aucune entrée pour un autre compte que nginx.
	all, _ := exec.Command("getfacl", "-R", "-p", home).Output()
	for _, l := range strings.Split(string(all), "\n") {
		l = strings.TrimPrefix(l, "default:")
		if (strings.HasPrefix(l, "user:") || strings.HasPrefix(l, "group:")) && !strings.HasPrefix(l, "user::") && !strings.HasPrefix(l, "group::") && !strings.HasPrefix(l, "user:"+webUser+":") {
			t.Errorf("entrée d'un autre compte : %s", l)
		}
	}
	// Le fichier témoin de l'essai des ACL n'est pas resté.
	if left, _ := filepath.Glob(home + "/.w3panel-acl-*"); len(left) != 0 {
		t.Errorf("fichier témoin resté : %v", left)
	}

	// Naissances, quel que soit le masque de création du programme : 640 et 750, sous la racine
	// comme ailleurs ; sous la racine, lisibles par nginx.
	for _, mask := range []string{"000", "022", "077"} {
		for _, dir := range []string{"htdocs/app/public", "logs", "tmp", ""} {
			f, d := filepath.Join(home, dir, "f"+mask), filepath.Join(home, dir, "d"+mask)
			py := "import os,sys; os.umask(int(sys.argv[1],8)); os.close(os.open(sys.argv[2], os.O_CREAT|os.O_WRONLY, 0o666)); os.mkdir(sys.argv[3], 0o777)"
			if out, err := exec.Command("python3", "-c", py, mask, f, d).CombinedOutput(); err != nil {
				t.Skipf("python3 : %v %s", err, out)
			}
			if mode(t, f) != "640" || mode(t, d) != "750" {
				t.Errorf("masque %s dans %q : fichier %s, dossier %s", mask, dir, mode(t, f), mode(t, d))
			}
		}
	}
	if got := facl(t, filepath.Join(home, "htdocs/app/public/f022"), false); !strings.Contains(got, "user:www-data:r-x #effective:r--") {
		t.Errorf("fichier né sous la racine : %s", got)
	}
	if got := facl(t, filepath.Join(home, "logs/f022"), false); strings.Contains(got, webUser) {
		t.Errorf("fichier né hors de la racine : %s", got)
	}

	// Second passage : rien ne change.
	before := snapshot(t, home)
	apply(t, home, true, paths...)
	if snapshot(t, home) != before {
		t.Error("le second passage a changé le site")
	}
}

// Un fichier fermé par son propriétaire reste fermé à nginx, même après un nouveau passage :
// sans « -n », setfacl recalculerait le masque et le rouvrirait.
func TestApplyKeepsClosedFiles(t *testing.T) {
	tools(t)
	home := tree(t)
	secret, private := filepath.Join(home, "htdocs/app/public/wp-config.php"), filepath.Join(home, "htdocs/app/public/prive")
	os.WriteFile(secret, []byte("x"), 0o600)
	os.Chmod(secret, 0o600)
	os.Mkdir(private, 0o700)
	os.Chmod(private, 0o700)
	for i := 0; i < 2; i++ {
		apply(t, home, true, paths...)
		if got := facl(t, secret, false); mode(t, secret) != "600" || !strings.Contains(got, "user:www-data:r-- #effective:---") || !strings.Contains(got, "mask::---") {
			t.Fatalf("passage %d, fichier en 600 : %s, %s", i+1, mode(t, secret), got)
		}
		if got := facl(t, private, false); mode(t, private) != "700" || !strings.Contains(got, "mask::---") {
			t.Fatalf("passage %d, dossier en 700 : %s, %s", i+1, mode(t, private), got)
		}
	}
	// Le propriétaire le rouvre par le mode : nginx le lit ; le referme : nginx ne le lit plus.
	os.Chmod(secret, 0o640)
	if got := facl(t, secret, false); !strings.Contains(got, "user:www-data:r--,") {
		t.Errorf("rouvert : %s", got)
	}
}

// Élément amené sous la racine par un renommage (mv depuis tmp, restauration) : sans entrée de
// nginx, donc non servi, jusqu'au passage suivant. Un programme qui pose 644 et 755 après coup
// (WordPress) est ramené à 640 et 750.
func TestApplyRepairsMovedAndWidened(t *testing.T) {
	tools(t)
	home := tree(t)
	apply(t, home, true, paths...)
	os.MkdirAll(filepath.Join(home, "tmp/venu"), 0o750)
	os.WriteFile(filepath.Join(home, "tmp/venu/page.html"), []byte("x"), 0o640)
	if err := os.Rename(filepath.Join(home, "tmp/venu"), filepath.Join(home, "htdocs/app/public/venu")); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(home, "htdocs/app/public/venu/page.html")
	if got := facl(t, moved, false); strings.Contains(got, webUser) {
		t.Fatalf("fichier déplacé, avant : %s", got)
	}
	css := filepath.Join(home, "htdocs/app/public/css/a.css")
	os.Chmod(css, 0o644)
	os.Chmod(filepath.Dir(css), 0o755)
	apply(t, home, true, paths...)
	if got := facl(t, moved, false); got != "user::rw-,user:www-data:r--,group::r--,mask::r--,other::---" {
		t.Errorf("fichier déplacé, après : %s", got)
	}
	if got := facl(t, filepath.Dir(moved), true); !strings.Contains(got, "default:user:www-data:r-x") {
		t.Errorf("dossier déplacé, par défaut : %s", got)
	}
	if mode(t, css) != "640" || mode(t, filepath.Dir(css)) != "750" {
		t.Errorf("modes après le passage : %s, %s", mode(t, css), mode(t, filepath.Dir(css)))
	}
	if got := facl(t, css, false); !strings.Contains(got, "user:www-data:r--") || strings.Contains(got, "#effective:---") {
		t.Errorf("fichier ramené à 640 : %s", got)
	}
}

// Site qui a encore des comptes dans son groupe : ses modes ne sont pas touchés, et ce qui y est
// créé garde l'écriture du groupe, comme aujourd'hui.
func TestApplyKeepsModesOfSharedSite(t *testing.T) {
	tools(t)
	home := tree(t)
	apply(t, home, false, "htdocs/app/public")
	for rel, want := range map[string]string{"": "770", "htdocs/app/public": "770", "htdocs/app/public/index.php": "660", "logs": "770"} {
		if got := mode(t, filepath.Join(home, rel)); got != want {
			t.Errorf("%q en %s, attendu %s", rel, got, want)
		}
	}
	if got := facl(t, filepath.Join(home, "htdocs/app/public/index.php"), false); got != "user::rw-,user:www-data:r--,group::rw-,mask::rw-,other::---" {
		t.Errorf("index.php : %s", got)
	}
	if got := facl(t, filepath.Join(home, "logs"), true); got != "" {
		t.Errorf("logs ne doit pas recevoir d'ACL par défaut : %s", got)
	}
	f := filepath.Join(home, "htdocs/app/public/neuf.txt")
	if out, err := exec.Command("python3", "-c", "import os,sys; os.umask(0o22); os.close(os.open(sys.argv[1], os.O_CREAT|os.O_WRONLY, 0o666))", f).CombinedOutput(); err != nil {
		t.Skipf("python3 : %v %s", err, out)
	}
	if mode(t, f) != "660" {
		t.Errorf("fichier né dans un site partagé : %s", mode(t, f))
	}
}

// Lien symbolique donné comme chemin public, ou cible d'un lien hors du site : jamais suivi.
func TestApplyNeverFollowsLinks(t *testing.T) {
	tools(t)
	home := tree(t)
	outside := filepath.Join(filepath.Dir(home), "dehors.txt")
	os.WriteFile(outside, []byte("x"), 0o640)
	os.Symlink(outside, filepath.Join(home, "htdocs/app/public/lien"))
	os.Symlink(outside, filepath.Join(home, "htdocs/app/direct"))
	apply(t, home, true, "htdocs/app/public", "htdocs/app/direct")
	if got := facl(t, outside, false); strings.Contains(got, webUser) || mode(t, outside) != "640" {
		t.Errorf("fichier hors du site touché : %s %s", mode(t, outside), got)
	}
}

// Système de fichiers qui refuse les ACL : le script s'arrête sur son fichier témoin, sans
// avoir changé un mode ni laissé le témoin.
func TestApplyStopsBeforeChangingAnything(t *testing.T) {
	tools(t)
	home := tree(t)
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "setfacl"), []byte("#!/bin/sh\necho 'setfacl: Operation not supported' >&2\nexit 1\n"), 0o755)
	before := snapshot(t, home)
	out, err := script(t, applyScript, []string{"PATH=" + bin + ":" + os.Getenv("PATH")}, webUser, home, "1", "htdocs/app/public")
	if err == nil || !strings.Contains(out, "Operation not supported") {
		t.Fatalf("échec attendu : %v %s", err, out)
	}
	// Code propre au refus des ACL (G-260) : seul il fait revenir un nouveau site au groupe.
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != CodeACLUnsupported {
		t.Fatalf("code de sortie : %v", err)
	}
	if snapshot(t, home) != before {
		t.Error("le site a changé malgré le refus des ACL")
	}
	if left, _ := filepath.Glob(home + "/.w3panel-acl-*"); len(left) != 0 {
		t.Errorf("fichier témoin resté : %v", left)
	}
}

// Retrait : plus aucune entrée de nginx, et les modes ne changent pas. Sans « -n », un fichier
// né en 640 passait en 650 (lot 0).
func TestRemove(t *testing.T) {
	tools(t)
	home := tree(t)
	apply(t, home, true, paths...)
	born := filepath.Join(home, "htdocs/app/public/ne.txt")
	if out, err := exec.Command("python3", "-c", "import os,sys; os.umask(0o22); os.close(os.open(sys.argv[1], os.O_CREAT|os.O_WRONLY, 0o666))", born).CombinedOutput(); err != nil {
		t.Skipf("python3 : %v %s", err, out)
	}
	modes := func() string { out, _ := exec.Command("find", home, "-printf", "%m %p\n").Output(); return string(out) }
	before := modes()
	if out, err := script(t, removeScript, nil, webUser, home); err != nil {
		t.Fatalf("remove : %v\n%s", err, out)
	}
	if all, _ := exec.Command("getfacl", "-R", "-p", home).Output(); bytes.Contains(all, []byte(webUser)) {
		t.Error("une entrée de nginx reste")
	}
	if modes() != before || mode(t, born) != "640" {
		t.Errorf("modes changés par le retrait ; fichier né : %s", mode(t, born))
	}
	// Rejouable sur un site qui n'a plus d'entrée.
	if out, err := script(t, removeScript, nil, webUser, home); err != nil {
		t.Fatalf("second retrait : %v\n%s", err, out)
	}
}

// Dossiers privés .ssh et .gnupg (demande de l'utilisateur du 25 nov. 2026 : « .ssh doit être en
// 700 ») : jamais ramenés en 750 ; 700 et fichiers en 600, sans entrée de nginx même sous une
// racine web ; ce qui y naît naît en 600 et 700 ; même pour un site qui garde ses modes ;
// second passage sans effet.
func TestApplyKeepsPrivateDirsClosed(t *testing.T) {
	tools(t)
	for _, strict := range []bool{true, false} {
		home := tree(t)
		for _, d := range []string{".ssh", ".gnupg/private-keys-v1.d", "htdocs/app/public/.ssh"} {
			os.MkdirAll(filepath.Join(home, d), 0o770)
		}
		for _, f := range []string{".ssh/authorized_keys", ".ssh/id_ed25519", ".gnupg/private-keys-v1.d/k.key", "htdocs/app/public/.ssh/deploy"} {
			os.WriteFile(filepath.Join(home, f), []byte("x"), 0o660)
		}
		exec.Command("chmod", "-R", "g+rwX", home).Run()
		apply(t, home, strict, paths...)
		for rel, want := range map[string]string{".ssh": "700", ".ssh/authorized_keys": "600", ".ssh/id_ed25519": "600", ".gnupg": "700",
			".gnupg/private-keys-v1.d": "700", ".gnupg/private-keys-v1.d/k.key": "600", "htdocs/app/public/.ssh": "700", "htdocs/app/public/.ssh/deploy": "600"} {
			if got := mode(t, filepath.Join(home, rel)); got != want {
				t.Errorf("strict=%v : %q en %s, attendu %s", strict, rel, got, want)
			}
		}
		// Aucune entrée nommée, même sous la racine web servie par nginx.
		for _, rel := range []string{".ssh", "htdocs/app/public/.ssh", "htdocs/app/public/.ssh/deploy"} {
			if got := facl(t, filepath.Join(home, rel), false); strings.Contains(got, webUser) || strings.Contains(got, "mask") {
				t.Errorf("strict=%v : %q : %s", strict, rel, got)
			}
		}
		if got := facl(t, filepath.Join(home, ".ssh"), true); got != "default:user::rwx,default:group::---,default:other::---" {
			t.Errorf("strict=%v : .ssh, par défaut : %s", strict, got)
		}
		f, d := filepath.Join(home, ".ssh", "known_hosts"), filepath.Join(home, ".ssh", "sous")
		py := "import os,sys; os.umask(0o22); os.close(os.open(sys.argv[1], os.O_CREAT|os.O_WRONLY, 0o666)); os.mkdir(sys.argv[2], 0o777)"
		if out, err := exec.Command("python3", "-c", py, f, d).CombinedOutput(); err != nil {
			t.Skipf("python3 : %v %s", err, out)
		}
		if mode(t, f) != "600" || mode(t, d) != "700" {
			t.Errorf("strict=%v : né dans .ssh : fichier %s, dossier %s", strict, mode(t, f), mode(t, d))
		}
		// Le reste du site suit son modèle : 750 si strict, 770 sinon.
		want := map[bool]string{true: "750", false: "770"}[strict]
		if got := mode(t, filepath.Join(home, "logs")); got != want {
			t.Errorf("strict=%v : logs en %s", strict, got)
		}
		before := snapshot(t, home)
		apply(t, home, strict, paths...)
		if snapshot(t, home) != before {
			t.Errorf("strict=%v : le second passage a changé le site", strict)
		}
	}
}

// Plafond 640 et 750 (règle de l'utilisateur du 25 nov. 2026) : les droits ne font que baisser.
// 600 et 400 restent, 644 devient 640 ; un dossier en 700 reste, 755 devient 750 ; aucun fichier
// ne reste exécutable, même pour le propriétaire (« 640 partout, sans exception ») ; setuid et
// setgid retirés des fichiers.
func TestApplyOnlyLowersModes(t *testing.T) {
	tools(t)
	home := tree(t)
	files := map[string][2]string{
		"f600": {"600", "600"}, "f400": {"400", "400"}, "f644": {"644", "640"}, "f664": {"664", "640"}, "f666": {"666", "640"},
		"f640": {"640", "640"}, "f670": {"670", "640"}, "f755": {"755", "640"}, "f700": {"700", "600"}, "f4755": {"4755", "640"}, "f2750": {"2750", "640"},
		"f500": {"500", "400"},
	}
	dirs := map[string][2]string{
		"d700": {"700", "700"}, "d755": {"755", "750"}, "d775": {"775", "750"}, "d750": {"750", "750"}, "d711": {"711", "710"}, "d500": {"500", "500"},
	}
	base := filepath.Join(home, "htdocs/app/public")
	for name, m := range files {
		p := filepath.Join(base, name)
		os.WriteFile(p, []byte("x"), 0o600)
		exec.Command("chmod", m[0], p).Run()
	}
	for name, m := range dirs {
		p := filepath.Join(home, "logs", name)
		os.Mkdir(p, 0o700)
		exec.Command("chmod", m[0], p).Run()
	}
	apply(t, home, true, paths...)
	for name, m := range files {
		if got := mode(t, filepath.Join(base, name)); got != m[1] {
			t.Errorf("fichier %s : %s, attendu %s", m[0], got, m[1])
		}
		st, _ := os.Lstat(filepath.Join(base, name))
		if st.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			t.Errorf("fichier %s : setuid ou setgid gardé", m[0])
		}
	}
	for name, m := range dirs {
		if got := mode(t, filepath.Join(home, "logs", name)); got != m[1] {
			t.Errorf("dossier %s : %s, attendu %s", m[0], got, m[1])
		}
	}
	// Un fichier fermé par son propriétaire reste fermé à nginx sous la racine web.
	if got := facl(t, filepath.Join(base, "f600"), false); !strings.Contains(got, "#effective:---") && strings.Contains(got, webUser) {
		t.Errorf("fichier en 600 ouvert à nginx : %s", got)
	}
}

// Zones d'exécution (G-251, l'utilisateur retire « 640 partout, sans exception ») : dans ~/.nvm,
// node_modules et les dossiers bin et .bin, le propriétaire garde son bit d'exécution (740 au
// plus) ; ailleurs, plus d'exécution (640). Le groupe et les autres n'exécutent jamais rien.
func TestApplyKeepsExecutionZones(t *testing.T) {
	tools(t)
	home := tree(t)
	files := map[string][2]string{
		".nvm/versions/node/v22/bin/node": {"755", "740"},
		".nvm/nvm.sh":                     {"644", "640"},
		"htdocs/app/node_modules/@esbuild/linux-x64/bin/esbuild": {"775", "740"},
		"htdocs/app/node_modules/next/dist/server.js":            {"755", "740"},
		"htdocs/app/venv/bin/gunicorn":                           {"755", "740"},
		"htdocs/app/vendor/bin/phpunit":                          {"755", "740"},
		"htdocs/app/bin/console":                                 {"755", "740"},
		".local/bin/outil":                                       {"700", "700"},
		"htdocs/app/public/index.php":                            {"755", "640"},
		"htdocs/app/script.sh":                                   {"755", "640"},
		"htdocs/app/node_modules/.bin/next":                      {"4755", "740"},
	}
	for rel, m := range files {
		p := filepath.Join(home, rel)
		os.MkdirAll(filepath.Dir(p), 0o770)
		os.WriteFile(p, []byte("#!/bin/sh\n"), 0o600)
		exec.Command("chmod", m[0], p).Run()
	}
	apply(t, home, true, paths...)
	for rel, m := range files {
		if got := mode(t, filepath.Join(home, rel)); got != m[1] {
			t.Errorf("%s (%s) : %s, attendu %s", rel, m[0], got, m[1])
		}
	}
	// Dossiers des zones : 750 au plus, comme ailleurs.
	if got := mode(t, filepath.Join(home, ".nvm/versions/node/v22/bin")); got != "750" {
		t.Errorf("dossier bin de .nvm : %s", got)
	}
	before := snapshot(t, home)
	apply(t, home, true, paths...)
	if snapshot(t, home) != before {
		t.Error("le second passage a changé le site")
	}
}

// Remise en état unique (G-251) : dans les zones d'exécution, les vrais exécutables (« #! » ou
// ELF) fermés par la 0.6.8 retrouvent l'exécution pour le propriétaire seul ; un fichier de
// données, un script hors zone et .ssh ne sont pas touchés.
func TestRepairExecGivesBackOwnerExecute(t *testing.T) {
	tools(t)
	home := tree(t)
	files := map[string]struct {
		content    string
		mode, want string
	}{
		".nvm/versions/node/v22/bin/node":        {"\x7fELF\x02\x01", "640", "740"},
		"htdocs/app/node_modules/.bin/next":      {"#!/usr/bin/env node\n", "640", "740"},
		"htdocs/app/venv/bin/gunicorn":           {"#!/home/x/venv/bin/python\n", "600", "700"},
		"htdocs/app/node_modules/next/README.md": {"# Next\n", "640", "640"},
		"htdocs/app/venv/bin/activate":           {"# This file must be used with source\n", "640", "640"},
		"htdocs/app/script.sh":                   {"#!/bin/sh\n", "640", "640"},
		".ssh/bin/outil":                         {"#!/bin/sh\n", "600", "600"},
	}
	for rel, f := range files {
		p := filepath.Join(home, rel)
		os.MkdirAll(filepath.Dir(p), 0o750)
		os.WriteFile(p, []byte(f.content), 0o600)
		exec.Command("chmod", f.mode, p).Run()
	}
	if out, err := script(t, repairExecScript, nil, home); err != nil {
		t.Fatalf("remise en état : %v\n%s", err, out)
	}
	for rel, f := range files {
		if got := mode(t, filepath.Join(home, rel)); got != f.want {
			t.Errorf("%s : %s, attendu %s", rel, got, f.want)
		}
	}
}

// G-259 (LP-AUDIT-179 a) : un élément d'un autre propriétaire (fichier root, reste d'un compte
// supprimé) n'arrête plus la pose : il est passé sans être touché, compté (« foreign=N »), et
// le reste du site est traité. Sans root, le compte du site est simulé par un faux « id » : tout
// le site appartient alors à un autre, rien ne doit changer ni échouer.
func TestApplySkipsForeignElements(t *testing.T) {
	tools(t)
	home := tree(t)
	if os.Geteuid() == 0 {
		foreign := filepath.Join(home, "htdocs/app/public/root.txt")
		os.WriteFile(foreign, []byte("x"), 0o664)
		os.Chown(foreign, 65534, 65534)
		out, err := script(t, applyScript, nil, append([]string{webUser, home, "1"}, paths...)...)
		if err != nil || !strings.Contains(out, "foreign=1") {
			t.Fatalf("pose : %v %s", err, out)
		}
		if mode(t, foreign) != "664" || strings.Contains(facl(t, foreign, false), webUser) {
			t.Fatalf("fichier étranger touché : %s %s", mode(t, foreign), facl(t, foreign, false))
		}
		if !strings.Contains(facl(t, filepath.Join(home, "htdocs/app/public/index.php"), false), "user:"+webUser+":r--") {
			t.Fatal("ACL de nginx absentes du reste du site")
		}
		return
	}
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "id"), []byte("#!/bin/sh\necho 3999999\n"), 0o755)
	before := snapshot(t, home)
	out, err := script(t, applyScript, []string{"PATH=" + bin + ":" + os.Getenv("PATH")}, append([]string{webUser, home, "1"}, paths...)...)
	if err != nil || !strings.Contains(out, "foreign=") {
		t.Fatalf("pose arrêtée par des éléments étrangers : %v %s", err, out)
	}
	if snapshot(t, home) != before {
		t.Error("élément d'un autre propriétaire modifié")
	}
}
