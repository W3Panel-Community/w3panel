package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Déplacement de /home/wpanel vers /opt/w3panel (G-313, docs/todo_deplacement-opt.md).

// legacyLayout : arborescence d'une version d'avant G-313 dans /home/wpanel, et un config.toml
// qui la cite (fichier modifié sur le serveur, gardé par dpkg).
func legacyLayout(t *testing.T, e *env) {
	t.Helper()
	files := map[string]string{
		"home/wpanel/htdocs/app/data/db.sq3":                      "base du panneau",
		"home/wpanel/htdocs/app/data/w3panel-api.sq3":             "base de l'API",
		"home/wpanel/services/nginx/ssl-certificates/cert.crt":    "certificat",
		"home/wpanel/services/nginx/ssl-certificates/private.key": "clé",
		"home/wpanel/services/nginx/basic-auth/credentials":       "admin:hash",
		"home/wpanel/backups/db-20261128.sq3":                     "copie",
		"home/wpanel/.config/rclone/credentials":                  "{}",
	}
	for f, content := range files {
		p := filepath.Join(e.root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	os.Chmod(filepath.Join(e.root, "home/wpanel/services/nginx/ssl-certificates/private.key"), 0o600)
	conf := filepath.Join(e.root, "etc/w3panel/config.toml")
	b, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	old := strings.ReplaceAll(string(b), `"/opt/w3panel/`, `"/home/wpanel/`) + "# réglage local de l'administrateur\n"
	if err := os.WriteFile(conf, []byte(old), 0o640); err != nil {
		t.Fatal(err)
	}
}

// Contrat (G-313) : mise à jour depuis /home/wpanel : services arrêtés, données copiées à
// l'identique (contenu et droits), /opt/w3panel devient le dossier, /home/wpanel un lien vers
// lui, ancien dossier gardé en 0700, seules les valeurs /home/wpanel/ de config.toml réécrites
// (copie gardée), dossier personnel de wpanel changé ; relance : rien de plus.
func TestSetupMovesDataDir(t *testing.T) {
	e := newEnv(t)
	legacyLayout(t, e)
	log, stderr := e.run(t)
	if !strings.Contains(log, "systemctl stop w3panel.service w3panel-api.service w3paneld.service") {
		t.Fatalf("services non arrêtés avant la copie :\n%s\n%s", log, stderr)
	}
	newDir := filepath.Join(e.root, "opt/w3panel")
	if st, err := os.Lstat(newDir); err != nil || !st.IsDir() {
		t.Fatalf("/opt/w3panel : %v %v", st, err)
	}
	if dst, err := os.Readlink(filepath.Join(e.root, "home/wpanel")); err != nil || dst != e.root+"/opt/w3panel" {
		t.Fatalf("lien /home/wpanel : %q %v", dst, err)
	}
	b, err := os.ReadFile(filepath.Join(newDir, "htdocs/app/data/db.sq3"))
	if err != nil || string(b) != "base du panneau" {
		t.Fatalf("base copiée : %q %v", b, err)
	}
	if st, _ := os.Stat(filepath.Join(newDir, "services/nginx/ssl-certificates/private.key")); st == nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("droits de la clé non gardés : %v", st)
	}
	keep := filepath.Join(e.root, "home/.wpanel-avant-opt")
	if st, err := os.Stat(keep); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("copie de sûreté : %v %v", st, err)
	}
	if b, _ := os.ReadFile(filepath.Join(keep, "htdocs/app/data/db.sq3")); string(b) != "base du panneau" {
		t.Fatal("copie de sûreté incomplète")
	}
	conf, _ := os.ReadFile(filepath.Join(e.root, "etc/w3panel/config.toml"))
	if strings.Contains(string(conf), "/home/wpanel/") || !strings.Contains(string(conf), `path = "/opt/w3panel/htdocs/app/data/db.sq3"`) ||
		!strings.Contains(string(conf), "# réglage local de l'administrateur") {
		t.Fatalf("config.toml :\n%s", conf)
	}
	if prev, err := os.ReadFile(filepath.Join(e.root, "etc/w3panel/config.toml.avant-opt")); err != nil || !strings.Contains(string(prev), "/home/wpanel/") {
		t.Fatal("copie de l'ancien config.toml absente")
	}
	// LP-AUDIT-196 : cron arrêté pendant la copie et la bascule, relancé ensuite.
	stop, start := strings.Index(log, "systemctl stop cron"), strings.LastIndex(log, "systemctl start cron")
	if stop < 0 || start < stop || strings.Index(log, "cp -a") > 0 && strings.Index(log, "cp -a") < stop {
		t.Errorf("cron non arrêté pendant le déplacement, ou non relancé :\n%s", log)
	}
	// Lien /home/wpanel rendu à root à chaque passage (LP-AUDIT-190 : un retour arrière vers une
	// version d'avant le donnait à wpanel).
	if !strings.Contains(log, "chown -h root:root "+e.root+"/home/wpanel\n") {
		t.Errorf("lien /home/wpanel non rendu à root :\n%s", log)
	}
	if !strings.Contains(log, "usermod -d /opt/w3panel wpanel") {
		t.Fatalf("dossier personnel de wpanel non changé :\n%s", log)
	}
	if _, err := os.Stat(filepath.Join(e.root, "var/lib/w3panel/data-dir-moved")); err != nil {
		t.Fatal("marque du déplacement absente")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("copie de sûreté absente après le déplacement")
	}
	// Relance : déjà déplacé, aucune copie ni arrêt de plus ; copie de sûreté retirée (lot D6,
	// LP-AUDIT-212 : gardée jusqu'à la mise à jour suivante).
	log, _ = e.run(t)
	// (arrêt propre au déplacement, avec w3paneld ; celui des migrations, G-379, reste)
	if strings.Contains(log, "systemctl stop w3panel.service w3panel-api.service w3paneld.service") {
		t.Fatalf("déplacement refait :\n%s", log)
	}
	if _, err := os.Stat(keep); !os.IsNotExist(err) {
		t.Error("copie de sûreté gardée après la mise à jour suivante")
	}
	if dst, _ := os.Readlink(filepath.Join(e.root, "home/wpanel")); dst != e.root+"/opt/w3panel" {
		t.Fatal("lien perdu à la relance")
	}
}

// Place insuffisante : déplacement reporté, lien de transition /opt/w3panel → /home/wpanel,
// données et configuration inchangées, installation réussie ; avec de la place, la relance
// déplace.
func TestSetupDataDirMoveDeferred(t *testing.T) {
	e := newEnv(t)
	legacyLayout(t, e)
	_, stderr := e.run(t, "STUB_DF_AVAIL=10")
	if !strings.Contains(stderr, "place insuffisante") {
		t.Fatalf("pas d'avertissement :\n%s", stderr)
	}
	if dst, err := os.Readlink(filepath.Join(e.root, "opt/w3panel")); err != nil || dst != e.root+"/home/wpanel" {
		t.Fatalf("lien de transition : %q %v", dst, err)
	}
	if st, err := os.Lstat(filepath.Join(e.root, "home/wpanel")); err != nil || !st.IsDir() {
		t.Fatal("données déplacées malgré le manque de place")
	}
	conf, _ := os.ReadFile(filepath.Join(e.root, "etc/w3panel/config.toml"))
	if !strings.Contains(string(conf), `"/home/wpanel/htdocs/app/data/db.sq3"`) {
		t.Fatal("config.toml réécrit malgré le report")
	}
	log, _ := e.run(t)
	if !strings.Contains(log, "systemctl stop w3panel.service w3panel-api.service w3paneld.service") {
		t.Fatalf("déplacement non repris :\n%s", log)
	}
	if st, err := os.Lstat(filepath.Join(e.root, "opt/w3panel")); err != nil || !st.IsDir() {
		t.Fatal("/opt/w3panel pas devenu un dossier")
	}
	if dst, _ := os.Readlink(filepath.Join(e.root, "home/wpanel")); dst != e.root+"/opt/w3panel" {
		t.Fatal("lien /home/wpanel absent après la reprise")
	}
}

// Les deux chemins en dossiers (copie faite à la main ?) : rien n'est écrasé, avertissement.
func TestSetupDataDirBothPresent(t *testing.T) {
	e := newEnv(t)
	legacyLayout(t, e)
	if err := os.MkdirAll(filepath.Join(e.root, "opt/w3panel/htdocs"), 0o750); err != nil {
		t.Fatal(err)
	}
	_, stderr := e.run(t)
	if !strings.Contains(stderr, "existent tous deux en dossiers") {
		t.Fatalf("pas d'avertissement :\n%s", stderr)
	}
	if st, err := os.Lstat(filepath.Join(e.root, "home/wpanel")); err != nil || !st.IsDir() {
		t.Fatal("/home/wpanel touché")
	}
}

// preinst (G-313) : à la mise à jour d'une version d'avant, lien de transition /opt/w3panel →
// /home/wpanel ; rien à l'installation neuve, ni si /opt/w3panel existe déjà.
func TestPreinstDataDirTransitionLink(t *testing.T) {
	run := func(root string, args ...string) {
		t.Helper()
		cmd := exec.Command("sh", append([]string{"debian/preinst"}, args...)...)
		cmd.Env = append(os.Environ(), "W3PANEL_TEST_ROOT="+root)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("preinst %v : %v %s", args, err, out)
		}
	}
	old := t.TempDir()
	if err := os.MkdirAll(filepath.Join(old, "home/wpanel/htdocs"), 0o750); err != nil {
		t.Fatal(err)
	}
	run(old, "upgrade", "0.7.6")
	if dst, err := os.Readlink(filepath.Join(old, "opt/w3panel")); err != nil || dst != "/home/wpanel" {
		t.Fatalf("lien : %q %v", dst, err)
	}
	run(old, "upgrade", "0.7.6") // relance : lien gardé
	fresh := t.TempDir()
	run(fresh, "install")
	if _, err := os.Lstat(filepath.Join(fresh, "opt/w3panel")); err == nil {
		t.Fatal("lien posé à l'installation neuve")
	}
	moved := t.TempDir()
	os.MkdirAll(filepath.Join(moved, "opt/w3panel"), 0o750)
	os.MkdirAll(filepath.Join(moved, "home"), 0o755)
	os.Symlink("/opt/w3panel", filepath.Join(moved, "home/wpanel"))
	run(moved, "upgrade", "0.8.0")
	if st, _ := os.Lstat(filepath.Join(moved, "opt/w3panel")); st == nil || !st.IsDir() {
		t.Fatal("dossier déjà déplacé touché")
	}
}
