package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// w3panel-rclone (sauvegarde distante, G-027 et G-067) : arguments refusés, archive chiffrée
// par age, catalogue, restauration (lecture, déchiffrement, extraction sous l'identité du site)
// et clés d'un serveur SFTP, avec des commandes simulées (chaque appel est noté dans $STUB_LOG).
type rcloneEnv struct {
	root, bin, log, dir string
}

// testAgeKey : clé privée age de test (forme valide, jamais utilisée ailleurs).
const testAgeKey = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"

// testAgeRecipient : clé publique age de test (forme valide).
const testAgeRecipient = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"

func newRcloneEnv(t *testing.T, withAge bool) *rcloneEnv {
	t.Helper()
	e := &rcloneEnv{root: t.TempDir(), bin: t.TempDir(), dir: t.TempDir()}
	e.log = filepath.Join(e.dir, "calls.log")
	stubs := map[string]string{
		// rclone : « cat » rend l'archive simulée, « rcat » enregistre ce qu'il reçoit.
		"rclone": `[ -n "${STUB_RCLONE_FAIL:-}" ] && case " $* " in *" $STUB_RCLONE_FAIL "*) exit 1 ;; esac
case " $* " in
  *" cat "*) printf 'ARCHIVE' ;;
  *" rcat "*) cat > "$STUB_DIR/upload" ;;
  *" lsjson "*) echo '[]' ;;
esac
exit "${STUB_RCLONE_RC:-0}"`,
		// tar : la description du site (dossier donné par le premier -C qui la contient) et la
		// liste des paquets PHP de la sauvegarde système sont notées.
		"tar": `prev=""; for a in "$@"; do [ "$prev" = -C ] && cdir=$a; [ "$a" = var/lib/w3panel/php-packages.list ] && cat "$cdir/$a" > "$STUB_DIR/php-packages"; if [ "$prev" = -C ] && [ -f "$a/site-settings.json" ]; then cat "$a/site-settings.json" > "$STUB_DIR/meta-settings"; cat "$a/site-vhost" > "$STUB_DIR/meta-vhost"; fi; prev=$a; done; printf 'TARDATA'; exit "${STUB_TAR_RC:-0}"`,
		// id -u : $STUB_UID ; id -nG : groupes du compte, w3panel-sites compris sauf si
		// $STUB_UNMANAGED (compte d'une personne, hors des comptes gérés).
		"id": `case "$1" in -nG) if [ -n "$STUB_UNMANAGED" ]; then echo "ubuntu sudo"; else echo "example w3panel-sites"; fi ;; *) echo "${STUB_UID:-1001}" ;; esac`,
		// runuser -u <compte> -- <programme>… : lancé tel quel, identité notée dans le journal.
		"runuser":               `shift 3; exec "$@"`,
		"w3panel-restore-files": `cat > "$STUB_DIR/extracted"; echo '{"entries":1}'; exit "${STUB_EXTRACT_RC:-0}"`,
		"ssh-keyscan":           `echo "backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH"`,
		// w3panel db snapshot --dir D : une copie posée dans D.
		"w3panel": `d="${@: -1}"; mkdir -p "$d" && : > "$d/db.sq3"`,
		// w3panel-root file check : la configuration reçue est notée ; refus avec $STUB_ROOT_RC.
		"w3panel-root": `cat > "$STUB_DIR/checked"; exit "${STUB_ROOT_RC:-0}"`,
		// dpkg-query : paquets PHP installés ou retirés, et un paquet hors de la forme phpX.Y-<nom>.
		"dpkg-query": `printf 'ii  php8.4-fpm\nii  php8.4-sqlite3\nrc  php8.3-imagick\nii  php-common\nii  php8.4-redis\n'`,
	}
	if withAge {
		// age -d -i <fichier> : la clé lue dans le fichier est notée à part ; age -r : préfixe.
		stubs["age"] = `if [ "$1" = -d ]; then cat "$3" > "$STUB_DIR/agekey"; cat; else printf 'AGE:'; cat; fi; exit "${STUB_AGE_RC:-0}"`
	}
	for name, body := range stubs {
		os.WriteFile(filepath.Join(e.bin, name), []byte("#!/bin/bash\necho \""+name+" $*\" >> \"$STUB_LOG\"\n"+body+"\n"), 0o755)
	}
	os.MkdirAll(filepath.Join(e.root, "home/shop"), 0o755)
	os.MkdirAll(filepath.Join(e.root, "etc/nginx/sites-enabled"), 0o755)
	os.WriteFile(filepath.Join(e.root, "etc/nginx/sites-enabled/shop.test.conf"), nil, 0o644)
	return e
}

func (e *rcloneEnv) run(t *testing.T, stdin string, env []string, args ...string) (string, string, error) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{"libexec/w3panel-rclone"}, args...)...)
	// PATH réduit : le age éventuel de la machine ne doit pas remplacer le simulé (ou son absence).
	cmd.Env = []string{"PATH=/usr/bin:/bin", "W3PANEL_TEST_ROOT=" + e.root, "W3PANEL_TEST_BIN=" + e.bin, "STUB_LOG=" + e.log, "STUB_DIR=" + e.dir}
	cmd.Env = append(cmd.Env, env...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	return out.String(), errb.String(), err
}

func (e *rcloneEnv) calls() string {
	b, _ := os.ReadFile(e.log)
	return string(b)
}

func (e *rcloneEnv) file(name string) string {
	b, _ := os.ReadFile(filepath.Join(e.dir, name))
	return string(b)
}

func TestRcloneScriptRejectsBadArguments(t *testing.T) {
	e := newRcloneEnv(t, true)
	src := "/backups/2026-11-14/02.00/home/shop/backup.tar"
	for _, c := range []struct {
		stdin string
		env   []string
		args  []string
	}{
		{args: []string{}},
		{args: []string{"copy", "/etc/shadow", "remote:x"}},
		{args: []string{"obscure", "extra"}},
		{args: []string{"ls", "a/../b", "-"}},
		{args: []string{"ls", "a", "not-an-email"}},
		{args: []string{"purge", "backups/", "-"}},
		{args: []string{"purge", "/", "-"}},
		{args: []string{"purge", "a\nb/c", "-"}},
		{args: []string{"test", "x"}},
		{args: []string{"catalog", "a/../b", "-"}},
		{args: []string{"catalog", "backups"}},
		{args: []string{"site", "shop", "shop.test", "d/", "-"}},
		{args: []string{"site", "root", "shop.test", "d/", "-", "-"}},
		{args: []string{"site", "Alice", "shop.test", "d/", "-", "-"}},
		{env: []string{"STUB_UID=33"}, args: []string{"site", "shop", "shop.test", "d/", "-", "-"}},
		// AE-7, AM-19 : compte ordinaire hors du groupe w3panel-sites (compte d'une personne).
		{env: []string{"STUB_UNMANAGED=1"}, args: []string{"site", "shop", "shop.test", "d/", "-", "-"}},
		{env: []string{"STUB_UNMANAGED=1"}, args: []string{"fetch", "shop", src, "-", "plain"}},
		{args: []string{"site", "shop", "shop.test", "d/", "-", "age1notakey"}},
		{args: []string{"site", "shop", "shop.test", "d/", "-", "-", "/etc"}},
		{args: []string{"site", "shop", "shop.test", "d/", "-", "-", "../other"}},
		{args: []string{"fetch", "shop", src, "-"}},
		{args: []string{"fetch", "root", "/b/2026-11-14/02.00/home/root/backup.tar", "-", "plain"}},
		{args: []string{"fetch", "shop", "/b/2026-11-14/02.00/home/other/backup.tar", "-", "plain"}},
		{args: []string{"fetch", "shop", "/b/x/home/shop/../other/backup.tar", "-", "plain"}},
		{args: []string{"fetch", "shop", "/b/2026-11-14/02.00/home/shop/backup.tar.gz", "-", "plain"}},
		{args: []string{"fetch", "shop", src, "-", "age"}},
		{args: []string{"fetch", "shop", src + ".age", "-", "plain"}},
		{args: []string{"fetch", "shop", src, "-", "zip"}},
		{stdin: "not a key\n", args: []string{"fetch", "shop", src + ".age", "-", "age"}},
		{stdin: "", args: []string{"fetch", "shop", src + ".age", "-", "age"}},
		// download et delete (API des sauvegardes) : archive de ce site seulement, forme fixe.
		{args: []string{"download", "shop", src}},
		{args: []string{"download", "shop", src, "-", "x"}},
		{args: []string{"download", "root", "/b/2026-11-14/02.00/home/root/backup.tar", "-"}},
		{env: []string{"STUB_UNMANAGED=1"}, args: []string{"download", "shop", src, "-"}},
		{args: []string{"download", "shop", "/b/2026-11-14/02.00/home/other/backup.tar", "-"}},
		{args: []string{"download", "shop", "/b/2026-11-14/02.00/home/shop/../other/backup.tar", "-"}},
		{args: []string{"download", "shop", "/b/2026-11-14/02.00/home/shop/backup.tar.gz", "-"}},
		{args: []string{"download", "shop", "/b/x/02.00/home/shop/backup.tar", "-"}},
		{args: []string{"download", "shop", "/etc/shadow", "-"}},
		{args: []string{"download", "shop", src, "not-an-email"}},
		{args: []string{"delete", "shop", "/b/2026-11-14/02.00/home/other/backup.tar.age", "-"}},
		{args: []string{"delete", "shop", "/b/2026-11-14", "-"}},
		{args: []string{"delete", "shop", "/b/2026-11-14/02.00/home/shop/", "-"}},
		{args: []string{"delete", "shop", src}},
		{args: []string{"hostkey", "-oProxyCommand=id", "22"}},
		{args: []string{"hostkey", "backup.example.test", "0"}},
		{args: []string{"hostkey", "backup.example.test", "70000"}},
		{args: []string{"hostkey", "backup.example.test", "22 -v"}},
		{args: []string{"hostkey", "backup.example.test"}},
	} {
		if _, stderr, err := e.run(t, c.stdin, c.env, c.args...); exitCode(err) != 2 {
			t.Errorf("%q : code %d %s", c.args, exitCode(err), stderr)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(e.calls()), "\n") {
		if line != "" && !strings.HasPrefix(line, "id ") {
			t.Errorf("commande lancée : %s", line)
		}
	}
}

// AE-7, lot 3 : la configuration candidate de « test », reçue du panneau, passe par le contrôle
// de w3panel-root avant d'être donnée à rclone, qui tourne en root (un distant « local » ou
// « ssh = <commande> » donneraient root). Refusée : rclone n'est pas lancé, fichier d'essai
// retiré.
func TestRcloneScriptTestChecksConfig(t *testing.T) {
	const conf = "[remote]\ntype = s3\nprovider = AWS\n"
	e := newRcloneEnv(t, false)
	if _, stderr, err := e.run(t, conf, nil, "test", "seau/", "-"); err != nil {
		t.Fatalf("configuration acceptée refusée : %v %s", err, stderr)
	}
	calls := e.calls()
	check := strings.Index(calls, "w3panel-root file check /root/.config/rclone/rclone.conf")
	rclone := strings.Index(calls, "rclone --config ")
	if check < 0 || rclone < check || e.file("checked") != conf {
		t.Fatalf("contrôle absent ou après rclone :\n%s\ncontrôlé : %q", calls, e.file("checked"))
	}
	e = newRcloneEnv(t, false)
	_, stderr, err := e.run(t, "[remote]\ntype = local\n", []string{"STUB_ROOT_RC=2"}, "test", "etc/", "-")
	if exitCode(err) != 2 || !strings.Contains(stderr, "configuration de rclone refusée") || strings.Contains(e.calls(), "rclone --config") {
		t.Fatalf("configuration refusée donnée à rclone : %v %s\n%s", err, stderr, e.calls())
	}
	if left, _ := filepath.Glob(filepath.Join(e.root, "root/.config/rclone/test-*.conf")); len(left) != 0 {
		t.Errorf("fichier d'essai laissé : %v", left)
	}
}

// Archive en clair, puis chiffrée par age : tar | [age -r] | rclone rcat, nom selon le chiffrement.
func TestRcloneScriptSite(t *testing.T) {
	const meta = "7\n{\"a\":1}server { }\n"
	e := newRcloneEnv(t, true)
	if _, stderr, err := e.run(t, meta, nil, "site", "shop", "shop.test", "/backups/2026-11-14/02.00/home/shop/", "-", "-", "htdocs/shop.test/cache"); err != nil {
		t.Fatalf("%v %s", err, stderr)
	}
	calls := e.calls()
	// LP-AUDIT-186 : description du site reçue sur l'entrée standard, archivée sous home/shop/ ;
	// celle que le client aurait posée dans son dossier est écartée.
	if e.file("meta-settings") != `{"a":1}` || e.file("meta-vhost") != "server { }\n" {
		t.Errorf("description du site : %q %q", e.file("meta-settings"), e.file("meta-vhost"))
	}
	if !strings.Contains(calls, "--transform=s,^site-settings\\.json$,home/shop/site-settings.json,rSH") || !strings.Contains(calls, "--exclude=home/shop/site-settings.json") ||
		!strings.Contains(calls, "--exclude=home/shop/site-vhost") {
		t.Errorf("tar : %s", calls)
	}
	// LP-AUDIT-213 : seul le jour le plus récent des copies locales de chaque base est archivé.
	e2 := newRcloneEnv(t, true)
	for _, d := range []string{"db1/2026-11-27", "db1/2026-11-28", "db1/2026-11-29", "db2/2026-11-29"} {
		os.MkdirAll(filepath.Join(e2.root, "home/shop/backups/databases", d), 0o755)
	}
	if _, stderr, err := e2.run(t, meta, nil, "site", "shop", "shop.test", "/b/d/", "-", "-"); err != nil {
		t.Fatalf("%v %s", err, stderr)
	}
	calls2 := e2.calls()
	for _, want := range []string{"--no-wildcards --exclude=home/shop/backups/databases/db1/2026-11-27 --exclude=home/shop/backups/databases/db1/2026-11-28 "} {
		if !strings.Contains(calls2, want) {
			t.Errorf("anciens jours non écartés : %s", calls2)
		}
	}
	if strings.Contains(calls2, "db1/2026-11-29") || strings.Contains(calls2, "db2/") {
		t.Errorf("dernier jour écarté : %s", calls2)
	}
	// G-373 : dump du dernier jour en échec (dossier vide, ou seulement un .part) : le jour
	// précédent qui contient un dump est gardé.
	e3 := newRcloneEnv(t, true)
	for _, f := range []string{"db1/2026-11-27/db1_1.sql.gz", "db1/2026-11-28/db1_2.sql.gz", "db1/2026-11-29/db1_3.sql.gz.part", "db2/2026-11-28/db2_1.sql"} {
		path := filepath.Join(e3.root, "home/shop/backups/databases", f)
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, []byte("x"), 0o644)
	}
	os.MkdirAll(filepath.Join(e3.root, "home/shop/backups/databases/db2/2026-11-29"), 0o755)
	if _, stderr, err := e3.run(t, meta, nil, "site", "shop", "shop.test", "/b/d/", "-", "-"); err != nil {
		t.Fatalf("%v %s", err, stderr)
	}
	calls3 := e3.calls()
	for _, want := range []string{"--exclude=home/shop/backups/databases/db1/2026-11-27 ", "--exclude=home/shop/backups/databases/db1/2026-11-29 ", "--exclude=home/shop/backups/databases/db2/2026-11-29 "} {
		if !strings.Contains(calls3, want) {
			t.Errorf("%s absent : %s", want, calls3)
		}
	}
	if strings.Contains(calls3, "db1/2026-11-28") || strings.Contains(calls3, "db2/2026-11-28") {
		t.Errorf("dernier jour avec un dump écarté : %s", calls3)
	}
	// Description absente, taille invalide ou incomplète : refus avant tar.
	for _, in := range []string{"", "x\n{}", "99999999\n{}", "10\n{}"} {
		e := newRcloneEnv(t, true)
		if _, _, err := e.run(t, in, nil, "site", "shop", "shop.test", "/b/d/", "-", "-"); exitCode(err) != 2 || strings.Contains(e.calls(), "tar ") {
			t.Errorf("description %q acceptée : %d", in, exitCode(err))
		}
	}
	if !strings.Contains(calls, "--exclude=home/shop/.w3panel-restore") || !strings.Contains(calls, "--exclude=home/shop/htdocs/shop.test/cache") ||
		!strings.Contains(calls, "-- home/shop etc/nginx/sites-enabled/shop.test.conf") {
		t.Errorf("tar : %s", calls)
	}
	if !strings.Contains(calls, "rcat -- remote:/backups/2026-11-14/02.00/home/shop/backup.tar\n") || strings.Contains(calls, "age ") || e.file("upload") != "TARDATA" {
		t.Errorf("envoi en clair : %s %q", calls, e.file("upload"))
	}

	e = newRcloneEnv(t, true)
	if _, stderr, err := e.run(t, meta, nil, "site", "shop", "shop.test", "/backups/2026-11-14/02.00/home/shop/", "-", testAgeRecipient); err != nil {
		t.Fatalf("%v %s", err, stderr)
	}
	calls = e.calls()
	if !strings.Contains(calls, "age -r "+testAgeRecipient+"\n") || !strings.Contains(calls, "rcat -- remote:/backups/2026-11-14/02.00/home/shop/backup.tar.age\n") || e.file("upload") != "AGE:TARDATA" {
		t.Errorf("envoi chiffré : %s %q", calls, e.file("upload"))
	}

	// age en échec : sauvegarde en échec.
	e = newRcloneEnv(t, true)
	if _, stderr, err := e.run(t, meta, []string{"STUB_AGE_RC=1"}, "site", "shop", "shop.test", "/b/d/", "-", testAgeRecipient); exitCode(err) != 1 || !strings.Contains(stderr, "age: code 1") {
		t.Errorf("échec de age : %d %s", exitCode(err), stderr)
	}

	// OPS-06 (G-373) : tar (code 2), age ou l'envoi en échec : sauvegarde en échec et archive
	// incomplète retirée du stockage ; tar en code 1 (fichiers modifiés pendant la lecture) :
	// accepté, archive gardée.
	for _, c := range []struct {
		env       []string
		recipient string
		rc        int
		msg       string
	}{
		{[]string{"STUB_AGE_RC=1"}, testAgeRecipient, 1, "age: code 1"},
		{[]string{"STUB_TAR_RC=2"}, testAgeRecipient, 1, "tar: code 2"},
		{[]string{"STUB_TAR_RC=2"}, "-", 1, "tar: code 2"},
		{[]string{"STUB_RCLONE_FAIL=rcat"}, "-", 1, "rclone: code 1"},
		{[]string{"STUB_TAR_RC=1"}, testAgeRecipient, 0, ""},
	} {
		e := newRcloneEnv(t, true)
		_, stderr, err := e.run(t, meta, c.env, "site", "shop", "shop.test", "/b/d/", "-", c.recipient)
		object := "remote:/b/d/backup.tar"
		if c.recipient != "-" {
			object += ".age"
		}
		deleted := strings.Contains(e.calls(), "deletefile -- "+object+"\n")
		if exitCode(err) != c.rc || !strings.Contains(stderr, c.msg) || deleted != (c.rc != 0) {
			t.Errorf("%v %s : code %d, sortie %q, archive retirée %v\n%s", c.env, c.recipient, exitCode(err), stderr, deleted, e.calls())
		}
	}

	// age absent : refus avant tar.
	if _, err := exec.LookPath("age"); err == nil {
		t.Log("age installé sur la machine : cas « age absent » non vérifié")
		return
	}
	e = newRcloneEnv(t, false)
	if _, stderr, err := e.run(t, "", nil, "site", "shop", "shop.test", "/b/d/", "-", testAgeRecipient); exitCode(err) != 2 || !strings.Contains(stderr, "age absent") || strings.Contains(e.calls(), "tar ") {
		t.Errorf("age absent : %d %s %s", exitCode(err), stderr, e.calls())
	}
}

func TestRcloneScriptCatalog(t *testing.T) {
	e := newRcloneEnv(t, true)
	out, stderr, err := e.run(t, "", nil, "catalog", "/backups/", "-")
	if err != nil || strings.TrimSpace(out) != "[]" {
		t.Fatalf("%v %s %q", err, stderr, out)
	}
	if !strings.Contains(e.calls(), "lsjson -R --files-only --max-depth 5 --include backup.tar --include backup.tar.age -- remote:/backups/\n") {
		t.Errorf("rclone : %s", e.calls())
	}
}

// Restauration : lecture en flux, extraction sous l'identité du site ; archive chiffrée : clé
// privée lue sur l'entrée standard et remise à age par un tube, jamais en argument.
func TestRcloneScriptFetch(t *testing.T) {
	e := newRcloneEnv(t, true)
	out, stderr, err := e.run(t, "", nil, "fetch", "shop", "/backups/2026-11-14/02.00/home/shop/backup.tar", "-", "plain")
	if err != nil {
		t.Fatalf("%v %s", err, stderr)
	}
	calls := e.calls()
	if strings.TrimSpace(out) != `{"entries":1}` || e.file("extracted") != "ARCHIVE" {
		t.Errorf("sortie %q, extrait %q", out, e.file("extracted"))
	}
	if !strings.Contains(calls, "rclone --config "+e.root+"/root/.config/rclone/rclone.conf cat -- remote:/backups/2026-11-14/02.00/home/shop/backup.tar\n") ||
		!strings.Contains(calls, "runuser -u shop -- "+e.bin+"/w3panel-restore-files extract shop\n") || strings.Contains(calls, "age ") {
		t.Errorf("commandes : %s", calls)
	}

	e = newRcloneEnv(t, true)
	if _, stderr, err := e.run(t, testAgeKey+"\n", nil, "fetch", "shop", "/backups/2026-11-14/02.00/home/shop/backup.tar.age", "me@example.test", "age"); err != nil {
		t.Fatalf("%v %s", err, stderr)
	}
	calls = e.calls()
	if e.file("agekey") != testAgeKey+"\n" || e.file("extracted") != "ARCHIVE" {
		t.Errorf("clé reçue par age %q, extrait %q", e.file("agekey"), e.file("extracted"))
	}
	if !strings.Contains(calls, "cat --drive-impersonate=me@example.test -- remote:/backups/2026-11-14/02.00/home/shop/backup.tar.age\n") || !strings.Contains(calls, "age -d -i /dev/fd/") {
		t.Errorf("commandes : %s", calls)
	}
	if strings.Contains(calls, "AGE-SECRET-KEY") {
		t.Fatalf("clé privée en argument : %s", calls)
	}
	body := read(t, "libexec/w3panel-rclone")
	if strings.Contains(body, `-i "$key"`) || strings.Contains(body, "echo \"$key\"") || strings.Contains(body, "mktemp") && strings.Contains(body, "$key\" >") {
		t.Error("clé privée écrite ou passée en argument")
	}

	// Échecs : téléchargement, déchiffrement (mauvaise clé), extraction refusée.
	for _, c := range []struct{ env, want string }{{"STUB_RCLONE_RC=1", "rclone: code 1"}, {"STUB_AGE_RC=1", "age (wrong private key?): code 1"}, {"STUB_EXTRACT_RC=1", "extraction: code 1"}} {
		e = newRcloneEnv(t, true)
		if _, stderr, err := e.run(t, testAgeKey+"\n", []string{c.env}, "fetch", "shop", "/b/2026-11-14/02.00/home/shop/backup.tar.age", "-", "age"); exitCode(err) != 1 || !strings.Contains(stderr, c.want) {
			t.Errorf("%s : %d %s", c.env, exitCode(err), stderr)
		}
	}
}

// API des sauvegardes : download envoie l'archive telle quelle (aucun age, même chiffrée) ;
// delete retire l'archive puis les dossiers vides de sa date.
func TestRcloneScriptDownloadDelete(t *testing.T) {
	e := newRcloneEnv(t, true)
	out, stderr, err := e.run(t, "", nil, "download", "shop", "/backups/2026-11-14/02.00/home/shop/backup.tar.age", "me@example.test")
	if err != nil || out != "ARCHIVE" {
		t.Fatalf("download : %q %v %s", out, err, stderr)
	}
	calls := e.calls()
	if !strings.Contains(calls, "rclone --config "+e.root+"/root/.config/rclone/rclone.conf cat --drive-impersonate=me@example.test -- remote:/backups/2026-11-14/02.00/home/shop/backup.tar.age\n") ||
		strings.Contains(calls, "age ") || strings.Contains(calls, "runuser") {
		t.Errorf("download, commandes : %s", calls)
	}
	e = newRcloneEnv(t, true)
	if _, stderr, err := e.run(t, "", []string{"STUB_RCLONE_RC=3"}, "download", "shop", "/b/2026-11-14/02.00/home/shop/backup.tar", "-"); exitCode(err) != 3 {
		t.Errorf("download en échec : %d %s", exitCode(err), stderr)
	}

	e = newRcloneEnv(t, true)
	if _, stderr, err := e.run(t, "", nil, "delete", "shop", "/backups/2026-11-14/02.00/home/shop/backup.tar", "-"); err != nil {
		t.Fatalf("delete : %v %s", err, stderr)
	}
	calls = e.calls()
	conf := "rclone --config " + e.root + "/root/.config/rclone/rclone.conf "
	if !strings.Contains(calls, conf+"deletefile -- remote:/backups/2026-11-14/02.00/home/shop/backup.tar\n"+conf+"rmdirs -- remote:/backups/2026-11-14\n") {
		t.Errorf("delete, commandes : %s", calls)
	}
	// Échec de deletefile : code 1, rmdirs pas lancé.
	e = newRcloneEnv(t, true)
	if _, _, err := e.run(t, "", []string{"STUB_RCLONE_RC=1"}, "delete", "shop", "/backups/2026-11-14/02.00/home/shop/backup.tar", "-"); exitCode(err) != 1 || strings.Contains(e.calls(), "rmdirs") {
		t.Errorf("delete en échec : %d %s", exitCode(err), e.calls())
	}
}

func TestRcloneScriptHostKey(t *testing.T) {
	e := newRcloneEnv(t, true)
	out, stderr, err := e.run(t, "", nil, "hostkey", "backup.example.test", "2222")
	if err != nil || !strings.Contains(out, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH") {
		t.Fatalf("%v %s %q", err, stderr, out)
	}
	if !strings.Contains(e.calls(), "ssh-keyscan -T 10 -p 2222 -t ed25519,ecdsa,rsa -- backup.example.test\n") {
		t.Errorf("ssh-keyscan : %s", e.calls())
	}
	if _, _, err := e.run(t, "", nil, "hostkey", "2001:db8::1", "22"); err != nil {
		t.Errorf("adresse IPv6 refusée : %v", err)
	}
}

// L184 (24 nov. 2026) : « test » avec un dossier de stockage y écrit un fichier témoin, aussitôt
// effacé ; écriture refusée : code 3 (lecture réussie), sans « deletefile ».
func TestRcloneScriptTestWriteProbe(t *testing.T) {
	const conf = "[remote]\ntype = sftp\nhost = backup.example.test\n"
	e := newRcloneEnv(t, false)
	if _, stderr, err := e.run(t, conf, nil, "test", "", "-", "/srv/backups/adebian"); err != nil {
		t.Fatalf("écriture réussie refusée : %v %s", err, stderr)
	}
	calls := e.calls()
	for _, want := range []string{"lsjson --max-depth 1 -- remote:", "mkdir -- remote:/srv/backups/adebian", "rcat -- remote:/srv/backups/adebian/.w3panel-write-test", "deletefile -- remote:/srv/backups/adebian/.w3panel-write-test"} {
		if !strings.Contains(calls, want) {
			t.Fatalf("absent : %q\n%s", want, calls)
		}
	}
	e = newRcloneEnv(t, false)
	_, _, err := e.run(t, conf, []string{"STUB_RCLONE_FAIL=mkdir"}, "test", "", "-", "/adebian")
	if exitCode(err) != 3 || strings.Contains(e.calls(), "deletefile") {
		t.Fatalf("écriture refusée : code %d\n%s", exitCode(err), e.calls())
	}
	e = newRcloneEnv(t, false)
	if _, _, err := e.run(t, conf, []string{"STUB_RCLONE_FAIL=lsjson"}, "test", "", "-", "/adebian"); exitCode(err) != 1 || strings.Contains(e.calls(), "mkdir") {
		t.Fatalf("identifiants refusés : code %d\n%s", exitCode(err), e.calls())
	}
	for _, bad := range [][]string{{"test", "", "-", ""}, {"test", "", "-", "/a/../etc"}} {
		if _, _, err := newRcloneEnv(t, false).run(t, conf, nil, bad...); exitCode(err) != 2 {
			t.Errorf("%q : code %d", bad, exitCode(err))
		}
	}
}

// G-267 (LP-AUDIT-008, 028, 100) : sauvegarde système. Bases copiées sous le compte wpanel,
// archive de /etc/w3panel, des certificats et des copies des bases, chiffrée par age et
// envoyée sous w3panel-system.tar.age ; sans clé age : refusée, rien d'envoyé.
func TestRcloneScriptSystem(t *testing.T) {
	e := newRcloneEnv(t, true)
	os.MkdirAll(filepath.Join(e.root, "etc/w3panel"), 0o755)
	os.MkdirAll(filepath.Join(e.root, "etc/nginx/ssl-certificates"), 0o755)
	recipient := "age1" + strings.Repeat("q", 58)
	if out, errOut, err := e.run(t, "", nil, "system", "/backups/2026-11-26/03.00/system/", "-", recipient); err != nil {
		t.Fatalf("%v %s %s", err, out, errOut)
	}
	calls := e.calls()
	if !strings.Contains(calls, "runuser -u wpanel -- "+e.bin+"/w3panel --config /etc/w3panel/config.toml db snapshot --dir ") {
		t.Fatalf("bases non copiées sous wpanel :\n%s", calls)
	}
	if !strings.Contains(calls, "-cf - etc/w3panel etc/nginx/ssl-certificates -C ") || !strings.Contains(calls, " databases var/lib/w3panel/php-packages.list\n") {
		t.Fatalf("contenu de l'archive :\n%s", calls)
	}
	if !strings.Contains(calls, "rcat -- remote:/backups/2026-11-26/03.00/system/w3panel-system.tar.age\n") || e.file("upload") != "AGE:TARDATA" {
		t.Fatalf("envoi : %q\n%s", e.file("upload"), calls)
	}
	// G-385 (L379) : paquets PHP installés (ii), de forme phpX.Y-<nom>, triés, dans l'archive.
	if got := e.file("php-packages"); got != "php8.4-fpm\nphp8.4-redis\nphp8.4-sqlite3\n" {
		t.Fatalf("liste des paquets PHP : %q", got)
	}
	// Dossier de travail traversable par wpanel, qui y écrit la copie des bases (essai VM G-269).
	if !strings.Contains(read(t, "libexec/w3panel-rclone"), `chmod 0711 "$work"`) {
		t.Error("dossier de travail de la sauvegarde système fermé à wpanel")
	}
	// Échec d'une étape : archive incomplète retirée du stockage, code 1.
	if _, _, err := e.run(t, "", []string{"STUB_RCLONE_FAIL=rcat"}, "system", "/backups/2026-11-26/03.00/system/", "-", recipient); exitCode(err) != 1 ||
		!strings.Contains(e.calls(), "deletefile -- remote:/backups/2026-11-26/03.00/system/w3panel-system.tar.age") {
		t.Fatalf("échec : %v\n%s", err, e.calls())
	}
	if _, _, err := e.run(t, "", nil, "system", "/backups/x/system/", "-", "-"); exitCode(err) != 2 {
		t.Fatalf("sans clé age : %v", err)
	}
}
