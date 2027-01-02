package packaging

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// w3panel-clamav (G-220) : antivirus désactivé par défaut, arguments en liste fermée,
// installation en tâche de fond, unités de la distribution masquées avant les paquets,
// configuration de clamd (socket 0660 du groupe w3panel-sites, pas de second jeu de
// signatures au rechargement, liens non suivis), modes, retrait ; sur un faux système de
// fichiers avec des commandes simulées (chaque appel est noté dans $STUB_LOG).
type clamEnv struct {
	root, bin, log string
}

func newClamEnv(t *testing.T) *clamEnv {
	t.Helper()
	e := &clamEnv{root: t.TempDir(), bin: t.TempDir()}
	e.log = filepath.Join(e.bin, "calls.log")
	stubs := map[string]string{
		// apt-get install : binaires posés (et signatures, sauf STUB_NO_SIGNATURES) ; purge :
		// retirés. STUB_APT_FAIL : échec de l'installation.
		"apt-get": `case "$1" in
  install) [ -z "$STUB_APT_FAIL" ] || exit 100
    mkdir -p "$W3PANEL_TEST_ROOT/usr/sbin" "$W3PANEL_TEST_ROOT/usr/bin" "$W3PANEL_TEST_ROOT/var/lib/clamav"
    printf '#!/bin/sh\necho "ClamAV 1.4.3/27831/Sat Nov 22 08:23:02 2026"\n' > "$W3PANEL_TEST_ROOT/usr/sbin/clamd"
    : > "$W3PANEL_TEST_ROOT/usr/bin/clamdscan"
    chmod +x "$W3PANEL_TEST_ROOT/usr/sbin/clamd" "$W3PANEL_TEST_ROOT/usr/bin/clamdscan"
    [ -n "$STUB_NO_SIGNATURES" ] || touch "$W3PANEL_TEST_ROOT/var/lib/clamav/main.cvd" "$W3PANEL_TEST_ROOT/var/lib/clamav/daily.cld" ;;
  purge) rm -f "$W3PANEL_TEST_ROOT/usr/sbin/clamd" "$W3PANEL_TEST_ROOT/usr/bin/clamdscan" "$W3PANEL_TEST_ROOT/usr/lib/proftpd/mod_clamav.so" ;;
esac
# Module de ProFTPD (G-223) posé par « apt-get install … proftpd-mod-clamav ».
case " $* " in *" install "*" proftpd-mod-clamav "*)
  mkdir -p "$W3PANEL_TEST_ROOT/usr/lib/proftpd" && : > "$W3PANEL_TEST_ROOT/usr/lib/proftpd/mod_clamav.so" ;;
esac
exit 0`,
		// proftpd -t : refuse la configuration si STUB_PROFTPD_FAIL.
		"proftpd":     `[ -z "$STUB_PROFTPD_FAIL" ]`,
		"systemctl":   `case "$1 $2 $3" in "is-active --quiet $UNIT_ACTIVE") exit 0 ;; "is-active --quiet "*) exit 3 ;; esac; exit 0`,
		"systemd-run": `:`,
		// setpriv : options retirées, commande lancée telle quelle (compte courant).
		"setpriv": `while [ "$1" != "--" ]; do shift; done; shift; exec "$@"`,
		// curl : fichiers servis depuis $STUB_LMD (dernier argument : adresse) ; sans lui, échec.
		"curl": `[ -n "$STUB_LMD" ] || exit 7
out=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift 2 ;; *) url=$1; shift ;; esac; done
f="$STUB_LMD/${url##*/}"; [ -f "$f" ] || exit 22
if [ -n "$out" ]; then cp "$f" "$out"; else cat "$f"; fi`,
		// clamscan : chargement à blanc des signatures ; STUB_CLAMSCAN_FAIL : refus.
		"clamscan": `[ -z "$STUB_CLAMSCAN_FAIL" ] || exit 2`,
		"sleep":    `:`,
	}
	for name, body := range stubs {
		os.WriteFile(filepath.Join(e.bin, name), []byte("#!/bin/bash\necho \""+name+" $*\" >> \"$STUB_LOG\"\n"+body+"\n"), 0o755)
	}
	return e
}

func (e *clamEnv) run(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{"libexec/w3panel-clamav"}, args...)...)
	cmd.Env = append(os.Environ(), "W3PANEL_TEST_ROOT="+e.root, "W3PANEL_TEST_BIN="+e.bin, "STUB_LOG="+e.log, "W3PANEL_CLAMAV_WAIT=10",
		"W3PANEL_TEST_CLAMAV_USER="+currentUser(t))
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *clamEnv) file(name string) string {
	b, _ := os.ReadFile(filepath.Join(e.root, name))
	return string(b)
}

func (e *clamEnv) calls() string {
	b, _ := os.ReadFile(e.log)
	return string(b)
}

func (e *clamEnv) resetCalls() { os.Remove(e.log) }

// installed : ClamAV posé comme par apt-get install, mode donné ("" : aucun mode mémorisé).
func (e *clamEnv) installed(t *testing.T, mode string) {
	t.Helper()
	if out, err := e.run(t, nil, "run", "install", "on-demand"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if mode == "" {
		os.Remove(filepath.Join(e.root, "var/lib/w3panel/clamav/mode"))
	} else {
		os.WriteFile(filepath.Join(e.root, "var/lib/w3panel/clamav/mode"), []byte(mode+"\n"), 0o644)
	}
	e.resetCalls()
}

const clamConf = "etc/w3panel/clamav/clamd.conf"

func TestClamAVScriptRejectsBadArguments(t *testing.T) {
	e := newClamEnv(t)
	for _, args := range [][]string{{}, {"status", "x"}, {"info", "x"}, {"start"}, {"start", "install"}, {"start", "install", "off"},
		{"start", "install", "turbo"}, {"start", "remove", "on-demand"}, {"start", "purge"}, {"run", "install"}, {"run", "install", "on-demand;id"},
		{"mode"}, {"mode", "on"}, {"mode", "permanent", "x"}, {"config", "x"}, {"install"}, {"remove"}, {"daemon"}, {"daemon", "restart"}, {"daemon", "start", "x"}} {
		if out, err := e.run(t, nil, args...); exitCode(err) != 2 {
			t.Errorf("%q : code %d %s", args, exitCode(err), out)
		}
	}
	if c := e.calls(); c != "" {
		t.Errorf("commandes lancées : %s", c)
	}
}

// Désactivé par défaut : sans ClamAV, info rend installed=no et mode=off, config et mode ne
// font rien (mode : code 4).
func TestClamAVScriptDisabledByDefault(t *testing.T) {
	e := newClamEnv(t)
	if out, err := e.run(t, nil, "info"); err != nil || out != "installed=no\nmode=off\n" {
		t.Fatalf("info : %v %q", err, out)
	}
	if out, err := e.run(t, nil, "config"); err != nil {
		t.Fatalf("config : %v %s", err, out)
	}
	if out, err := e.run(t, nil, "mode", "on-demand"); exitCode(err) != 4 {
		t.Fatalf("mode sans ClamAV : %d %s", exitCode(err), out)
	}
	if out, err := e.run(t, nil, "start", "remove"); exitCode(err) != 4 {
		t.Fatalf("retrait sans ClamAV : %d %s", exitCode(err), out)
	}
	if c := e.calls(); strings.Contains(c, "mask") || strings.Contains(c, "enable") || strings.Contains(c, "systemd-run") || strings.Contains(c, "apt-get") {
		t.Errorf("commandes lancées : %s", c)
	}
	if _, err := os.Stat(filepath.Join(e.root, clamConf)); err == nil {
		t.Error("configuration écrite sans ClamAV")
	}
}

func TestClamAVScriptStart(t *testing.T) {
	e := newClamEnv(t)
	if out, err := e.run(t, nil, "start", "install", "permanent"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if !strings.Contains(e.calls(), "systemd-run --unit=w3panel-clamav --description=W3Panel : antivirus ClamAV (install) --collect --quiet /usr/lib/w3panel/libexec/w3panel-clamav run install permanent\n") {
		t.Errorf("systemd-run : %s", e.calls())
	}
	if out, _ := e.run(t, []string{"UNIT_ACTIVE=w3panel-clamav.service"}, "status"); !strings.Contains(out, "action=install\nversion=permanent\nstatus=running\n") || !strings.Contains(out, "\n--\n") {
		t.Errorf("status : %s", out)
	}
	// ARC-08 (audit du 3 déc. 2026) : unité arrêtée (serveur redémarré pendant l'opération) :
	// l'état « running » est lu comme un échec, pour que le panneau ne l'affiche plus en cours.
	if out, _ := e.run(t, nil, "status"); !strings.Contains(out, "status=failed\n") || strings.Contains(out, "status=running") ||
		!strings.Contains(out, "message=opération interrompue") || !strings.Contains(out, "\n--\n") {
		t.Errorf("status d'une opération interrompue : %s", out)
	}
	for _, args := range [][]string{{"start", "install", "on-demand"}, {"start", "remove"}, {"mode", "off"}} {
		if out, err := e.run(t, []string{"UNIT_ACTIVE=w3panel-clamav.service"}, args...); exitCode(err) != 3 {
			t.Errorf("%q pendant une opération : %d %s", args, exitCode(err), out)
		}
	}
	e.installed(t, "on-demand")
	if out, err := e.run(t, nil, "start", "install", "permanent"); exitCode(err) != 4 {
		t.Errorf("déjà installé et activé : %d %s", exitCode(err), out)
	}
	e.installed(t, "off") // installé mais désactivé : réactivation permise
	if out, err := e.run(t, nil, "start", "install", "on-demand"); err != nil {
		t.Errorf("réactivation : %v %s", err, out)
	}
	if out, err := e.run(t, nil, "start", "remove"); err != nil || !strings.Contains(e.calls(), "w3panel-clamav run remove\n") {
		t.Errorf("retrait : %v %s %s", err, out, e.calls())
	}
}

// Installation, mode « pendant les analyses » : unités de la distribution masquées avant les
// paquets, configuration écrite, signatures mises à jour, démon non chargé, mode mémorisé.
func TestClamAVScriptInstallOnDemand(t *testing.T) {
	e := newClamEnv(t)
	if out, err := e.run(t, nil, "run", "install", "on-demand"); err != nil {
		t.Fatalf("%v %s %s", err, out, e.file("var/lib/w3panel/clamav/log"))
	}
	calls := e.calls()
	inOrder(t, calls, "systemctl mask clamav-daemon.service clamav-daemon.socket", "apt-get update -q",
		"apt-get install -y -q --no-install-recommends -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold clamav clamav-base clamav-daemon clamav-freshclam clamdscan\n",
		"systemctl enable --now clamav-freshclam.service", "systemctl disable --now w3panel-clamd.service")
	if strings.Contains(calls, "enable w3panel-clamd") || strings.Contains(calls, "start w3panel-clamd") {
		t.Errorf("démon chargé en mode « pendant les analyses » : %s", calls)
	}
	if m := e.file("var/lib/w3panel/clamav/mode"); m != "on-demand\n" {
		t.Errorf("mode : %q", m)
	}
	if st := e.file("var/lib/w3panel/clamav/state"); !strings.Contains(st, "status=success") {
		t.Errorf("état : %s", st)
	}
	conf := e.file(clamConf)
	// G-264 (LP-AUDIT-143) : démon sur un socket réservé à son compte ; les sites passent par le
	// relais, que vise la configuration des clients.
	for _, want := range []string{"\nLocalSocket /run/w3panel-clamd/clamd.sock\n", "\nLocalSocketMode 600\n",
		"\nConcurrentDatabaseReload no\n", "\nFollowDirectorySymlinks no\n", "\nFollowFileSymlinks no\n", "\nMaxFileSize 25M\n", "\nDatabaseDirectory /var/lib/clamav\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("clamd.conf : %q absent", strings.TrimSpace(want))
		}
	}
	for _, bad := range []string{"TCPSocket", "TCPAddr", "LocalSocketMode 666", "LocalSocketGroup", "/run/w3panel-clamav/"} {
		if strings.Contains(conf, bad) {
			t.Errorf("clamd.conf : %q présent", bad)
		}
	}
	if client := e.file("etc/w3panel/clamav/clamdscan.conf"); !strings.Contains(client, "\nLocalSocket /run/w3panel-clamav/clamd.sock\n") {
		t.Errorf("clamdscan.conf :\n%s", client)
	}
	if out, err := e.run(t, nil, "info"); err != nil || !strings.Contains(out, "installed=yes\nmode=on-demand\ndaemon=inactive\nfreshclam=inactive\nengine=ClamAV 1.4.3/27831/Sat Nov 22 08:23:02 2026\nsignatures=yes\nsignatures_updated=") ||
		!strings.HasSuffix(out, "socket=no\nlmd=on\n") {
		t.Errorf("info : %v %s", err, out)
	}
}

// Mode permanent : démon activé et démarré une fois les signatures là ; sans signatures après
// l'attente, activé seulement (démarré plus tard), l'installation réussit quand même.
func TestClamAVScriptInstallPermanent(t *testing.T) {
	e := newClamEnv(t)
	if out, err := e.run(t, nil, "run", "install", "permanent"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	inOrder(t, e.calls(), "systemctl enable --now clamav-freshclam.service", "systemctl enable w3panel-clamd.service", "systemctl start w3panel-clamd.service")
	e = newClamEnv(t)
	if out, err := e.run(t, []string{"STUB_NO_SIGNATURES=1"}, "run", "install", "permanent"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if c := e.calls(); !strings.Contains(c, "systemctl enable w3panel-clamd.service") || strings.Contains(c, "start w3panel-clamd") || !strings.Contains(c, "sleep 5") {
		t.Errorf("sans signatures : %s", c)
	}
	if !strings.Contains(e.file("var/lib/w3panel/clamav/log"), "freshclam continue") {
		t.Error("attente des signatures non signalée")
	}
}

func TestClamAVScriptInstallFailure(t *testing.T) {
	e := newClamEnv(t)
	if _, err := e.run(t, []string{"STUB_APT_FAIL=1"}, "run", "install", "on-demand"); err == nil {
		t.Fatal("échec d'apt-get non signalé")
	}
	if st := e.file("var/lib/w3panel/clamav/state"); !strings.Contains(st, "status=failed") || !strings.Contains(st, "apt-get install") {
		t.Errorf("état : %s", st)
	}
	if out, _ := e.run(t, nil, "info"); out != "installed=no\nmode=off\n" {
		t.Errorf("antivirus activé après un échec : %s", out)
	}
}

func TestClamAVScriptModes(t *testing.T) {
	e := newClamEnv(t)
	e.installed(t, "on-demand")
	if out, err := e.run(t, nil, "mode", "permanent"); err != nil || e.file("var/lib/w3panel/clamav/mode") != "permanent\n" {
		t.Fatalf("%v %s", err, out)
	}
	inOrder(t, e.calls(), "systemctl enable --now clamav-freshclam.service", "systemctl enable w3panel-clamd.service", "systemctl start w3panel-clamd.service")
	e.resetCalls()
	if out, err := e.run(t, nil, "mode", "off"); err != nil || e.file("var/lib/w3panel/clamav/mode") != "off\n" {
		t.Fatalf("%v %s", err, out)
	}
	inOrder(t, e.calls(), "systemctl disable --now w3panel-clamd.service", "systemctl disable --now clamav-freshclam.service")
	if out, _ := e.run(t, nil, "info"); !strings.Contains(out, "mode=off\n") {
		t.Errorf("info : %s", out)
	}
	// Mode inconnu dans le fichier : off.
	os.WriteFile(filepath.Join(e.root, "var/lib/w3panel/clamav/mode"), []byte("turbo\n"), 0o644)
	if out, _ := e.run(t, nil, "info"); !strings.Contains(out, "mode=off\n") {
		t.Errorf("mode inconnu : %s", out)
	}
}

// Retrait : démon et signatures arrêtés, paquets purgés, configuration et signatures retirées,
// unités de la distribution démasquées ; antivirus de nouveau désactivé.
func TestClamAVScriptRemove(t *testing.T) {
	e := newClamEnv(t)
	e.installed(t, "permanent")
	if out, err := e.run(t, nil, "run", "remove"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	inOrder(t, e.calls(), "systemctl disable --now w3panel-clamd.service", "systemctl disable --now clamav-freshclam.service",
		"apt-get purge -y -q", "systemctl unmask clamav-daemon.service clamav-daemon.socket")
	for _, p := range []string{clamConf, "var/lib/clamav/main.cvd"} {
		if _, err := os.Stat(filepath.Join(e.root, p)); err == nil {
			t.Errorf("%s gardé", p)
		}
	}
	if out, _ := e.run(t, nil, "info"); out != "installed=no\nmode=off\n" {
		t.Errorf("info : %s", out)
	}
}

// config (w3panel-setup) : réécrit la configuration, démon relancé seulement si elle a
// changé et qu'il tourne ; unités de la distribution gardées masquées.
func TestClamAVScriptConfig(t *testing.T) {
	e := newClamEnv(t)
	e.installed(t, "permanent")
	os.WriteFile(filepath.Join(e.root, clamConf), []byte("LocalSocketMode 666\n"), 0o644)
	if out, err := e.run(t, []string{"UNIT_ACTIVE=w3panel-clamd.service"}, "config"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if !strings.Contains(e.file(clamConf), "LocalSocketMode 600") || !strings.Contains(e.calls(), "systemctl mask clamav-daemon.service clamav-daemon.socket") ||
		!strings.Contains(e.calls(), "systemctl restart w3panel-clamd.service") {
		t.Errorf("configuration remise : %s", e.calls())
	}
	e.resetCalls()
	if _, err := e.run(t, []string{"UNIT_ACTIVE=w3panel-clamd.service"}, "config"); err != nil || strings.Contains(e.calls(), "restart") {
		t.Errorf("configuration inchangée : démon relancé %s", e.calls())
	}
	// Validée par clamconf quand il est là (ClamAV de la machine de développement).
	if clamconf, err := exec.LookPath("clamconf"); err == nil {
		out, err := exec.Command(clamconf, "-n", "--config-dir="+filepath.Join(e.root, "etc/w3panel/clamav")).CombinedOutput()
		if err != nil || strings.Contains(string(out), "ERROR") || !strings.Contains(string(out), `LocalSocket = "/run/w3panel-clamd/clamd.sock"`) || !strings.Contains(string(out), "ConcurrentDatabaseReload disabled") {
			t.Errorf("clamconf : %v\n%s", err, out)
		}
	}
}

// Paquet : script et unité livrés, script autorisé en root, configuration remise à chaque mise
// à jour, démon arrêté à la suppression du paquet, opération attendue avant une mise à jour.
func TestClamAVPackaging(t *testing.T) {
	deb := read(t, "build-deb.sh")
	for _, want := range []string{`"$PKG/libexec/w3panel-clamav"`, `"$PKG/systemd/w3panel-clamd.service"`, `"$PKG/systemd/w3panel-clamav-relay.service"`} {
		if !strings.Contains(deb, want) {
			t.Errorf("build-deb.sh : %s absent", want)
		}
	}
	if !strings.Contains(read(t, "sudoers/w3panel"), "/usr/lib/w3panel/libexec/w3panel-clamav") {
		t.Error("sudoers : w3panel-clamav absent")
	}
	if !strings.Contains(read(t, "w3panel-setup"), `"$clamav_helper" config`) {
		t.Error("w3panel-setup : configuration de l'antivirus non remise")
	}
	if !strings.Contains(read(t, "debian/prerm"), "w3panel-clamd.service w3panel-clamav-relay.service") {
		t.Error("prerm : démon non arrêté")
	}
	if !strings.Contains(read(t, "release-site/install"), `"$PANEL-clamav"; do`) {
		t.Error("mise à jour : opération de l'antivirus non attendue")
	}
	unit := read(t, "systemd/w3panel-clamd.service")
	for _, want := range []string{"User=clamav\n", "--config-file=/etc/w3panel/clamav/clamd.conf", "ProtectHome=yes\n",
		"ConditionPathExists=/etc/w3panel/clamav/clamd.conf\n", "RuntimeDirectory=w3panel-clamd\n", "RuntimeDirectoryMode=0700\n",
		"Restart=always\n", "Wants=w3panel-clamav-relay.service\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("w3panel-clamd.service : %q absent", want)
		}
	}
	// G-264 : le démon n'a plus le groupe des sites ; le relais le porte, sous le compte clamav,
	// lié au démon, avec le chemin des sites et le socket du démon.
	if strings.Contains(unit, "SupplementaryGroups") {
		t.Error("w3panel-clamd.service : groupe des sites")
	}
	relay := read(t, "systemd/w3panel-clamav-relay.service")
	for _, want := range []string{"User=clamav\n", "Group=w3panel-sites\n", "BindsTo=w3panel-clamd.service\n", "PartOf=w3panel-clamd.service\n",
		"Restart=always\n", "RuntimeDirectory=w3panel-clamav\n", "ProtectHome=yes\n", "PrivateNetwork=yes\n",
		"ExecStart=/usr/bin/w3panel clamav-relay --listen /run/w3panel-clamav/clamd.sock --group w3panel-sites --upstream /run/w3panel-clamd/clamd.sock\n"} {
		if !strings.Contains(relay, want) {
			t.Errorf("w3panel-clamav-relay.service : %q absent", want)
		}
	}
}

// daemon start|stop (G-221) : démon chargé pour une analyse seulement si l'antivirus est
// activé, si les signatures sont là et s'il reste assez de mémoire (fichier d'échange compris) ;
// start attend sa réponse ; stop ne l'arrête qu'en mode « pendant les analyses ».
func TestClamAVScriptDaemon(t *testing.T) {
	e := newClamEnv(t)
	meminfo := func(availKB, swapKB int) {
		os.MkdirAll(filepath.Join(e.root, "proc"), 0o755)
		os.WriteFile(filepath.Join(e.root, "proc/meminfo"), []byte("MemTotal:        2000000 kB\nMemAvailable:    "+strconv.Itoa(availKB)+" kB\nSwapFree:        "+strconv.Itoa(swapKB)+" kB\n"), 0o644)
	}
	// clamdscan --ping : PONG sauf STUB_PING_FAIL ; STUB_PING_SILENT : rien affiché, code 0
	// (le vrai clamdscan quand la connexion se ferme sans réponse, essai VM G-269).
	os.WriteFile(filepath.Join(e.bin, "clamdscan"), []byte("#!/bin/bash\necho \"clamdscan $*\" >> \"$STUB_LOG\"\n[ -n \"$STUB_PING_SILENT\" ] && exit 0\n[ -z \"$STUB_PING_FAIL\" ] && echo PONG\n[ -z \"$STUB_PING_FAIL\" ]\n"), 0o755)
	// Socket du démon : créé après le chargement des signatures.
	os.MkdirAll(filepath.Join(e.root, "run/w3panel-clamd"), 0o755)
	daemonSock, err := net.Listen("unix", filepath.Join(e.root, "run/w3panel-clamd/clamd.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { daemonSock.Close() }()
	if _, err := e.run(t, nil, "daemon", "start"); exitCode(err) != 4 {
		t.Fatalf("sans ClamAV : %d", exitCode(err))
	}
	e.installed(t, "off")
	if _, err := e.run(t, nil, "daemon", "start"); exitCode(err) != 4 {
		t.Fatalf("désactivé : %d", exitCode(err))
	}
	e.installed(t, "on-demand")
	meminfo(700000, 0)
	if out, err := e.run(t, nil, "daemon", "start"); exitCode(err) != 5 || !strings.Contains(out, "mémoire disponible insuffisante") || strings.Contains(e.calls(), "start w3panel-clamd") {
		t.Fatalf("mémoire : %d %s %s", exitCode(err), out, e.calls())
	}
	meminfo(700000, 600000) // fichier d'échange compté
	if out, err := e.run(t, nil, "daemon", "start"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	inOrder(t, e.calls(), "systemctl start w3panel-clamd.service", "clamdscan --config-file="+filepath.Join(e.root, "etc/w3panel/clamav/clamdscan.conf")+" --ping 1")
	e.resetCalls()
	if _, err := e.run(t, []string{"STUB_PING_FAIL=1", "W3PANEL_CLAMAV_DAEMON_WAIT=4"}, "daemon", "start"); exitCode(err) != 1 || strings.Count(e.calls(), "--ping") != 3 {
		t.Fatalf("démon muet : %d %s", exitCode(err), e.calls())
	}
	e.resetCalls()
	// G-269 : PONG sans réponse réelle, ou socket du démon pas encore ouvert : on attend.
	if _, err := e.run(t, []string{"STUB_PING_SILENT=1", "W3PANEL_CLAMAV_DAEMON_WAIT=2"}, "daemon", "start"); exitCode(err) != 1 {
		t.Fatalf("ping sans réponse : %d %s", exitCode(err), e.calls())
	}
	daemonSock.Close()
	os.Remove(filepath.Join(e.root, "run/w3panel-clamd/clamd.sock"))
	e.resetCalls()
	if _, err := e.run(t, []string{"W3PANEL_CLAMAV_DAEMON_WAIT=2"}, "daemon", "start"); exitCode(err) != 1 || strings.Contains(e.calls(), "--ping") {
		t.Fatalf("socket du démon absent : %d %s", exitCode(err), e.calls())
	}
	if daemonSock, err = net.Listen("unix", filepath.Join(e.root, "run/w3panel-clamd/clamd.sock")); err != nil {
		t.Fatal(err)
	}
	e.resetCalls()
	meminfo(100, 0) // démon déjà chargé : pas de contrôle de mémoire ni de démarrage
	if _, err := e.run(t, []string{"UNIT_ACTIVE=w3panel-clamd.service"}, "daemon", "start"); err != nil || strings.Contains(e.calls(), "systemctl start") {
		t.Fatalf("déjà chargé : %v %s", err, e.calls())
	}
	if _, err := e.run(t, nil, "daemon", "stop"); err != nil || !strings.Contains(e.calls(), "systemctl stop w3panel-clamd.service") {
		t.Fatalf("arrêt : %v %s", err, e.calls())
	}
	os.WriteFile(filepath.Join(e.root, "var/lib/w3panel/clamav/mode"), []byte("permanent\n"), 0o644)
	e.resetCalls()
	if _, err := e.run(t, nil, "daemon", "stop"); err != nil || strings.Contains(e.calls(), "systemctl stop") {
		t.Fatalf("mode permanent arrêté : %v %s", err, e.calls())
	}
	// Signatures absentes : refus (code 6) avant tout démarrage.
	os.RemoveAll(filepath.Join(e.root, "var/lib/clamav"))
	os.WriteFile(filepath.Join(e.root, "var/lib/w3panel/clamav/mode"), []byte("on-demand\n"), 0o644)
	meminfo(4000000, 0)
	if _, err := e.run(t, nil, "daemon", "start"); exitCode(err) != 6 {
		t.Fatalf("sans signatures : %d", exitCode(err))
	}
}

// Envois FTP (G-223) : avec ProFTPD, proftpd-mod-clamav installé avec ClamAV ; configuration de
// mod_clamav posée en mode permanent seulement (contenu envoyé au démon, envoi accepté si le
// démon ne répond pas), retirée dans les autres modes et au retrait ; refusée par proftpd -t :
// retirée sans faire échouer le mode ; ProFTPD rechargé seulement si elle change.
func TestClamAVScriptFTP(t *testing.T) {
	const ftpConf = "etc/proftpd/conf.d/w3panel-clamav.conf"
	exists := func(e *clamEnv, p string) bool { _, err := os.Stat(filepath.Join(e.root, p)); return err == nil }
	// Sans ProFTPD : ni module ni configuration.
	e := newClamEnv(t)
	if out, err := e.run(t, nil, "run", "install", "permanent"); err != nil || strings.Contains(e.calls(), "proftpd") || exists(e, ftpConf) {
		t.Fatalf("sans ProFTPD : %v %s %s", err, out, e.calls())
	}

	e = newClamEnv(t)
	os.MkdirAll(filepath.Join(e.root, "usr/sbin"), 0o755)
	os.MkdirAll(filepath.Join(e.root, "etc/proftpd/conf.d"), 0o755)
	os.WriteFile(filepath.Join(e.root, "usr/sbin/proftpd"), []byte("#!/bin/sh\n"), 0o755)
	if out, err := e.run(t, nil, "run", "install", "permanent"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	inOrder(t, e.calls(), "clamav-freshclam clamdscan proftpd-mod-clamav\n", "proftpd -t", "systemctl try-restart proftpd.service")
	conf := e.file(ftpConf)
	for _, want := range []string{"<IfModule !mod_clamav.c>\n  LoadModule mod_clamav.c\n</IfModule>", "\n  ClamAV on\n", "\n  ClamLocalSocket /run/w3panel-clamav/clamd.sock\n",
		"\n  ClamStream on\n", "\n  ClamFailsafe off\n", "\n  ClamMaxSize 25 Mb\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("w3panel-clamav.conf : %q absent\n%s", want, conf)
		}
	}
	for _, bad := range []string{"ClamServer", "ClamPort"} {
		if strings.Contains(conf, bad) {
			t.Errorf("w3panel-clamav.conf : %s présent", bad)
		}
	}
	// config (w3panel-setup) : configuration inchangée, ProFTPD pas rechargé.
	e.resetCalls()
	if out, err := e.run(t, nil, "config"); err != nil || strings.Contains(e.calls(), "proftpd") {
		t.Errorf("config inchangée : %v %s %s", err, out, e.calls())
	}
	// Pendant les analyses : configuration retirée, ProFTPD rechargé.
	e.resetCalls()
	if out, err := e.run(t, nil, "mode", "on-demand"); err != nil || exists(e, ftpConf) || !strings.Contains(e.calls(), "systemctl try-restart proftpd.service") {
		t.Fatalf("on-demand : %v %s %s", err, out, e.calls())
	}
	// Refusée par proftpd -t : retirée, avertissement, mode appliqué quand même.
	e.resetCalls()
	out, err := e.run(t, []string{"STUB_PROFTPD_FAIL=1"}, "mode", "permanent")
	if err != nil || exists(e, ftpConf) || !strings.Contains(out, "refusée par proftpd -t") || e.file("var/lib/w3panel/clamav/mode") != "permanent\n" {
		t.Fatalf("refusée : %v %s", err, out)
	}
	// config la repose (mode permanent mémorisé).
	if out, err := e.run(t, nil, "config"); err != nil || !exists(e, ftpConf) {
		t.Fatalf("config : %v %s", err, out)
	}
	// Désactivé, puis retiré : configuration retirée, module purgé.
	if _, err := e.run(t, nil, "mode", "off"); err != nil || exists(e, ftpConf) {
		t.Fatalf("off : %v", err)
	}
	e.run(t, nil, "mode", "permanent")
	e.resetCalls()
	if out, err := e.run(t, nil, "run", "remove"); err != nil || exists(e, ftpConf) || !strings.Contains(e.calls(), "clamdscan proftpd-mod-clamav\n") {
		t.Fatalf("retrait : %v %s %s", err, out, e.calls())
	}
	// ClamAV déjà là sans le module (installé avant G-223) : réactivation, module seul installé.
	e = newClamEnv(t)
	e.installed(t, "off")
	os.MkdirAll(filepath.Join(e.root, "usr/sbin"), 0o755)
	os.MkdirAll(filepath.Join(e.root, "etc/proftpd/conf.d"), 0o755)
	os.WriteFile(filepath.Join(e.root, "usr/sbin/proftpd"), []byte("#!/bin/sh\n"), 0o755)
	if out, err := e.run(t, nil, "run", "install", "permanent"); err != nil || !strings.Contains(e.calls(), "--force-confold proftpd-mod-clamav\n") || !exists(e, ftpConf) {
		t.Fatalf("module seul : %v %s %s", err, out, e.calls())
	}
}

func currentUser(t *testing.T) string {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	return u.Username
}

// lmdPack écrit dans dir une archive de signatures comme celle de cdn.rfxn.com (version,
// archive, empreinte) ; entries : nom dans l'archive → contenu (préfixe « -> » : lien).
func lmdPack(t *testing.T, dir, ver string, entries map[string]string, badSum bool) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range entries {
		if target, ok := strings.CutPrefix(body, "->"); ok {
			tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777})
			continue
		}
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	sum := sha256.Sum256(buf.Bytes())
	if badSum {
		sum[0] ^= 0xff
	}
	os.WriteFile(filepath.Join(dir, "maldet-sigpack.tgz"), buf.Bytes(), 0o644)
	os.WriteFile(filepath.Join(dir, "maldet-sigpack.tgz.sha256"), []byte(hex.EncodeToString(sum[:])+"  maldet-sigpack.tgz\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "maldet.sigs.ver"), []byte(ver+"\n"), 0o644)
}

// Signatures web de Linux Malware Detect (G-224) : refusées antivirus désactivé ; téléchargées
// et extraites sous le compte clamav, empreinte contrôlée, seulement rfxn.hdb et rfxn.ndb posés
// (w3panel-rfxn.*), chargés à blanc par clamscan ; même version : rien de téléchargé ;
// archive à l'empreinte fausse, refusée par ClamAV, ou dont un fichier est un lien : écartée,
// signatures en place gardées ; off : retirées, plus de mise à jour ; démon rechargé s'il
// tourne ; installation : posées par défaut ; retrait : réglage oublié.
func TestClamAVScriptLMD(t *testing.T) {
	e := newClamEnv(t)
	srv := t.TempDir()
	env := []string{"STUB_LMD=" + srv}
	good := map[string]string{"sigs/rfxn.hdb": "aa:1:{MD5}php.x.1\n", "sigs/rfxn.ndb": "{HEX}php.y.1:0:*:6162\n", "sigs/rfxn.yara": "rule x {}\n", "sigs/md5.dat": "x\n"}
	lmdPack(t, srv, "2026052490478", good, false)
	if _, err := e.run(t, env, "lmd", "update"); exitCode(err) != 4 {
		t.Fatalf("sans ClamAV : %d", exitCode(err))
	}
	e.installed(t, "off")
	if _, err := e.run(t, env, "lmd", "on"); exitCode(err) != 4 {
		t.Fatalf("désactivé : %d", exitCode(err))
	}
	e.installed(t, "on-demand")
	if out, err := e.run(t, env, "lmd", "update"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if e.file("var/lib/clamav/w3panel-rfxn.hdb") != good["sigs/rfxn.hdb"] || e.file("var/lib/clamav/w3panel-rfxn.ndb") != good["sigs/rfxn.ndb"] {
		t.Fatal("signatures non posées")
	}
	for _, p := range []string{"var/lib/clamav/w3panel-rfxn.yara", "var/lib/clamav/rfxn.yara", "var/lib/clamav/md5.dat", "var/lib/w3panel/clamav/lmd-work", "var/lib/w3panel/clamav/lmd-check"} {
		if _, err := os.Stat(filepath.Join(e.root, p)); err == nil {
			t.Errorf("%s présent", p)
		}
	}
	calls := e.calls()
	inOrder(t, calls, "setpriv --reuid=", "curl -fsS --proto =https", "/maldet.sigs.ver\n", "/maldet-sigpack.tgz\n", "/maldet-sigpack.tgz.sha256\n", "setpriv --reuid=", "tar -xzf", "clamscan --no-summary --database=")
	// LP-AUDIT-195 : contrôle dans un dossier de root, hors du dossier de travail du compte clamav.
	if !strings.Contains(calls, "clamscan --no-summary --database="+filepath.Join(e.root, "var/lib/w3panel/clamav/lmd-check")+" ") {
		t.Errorf("contrôle hors du dossier de root : %s", calls)
	}
	if strings.Contains(calls, "systemctl reload") {
		t.Errorf("démon arrêté rechargé : %s", calls)
	}
	if out, _ := e.run(t, nil, "info"); !strings.HasSuffix(out, "lmd=on\nlmd_version=2026052490478\n") {
		t.Errorf("info : %s", out)
	}
	// SEC2-18 : posées sous le compte clamav (son dossier), jamais par une commande install de root.
	if s := read(t, "libexec/w3panel-clamav"); strings.Contains(s, `install -m 0644 -o "$CLAMAV_USER"`) || strings.Count(calls, `sh -c umask 022`) != 2 {
		t.Errorf("signatures posées hors du compte clamav :\n%s", calls)
	}
	// Même version : seule la version est lue.
	e.resetCalls()
	if out, err := e.run(t, env, "lmd", "update"); err != nil || strings.Contains(e.calls(), "sigpack") || !strings.Contains(out, "à jour") {
		t.Fatalf("même version : %v %s %s", err, out, e.calls())
	}
	// Nouvelle version refusée : empreinte fausse, ClamAV, lien, version illisible, réseau.
	refusals := []struct {
		name  string
		pack  map[string]string
		bad   bool
		ver   string
		extra []string
	}{
		{"empreinte", good, true, "2026060100000", nil},
		{"clamscan", good, false, "2026060100000", []string{"STUB_CLAMSCAN_FAIL=1"}},
		{"lien", map[string]string{"sigs/rfxn.hdb": "->/etc/shadow", "sigs/rfxn.ndb": "x\n"}, false, "2026060100000", nil},
		{"absent", map[string]string{"sigs/rfxn.hdb": "x\n"}, false, "2026060100000", nil},
		{"version", good, false, "abc; rm -rf /", nil},
	}
	for _, r := range refusals {
		lmdPack(t, srv, r.ver, r.pack, r.bad)
		if out, err := e.run(t, append(env, r.extra...), "lmd", "update"); exitCode(err) != 1 {
			t.Errorf("%s : %d %s", r.name, exitCode(err), out)
		}
		if e.file("var/lib/clamav/w3panel-rfxn.hdb") != good["sigs/rfxn.hdb"] || e.file("var/lib/w3panel/clamav/lmd.ver") != "2026052490478\n" {
			t.Errorf("%s : signatures en place changées", r.name)
		}
	}
	if _, err := e.run(t, nil, "lmd", "update"); exitCode(err) != 1 {
		t.Errorf("réseau : %d", exitCode(err))
	}
	// Nouvelle version acceptée, démon chargé : rechargé.
	lmdPack(t, srv, "2026060100000", map[string]string{"sigs/rfxn.hdb": "bb:1:{MD5}php.z.2\n", "sigs/rfxn.ndb": "{HEX}php.y.2:0:*:6364\n"}, false)
	e.resetCalls()
	if out, err := e.run(t, append(env, "UNIT_ACTIVE=w3panel-clamd.service"), "lmd", "update"); err != nil || !strings.Contains(e.calls(), "systemctl reload w3panel-clamd.service") ||
		e.file("var/lib/w3panel/clamav/lmd.ver") != "2026060100000\n" {
		t.Fatalf("nouvelle version : %v %s %s", err, out, e.calls())
	}
	// off : retirées ; update ne fait plus rien ; on : de nouveau posées.
	if _, err := e.run(t, env, "lmd", "off"); err != nil || e.file("var/lib/clamav/w3panel-rfxn.hdb") != "" {
		t.Fatalf("off : %v", err)
	}
	e.resetCalls()
	if _, err := e.run(t, env, "lmd", "update"); err != nil || strings.Contains(e.calls(), "curl") {
		t.Fatalf("update désactivé : %v %s", err, e.calls())
	}
	if out, _ := e.run(t, nil, "info"); !strings.HasSuffix(out, "lmd=off\n") {
		t.Errorf("info off : %s", out)
	}
	if _, err := e.run(t, env, "lmd", "on"); err != nil || e.file("var/lib/clamav/w3panel-rfxn.hdb") == "" {
		t.Fatalf("on : %v", err)
	}
	// Retrait de ClamAV : réglage et version oubliés.
	if _, err := e.run(t, nil, "run", "remove"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"var/lib/w3panel/clamav/lmd", "var/lib/w3panel/clamav/lmd.ver"} {
		if _, err := os.Stat(filepath.Join(e.root, p)); err == nil {
			t.Errorf("%s gardé", p)
		}
	}
	// Installation : posées par défaut ; téléchargement en échec : installation réussie quand même.
	e = newClamEnv(t)
	if out, err := e.run(t, env, "run", "install", "on-demand"); err != nil || e.file("var/lib/clamav/w3panel-rfxn.ndb") == "" {
		t.Fatalf("installation : %v %s", err, out)
	}
	e = newClamEnv(t)
	if out, err := e.run(t, nil, "run", "install", "on-demand"); err != nil || !strings.Contains(e.file("var/lib/w3panel/clamav/log"), "Signatures web non posées") {
		t.Fatalf("installation sans réseau : %v %s", err, out)
	}
}

// Essai VM G-269 : le profil AppArmor de clamd du paquet clamav ne permettait que /etc/clamav ;
// « config » pose le bloc W3Panel dans le fichier local (contenu de l'administrateur gardé),
// sans rien changer au second passage ; sans profil, rien.
func TestClamAVScriptAppArmor(t *testing.T) {
	e := newClamEnv(t)
	e.installed(t, "on-demand")
	local := filepath.Join(e.root, "etc/apparmor.d/local/usr.sbin.clamd")
	if _, err := e.run(t, nil, "config"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(local); err == nil {
		t.Fatal("bloc posé sans profil de clamd")
	}
	os.MkdirAll(filepath.Dir(local), 0o755)
	os.WriteFile(filepath.Join(e.root, "etc/apparmor.d/usr.sbin.clamd"), []byte("profile clamd {}\n"), 0o644)
	os.WriteFile(local, []byte("/srv/a-moi/** r,\n"), 0o644)
	if _, err := e.run(t, nil, "config"); err != nil {
		t.Fatal(err)
	}
	got := e.file("etc/apparmor.d/local/usr.sbin.clamd")
	for _, want := range []string{"/srv/a-moi/** r,\n", "/etc/w3panel/clamav/** r,\n", "/run/w3panel-clamd/** rwk,\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("profil local sans %q :\n%s", want, got)
		}
	}
	if _, err := e.run(t, nil, "config"); err != nil || e.file("etc/apparmor.d/local/usr.sbin.clamd") != got {
		t.Fatalf("second passage : %v\n%s", err, e.file("etc/apparmor.d/local/usr.sbin.clamd"))
	}
	if strings.Count(got, "Début du bloc W3Panel") != 1 {
		t.Fatalf("bloc en double :\n%s", got)
	}
}
