package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// G-268 : w3panel-php-fpm <version>-<domaine> écrit la section [global] qui inclut le pool du
// site, puis remplace son processus par php-fpm de la version ; instance refusée, pool absent ou
// lien : rien de lancé.
func TestPHPFPMSiteWrapper(t *testing.T) {
	root, bin, run := t.TempDir(), t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(bin, "php-fpm8.4"), []byte("#!/bin/sh\necho \"php-fpm8.4 $*\"\n"), 0o755)
	pool := filepath.Join(root, "etc/w3panel/php-fpm/8.4/www.example.com.conf")
	os.MkdirAll(filepath.Dir(pool), 0o755)
	os.WriteFile(pool, []byte("[www.example.com]\n"), 0o644)
	sh := func(args ...string) (string, error) {
		cmd := exec.Command("bash", append([]string{"libexec/w3panel-php-fpm"}, args...)...)
		cmd.Env = append(os.Environ(), "W3PANEL_TEST_ROOT="+root, "W3PANEL_TEST_BIN="+bin, "RUNTIME_DIRECTORY="+run)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := sh("8.4-www.example.com")
	conf := filepath.Join(run, "8.4-www.example.com.conf")
	if err != nil || strings.TrimSpace(out) != "php-fpm8.4 --nodaemonize --fpm-config "+conf {
		t.Fatalf("lancement : %v %q", err, out)
	}
	b, _ := os.ReadFile(conf)
	for _, want := range []string{"[global]\n", "pid = " + run + "/8.4-www.example.com.pid\n", "daemonize = no\n", "include = " + pool + "\n"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("configuration sans %q :\n%s", want, b)
		}
	}
	// G-280 (LP-AUDIT-169) : check contrôle le pool par php-fpm -t, sans lancer le service.
	out, err = sh("check", "8.4-www.example.com")
	checkConf := filepath.Join(run, "8.4-www.example.com.check.conf")
	if err != nil || strings.TrimSpace(out) != "php-fpm8.4 -t --fpm-config "+checkConf {
		t.Fatalf("contrôle : %v %q", err, out)
	}
	if _, err := os.Stat(checkConf); err == nil {
		t.Error("configuration du contrôle laissée")
	}
	os.WriteFile(filepath.Join(bin, "php-fpm8.4"), []byte("#!/bin/sh\necho \"php-fpm8.4 $*\"\n[ \"$1\" = -t ] && exit 78\nexit 0\n"), 0o755)
	if _, err := sh("check", "8.4-www.example.com"); err == nil {
		t.Error("pool refusé par php-fpm -t accepté")
	}
	if out, err := sh("check", "8.4-../../etc"); err == nil || strings.Contains(out, "php-fpm8.4 ") {
		t.Errorf("contrôle d'une instance refusée : %q", out)
	}
	os.WriteFile(filepath.Join(bin, "php-fpm8.4"), []byte("#!/bin/sh\necho \"php-fpm8.4 $*\"\n"), 0o755)
	for _, bad := range []string{"8.4-../../etc", "9.9-www.example.com", "8.4-www", "8.4-absent.example.com", "8.4-WWW.example.com", ""} {
		if out, err := sh(bad); err == nil || strings.Contains(out, "php-fpm8.4 ") {
			t.Errorf("%q accepté : %q", bad, out)
		}
	}
	os.Remove(pool)
	os.Symlink("/etc/shadow", pool)
	if out, err := sh("8.4-www.example.com"); err == nil || strings.Contains(out, "php-fpm8.4 ") {
		t.Fatalf("pool en lien accepté : %q", out)
	}
}

// restart-updated : seuls les services dont le programme a été remplacé sont relancés.
func TestPHPFPMSiteRestartUpdated(t *testing.T) {
	bin, proc := t.TempDir(), t.TempDir()
	log := filepath.Join(t.TempDir(), "log")
	os.WriteFile(filepath.Join(bin, "systemctl"), []byte(`#!/bin/bash
case "$1" in
  list-units) printf 'w3panel-php-fpm@8.4-a.test.service loaded active running x\nw3panel-php-fpm@8.4-b.test.service loaded active running x\n' ;;
  show) case "$*" in *a.test*) echo 101 ;; *) echo 102 ;; esac ;;
  try-restart) echo "$*" >> "`+log+`" ;;
esac
`), 0o755)
	os.MkdirAll(filepath.Join(proc, "101"), 0o755)
	os.MkdirAll(filepath.Join(proc, "102"), 0o755)
	os.Symlink("/usr/sbin/php-fpm8.4 (deleted)", filepath.Join(proc, "101/exe"))
	os.Symlink("/usr/sbin/php-fpm8.4", filepath.Join(proc, "102/exe"))
	cmd := exec.Command("bash", "libexec/w3panel-php-fpm", "restart-updated")
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "W3PANEL_TEST_PROC="+proc)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if b, _ := os.ReadFile(log); strings.TrimSpace(string(b)) != "try-restart -- w3panel-php-fpm@8.4-a.test.service" {
		t.Fatalf("relancés : %q", b)
	}
}

// Paquet : unité, programme, crochet d'apt (fichier de configuration du paquet) et arrêt à la
// suppression.
func TestPHPFPMSitePackaging(t *testing.T) {
	deb := read(t, "build-deb.sh")
	for _, want := range []string{`"$PKG/systemd/w3panel-php-fpm@.service"`, `"$PKG/libexec/w3panel-php-fpm"`, `"$PKG/apt/w3panel-php-fpm" "$STAGE/etc/apt/apt.conf.d/91w3panel-php-fpm"`} {
		if !strings.Contains(deb, want) {
			t.Errorf("build-deb.sh : %s absent", want)
		}
	}
	if !strings.Contains(read(t, "debian/conffiles"), "/etc/apt/apt.conf.d/91w3panel-php-fpm\n") {
		t.Error("crochet d'apt absent des fichiers de configuration")
	}
	// Sites autonomes (todo_sites-autonomes.md) : prerm n'arrête plus les PHP-FPM des sites.
	if strings.Contains(read(t, "debian/prerm"), "w3panel-php-fpm@") {
		t.Error("prerm : services PHP-FPM des sites arrêtés à la suppression")
	}
	unit := read(t, "systemd/w3panel-php-fpm@.service")
	for _, want := range []string{"Type=notify\n", "ExecStart=/usr/lib/w3panel/libexec/w3panel-php-fpm %i\n", "ExecReload=/usr/lib/w3panel/libexec/w3panel-php-fpm check %i\nExecReload=/bin/kill -USR2 $MAINPID\n",
		"RuntimeDirectory=w3panel-php-fpm/%i\n", "MemoryMax=1G\n", "CPUQuota=100%\n", "TasksMax=200\n", "OOMPolicy=continue\n",
		// Durcissement (LP-AUDIT-189).
		"NoNewPrivileges=yes\n", "RestrictSUIDSGID=yes\n", "PrivateDevices=yes\n", "RestrictNamespaces=yes\n", "LockPersonality=yes\n",
		"RestrictRealtime=yes\n", "ProtectKernelLogs=yes\n", "ProtectClock=yes\n", "ProtectHostname=yes\n", "SystemCallArchitectures=native\n",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n",
		// Métadonnées de l'hébergeur (SYS-02, G-375).
		"IPAddressDeny=169.254.0.0/16 fd00:ec2::254/128\n",
		"CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_KILL CAP_SYS_RESOURCE\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("w3panel-php-fpm@.service : %q absent", want)
		}
	}
}
