package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/rootop"
)

// w3panel-root ne tourne qu'en root, et ne connaît que ses domaines : toute autre ligne est
// refusée avant la moindre lecture du système.
func TestRunRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		euid int
		want string
	}{
		"pas root":           {[]string{"account", "kill", "example"}, 1000, "à lancer en root"},
		"pas root, service":  {[]string{"service", "restart", "nginx"}, 1000, "à lancer en root"},
		"sans argument":      {nil, 0, "usage"},
		"domaine inconnu":    {[]string{"bash", "-c", "id"}, 0, "usage"},
		"shell sans run":     {[]string{"shell", "-c", "id"}, 0, "usage"},
		"shell sans demande": {[]string{"shell", "run"}, 0, "demande illisible"},
		"programme en clair": {[]string{"/usr/bin/systemctl", "restart", "nginx"}, 0, "usage"},
		"systemctl":          {[]string{"systemctl", "restart", "nginx"}, 0, "usage"},
	} {
		var stderr bytes.Buffer
		if code := run(tc.args, strings.NewReader(""), &stderr, tc.euid); code != rootop.CodeRefused || !strings.Contains(stderr.String(), tc.want) {
			t.Errorf("%s : code %d, sortie %q", name, code, stderr.String())
		}
	}
	// Opération refusée par rootop : code 2 et motif sur la sortie d'erreur (le panneau en garde
	// la première ligne). root n'est jamais un compte géré, quel que soit le système.
	var stderr bytes.Buffer
	if code := run([]string{"account", "password", "root"}, strings.NewReader("root:password1\n"), &stderr, 0); code != rootop.CodeRefused || !strings.Contains(stderr.String(), "refusé") {
		t.Fatalf("code %d, sortie %q", code, stderr.String())
	}
}

// AE-7, lot 2 : chaque domaine mène au contrôle de rootop, et le programme accepté prend la
// place de w3panel-root (takeOver) ; seuls les comptes passent par le lanceur qui attend.
func TestRunDomains(t *testing.T) {
	type call struct{ how, program, args string }
	var calls []call
	oldFork, oldReplace := fork, replace
	t.Cleanup(func() { fork, replace = oldFork, oldReplace })
	fork = func(program string, args []string, _ []byte) (int, error) {
		calls = append(calls, call{"fork", program, strings.Join(args, " ")})
		return 0, nil
	}
	replace = func(program string, args []string, stdin []byte) (int, error) {
		if stdin != nil {
			t.Errorf("%s : entrée standard passée à un programme qui remplace w3panel-root", program)
		}
		calls = append(calls, call{"replace", program, strings.Join(args, " ")})
		return 7, nil // code du programme lancé, rendu tel quel
	}
	for _, tc := range []struct {
		args []string
		want call
	}{
		{[]string{"service", "reload", "nginx"}, call{"replace", "/usr/bin/systemctl", "reload -- nginx"}},
		{[]string{"service", "reboot"}, call{"replace", "/usr/bin/systemctl", "reboot"}},
		{[]string{"nginx", "test"}, call{"replace", "/usr/sbin/nginx", "-t"}},
		{[]string{"service", "try-reload", "ssh"}, call{"replace", "/usr/bin/systemctl", "try-reload-or-restart -- ssh"}},
		{[]string{"firewall", "status"}, call{"replace", "/usr/sbin/ufw", "status"}},
		{[]string{"firewall", "check", "tcp", "203.0.113.7", "22"}, call{"replace", "/usr/sbin/ufw", "--dry-run allow proto tcp from 203.0.113.7 to any port 22"}},
	} {
		calls = nil
		var stderr bytes.Buffer
		if code := run(tc.args, strings.NewReader(""), &stderr, 0); code != 7 || len(calls) != 1 || calls[0] != tc.want || stderr.Len() != 0 {
			t.Errorf("%v : code %d, appels %+v, sortie %q", tc.args, code, calls, stderr.String())
		}
	}
	// sshd : sshd -t attendu (fork), pour que « config » et « limits » remettent l'ancien
	// fichier s'il est refusé (G-398).
	calls = nil
	if code := run([]string{"sshd", "test"}, strings.NewReader(""), io.Discard, 0); code != 0 || len(calls) != 1 || calls[0] != (call{"fork", "/usr/sbin/sshd", "-t"}) {
		t.Errorf("sshd test : code %d, appels %+v", code, calls)
	}
	// Cache de pages (todo_cache-nginx.md) : le domaine mène au contrôle de rootop (forme
	// refusée sans rien lancer ; « cache zones » touche aux vrais dossiers, essayé dans rootop).
	{
		calls = nil
		var stderr bytes.Buffer
		if code := run([]string{"cache", "purge"}, strings.NewReader(""), &stderr, 0); code != rootop.CodeRefused || len(calls) != 0 || !strings.Contains(stderr.String(), "cache zones") {
			t.Errorf("cache : code %d, appels %+v, sortie %q", code, calls, stderr.String())
		}
	}
	// « nginx limits » (LP-AUDIT-185) : nginx -t attendu (fork), pour remettre les fichiers.
	{
		calls = nil
		var stderr bytes.Buffer
		run([]string{"nginx", "limits", "4096", "100", "512"}, strings.NewReader(""), &stderr, 0)
		for _, c := range calls {
			if c.how != "fork" {
				t.Errorf("nginx limits : %+v lancé sans attendre", c)
			}
		}
	}
	// Comptes : lancés et attendus, avec leur entrée (remplacer w3panel-root par chpasswd
	// perdrait la ligne « compte:mot de passe », déjà lue pour être contrôlée).
	dir := t.TempDir()
	oldPasswd, oldGroup := passwdFile, groupFile
	t.Cleanup(func() { passwdFile, groupFile = oldPasswd, oldGroup })
	passwdFile, groupFile = filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	if err := os.WriteFile(passwdFile, []byte("example:x:1001:1001::/home/example:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(groupFile, []byte("w3panel-sites:x:121:example\nexample:x:1001:nginx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	calls = nil
	var stderr bytes.Buffer
	if code := run([]string{"account", "password", "example"}, strings.NewReader("example:s3cret\n"), &stderr, 0); code != 0 || len(calls) != 1 ||
		calls[0] != (call{"fork", "/usr/sbin/chpasswd", ""}) || stderr.Len() != 0 {
		t.Errorf("account password : code %d, appels %+v, sortie %q", code, calls, stderr.String())
	}
	// Le Redis d'un site passe par les mêmes fichiers de comptes.
	calls = nil
	if code := run([]string{"service", "enable-now", "w3panel-redis@example"}, strings.NewReader(""), &stderr, 0); code != 7 || len(calls) != 1 ||
		calls[0] != (call{"replace", "/usr/bin/systemctl", "enable --now -- w3panel-redis@example"}) {
		t.Errorf("redis du site : code %d, appels %+v, sortie %q", code, calls, stderr.String())
	}
	// Refus : code 2, motif sur la sortie d'erreur, rien de lancé.
	for _, args := range [][]string{
		{"service", "restart", "ssh"},
		{"service", "link", "/home/wpanel/evil.service"},
		{"service", "enable-now", "w3panel-redis@root"},
		{"nginx", "-c", "/home/wpanel/nginx.conf"},
		{"sshd", "-T"},
		{"sshd", "config", "/etc/ssh/sshd_config"},
		{"sshd", "check", "example"}, // compte d'un site, pas un compte SFTP
		{"service", "try-reload", "nginx"},
		{"account", "add-sftp", "jane", "root"},
		{"firewall", "reset"},
		{"timezone", "set", "../../etc/passwd"},
		{"timezone", "set-ntp", "false"},
		// Fichiers (lot 3) : ce que faisaient install, rm et ln en root avec des arguments libres.
		{"file", "write", "/etc/sudoers.d/w3panel"},
		{"file", "remove", "/etc/passwd"},
		{"file", "mkdir", "/root/.ssh"},
		{"file", "rename", "/etc/shadow", "/etc/shadow.bak"},
		{"file", "link", "/etc/shadow", "/home/wpanel/x"},
		{"file", "chmod", "4755", "/usr/bin/bash"},
		// Quarantaine de l'antivirus (G-222) : comptes des sites et chemins sous htdocs ou tmp.
		{"antivirus", "quarantine", "root", "htdocs/x.php"},
		{"antivirus", "quarantine", "example", "/etc/shadow"},
		{"antivirus", "quarantine", "example", "htdocs/../../../etc/shadow"},
		{"antivirus", "restore", "example", "../../etc"},
		{"antivirus", "wipe"},
	} {
		calls = nil
		var stderr bytes.Buffer
		if code := run(args, strings.NewReader(""), &stderr, 0); code != rootop.CodeRefused || len(calls) != 0 || !strings.Contains(stderr.String(), "refusé") {
			t.Errorf("%v : code %d, appels %+v, sortie %q", args, code, calls, stderr.String())
		}
	}
}

// Programme absent (ufw non installé) : takeOver rend la main avec le code 1 et le dit.
func TestTakeOverMissingProgram(t *testing.T) {
	code, err := takeOver("/nonexistent/w3panel-essai", []string{"x"}, nil)
	if code != 1 || err == nil || !strings.Contains(err.Error(), "/nonexistent/w3panel-essai") {
		t.Fatalf("code %d, erreur %v", code, err)
	}
}

// takeOver réel (execve) : le programme prend la place de w3panel-root. Sa sortie, sa sortie
// d'erreur et son code arrivent tels quels au panneau ; son environnement est fixe (rien de
// celui reçu n'y passe) et son dossier courant est la racine.
func TestTakeOverReplacesProcess(t *testing.T) {
	if os.Getenv("W3PANEL_ROOT_TAKEOVER") == "1" {
		code, err := takeOver("/bin/sh", []string{"-c", `echo "sortie $PATH|$LC_ALL|$SECRET|$PWD"; echo erreur >&2; exit 7`}, nil)
		fmt.Fprintln(os.Stderr, "takeOver a rendu la main :", code, err)
		os.Exit(99)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTakeOverReplacesProcess$")
	cmd.Env = append(os.Environ(), "W3PANEL_ROOT_TAKEOVER=1", "SECRET=fuite")
	cmd.Dir = t.TempDir()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Fatalf("code : %v\n%s", err, stderr.String())
	}
	if got := stdout.String(); got != "sortie /usr/sbin:/usr/bin:/sbin:/bin|C.UTF-8||/\n" {
		t.Errorf("sortie : %q", got)
	}
	if got := stderr.String(); got != "erreur\n" {
		t.Errorf("sortie d'erreur : %q", got)
	}
}

// « sshd check » lit la sortie de « sshd -T » par le lanceur qui la rend (output) ; le
// programme est lancé sans shell ni environnement reçu, sa sortie limitée.
func TestOutputCapture(t *testing.T) {
	out, code, err := output("/bin/sh", []string{"-c", "echo chrootdirectory /home; echo \"$LC_ALL\"; exit 3"})
	if err != nil || code != 3 || string(out) != "chrootdirectory /home\nC.UTF-8\n" {
		t.Fatalf("%q %d %v", out, code, err)
	}
	big, code, err := output("/bin/sh", []string{"-c", "head -c 3000000 /dev/zero"})
	if err != nil || code != 0 || len(big) != 1<<20 {
		t.Fatalf("sortie non limitée : %d octets, %d %v", len(big), code, err)
	}
	if _, code, err := output("/nonexistent/sshd", nil); err == nil || code != 1 {
		t.Fatalf("programme absent : %d %v", code, err)
	}
}

// « apps » (lot M3 de la mise à jour des applications) : mène à rootop.Apps, sortie sur stdout ;
// refus : code 2, rien de lancé.
func TestRunApps(t *testing.T) {
	oldApps, oldStdout := apps, stdout
	t.Cleanup(func() { apps, stdout = oldApps, oldStdout })
	var launched []string
	apps = &rootop.Apps{StateDir: t.TempDir(), Run: func(c rootop.Command) ([]byte, int, error) {
		launched = append(launched, c.Program+" "+strings.Join(c.Args, " "))
		return nil, 3, nil
	}}
	var out, stderr bytes.Buffer
	stdout = &out
	if code := run([]string{"apps", "status"}, strings.NewReader(""), &stderr, 0); code != 0 || out.String() != "{\"operations\":[]}\n" {
		t.Fatalf("status : code %d, sortie %q, erreur %q", code, out.String(), stderr.String())
	}
	for _, args := range [][]string{{"apps"}, {"apps", "start", "nginx"}, {"apps", "log", "../x"}, {"apps", "start", "php8.4-fpm", "abc"}} {
		launched, stderr = nil, bytes.Buffer{}
		if code := run(args, strings.NewReader(""), &stderr, 0); code != rootop.CodeRefused || len(launched) != 0 || !strings.Contains(stderr.String(), "refusé") {
			t.Errorf("%v : code %d, lancés %q, sortie %q", args, code, launched, stderr.String())
		}
	}
	if code := run([]string{"apps", "status"}, strings.NewReader(""), &stderr, 1000); code != rootop.CodeRefused {
		t.Errorf("sans root : code %d", code)
	}
}

// G-308, G-312 : « proc » (hidepid) refusé quand sudo a été lancé par wpanel (panneau
// compromis) ; accepté sans sudo, depuis root, et depuis un administrateur passé par sudo (mise à
// jour par « curl … | sudo bash », dont w3panel-setup hérite SUDO_USER) : usage seul ici.
func TestRunProcRootOnly(t *testing.T) {
	orig := sudoUser
	t.Cleanup(func() { sudoUser = orig })
	var stderr bytes.Buffer
	sudoUser = func() string { return "wpanel" }
	if code := run([]string{"proc", "nohidepid"}, strings.NewReader(""), &stderr, 0); code != rootop.CodeRefused || !strings.Contains(stderr.String(), "réservé à root") {
		t.Fatalf("wpanel : code %d, %s", code, stderr.String())
	}
	for _, u := range []string{"", "root", "debian", "ubuntu"} {
		sudoUser = func() string { return u }
		stderr.Reset()
		if code := run([]string{"proc"}, strings.NewReader(""), &stderr, 0); code != rootop.CodeRefused || !strings.Contains(stderr.String(), "usage : proc") {
			t.Fatalf("%q : code %d, %s", u, code, stderr.String())
		}
	}
}
