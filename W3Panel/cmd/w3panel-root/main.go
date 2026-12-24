// Commande w3panel-root : opérations root du panneau, validées du côté root (audit AE-7).
// Installée en /usr/lib/w3panel/libexec/ et autorisée par le sudoers à la place de useradd,
// usermod, userdel, groupdel, chpasswd, pkill et crontab (lot 1), de systemctl, nginx, ufw et
// timedatectl (lot 2), puis d'install, mv, rm, chmod et ln (lot 3) :
//
//	w3panel-root account add-site <compte>
//	w3panel-root account add-ssh <compte> <compte du site>
//	w3panel-root account add-ftp <compte> <compte du site> <dossier>
//	w3panel-root account add-sftp <compte> <compte du site>
//	w3panel-root account password <compte>        (« compte:mot de passe » sur l'entrée)
//	w3panel-root account delete|delete-home <compte>
//	w3panel-root account group-delete <groupe>
//	w3panel-root account kill|crontab-remove <compte>
//	w3panel-root account ftp-home <compte> <dossier>
//	w3panel-root account web-group <compte du site>
//	w3panel-root service reload|restart|enable-now|disable-now|try-reload <unité>
//	w3panel-root service reboot
//	w3panel-root nginx test
//	w3panel-root sshd test
//	w3panel-root sshd check <compte SFTP>
//	w3panel-root sshd config yes|no
//	w3panel-root proftpd tls on|off|ensure
//	w3panel-root proftpd users                     (liste sur l'entrée)
//	w3panel-root proftpd kick <compte>.<nom>
//	w3panel-root firewall status|enable|disable
//	w3panel-root firewall allow|check|delete <tcp|udp> <source> <ports>
//	w3panel-root timezone set <fuseau>
//	w3panel-root file write|check <chemin>         (contenu sur l'entrée)
//	w3panel-root file remove|mkdir <chemin>
//	w3panel-root file rename <source> <cible>
//	w3panel-root file proftpd-masquerade <adresse>
//	w3panel-root apps start <paquet de référence> <empreinte>
//	w3panel-root apps run <opération>
//	w3panel-root apps status
//	w3panel-root apps log <opération>
//	w3panel-root antivirus quarantine <compte du site> <chemin relatif>
//	w3panel-root antivirus restore|delete <compte du site> <identifiant>
//	w3panel-root antivirus purge
//	w3panel-root quota status|enable|disable
//	w3panel-root proc status|hidepid|nohidepid     (root seul : w3panel-setup)
//	w3panel-root shell run                         (demande JSON sur l'entrée : actions d'un site, G-404)
//	w3panel-root extmodule install|update <id> <version> (catalogue, signature, paquet sur l'entrée)
//	w3panel-root extmodule rollback|start|stop <id>
//	w3panel-root extmodule remove <id> [--purge]
//	w3panel-root extmodule logs <id> [lignes]
//
// Tous les contrôles sont dans internal/rootop : le panneau n'est pas cru sur parole. Code 2 :
// opération refusée, rien n'a été lancé ; sinon le code du programme lancé.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"syscall"

	"w3panel/internal/extmodule"
	"w3panel/internal/module"
	"w3panel/internal/rootop"
	"w3panel/internal/siteshell"
)

// Lanceurs, remplaçables dans les tests. Comptes : le programme est lancé et attendu (son
// entrée est préparée, son code parfois relu). Services, nginx, pare-feu et fuseau : le
// programme prend la place de w3panel-root.
var (
	fork     = launch
	replace  = takeOver
	capture  = output
	combined = outputAll
)

// version : version de W3Panel, posée à la compilation (min_w3panel_version des modules externes).
var version = "dev"

// Fichiers des comptes (remplaçables dans les tests).
var passwdFile, groupFile = "/etc/passwd", "/etc/group"

// stdout : sortie de « apps » (identifiant, état, journal) ; apps : mise à jour des
// applications (remplaçable dans les tests).
var (
	stdout io.Writer = os.Stdout
	apps             = &rootop.Apps{Run: appsCommand}
	// shellExec : lancement des actions d'un site (nil : systemd-run ; remplaçable dans les tests).
	shellExec siteshell.Exec
)

// main lance la commande et sort avec son code.
func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stderr, os.Geteuid()))
}

// usage : domaines connus.
const usage = "usage : w3panel-root account|service|unit|nginx|cache|sshd|proftpd|firewall|timezone|file|apps|antivirus|quota|proc|shell|module|extmodule <opération> [arguments]"

// sudoUser : compte qui a lancé sudo (posé par sudo lui-même, que l'appelant ne peut pas
// choisir ; vide hors de sudo, et laissé tel quel par apt jusqu'au postinst). Remplaçable dans
// les tests.
var sudoUser = func() string { return os.Getenv("SUDO_USER") }

// builtinModules : noms des modules compilés, refusés comme identifiants de modules externes.
func builtinModules() []string {
	var names []string
	for _, m := range module.Default.All() {
		names = append(names, m.Name())
	}
	return names
}

// run vérifie l'identité, choisit le domaine et rend le code de sortie.
func run(args []string, stdin io.Reader, stderr io.Writer, euid int) int {
	if euid != 0 {
		fmt.Fprintln(stderr, "w3panel-root : à lancer en root (par sudo, depuis le panneau)")
		return rootop.CodeRefused
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return rootop.CodeRefused
	}
	h := &rootop.Host{PasswdFile: passwdFile, GroupFile: groupFile, Run: replace, Capture: capture}
	var (
		code int
		err  error
	)
	switch domain, rest := args[0], args[1:]; domain {
	case "account":
		h.Run = fork
		code, err = h.Account(rest, stdin)
	case "service":
		code, err = h.Service(rest)
	case "unit":
		// Unités propres aux sites (todo_sites-autonomes.md) : écriture, daemon-reload et
		// reenable attendus l'un après l'autre (fork).
		h.Run = fork
		code, err = h.Unit(rest)
	case "nginx":
		// « nginx limits » attend nginx -t (fork) pour remettre ses fichiers s'il les refuse ;
		// « nginx test » lui passe la main.
		if len(rest) > 0 && rest[0] == "limits" {
			h.Run = fork
		}
		code, err = h.Nginx(rest)
	case "cache":
		// Cache de pages (todo_cache-nginx.md) : « cache zones » attend nginx -t (fork) pour
		// remettre son fichier s'il est refusé.
		h.Run = fork
		code, err = h.Cache(rest, stdin)
	case "sshd":
		// sshd -t attendu (fork) : « config » et « limits » remettent l'ancien fichier s'il le
		// refuse (avec takeOver, sshd -t prenait la place de w3panel-root et le retour
		// arrière ne se faisait jamais).
		h.Run = fork
		code, err = h.SSHD(rest, stdin, stdout)
	case "proftpd":
		code, err = h.Proftpd(rest, stdin, stdout)
	case "firewall":
		code, err = h.Firewall(rest)
	case "timezone":
		code, err = h.Timezone(rest)
	case "file":
		code, err = h.File(rest, stdin)
	case "apps":
		code, err = apps.Main(rest, stdout)
	case "antivirus":
		code, err = h.Antivirus(rest, stdout)
	case "quota":
		h.Run, h.Combined = fork, combined
		code, err = h.Quota(rest, stdout, stderr)
	case "proc":
		// hidepid (G-308) : jamais par le panneau (un wpanel compromis rendrait sinon les
		// processus visibles à tous les comptes). wpanel est le seul compte que le sudoers laisse
		// lancer w3panel-root ; un administrateur qui passe par sudo (mise à jour par
		// « sudo bash », w3panel-setup hérite de SUDO_USER) est déjà root : accepté (G-312).
		if u := sudoUser(); u == "wpanel" {
			fmt.Fprintln(stderr, "w3panel-root : proc : réservé à root (w3panel-setup), refusé par sudo depuis", u)
			return rootop.CodeRefused
		}
		h.Run, h.Combined = fork, combined
		code, err = h.Proc(rest, stdout, stderr)
	case "shell":
		// Actions personnalisées d'un site (G-404) : commandes sous le compte du site, confinées
		// (internal/siteshell) ; compte et dossier relus par root.
		code, err = siteshell.Main(context.Background(), h, rest, stdin, stdout, shellExec)
	case "extmodule":
		// Modules externes officiels (todo_modules-officiels.md, lot O2) : paquet signé revérifié
		// ici, unités tirées des modèles figés.
		h.Run = fork
		x := &rootop.ExtModules{Host: h, Version: version, Arch: runtime.GOARCH, Keys: extmodule.TrustedKeys,
			Builtin: builtinModules(), Out: stdout}
		code, err = x.Dispatch(rest, stdin)
	case "module":
		// Opérations root des modules compilés (lot M0, G-332) : « module <nom> <op> … ». Module
		// absent du binaire ou opération inconnue : refus.
		code, err = module.RootDispatch(nil, h, rest, stdin, stdout, stderr)
	default:
		fmt.Fprintln(stderr, usage)
		return rootop.CodeRefused
	}
	if err != nil {
		fmt.Fprintln(stderr, "w3panel-root :", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

// fixedEnv : environnement des programmes lancés, jamais celui reçu.
var fixedEnv = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8"}

// launch exécute un programme sans shell, avec un environnement fixe, et rend son code de
// sortie. Sa sortie d'erreur est celle de w3panel-root : le panneau en garde la première
// ligne.
func launch(program string, args []string, stdin []byte) (int, error) {
	cmd := exec.Command(program, args...)
	cmd.Dir = "/"
	cmd.Env = fixedEnv
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if stdin != nil {
		pipe, err := cmd.StdinPipe()
		if err != nil {
			return 1, err
		}
		go func() {
			defer pipe.Close()
			_, _ = pipe.Write(stdin)
		}()
	}
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

// output lance un programme sans shell, avec un environnement fixe, et rend sa sortie
// standard (au plus 1 Mo) et son code ; sa sortie d'erreur est celle de w3panel-root.
func output(program string, args []string) ([]byte, int, error) {
	cmd := exec.Command(program, args...)
	cmd.Dir = "/"
	cmd.Env = fixedEnv
	cmd.Stderr = os.Stderr
	var out limitedOutput
	cmd.Stdout = &out
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return out.Bytes(), exit.ExitCode(), nil
	}
	if err != nil {
		return nil, 1, err
	}
	return out.Bytes(), 0, nil
}

// outputAll lance un programme sans shell, avec un environnement fixe, et rend sa sortie
// standard et sa sortie d'erreur mêlées (au plus 1 Mo) et son code.
func outputAll(program string, args []string) ([]byte, int, error) {
	cmd := exec.Command(program, args...)
	cmd.Dir = "/"
	cmd.Env = fixedEnv
	var out limitedOutput
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return out.Bytes(), exit.ExitCode(), nil
	}
	if err != nil {
		return nil, 1, err
	}
	return out.Bytes(), 0, nil
}

// appsCommand lance un programme de « apps » sans shell, avec l'environnement fixe et les
// variables demandées : sortie standard rendue (1 Mo au plus) et recopiée, avec la sortie
// d'erreur, dans le journal de l'opération.
func appsCommand(c rootop.Command) ([]byte, int, error) {
	cmd := exec.Command(c.Program, c.Args...)
	cmd.Dir = "/"
	if c.Dir != "" {
		cmd.Dir = c.Dir
	}
	cmd.Env = append(slices.Clone(fixedEnv), c.Env...)
	var out limitedOutput
	cmd.Stdout, cmd.Stderr = &out, io.Discard
	if c.Log != nil {
		cmd.Stdout, cmd.Stderr = io.MultiWriter(&out, c.Log), c.Log
	}
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return out.Bytes(), exit.ExitCode(), nil
	}
	if err != nil {
		return nil, 1, err
	}
	return out.Bytes(), 0, nil
}

// limitedOutput garde le premier mégaoctet de la sortie d'un programme. Le tampon est un champ
// nommé, pas embarqué : bytes.Buffer apporterait ReadFrom, qu'io.Copy préfère à Write, et la
// limite serait contournée.
type limitedOutput struct{ buf bytes.Buffer }

func (l *limitedOutput) Write(p []byte) (int, error) {
	if room := 1<<20 - l.buf.Len(); room > 0 {
		l.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// Bytes rend la sortie gardée.
func (l *limitedOutput) Bytes() []byte { return l.buf.Bytes() }

// takeOver remplace w3panel-root par le programme (execve), sans shell, avec un
// environnement fixe : sa sortie, sa sortie d'erreur et son code sont rendus tels quels au
// panneau (qui lit la sortie de « ufw status » et le refus de « nginx -t »), et le signal
// d'arrêt envoyé à l'expiration du délai l'atteint directement, comme quand sudo le lançait.
// Ne rend la main qu'en cas d'échec du lancement (programme absent : code 1).
func takeOver(program string, args []string, _ []byte) (int, error) {
	if err := os.Chdir("/"); err != nil {
		return 1, err
	}
	err := syscall.Exec(program, append([]string{program}, args...), fixedEnv)
	return 1, fmt.Errorf("%s : %w", program, err)
}
