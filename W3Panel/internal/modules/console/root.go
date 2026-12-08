package console

// Opérations root de la console (todo_console.md §4 et §6, lot C1). Root contrôle tout ce que le
// panneau demande (compte d'un site géré, identifiant de session, dossier dans le dossier
// personnel du compte, version de PHP, durée), puis se remplace par systemd-run : bash tourne
// sous l'uid du site, dans sa tranche de ressources, sans pouvoir regagner de privilèges ni
// écrire hors de son dossier personnel. Root ne lance jamais de shell pour lui-même.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"w3panel/internal/module"
)

// Programmes et fichiers (Debian 13 et Ubuntu 26.04, usrmerge).
const (
	ProgSystemdRun = "/usr/bin/systemd-run"
	ProgSystemctl  = "/usr/bin/systemctl"
	ProgBash       = "/bin/bash"
	// RCFile : fichier de démarrage de bash de la console, livré par le paquet (root, 0644).
	RCFile = "/usr/share/w3panel/console/bashrc"
	// UnitPrefix : préfixe des unités de console ; « stop » n'arrête rien d'autre.
	UnitPrefix = "w3panel-console-"
	// Term : terminal émulé par le navigateur (xterm.js).
	Term = "xterm-256color"
)

// Durée maximale d'une session (RuntimeMaxSec), en secondes : bornes acceptées par root.
const (
	MinDuration = 60
	MaxDuration = 24 * 3600
)

// PHPRoot : dossiers root (0755) des liens « php » vers la version PHP du site, mis en tête du
// PATH de la console (sans eux, « php » et « composer » prennent la version par défaut du
// système). Remplaçables dans les essais.
var (
	PHPRoot   = "/run/w3panel-console"
	PHPBinDir = "/usr/bin"
)

// ErrRefused : demande refusée par root (code module.RootRefused).
var ErrRefused = errors.New("console : demande refusée")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w : %s", ErrRefused, fmt.Sprintf(format, a...))
}

var (
	sessionRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
	phpRe     = regexp.MustCompile(`^[5-9]\.[0-9]$`)
	// Dossier relatif au dossier personnel : caractères sûrs pour systemd (ni « % », qui
	// introduit un spécificateur, ni espace, ni guillemet).
	dirRe = regexp.MustCompile(`^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$`)
)

// UnitName : unité de la session id du compte.
func UnitName(account, id string) string { return UnitPrefix + account + "-" + id }

// OpenRequest : demande d'ouverture, contrôlée par root (Check).
type OpenRequest struct {
	Account  module.SiteAccount
	Session  string // 16 chiffres hexadécimaux, choisis par le panneau
	Dir      string // dossier absolu, dans le dossier personnel du compte
	PHPDir   string // dossier du lien « php » de la version du site ; vide : version du système
	Duration int    // secondes
}

// ParseOpen lit « open <compte> <session> <dossier relatif|.> <php X.Y|-> <durée> » et contrôle
// chaque argument ; le compte est relu par root (h.SiteAccount).
func ParseOpen(h module.RootHost, args []string) (OpenRequest, error) {
	if len(args) != 5 {
		return OpenRequest{}, refuse("usage : open <compte> <session> <dossier> <php|-> <durée>")
	}
	acct, err := h.SiteAccount(args[0])
	if err != nil {
		return OpenRequest{}, err
	}
	// Dossier personnel /home/<compte> : contrôlé par h.SiteAccount (rootop).
	if acct.UID < 1000 || acct.GID < 1000 {
		return OpenRequest{}, refuse("compte %q refusé", args[0])
	}
	if !sessionRe.MatchString(args[1]) {
		return OpenRequest{}, refuse("identifiant de session invalide")
	}
	req := OpenRequest{Account: acct, Session: args[1], Dir: WorkDir(acct.Home, args[2])}
	if v := args[3]; v != "-" {
		if !phpRe.MatchString(v) {
			return OpenRequest{}, refuse("version de PHP invalide")
		}
		req.PHPDir = filepath.Join(PHPRoot, "php"+v)
	}
	n, err := strconv.Atoi(args[4])
	if err != nil || n < MinDuration || n > MaxDuration || strconv.Itoa(n) != args[4] {
		return OpenRequest{}, refuse("durée invalide (%d à %d s)", MinDuration, MaxDuration)
	}
	req.Duration = n
	return req, nil
}

// WorkDir : dossier de départ. rel est relatif au dossier personnel (« . » : lui) ; un dossier
// absent, un chemin mal formé ou un lien qui sort du dossier personnel donnent le dossier
// personnel (la racine d'un site peut avoir été supprimée : la console s'ouvre quand même).
func WorkDir(home, rel string) string {
	if rel == "." || !dirRe.MatchString(rel) || len(rel) > 1024 {
		return home
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "." || part == ".." {
			return home
		}
	}
	real, err := filepath.EvalSymlinks(filepath.Join(home, rel))
	if err != nil || (real != home && !strings.HasPrefix(real, home+"/")) || !dirRe.MatchString(strings.TrimPrefix(real, "/")) {
		return home
	}
	if st, err := os.Stat(real); err != nil || !st.IsDir() {
		return home
	}
	return real
}

// Argv : ligne de systemd-run (§6 du plan). Toujours sous l'uid et le gid du site, dans sa
// tranche, NoNewPrivileges et système en lecture seule sauf le dossier personnel.
func (r OpenRequest) Argv() []string {
	uid, gid := strconv.Itoa(r.Account.UID), strconv.Itoa(r.Account.GID)
	path := "/usr/local/bin:/usr/bin:/bin"
	if r.PHPDir != "" {
		path = r.PHPDir + ":" + path
	}
	return []string{ProgSystemdRun, "--quiet", "--pty", "--collect",
		"--unit=" + UnitName(r.Account.Name, r.Session),
		"--uid=" + uid, "--gid=" + gid, "--slice=user-" + uid + ".slice",
		"--working-directory=" + r.Dir,
		"-p", "NoNewPrivileges=yes",
		"-p", "RestrictSUIDSGID=yes",
		"-p", "PrivateTmp=yes",
		"-p", "ProtectSystem=strict",
		"-p", "ReadWritePaths=" + r.Account.Home,
		// /home vide (tmpfs en lecture seule) où seul le dossier du site est monté : les comptes
		// des autres sites ne sont même plus listés (G-354).
		"-p", "ProtectHome=tmpfs",
		"-p", "BindPaths=" + r.Account.Home,
		"-p", "ProtectKernelTunables=yes",
		"-p", "ProtectKernelModules=yes",
		"-p", "ProtectControlGroups=yes",
		"-p", "ProtectProc=invisible",
		// Plus strict que SSH (décision 6, G-354) : ni espace de noms (unshare -Ur), ni /dev de
		// l'hôte (seulement null, zero, random, tty, pts…), ni journal du noyau, ni horloge, ni
		// nom d'hôte, ni temps réel, ni IPC System V partagée, ni capacité, appels système de
		// l'architecture native seulement.
		"-p", "RestrictNamespaces=yes",
		"-p", "PrivateDevices=yes",
		"-p", "ProtectKernelLogs=yes",
		"-p", "ProtectClock=yes",
		"-p", "ProtectHostname=yes",
		"-p", "LockPersonality=yes",
		"-p", "RestrictRealtime=yes",
		"-p", "SystemCallArchitectures=native",
		"-p", "PrivateIPC=yes",
		// Service de métadonnées de l'hébergeur injoignable (SYS-02, G-375).
		"-p", "IPAddressDeny=" + module.MetadataDeny,
		"-p", "CapabilityBoundingSet=",
		"-p", "UMask=0027",
		// Arrêt (stop, durée maximale atteinte) : SIGTERM à tous les processus de l'unité, puis
		// SIGHUP, que bash interactif n'ignore pas (il ignore SIGTERM : stop attendait 90 s, vu
		// sur adebian) ; un programme lancé par nohup reçoit SIGTERM ; SIGKILL après 5 s.
		"-p", "SendSIGHUP=yes",
		"-p", "TimeoutStopSec=5",
		"-p", "RuntimeMaxSec=" + strconv.Itoa(r.Duration),
		"--setenv=HOME=" + r.Account.Home,
		"--setenv=USER=" + r.Account.Name,
		"--setenv=LOGNAME=" + r.Account.Name,
		"--setenv=SHELL=" + ProgBash,
		"--setenv=TERM=" + Term,
		"--setenv=PATH=" + path,
		"--", ProgBash, "--rcfile", RCFile, "-i",
	}
}

// phpLink pose le lien « php » de la version demandée (dossier root, 0755) ; version absente
// du serveur : refus.
func phpLink(dir string) error {
	ver := strings.TrimPrefix(filepath.Base(dir), "php")
	target := filepath.Join(PHPBinDir, "php"+ver)
	if st, err := os.Stat(target); err != nil || !st.Mode().IsRegular() {
		return refuse("PHP %s absent du serveur", ver)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, d := range []string{PHPRoot, dir} {
		if err := os.Chmod(d, 0o755); err != nil {
			return err
		}
	}
	link := filepath.Join(dir, "php")
	if cur, err := os.Readlink(link); err == nil && cur == target {
		return nil
	}
	tmp := link + ".new"
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, link)
}

// rootEnv : environnement de systemd-run et de systemctl (jamais celui de l'appelant).
var rootEnv = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8", "TERM=" + Term}

// rootOpen : « open » ; w3panel-root est remplacé par systemd-run, qui garde le terminal
// reçu du panneau (par sudo) et le relie à bash.
func (m *Module) rootOpen(h module.RootHost, args []string, _ io.Reader, _, _ io.Writer) (int, error) {
	req, err := ParseOpen(h, args)
	if err != nil {
		return module.RootRefused, err
	}
	if req.PHPDir != "" {
		if err := phpLink(req.PHPDir); err != nil {
			if errors.Is(err, ErrRefused) {
				return module.RootRefused, err
			}
			return 1, err
		}
	}
	argv := req.Argv()
	if m.Exec != nil {
		return 0, m.Exec(argv, rootEnv)
	}
	return 1, syscall.Exec(argv[0], argv, rootEnv)
}

// rootStop : « stop <compte> <session> » arrête l'unité de cette session (sécurité : une
// fermeture du terminal l'arrête déjà, mais Ctrl+] trois fois détache systemd-run sans arrêter
// bash). Unité déjà arrêtée : succès.
func (m *Module) rootStop(h module.RootHost, args []string, _ io.Reader, _, _ io.Writer) (int, error) {
	if len(args) != 2 {
		return module.RootRefused, refuse("usage : stop <compte> <session>")
	}
	acct, err := h.SiteAccount(args[0])
	if err != nil {
		return module.RootRefused, err
	}
	if !sessionRe.MatchString(args[1]) {
		return module.RootRefused, refuse("identifiant de session invalide")
	}
	argv := []string{ProgSystemctl, "stop", UnitName(acct.Name, args[1]) + ".service"}
	run := m.Run
	if run == nil {
		run = runCommand
	}
	code, err := run(argv, rootEnv)
	if code == 5 { // unité inconnue : déjà arrêtée et effacée (--collect)
		return 0, nil
	}
	return code, err
}

// runCommand lance argv et rend son code.
func runCommand(argv, env []string) (int, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env, cmd.Dir = env, "/"
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}
