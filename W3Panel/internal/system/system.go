// Package system exécute les commandes système du panneau sans shell (décision G-006) :
// programme désigné par un chemin absolu d'une liste fermée, arguments séparés,
// environnement vidé, délai obligatoire, succès jugé sur le code de retour, secrets
// transmis par l'entrée standard, jamais dans les arguments ni les messages.
//
// Ni « sh -c », ni succès jugé sur stderr, ni arrière-plan non contrôlé, ni commande
// complète (avec ses secrets) dans les messages d'erreur.
package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Identités d'exécution.
const (
	AsPanel = ""     // utilisateur du panneau (wpanel), sans sudo
	AsRoot  = "root" // via sudo, programmes de la liste RootPrograms seulement
)

// Cmd est une commande à exécuter.
type Cmd struct {
	Name    string        // libellé pour le journal et les erreurs (jamais les arguments)
	Program string        // chemin absolu
	Args    []string      // arguments séparés, sans interprétation par un shell
	As      string        // AsPanel, AsRoot ou un utilisateur de site
	Stdin   []byte        // contenu de l'entrée standard (secrets, fichiers)
	Input   io.Reader     // entrée standard lue en flux, au lieu de Stdin (copie vers un Staging)
	Timeout time.Duration // obligatoire
	// OKCodes : codes de retour considérés comme un succès (défaut : 0). tar : 0 et 1.
	OKCodes []int
	// MaxOutput : sortie standard conservée (0 : MaxOutput) ; au-delà, Result.Truncated.
	MaxOutput int
	// Output : sortie standard envoyée en flux, sans limite de taille, au lieu d'être gardée
	// (Result.Stdout reste vide). Téléchargement d'une archive par l'API seulement.
	Output io.Writer
}

// Result est le résultat d'une commande terminée.
type Result struct {
	Stdout, Stderr []byte
	Code           int
	Truncated      bool // sortie coupée à MaxOutput
}

// Error décrit un échec ; le message ne contient ni les arguments ni l'entrée.
type Error struct {
	Name     string
	Code     int
	Stderr   string // première ligne non vide (hors avertissements de nginx), coupée à 300 octets
	TimedOut bool
	Err      error
}

// Error décrit l'échec de la commande (nom, code de sortie, début de la sortie d'erreur).
func (e *Error) Error() string {
	switch {
	case e.TimedOut:
		return fmt.Sprintf("commande %s : délai dépassé", e.Name)
	case e.Err != nil:
		return fmt.Sprintf("commande %s : %v", e.Name, e.Err)
	case e.Stderr != "":
		return fmt.Sprintf("commande %s : code %d : %s", e.Name, e.Code, e.Stderr)
	}
	return fmt.Sprintf("commande %s : code %d", e.Name, e.Code)
}

// Unwrap donne accès à l'erreur d'origine.
func (e *Error) Unwrap() error { return e.Err }

// Runner exécute des commandes (réel, simulé ou factice pour les tests).
type Runner interface {
	Run(ctx context.Context, c Cmd) (Result, error)
}

// ErrNotAllowed : programme hors liste, identité refusée ou commande mal formée.
var ErrNotAllowed = errors.New("commande refusée")

// MaxOutput borne la mémoire utilisée par la sortie d'une commande.
const MaxOutput = 16 << 20

// Exec lance réellement les commandes.
type Exec struct {
	Sudo string // chemin de sudo ; vide : exécution directe (tests, développement), identité AsPanel seulement
	// Programmes autorisés en root et sous l'identité du panneau ou d'un utilisateur de site.
	RootPrograms map[string]bool
	UserPrograms map[string]bool
	// DryRun : rien n'est exécuté, succès simulé (system.dry_run, essai de l'interface).
	DryRun bool
	Log    *slog.Logger
	// lookupUID renvoie l'UID d'un compte (remplaçable dans les tests).
	lookupUID func(name string) (int, error)
}

var userNameRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Comptes jamais utilisables comme « utilisateur de site ».
var reservedUsers = map[string]bool{"root": true, "wpanel": true, "nobody": true, "www-data": true, "mysql": true, "proftpd": true, "varnish": true, "nginx": true, "redis": true, "postgres": true}

// defaultLookupUID renvoie l'UID d'un compte système (os/user).
func defaultLookupUID(name string) (int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}

// panelPrograms : programmes lancés sans sudo, sous l'identité du panneau seulement.
var panelPrograms = PanelPrograms()

// validate contrôle la forme de la commande et l'autorisation du programme.
func (e *Exec) validate(c Cmd) error {
	if c.Name == "" || c.Timeout <= 0 {
		return fmt.Errorf("%w : nom et délai obligatoires", ErrNotAllowed)
	}
	if !filepath.IsAbs(c.Program) || filepath.Clean(c.Program) != c.Program {
		return fmt.Errorf("%w : %s : chemin absolu attendu", ErrNotAllowed, c.Name)
	}
	for _, a := range c.Args {
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("%w : %s : argument avec NUL", ErrNotAllowed, c.Name)
		}
	}
	if c.Program == "/usr/bin/bash" && (c.As == AsRoot || c.As == AsPanel) {
		return fmt.Errorf("%w : %s : shell seulement sous un utilisateur de site", ErrNotAllowed, c.Name)
	}
	switch c.As {
	case AsRoot:
		if !e.RootPrograms[c.Program] {
			return fmt.Errorf("%w : %s : programme non autorisé en root", ErrNotAllowed, c.Name)
		}
	case AsPanel:
		if !e.UserPrograms[c.Program] && !e.RootPrograms[c.Program] && !panelPrograms[c.Program] {
			return fmt.Errorf("%w : %s : programme non autorisé", ErrNotAllowed, c.Name)
		}
	default:
		if !userNameRe.MatchString(c.As) || reservedUsers[c.As] {
			return fmt.Errorf("%w : %s : identité refusée", ErrNotAllowed, c.Name)
		}
		if !e.UserPrograms[c.Program] && !e.RootPrograms[c.Program] {
			return fmt.Errorf("%w : %s : programme non autorisé", ErrNotAllowed, c.Name)
		}
		lookup := e.lookupUID
		if lookup == nil {
			lookup = defaultLookupUID
		}
		// Utilisateurs de site : comptes ordinaires seulement (UID_MIN de Debian). En
		// simulation, un compte encore inexistant est admis : la création d'un site simule
		// useradd puis agit sous l'identité du nouveau compte (rien n'est exécuté).
		uid, err := lookup(c.As)
		var unknown user.UnknownUserError
		dryNew := err != nil && e.DryRun && errors.As(err, &unknown)
		if !dryNew && (err != nil || uid < 1000 || uid == 65534) {
			return fmt.Errorf("%w : %s : identité refusée", ErrNotAllowed, c.Name)
		}
	}
	if c.As != AsPanel && e.Sudo == "" {
		return fmt.Errorf("%w : %s : changement d'identité impossible sans sudo", ErrNotAllowed, c.Name)
	}
	return nil
}

// Argv renvoie la ligne exécutée (sudo compris). Exposée pour les tests et le sudoers.
func (e *Exec) Argv(c Cmd) []string {
	switch c.As {
	case AsPanel:
		return append([]string{c.Program}, c.Args...)
	case AsRoot:
		return append([]string{e.Sudo, "-n", "--", c.Program}, c.Args...)
	default:
		return append([]string{e.Sudo, "-n", "-H", "-u", c.As, "--", c.Program}, c.Args...)
	}
}

// limitedBuffer garde au plus max octets.
type limitedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

// Write garde les premiers octets écrits, sans dépasser la limite, et ignore le reste.
func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room < len(p) {
		if room > 0 {
			l.buf.Write(p[:room])
		}
		l.truncated = true
		return len(p), nil
	}
	return l.buf.Write(p)
}

// Run exécute c et attend sa fin.
func (e *Exec) Run(ctx context.Context, c Cmd) (Result, error) {
	if err := e.validate(c); err != nil {
		return Result{}, err
	}
	log := e.Log
	if log == nil {
		log = slog.Default()
	}
	if e.DryRun {
		// Programme et arguments journalisés pour vérifier les commandes construites (essais,
		// tests d'intrusion) ; jamais l'entrée standard, qui porte les secrets.
		log.Info("simulation : commande non exécutée", "commande", c.Name, "identité", identity(c.As), "programme", c.Program, "arguments", c.Args)
		return Result{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	argv := e.Argv(c)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// SIGTERM d'abord : sudo le relaie à la commande (un processus root ne peut pas être
	// tué directement par wpanel) ; SIGKILL après WaitDelay.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	} else if c.Input != nil {
		cmd.Stdin = c.Input
	}
	limit := MaxOutput
	if c.MaxOutput > 0 {
		limit = c.MaxOutput
	}
	stdout := &limitedBuffer{max: limit}
	stderr := &limitedBuffer{max: MaxOutput}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if c.Output != nil {
		cmd.Stdout = c.Output
	}
	start := time.Now()
	err := cmd.Run()
	res := Result{Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes(), Truncated: stdout.truncated || stderr.truncated}
	if cmd.ProcessState != nil {
		res.Code = cmd.ProcessState.ExitCode()
	}
	log.Debug("commande", "commande", c.Name, "identité", identity(c.As), "code", res.Code, "durée_ms", time.Since(start).Milliseconds())
	if ctx.Err() == context.DeadlineExceeded {
		return res, &Error{Name: c.Name, Code: res.Code, TimedOut: true}
	}
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return res, &Error{Name: c.Name, Code: -1, Err: err}
	}
	ok := []int{0}
	if len(c.OKCodes) > 0 {
		ok = c.OKCodes
	}
	for _, code := range ok {
		if res.Code == code {
			return res, nil
		}
	}
	return res, &Error{Name: c.Name, Code: res.Code, Stderr: summarize(res.Stderr)}
}

// Commander : exécuteur qui sait préparer une commande sans la lancer (terminal de la console,
// docs/todo_console.md, lot C1). Seul Exec l'implémente : la simulation et les faux des tests
// n'ouvrent pas de terminal.
type Commander interface {
	Command(c Cmd) (*exec.Cmd, error)
}

// ErrDryRun : commande préparée refusée en simulation (rien ne doit être lancé).
var ErrDryRun = errors.New("simulation : aucune commande lancée")

// Command prépare c sans la lancer, après les mêmes contrôles que Run : l'appelant branche
// lui-même l'entrée et les sorties (un terminal), lance, attend et arrête la commande. Le délai
// de c n'est pas appliqué ; la commande reçoit SIGTERM si l'appelant l'annule (sudo le relaie).
func (e *Exec) Command(c Cmd) (*exec.Cmd, error) {
	if err := e.validate(c); err != nil {
		return nil, err
	}
	if e.DryRun {
		return nil, ErrDryRun
	}
	argv := e.Argv(c)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8"}
	return cmd, nil
}

// identity décrit l'identité d'exécution pour les journaux (« panneau » pour AsPanel).
func identity(as string) string {
	if as == AsPanel {
		return "panneau"
	}
	return as
}

// summarize garde la première ligne non vide de stderr, tronquée. Les avertissements de nginx
// (« nginx: [warn] … ») sont passés tant qu'une autre ligne suit : « nginx -t » les écrit avant
// l'erreur qui compte, et l'avertissement d'une directive obsolète d'un autre site (L147)
// cachait la directive refusée dans le message du panneau (G-126, vu sur aubundu1). Même chose
// pour la forme datée du journal (« 2026/12/04 03:02:08 [warn] … ») et les lignes [notice]
// (module ModSecurity) : G-384, vu à la reconstruction d'un serveur sur Ubuntu 26.04.
func summarize(b []byte) string {
	chosen := ""
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if !nginxNoise.MatchString(line) {
			chosen = line
			break
		}
		if chosen == "" {
			chosen = line // que des avertissements : le premier
		}
	}
	if len(chosen) > 300 {
		chosen = chosen[:300] + "…"
	}
	return chosen
}

// nginxNoise : avertissement ou information de nginx, sous la forme « nginx: [warn] … » ou datée.
var nginxNoise = regexp.MustCompile(`^(?:nginx: |\d{4}/\d\d/\d\d \d\d:\d\d:\d\d )\[(?:warn|notice|info)\] `)

// UndoTimeout borne la durée d'un retour arrière.
const UndoTimeout = 5 * time.Minute

// UndoContext renvoie le contexte d'un retour arrière : non annulé quand l'opération l'est
// (navigateur fermé, tâche annulée, arrêt du service), mais borné dans le temps. Un retour
// arrière lancé avec le contexte annulé de l'opération ne s'exécutait pas, et laissait le
// système à moitié modifié (audit AE-5).
func UndoContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), UndoTimeout)
}
