// Package siteshell lance des commandes shell écrites dans le panneau (commandes après la mise à
// jour d'un dépôt Git, G-403) sous le compte d'un site, jamais en root : unité transitoire de
// systemd, dans la tranche de ressources du site, confinée comme la console (G-354) : aucun
// privilège regagnable, système en lecture seule sauf le dossier personnel du site, /home réduit
// à ce seul dossier, service de métadonnées de l'hébergeur injoignable, durée bornée.
//
// Seul root appelle Run (w3panel-root) : il contrôle le compte (module.RootHost.SiteAccount)
// et le dossier de travail (WorkDir) avant de lancer quoi que ce soit.
package siteshell

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"w3panel/internal/module"
)

// Programmes (Debian 13 et Ubuntu 26.04, usrmerge).
const (
	ProgSystemdRun = "/usr/bin/systemd-run"
	ProgSh         = "/bin/sh"
)

// Bornes des commandes.
const (
	// MaxScript : taille maximale des commandes (octets) ; MaxLines : lignes au plus.
	MaxScript = 4096
	MaxLines  = 50
	// MaxOutput : fin de la sortie gardée (sorties standard et d'erreur mêlées).
	MaxOutput = 8 << 10
	// MinTimeout, MaxTimeout : durées acceptées par root.
	MinTimeout = 10 * time.Second
	MaxTimeout = 30 * time.Minute
)

// PHPRoot : dossiers root (0755) des liens « php » vers la version PHP du site, mis en tête du
// PATH (sans eux, « php » et « composer » prennent la version par défaut du système).
// Remplaçables dans les essais.
var (
	PHPRoot   = "/run/w3panel-siteshell"
	PHPBinDir = "/usr/bin"
)

// ErrRefused : demande refusée sans rien lancer.
var ErrRefused = errors.New("siteshell : demande refusée")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w : %s", ErrRefused, fmt.Sprintf(format, a...))
}

// ErrScript : commandes refusées à la saisie (taille, lignes, caractères).
var (
	ErrScriptTooLong  = errors.New("the commands are too long: 4096 characters at most")
	ErrScriptLines    = errors.New("the commands are too long: 50 lines at most")
	ErrScriptControls = errors.New("the commands contain invalid characters")
)

// NormalizeScript : commandes saisies, fins de ligne unifiées, espaces de fin retirés ; vide :
// aucune commande. Refus : trop longues, trop de lignes, caractère de contrôle (sauf tabulation)
// ou texte qui n'est pas de l'UTF-8.
func NormalizeScript(s string) (string, error) {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	s = strings.Trim(strings.Join(lines, "\n"), "\n")
	if s == "" {
		return "", nil
	}
	if !utf8.ValidString(s) {
		return "", ErrScriptControls
	}
	for _, r := range s {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			return "", ErrScriptControls
		}
	}
	if len(s) > MaxScript {
		return "", ErrScriptTooLong
	}
	if strings.Count(s, "\n")+1 > MaxLines {
		return "", ErrScriptLines
	}
	return s, nil
}

// phpRe : version de PHP (« 8.3 »).
var phpRe = regexp.MustCompile(`^[5-9]\.[0-9]$`)

// ValidPHP : version de PHP acceptée (vide : version du système).
func ValidPHP(v string) bool { return v == "" || phpRe.MatchString(v) }

// WorkDir : dossier de travail absolu, dans le dossier personnel du compte, liens résolus ; un
// dossier absent, hors du dossier personnel (lien qui en sort) ou qui n'est pas un dossier est
// refusé.
func WorkDir(home, dir string) (string, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return "", refuse("dossier %q : chemin absolu attendu", dir)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", refuse("dossier %q introuvable", dir)
	}
	if real != home && !strings.HasPrefix(real, home+"/") {
		return "", refuse("dossier %q hors du dossier du site", dir)
	}
	// Caractères sûrs pour systemd (ni « % », qui introduit un spécificateur, ni espace).
	if !dirRe.MatchString(real) {
		return "", refuse("dossier %q : caractères refusés", dir)
	}
	st, err := os.Stat(real)
	if err != nil || !st.IsDir() {
		return "", refuse("dossier %q : pas un dossier", dir)
	}
	return real, nil
}

var dirRe = regexp.MustCompile(`^(/[A-Za-z0-9._@+-]+)+$`)

// Spec : commandes à lancer.
type Spec struct {
	Account module.SiteAccount
	Dir     string        // dossier de travail (WorkDir)
	PHPDir  string        // dossier du lien « php » de la version du site ; vide : version du système
	Timeout time.Duration // durée maximale (RuntimeMaxSec)
	Script  string        // commandes (NormalizeScript)
	// Description : description de l'unité (le journal la montre au lieu des commandes).
	Description string
}

// Argv : ligne de systemd-run. Toujours sous l'uid et le gid du site, dans sa tranche,
// NoNewPrivileges, système en lecture seule sauf le dossier personnel. Les commandes passent à
// « sh -e -c » : la première qui échoue arrête les suivantes ; la sortie d'erreur est mêlée à
// la sortie standard, dans l'ordre.
//
// --expand-environment=no (systemd 254 et plus) : sans cette option, le gestionnaire de services
// développe la ligne de commande comme un ExecStart=, avant le shell : « ${VAR} » y devient la
// valeur de l'environnement de l'unité, donc rien pour une variable définie dans les commandes,
// et « $$ » devient « $ ». Un « rm -rf "${DOSSIER}/"* » effaçait alors tout le site (ARC2-013).
func (s Spec) Argv() []string {
	uid, gid := strconv.Itoa(s.Account.UID), strconv.Itoa(s.Account.GID)
	path := "/usr/local/bin:/usr/bin:/bin"
	if s.PHPDir != "" {
		path = s.PHPDir + ":" + path
	}
	return []string{ProgSystemdRun, "--quiet", "--wait", "--pipe", "--collect", "--service-type=exec",
		"--expand-environment=no",
		"--description=" + s.Description,
		"--uid=" + uid, "--gid=" + gid, "--slice=user-" + uid + ".slice",
		"--working-directory=" + s.Dir,
		"-p", "NoNewPrivileges=yes",
		"-p", "RestrictSUIDSGID=yes",
		"-p", "PrivateTmp=yes",
		"-p", "ProtectSystem=strict",
		"-p", "ReadWritePaths=" + s.Account.Home,
		"-p", "ProtectHome=tmpfs",
		"-p", "BindPaths=" + s.Account.Home,
		"-p", "ProtectKernelTunables=yes",
		"-p", "ProtectKernelModules=yes",
		"-p", "ProtectControlGroups=yes",
		"-p", "ProtectProc=invisible",
		"-p", "RestrictNamespaces=yes",
		"-p", "PrivateDevices=yes",
		"-p", "ProtectKernelLogs=yes",
		"-p", "ProtectClock=yes",
		"-p", "ProtectHostname=yes",
		"-p", "LockPersonality=yes",
		"-p", "RestrictRealtime=yes",
		"-p", "SystemCallArchitectures=native",
		"-p", "PrivateIPC=yes",
		"-p", "IPAddressDeny=" + module.MetadataDeny,
		"-p", "CapabilityBoundingSet=",
		"-p", "UMask=0027",
		"-p", "TimeoutStopSec=5",
		"-p", "RuntimeMaxSec=" + strconv.Itoa(int(s.Timeout/time.Second)),
		"--setenv=HOME=" + s.Account.Home,
		"--setenv=USER=" + s.Account.Name,
		"--setenv=LOGNAME=" + s.Account.Name,
		"--setenv=SHELL=" + ProgSh,
		"--setenv=LANG=C.UTF-8",
		"--setenv=PATH=" + path,
		"--", ProgSh, "-e", "-c", "exec 2>&1\n" + s.Script,
	}
}

// PHPLink pose le lien « php » de la version ver (dossier root 0755) et rend son dossier ;
// version absente du serveur : refus.
func PHPLink(ver string) (string, error) {
	if !phpRe.MatchString(ver) {
		return "", refuse("version de PHP invalide")
	}
	target := filepath.Join(PHPBinDir, "php"+ver)
	if st, err := os.Stat(target); err != nil || !st.Mode().IsRegular() {
		return "", refuse("PHP %s absent du serveur", ver)
	}
	dir := filepath.Join(PHPRoot, "php"+ver)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	for _, d := range []string{PHPRoot, dir} {
		if err := os.Chmod(d, 0o755); err != nil {
			return "", err
		}
	}
	link := filepath.Join(dir, "php")
	if cur, err := os.Readlink(link); err == nil && cur == target {
		return dir, nil
	}
	tmp := link + ".new"
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return "", err
	}
	return dir, os.Rename(tmp, link)
}

// Result : fin d'une exécution.
type Result struct {
	Code     int    `json:"code"`               // code de sortie (0 : réussi)
	TimedOut bool   `json:"timedOut,omitempty"` // arrêtées au bout de la durée maximale
	Output   string `json:"output,omitempty"`   // fin de la sortie (MaxOutput octets au plus)
	Clipped  bool   `json:"clipped,omitempty"`  // début de la sortie perdu
	Duration int64  `json:"durationMs"`
}

// Exec : lancement de argv (remplaçable dans les essais) ; rend le code de sortie.
type Exec func(ctx context.Context, argv, env []string, out *TailBuffer) (int, error)

// now : horloge (remplaçable dans les essais).
var now = time.Now

// rootEnv : environnement de systemd-run (jamais celui de l'appelant).
var rootEnv = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8"}

// Run contrôle la demande, puis lance les commandes et attend leur fin (durée maximale, plus
// une marge pour l'arrêt de l'unité). x nil : systemd-run.
func Run(ctx context.Context, s Spec, x Exec) (Result, error) {
	switch {
	case s.Account.UID < 1000 || s.Account.GID < 1000 || s.Account.Home == "":
		return Result{}, refuse("commandes jamais lancées en root ni sous un compte système")
	case s.Timeout < MinTimeout || s.Timeout > MaxTimeout:
		return Result{}, refuse("durée invalide")
	case s.Script == "":
		return Result{}, refuse("aucune commande")
	}
	if n, err := NormalizeScript(s.Script); err != nil || n != s.Script {
		return Result{}, refuse("commandes refusées")
	}
	if x == nil {
		x = systemdExec
	}
	var out TailBuffer
	start := now()
	code, err := x(ctx, s.Argv(), rootEnv, &out)
	d := now().Sub(start)
	res := Result{Code: code, Output: out.String(), Clipped: out.Clipped(), Duration: d.Milliseconds()}
	if err != nil {
		return res, err
	}
	// systemd-run rend un code non nul quand l'unité est arrêtée par RuntimeMaxSec.
	res.TimedOut = code != 0 && d >= s.Timeout-time.Second
	return res, nil
}

func systemdExec(ctx context.Context, argv, env []string, out *TailBuffer) (int, error) {
	// Marge : arrêt de l'unité (TimeoutStopSec) et démarrage de systemd-run.
	ctx, cancel := context.WithTimeout(ctx, durationOf(argv)+30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env, cmd.Dir = env, "/"
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		if ctx.Err() != nil {
			return ee.ExitCode(), errors.New("siteshell : systemd-run ne s'est pas arrêté")
		}
		return ee.ExitCode(), nil
	case err != nil:
		return 1, err
	}
	return 0, nil
}

// durationOf : RuntimeMaxSec de argv.
func durationOf(argv []string) time.Duration {
	for _, a := range argv {
		if v, ok := strings.CutPrefix(a, "RuntimeMaxSec="); ok {
			n, _ := strconv.Atoi(v)
			return time.Duration(n) * time.Second
		}
	}
	return MaxTimeout
}

// TailBuffer garde les MaxOutput derniers octets écrits.
type TailBuffer struct {
	buf     bytes.Buffer
	clipped bool
}

func (b *TailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) >= MaxOutput {
		b.buf.Reset()
		b.buf.Write(p[len(p)-MaxOutput:])
		b.clipped = true
		return n, nil
	}
	if over := b.buf.Len() + len(p) - MaxOutput; over > 0 {
		rest := append([]byte(nil), b.buf.Bytes()[over:]...)
		b.buf.Reset()
		b.buf.Write(rest)
		b.clipped = true
	}
	b.buf.Write(p)
	return n, nil
}

// String : sortie gardée, en UTF-8 valide (un caractère coupé au début est retiré).
func (b *TailBuffer) String() string {
	s := b.buf.Bytes()
	if b.clipped {
		for len(s) > 0 && !utf8.RuneStart(s[0]) {
			s = s[1:]
		}
	}
	return strings.ToValidUTF8(string(s), "�")
}

// Clipped : le début de la sortie a été perdu.
func (b *TailBuffer) Clipped() bool { return b.clipped }

// ansiRe : séquences d'échappement d'un terminal (couleurs, curseur).
var ansiRe = regexp.MustCompile(`\x1b(\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[@-Z\\-_])`)

// CleanOutput : sortie lisible : séquences d'échappement retirées ; une ligne réécrite par des
// retours chariot (barre de progression) ne garde que son dernier état.
func CleanOutput(s string) string {
	s = ansiRe.ReplaceAllString(s, "")
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, l := range lines {
		l = strings.TrimRight(l, "\r")
		if j := strings.LastIndexByte(l, '\r'); j >= 0 {
			l = l[j+1:]
		}
		lines[i] = l
	}
	return strings.Join(lines, "\n")
}
