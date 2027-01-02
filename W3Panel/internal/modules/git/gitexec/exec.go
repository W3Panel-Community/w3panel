package gitexec

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"w3panel/internal/module"
)

// Programmes lancés (chemins Debian 13 et Ubuntu 26.04, usrmerge).
const (
	ProgGit        = "/usr/bin/git"
	ProgSystemdRun = "/usr/bin/systemd-run"
)

// MaxOutput : sortie gardée d'une commande git (le dépôt est contrôlé par le site).
const MaxOutput = 1 << 20

// Délais (§5.4) : lecture locale du dépôt.
const TimeoutLocal = 30 * time.Second

// hardening : options imposées à chaque appel de git (§5.4) : aucun hook ni programme du dépôt
// ou de la configuration du site (hooks, fsmonitor, aide aux identifiants, demande de mot de
// passe), protocoles locaux et ext refusés, sous-modules jamais suivis, bits d'exécution ignorés
// (la passe de nuit des droits les retire : sans cela, chaque fichier exécutable paraîtrait
// modifié).
var hardening = []string{
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.fsmonitor=false",
	"-c", "core.askPass=",
	"-c", "credential.helper=",
	"-c", "protocol.file.allow=never",
	"-c", "protocol.ext.allow=never",
	"-c", "submodule.recurse=false",
	"-c", "core.fileMode=false",
	"--no-pager",
}

// Env : environnement fixe de git (jamais celui de l'appelant) : configuration du système et
// globale du compte ignorées, aucune question posée, sortie en anglais pour l'analyse.
func Env(acct module.SiteAccount) []string {
	return []string{
		"HOME=" + acct.Home,
		"PATH=/usr/bin:/bin",
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=/bin/false",
		"SSH_ASKPASS=/bin/false",
		"GIT_PAGER=cat",
		"GIT_OPTIONAL_LOCKS=0",
	}
}

// GitArgs : arguments de git, durcis, pour le dossier dir (absolu).
func GitArgs(dir string, args ...string) []string {
	out := append([]string{"-C", dir}, hardening...)
	return append(out, args...)
}

// Result : sortie d'une commande.
type Result struct {
	Stdout, Stderr []byte
	Code           int
}

// Runner lance git sous le compte du site.
type Runner interface {
	Git(ctx context.Context, acct module.SiteAccount, dir string, timeout time.Duration, x Extra, args ...string) (Result, error)
}

// SystemdRunner : git dans une unité transitoire de systemd, sous l'uid et le gid du site, dans
// sa tranche user-<uid>.slice (limites de ressources du site, G-268), avec une durée maximale.
type SystemdRunner struct{}

// Argv : ligne de commande de systemd-run (essais). --expand-environment=no : les arguments de
// git (message de commit, nom de fichier ou de branche) passent tels quels ; sans l'option,
// systemd y remplaçait « ${VAR} » et « $$ », et retirait un argument de la forme « $NOM »
// (ARC2-013, comme siteshell).
func (SystemdRunner) Argv(acct module.SiteAccount, dir string, timeout time.Duration, x Extra, credDir string, args ...string) []string {
	argv := []string{ProgSystemdRun, "--quiet", "--wait", "--pipe", "--collect", "--service-type=exec",
		"--expand-environment=no",
		"--uid=" + strconv.Itoa(acct.UID), "--gid=" + strconv.Itoa(acct.GID),
		"--slice=user-" + strconv.Itoa(acct.UID) + ".slice",
		"-p", "RuntimeMaxSec=" + strconv.Itoa(int(timeout/time.Second)),
		"-p", "NoNewPrivileges=yes",
		"-p", "WorkingDirectory=" + acct.Home,
	}
	for _, name := range sortedKeys(x.Creds) {
		argv = append(argv, "-p", "LoadCredential="+name+":"+credDir+"/"+name)
	}
	for _, e := range append(Env(acct), x.Env...) {
		argv = append(argv, "--setenv="+e)
	}
	argv = append(argv, "--", ProgGit)
	return append(argv, GitArgs(dir, append(x.Args, args...)...)...)
}

// CredRoot : dossier root (0700) des identifiants confiés aux unités, effacés après chaque
// commande ; systemd les copie dans le dossier d'identifiants de l'unité, visible d'elle seule.
var CredRoot = "/run/w3panel-git"

// writeCreds écrit les identifiants dans un dossier root neuf (0700, fichiers 0600) ; la
// fonction rendue l'efface.
func writeCreds(creds map[string][]byte) (string, func(), error) {
	if len(creds) == 0 {
		return "", func() {}, nil
	}
	if err := os.MkdirAll(CredRoot, 0o700); err != nil {
		return "", nil, err
	}
	if err := os.Chmod(CredRoot, 0o700); err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp(CredRoot, "c")
	if err != nil {
		return "", nil, err
	}
	clean := func() { _ = os.RemoveAll(dir) }
	for name, b := range creds {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			clean()
			return "", nil, err
		}
	}
	return dir, clean, nil
}

func sortedKeys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Git lance git par systemd-run ; délai de l'appel un peu au-delà de celui de l'unité.
func (r SystemdRunner) Git(ctx context.Context, acct module.SiteAccount, dir string, timeout time.Duration, x Extra, args ...string) (Result, error) {
	if acct.UID <= 0 || acct.GID <= 0 {
		return Result{}, refuse("git jamais lancé en root")
	}
	credDir, clean, err := writeCreds(x.Creds)
	if err != nil {
		return Result{}, err
	}
	defer clean()
	argv := r.Argv(acct, dir, timeout, x, credDir, args...)
	return run(ctx, argv, timeout+10*time.Second, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}, x.Output)
}

// errTimeout : commande arrêtée avant sa fin (délai, appel annulé).
var errTimeout = errors.New("git : délai dépassé")

// run lance argv sans shell, entrée vide, sorties bornées (limit octets gardés sur la sortie
// standard ; 0 : MaxOutput).
func run(ctx context.Context, argv []string, timeout time.Duration, env []string, limit int) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Dir = "/"
	out, errb := limitedBuffer{max: limit}, limitedBuffer{}
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	res := Result{Stdout: out.kept.Bytes(), Stderr: errb.kept.Bytes()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		res.Code = ee.ExitCode()
		if ctx.Err() != nil {
			return res, errTimeout
		}
		return res, nil
	case err != nil:
		return res, err
	}
	return res, nil
}

// limitedBuffer garde au plus max octets (0 : MaxOutput). Le tampon est un champ nommé, jamais
// embarqué : sinon limitedBuffer aurait aussi sa méthode ReadFrom, que io.Copy préfère à Write, et
// la limite ne servirait à rien (ARC2-138).
type limitedBuffer struct {
	kept bytes.Buffer
	max  int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	limit := b.max
	if limit <= 0 {
		limit = MaxOutput
	}
	if room := limit - b.kept.Len(); room > 0 {
		b.kept.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}
