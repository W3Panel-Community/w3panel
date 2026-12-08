package rootop

// Mise à jour des applications de l'onglet Paramètres > Applications (lot M3 de
// docs/todo_mise-a-jour-applications.md) :
//
//	w3panel-root apps start <paquet de référence> <empreinte>
//	w3panel-root apps run <opération>      (lancé par start, dans l'unité w3panel-apps)
//	w3panel-root apps status               (dix dernières opérations, en JSON)
//	w3panel-root apps log <opération>      (fin du journal d'une opération)
//
// Le panneau ne désigne qu'une application (son paquet de référence) et l'empreinte du plan
// simulé qu'il a montré. Root relit lui-même les paquets installés, calcule les paquets à passer
// à apt (liste fermée d'internal/appupgrade, applications « Upgradable » seulement), refait la
// simulation et refuse si un paquet serait ajouté ou retiré, si une version reculerait ou si
// l'empreinte diffère. Aucun nom de paquet, aucune version ni option venant du panneau
// n'atteint apt. Root ne lance pas « apt-get update » (G-150) : il travaille sur les listes que
// l'administrateur a vues.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"w3panel/internal/appupgrade"
)

// DefaultAppsStateDir : opérations (ops/<id>.json, ops/<id>.log) et sauvegardes
// (backups/<id>/), root seul (0700) : le panneau les lit par « apps status » et « apps log ».
const DefaultAppsStateDir = "/var/lib/w3panel/apps"

// AppsUnit : unité transitoire de l'opération (une seule à la fois).
const AppsUnit = "w3panel-apps"

// CodeBusy : une opération sur les paquets tourne déjà (celle-ci, w3panel-php ou
// w3panel-postgresql ou w3panel-clamav) ; rien n'a été lancé.
const CodeBusy = 3

// Programmes lancés par « apps » (chemins Debian et Ubuntu, usrmerge).
const (
	progDpkgQuery   = "/usr/bin/dpkg-query"
	progDpkg        = "/usr/bin/dpkg"
	progDpkgDeb     = "/usr/bin/dpkg-deb"
	progAptGet      = "/usr/bin/apt-get"
	progTar         = "/usr/bin/tar"
	progSystemdRun  = "/usr/bin/systemd-run"
	progPHPHelper   = "/usr/lib/w3panel/libexec/w3panel-php"
	progRedisServer = "/usr/bin/redis-server"
	progProftpd     = "/usr/sbin/proftpd"
	progRclone      = "/usr/bin/rclone"
	// DefaultSelf : w3panel-root, relancé par systemd-run pour « apps run ».
	DefaultSelf = "/usr/lib/w3panel/libexec/w3panel-root"
)

// Rétention : opérations gardées (fichier d'état et journal), sauvegardes gardées (anciens
// paquets et configuration).
const (
	keepOperations = 20
	keepBackups    = 3
)

// busyUnits : opérations qui touchent aux paquets ; aucune ne tourne en même temps qu'une autre.
var busyUnits = []string{AppsUnit, "w3panel-php", "w3panel-postgresql", "w3panel-clamav"}

// aptLockOptions : verrou d'apt attendu (mises à jour automatiques, G-096).
var aptLockOptions = []string{"-o", "DPkg::Lock::Timeout=600"}

// Command : programme lancé par « apps ».
type Command struct {
	Program string
	Args    []string
	Dir     string    // dossier de travail (vide : /)
	Env     []string  // variables en plus de l'environnement fixe
	Log     io.Writer // sorties recopiées dans le journal de l'opération (nil : sortie d'erreur ignorée)
}

// Apps : mise à jour des applications. Les champs vides prennent leur valeur de service.
type Apps struct {
	StateDir string // DefaultAppsStateDir
	Self     string // DefaultSelf
	// FSRoot : préfixe des fichiers lus ou copiés hors de StateDir (tests ; vide en service).
	FSRoot string
	// Run lance un programme sans shell et rend sa sortie standard (1 Mo au plus) et son code.
	Run   func(Command) ([]byte, int, error)
	Now   func() time.Time
	Sleep func(time.Duration)
	// Wait : attente au plus d'un service ou d'un socket après la mise à jour (30 s).
	Wait time.Duration
}

func (a *Apps) stateDir() string {
	if a.StateDir != "" {
		return a.StateDir
	}
	return DefaultAppsStateDir
}

func (a *Apps) self() string {
	if a.Self != "" {
		return a.Self
	}
	return DefaultSelf
}

func (a *Apps) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

func (a *Apps) sleep(d time.Duration) {
	if a.Sleep != nil {
		a.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (a *Apps) wait() time.Duration {
	if a.Wait > 0 {
		return a.Wait
	}
	return 30 * time.Second
}

func (a *Apps) opsDir() string     { return filepath.Join(a.stateDir(), "ops") }
func (a *Apps) backupsDir() string { return filepath.Join(a.stateDir(), "backups") }

// Main exécute « apps <opération> » ; stdout reçoit l'identifiant (start), le JSON (status) ou
// le journal (log). Code CodeRefused : refusé, rien n'a été lancé ; CodeBusy : une opération
// tourne déjà.
func (a *Apps) Main(args []string, stdout io.Writer) (int, error) {
	if err := cleanArgs(args); err != nil {
		return CodeRefused, err
	}
	switch {
	case len(args) == 3 && args[0] == "start":
		id, code, err := a.Start(args[1], args[2])
		if err != nil {
			return code, err
		}
		fmt.Fprintln(stdout, id)
		return 0, nil
	case len(args) == 2 && args[0] == "run":
		return a.Execute(args[1])
	case len(args) == 1 && args[0] == "status":
		return a.Status(stdout)
	case len(args) == 2 && args[0] == "log":
		return a.Log(args[1], stdout)
	}
	return CodeRefused, refuse("apps : « start <paquet> <empreinte> », « run <opération> », « status » ou « log <opération> » attendu")
}

// upgradePlan : ce que root a calculé pour une application.
type upgradePlan struct {
	app      appupgrade.Application
	instance string // version de PHP (« 8.4 »)
	name     string // nom affiché
	pkgs     []string
	upgraded []appupgrade.PackageChange
}

// installed : paquets installés et configurés, relus par root.
func (a *Apps) installed() (map[string]string, error) {
	out, code, err := a.Run(Command{Program: progDpkgQuery, Args: []string{"-W", "-f", `${Package}\t${Version}\t${db:Status-Abbrev}\n`}})
	if err != nil || code != 0 {
		return nil, fmt.Errorf("liste des paquets installés illisible (dpkg-query, code %d) : %v", code, err)
	}
	return appupgrade.ParseInstalled(string(out)), nil
}

// plan relit les paquets, refait la simulation et applique les règles du §2 du plan. Une erreur
// ErrRefused : rien n'est à faire ou la mise à jour a changé ; une autre erreur : lecture
// impossible.
func (a *Apps) plan(reference, fingerprint string) (upgradePlan, error) {
	if !appupgrade.PackageNameRe.MatchString(reference) {
		return upgradePlan{}, refuse("paquet %q", reference)
	}
	if !appupgrade.FingerprintRe.MatchString(fingerprint) {
		return upgradePlan{}, refuse("empreinte %q", fingerprint)
	}
	installed, err := a.installed()
	if err != nil {
		return upgradePlan{}, err
	}
	app, instance, ok := appupgrade.Lookup(reference, installed)
	if !ok {
		return upgradePlan{}, refuse("%q : application inconnue ou non installée", reference)
	}
	if !app.Upgradable {
		return upgradePlan{}, refuse("%s : mise à jour pas encore faite par le panneau, commande à lancer à la main", app.Name)
	}
	p := upgradePlan{app: app, instance: instance, name: app.Name, pkgs: appupgrade.UpgradePackages(app, reference, instance, installed)}
	if instance != "" {
		p.name += " " + instance
	}
	if len(p.pkgs) == 0 || len(p.pkgs) > 200 {
		return upgradePlan{}, refuse("%s : %d paquets", p.name, len(p.pkgs))
	}
	for _, name := range p.pkgs {
		if !appupgrade.PackageNameRe.MatchString(name) {
			return upgradePlan{}, refuse("paquet installé %q", name)
		}
	}
	args := append(append([]string{"-s", "-q"}, aptLockOptions...), "install", "--only-upgrade", "--no-install-recommends", "--")
	out, code, err := a.Run(Command{Program: progAptGet, Args: append(args, p.pkgs...)})
	if err != nil || code != 0 {
		return upgradePlan{}, fmt.Errorf("simulation impossible (apt-get -s, code %d) : %v", code, err)
	}
	upgraded, added, removed := appupgrade.ParseSimulation(string(out))
	if len(added) > 0 || len(removed) > 0 {
		return upgradePlan{}, refuse("%s : la mise à jour ajouterait ou retirerait des paquets, simuler de nouveau", p.name)
	}
	if len(upgraded) == 0 {
		return upgradePlan{}, refuse("%s : rien à mettre à jour", p.name)
	}
	if appupgrade.Fingerprint(reference, upgraded, nil, nil) != fingerprint {
		return upgradePlan{}, refuse("%s : la mise à jour a changé depuis la simulation, simuler de nouveau", p.name)
	}
	for _, c := range upgraded {
		if !appupgrade.PackageNameRe.MatchString(c.Name) || !debVersionRe.MatchString(c.Current) || !debVersionRe.MatchString(c.New) {
			return upgradePlan{}, refuse("paquet %q (%q → %q)", c.Name, c.Current, c.New)
		}
		if installed[c.Name] != c.Current {
			return upgradePlan{}, refuse("%s : version installée %q, la simulation dit %q", c.Name, installed[c.Name], c.Current)
		}
		// Jamais une version plus ancienne (dpkg --compare-versions : code 0 si vrai).
		if _, code, err := a.Run(Command{Program: progDpkg, Args: []string{"--compare-versions", c.New, "gt", c.Current}}); err != nil || code != 0 {
			return upgradePlan{}, refuse("%s : %q n'est pas plus récente que %q", c.Name, c.New, c.Current)
		}
	}
	p.upgraded = upgraded
	return p, nil
}

// debVersionRe : version Debian (époque, version amont, révision).
var debVersionRe = regexp.MustCompile(`^(?:[0-9]+:)?[0-9A-Za-z][0-9A-Za-z.+~:-]{0,127}$`)

// busy : une opération sur les paquets tourne déjà.
func (a *Apps) busy() bool {
	for _, u := range busyUnits {
		if _, code, err := a.Run(Command{Program: progSystemctl, Args: []string{"is-active", "--quiet", "--", u + ".service"}}); err == nil && code == 0 {
			return true
		}
	}
	return false
}

// Start contrôle la demande, enregistre l'opération et la lance dans l'unité w3panel-apps.
// Rend l'identifiant de l'opération.
func (a *Apps) Start(reference, fingerprint string) (string, int, error) {
	if !appupgrade.PackageNameRe.MatchString(reference) || !appupgrade.FingerprintRe.MatchString(fingerprint) {
		return "", CodeRefused, refuse("apps start : paquet de référence et empreinte attendus")
	}
	if a.busy() {
		return "", CodeBusy, refuse("une opération sur les paquets est déjà en cours")
	}
	p, err := a.plan(reference, fingerprint)
	if err != nil {
		if errors.Is(err, ErrRefused) {
			return "", CodeRefused, err
		}
		return "", 1, err
	}
	for _, d := range []string{a.stateDir(), a.opsDir(), a.backupsDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return "", 1, err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return "", 1, err
		}
	}
	a.prune()
	var rnd [3]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", 1, err
	}
	now := a.now()
	op := appupgrade.Operation{ID: now.Format("20060102T150405Z") + "-" + hex.EncodeToString(rnd[:]), Application: p.name, Reference: reference,
		Fingerprint: fingerprint, Status: appupgrade.StatusRunning, Step: "queued", Started: now, Packages: p.upgraded}
	if err := a.save(op); err != nil {
		return "", 1, err
	}
	_, _, _ = a.Run(Command{Program: progSystemctl, Args: []string{"reset-failed", "--", AppsUnit + ".service"}})
	_, code, err := a.Run(Command{Program: progSystemdRun, Args: []string{"--unit=" + AppsUnit, "--description=W3Panel : mise à jour de " + p.name,
		"--collect", "--quiet", "--", a.self(), "apps", "run", op.ID}})
	if err != nil || code != 0 {
		op.Status, op.Finished, op.Message = appupgrade.StatusAborted, a.now(), "lancement de l'opération impossible (systemd-run)"
		_ = a.save(op)
		return "", 1, fmt.Errorf("lancement de l'opération impossible (systemd-run, code %d) : %v", code, err)
	}
	return op.ID, 0, nil
}

// load lit une opération.
func (a *Apps) load(id string) (appupgrade.Operation, error) {
	var op appupgrade.Operation
	if !appupgrade.OperationIDRe.MatchString(id) {
		return op, refuse("opération %q", id)
	}
	raw, err := os.ReadFile(filepath.Join(a.opsDir(), id+".json"))
	if err != nil {
		return op, refuse("opération %q inconnue", id)
	}
	if err := json.Unmarshal(raw, &op); err != nil || op.ID != id {
		return op, fmt.Errorf("opération %q illisible", id)
	}
	return op, nil
}

// save écrit l'état d'une opération (fichier provisoire puis renommage).
func (a *Apps) save(op appupgrade.Operation) error {
	raw, err := json.MarshalIndent(op, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(a.opsDir(), op.ID+".json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// operations : opérations connues, de la plus récente à la plus ancienne.
func (a *Apps) operations() []string {
	entries, _ := os.ReadDir(a.opsDir())
	var ids []string
	for _, e := range entries {
		if id, ok := strings.CutSuffix(e.Name(), ".json"); ok && appupgrade.OperationIDRe.MatchString(id) {
			ids = append(ids, id)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ids)))
	return ids
}

// prune retire les opérations et les sauvegardes les plus anciennes.
func (a *Apps) prune() {
	ids := a.operations()
	for i, id := range ids {
		if i >= keepOperations {
			_ = os.Remove(filepath.Join(a.opsDir(), id+".json"))
			_ = os.Remove(filepath.Join(a.opsDir(), id+".log"))
		}
	}
	entries, _ := os.ReadDir(a.backupsDir())
	var backups []string
	for _, e := range entries {
		if e.IsDir() && appupgrade.OperationIDRe.MatchString(e.Name()) {
			backups = append(backups, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(backups)))
	for i, id := range backups {
		// La place de l'opération qui va commencer est réservée.
		if i >= keepBackups-1 {
			_ = os.RemoveAll(filepath.Join(a.backupsDir(), id))
		}
	}
}

// Status écrit en JSON les dix dernières opérations. Une opération restée « running » alors que
// l'unité ne tourne plus (serveur redémarré pendant la mise à jour) est marquée en échec.
func (a *Apps) Status(stdout io.Writer) (int, error) {
	ops := []appupgrade.Operation{}
	for i, id := range a.operations() {
		if i >= 10 {
			break
		}
		op, err := a.load(id)
		if err != nil {
			continue
		}
		if op.Running() && a.interrupted(op) {
			op.Status, op.Finished = appupgrade.StatusFailed, a.now()
			op.Message = "opération interrompue (étape " + op.Step + ") : vérifier l'état des paquets sur le serveur"
			_ = a.save(op)
		}
		ops = append(ops, op)
	}
	if err := json.NewEncoder(stdout).Encode(map[string]any{"operations": ops}); err != nil {
		return 1, err
	}
	return 0, nil
}

// interrupted : l'unité ne tourne plus et l'opération n'est pas en attente de démarrage.
func (a *Apps) interrupted(op appupgrade.Operation) bool {
	if op.Step == "queued" && a.now().Sub(op.Started) < 2*time.Minute {
		return false
	}
	_, code, err := a.Run(Command{Program: progSystemctl, Args: []string{"is-active", "--quiet", "--", AppsUnit + ".service"}})
	return err == nil && code != 0
}

// Log écrit la fin du journal d'une opération (64 Kio au plus).
func (a *Apps) Log(id string, stdout io.Writer) (int, error) {
	if !appupgrade.OperationIDRe.MatchString(id) {
		return CodeRefused, refuse("opération %q", id)
	}
	f, err := os.Open(filepath.Join(a.opsDir(), id+".log"))
	if err != nil {
		return CodeRefused, refuse("journal de l'opération %q introuvable", id)
	}
	defer f.Close()
	const max = 64 << 10
	if st, err := f.Stat(); err == nil && st.Size() > max {
		_, _ = f.Seek(st.Size()-max, io.SeekStart)
	}
	_, err = io.Copy(stdout, f)
	if err != nil {
		return 1, err
	}
	return 0, nil
}

// lock prend le verrou des opérations (fermé à la sortie du processus).
func (a *Apps) lock() (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(a.stateDir(), "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, refuse("une mise à jour est déjà en cours")
	}
	return f, nil
}

// Execute fait l'opération enregistrée par Start (étapes du §3.3 du plan) et rend 0 quelle
// que soit son issue, écrite dans son fichier d'état ; 1 si l'état n'a pas pu être écrit.
func (a *Apps) Execute(id string) (int, error) {
	op, err := a.load(id)
	if err != nil {
		return CodeRefused, err
	}
	if !op.Running() || op.Step != "queued" {
		return CodeRefused, refuse("opération %q déjà lancée", id)
	}
	lock, err := a.lock()
	if err != nil {
		return CodeRefused, err
	}
	defer lock.Close()
	logFile, err := os.OpenFile(filepath.Join(a.opsDir(), id+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 1, err
	}
	defer logFile.Close()
	r := &upgradeRun{apps: a, op: op, log: logFile}
	r.execute()
	return 0, r.err
}

// upgradeRun : une opération en cours.
type upgradeRun struct {
	apps *Apps
	op   appupgrade.Operation
	log  io.Writer
	plan upgradePlan
	// activeBefore : services de l'application actifs avant la mise à jour (ils doivent l'être
	// après) ; redis : instances w3panel-redis@ actives avant.
	activeBefore []string
	redis        []string
	backup       string // dossier de sauvegarde de l'opération
	debs         []string
	hasConfig    bool
	err          error
}

func (r *upgradeRun) logf(format string, a ...any) {
	fmt.Fprintf(r.log, "%s %s\n", r.apps.now().Format(time.RFC3339), fmt.Sprintf(format, a...))
}

// step note l'étape en cours.
func (r *upgradeRun) step(name, title string) {
	r.op.Step = name
	r.logf("== %s", title)
	if err := r.apps.save(r.op); err != nil {
		r.err = err
	}
}

// finish écrit l'état final.
func (r *upgradeRun) finish(status, message string) {
	r.op.Status, r.op.Finished, r.op.Message = status, r.apps.now(), message
	r.logf("== Fin : %s%s", status, map[bool]string{true: "", false: " (" + message + ")"}[message == ""])
	if err := r.apps.save(r.op); err != nil {
		r.err = err
	}
}

// run lance un programme, sorties dans le journal.
func (r *upgradeRun) run(c Command) ([]byte, int, error) {
	c.Log = r.log
	r.logf("$ %s %s", c.Program, strings.Join(c.Args, " "))
	out, code, err := r.apps.Run(c)
	if err != nil {
		r.logf("erreur : %v", err)
	} else if code != 0 {
		r.logf("code de sortie %d", code)
	}
	return out, code, err
}

func ok(_ []byte, code int, err error) bool { return err == nil && code == 0 }

// pinned : « paquet=version » des paquets du plan.
func (r *upgradeRun) pinned() []string {
	var out []string
	for _, c := range r.plan.upgraded {
		out = append(out, c.Name+"="+c.New)
	}
	return out
}

func (r *upgradeRun) execute() {
	a := r.apps
	r.logf("Mise à jour de %s (opération %s)", r.op.Application, r.op.ID)

	// 1-2. Paquets relus, simulation refaite, règles, empreinte comparée.
	r.step("simulate", "Simulation refaite par root")
	p, err := a.plan(r.op.Reference, r.op.Fingerprint)
	if err != nil {
		r.logf("%v", err)
		r.finish(appupgrade.StatusAborted, err.Error())
		return
	}
	r.plan = p
	r.op.Packages = p.upgraded
	r.activeBefore = r.activeUnits(r.units())
	if p.app.Key == appupgrade.KeyRedis {
		r.redis = r.redisInstances()
	}
	r.logf("Paquets : %s ; services actifs : %s", strings.Join(r.pinned(), " "), strings.Join(append(slices.Clone(r.activeBefore), r.redis...), " "))

	// 3. Configuration archivée.
	r.step("backup", "Sauvegarde de la configuration")
	r.backup = filepath.Join(a.backupsDir(), r.op.ID)
	if err := os.MkdirAll(filepath.Join(r.backup, "debs"), 0o700); err != nil {
		r.finish(appupgrade.StatusAborted, "dossier de sauvegarde impossible à créer : "+err.Error())
		return
	}
	if dirs := r.configDirs(); len(dirs) > 0 {
		// Archive créée d'abord en 0600 : tar garde le mode d'un fichier existant, sinon il
		// l'écrit en 0644 (masque de root) alors qu'elle copie la configuration (vu sur VM).
		archive := filepath.Join(r.backup, "config.tar")
		if err := os.WriteFile(archive, nil, 0o600); err != nil {
			r.finish(appupgrade.StatusAborted, "sauvegarde de la configuration impossible : "+err.Error())
			return
		}
		if !ok(r.run(Command{Program: progTar, Args: append([]string{"-C", a.fsPath("/"), "-cpf", archive, "--"}, dirs...)})) {
			r.finish(appupgrade.StatusAborted, "sauvegarde de la configuration impossible (tar)")
			return
		}
		r.hasConfig = true
	}

	// 4. Anciens paquets mis de côté ; sans eux, pas de retour arrière (annoncé à la simulation).
	r.step("set-aside", "Anciens paquets mis de côté")
	r.op.Rollback = r.setAside()
	if !r.op.Rollback {
		r.logf("AVERTISSEMENT : ancienne version introuvable pour au moins un paquet, retour arrière impossible")
	}

	// 5. Téléchargement complet avant d'installer, puis simulation refaite : les listes ont pu
	// changer pendant ce temps (minuteur d'apt).
	r.step("download", "Téléchargement des paquets")
	args := append(append([]string{"install", "-y", "-q", "--download-only", "--only-upgrade", "--no-install-recommends", "--no-remove"}, aptLockOptions...), "--")
	if !ok(r.run(Command{Program: progAptGet, Args: append(args, r.pinned()...), Env: aptEnv})) {
		r.finish(appupgrade.StatusAborted, "téléchargement des paquets impossible (apt-get --download-only) : rien n'a été installé")
		return
	}
	if _, err := a.plan(r.op.Reference, r.op.Fingerprint); err != nil {
		r.logf("%v", err)
		r.finish(appupgrade.StatusAborted, err.Error())
		return
	}

	// 6. Installation des versions exactes de la simulation.
	r.step("install", "Installation")
	args = append(append([]string{"install", "-y", "-q", "--only-upgrade", "--no-install-recommends", "--no-remove"}, aptLockOptions...), dpkgConfOptions...)
	args = append(args, "--")
	if !ok(r.run(Command{Program: progAptGet, Args: append(args, r.pinned()...), Env: aptEnv})) {
		r.rollback("installation en échec (apt-get install)")
		return
	}
	if msg := r.versionsAre(func(c appupgrade.PackageChange) string { return c.New }); msg != "" {
		r.rollback(msg)
		return
	}

	// 7. Contrôles de l'application.
	r.step("check", "Contrôles après la mise à jour")
	warning, failure := r.checks()
	if failure != "" {
		r.rollback(failure)
		return
	}
	r.finish(appupgrade.StatusSucceeded, warning)
}

// aptEnv : apt sans question ; needrestart ne relance que les services de l'application (§2).
var aptEnv = []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_SUSPEND=1"}

// dpkgConfOptions : fichiers de configuration modifiés gardés (§2).
var dpkgConfOptions = []string{"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}

// rollback : étape 8, puis état final.
func (r *upgradeRun) rollback(reason string) {
	r.logf("ÉCHEC : %s", reason)
	if !r.op.Rollback {
		r.finish(appupgrade.StatusFailed, reason+" ; retour arrière impossible (anciens paquets introuvables)")
		return
	}
	r.step("rollback", "Retour arrière")
	args := append(append([]string{"install", "-y", "-q", "--allow-downgrades", "--no-install-recommends", "--no-remove"}, aptLockOptions...), dpkgConfOptions...)
	args = append(args, "--")
	failed := !ok(r.run(Command{Program: progAptGet, Args: append(args, r.debs...), Env: aptEnv}))
	if !failed {
		if msg := r.versionsAre(func(c appupgrade.PackageChange) string { return c.Current }); msg != "" {
			r.logf("%s", msg)
			failed = true
		}
	}
	if r.hasConfig && !ok(r.run(Command{Program: progTar, Args: []string{"-C", r.apps.fsPath("/"), "-xpf", filepath.Join(r.backup, "config.tar")}})) {
		failed = true
	}
	for _, u := range r.activeBefore {
		r.run(Command{Program: progSystemctl, Args: []string{"restart", "--", u + ".service"}})
	}
	if _, failure := r.checks(); failure != "" {
		r.logf("contrôle après le retour arrière : %s", failure)
		failed = true
	}
	if failed {
		r.finish(appupgrade.StatusRollbackFailed, reason+" ; le retour arrière a échoué aussi, voir le journal")
		return
	}
	r.finish(appupgrade.StatusRolledBack, reason+" ; anciennes versions réinstallées")
}

// versionsAre : message si un paquet du plan n'est pas à la version attendue.
func (r *upgradeRun) versionsAre(want func(appupgrade.PackageChange) string) string {
	installed, err := r.apps.installed()
	if err != nil {
		return err.Error()
	}
	for _, c := range r.plan.upgraded {
		if installed[c.Name] != want(c) {
			return fmt.Sprintf("%s : version %q installée, %q attendue", c.Name, installed[c.Name], want(c))
		}
	}
	return ""
}

// fsPath : chemin sous FSRoot (tests).
func (a *Apps) fsPath(p string) string {
	if a.FSRoot == "" {
		return p
	}
	return filepath.Join(a.FSRoot, p)
}

// DefaultAptArchives : paquets téléchargés par apt.
const aptArchives = "/var/cache/apt/archives"

// setAside copie l'ancienne version de chaque paquet dans la sauvegarde : depuis le cache d'apt
// si le fichier correspond exactement (nom, version, architecture, lus par dpkg-deb), sinon
// téléchargée du dépôt (apt-get download). Rend vrai si tous l'ont été.
func (r *upgradeRun) setAside() bool {
	a := r.apps
	debsDir := filepath.Join(r.backup, "debs")
	all := true
	for _, c := range r.plan.upgraded {
		out, code, err := r.run(Command{Program: progDpkgQuery, Args: []string{"-W", "-f", "${Architecture}", "--", c.Name}})
		arch := strings.TrimSpace(string(out))
		if err != nil || code != 0 || !archRe.MatchString(arch) {
			all = false
			continue
		}
		escaped := strings.ReplaceAll(c.Current, ":", "%3a")
		file := c.Name + "_" + escaped + "_" + arch + ".deb"
		dst := filepath.Join(debsDir, file)
		if r.matches(a.fsPath(filepath.Join(aptArchives, file)), c, arch) {
			if err := copyFile(a.fsPath(filepath.Join(aptArchives, file)), dst); err == nil {
				r.debs = append(r.debs, dst)
				continue
			}
		}
		if ok(r.run(Command{Program: progAptGet, Args: []string{"download", "-q", "--", c.Name + "=" + c.Current}, Dir: debsDir})) && r.matches(dst, c, arch) {
			r.debs = append(r.debs, dst)
			continue
		}
		r.logf("%s %s : ancienne version introuvable", c.Name, c.Current)
		all = false
	}
	return all
}

var archRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// matches : le fichier est l'ancien paquet attendu (lu par dpkg-deb).
func (r *upgradeRun) matches(path string, c appupgrade.PackageChange, arch string) bool {
	if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		return false
	}
	out, code, err := r.apps.Run(Command{Program: progDpkgDeb, Args: []string{"-f", "--", path, "Package", "Version", "Architecture"}})
	if err != nil || code != 0 {
		return false
	}
	want := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s", c.Name, c.Current, arch)
	return strings.TrimSpace(string(out)) == want
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// units : services de l'application.
func (r *upgradeRun) units() []string {
	switch r.plan.app.Key {
	case appupgrade.KeyPHP:
		return []string{"php" + r.plan.instance + "-fpm"}
	case appupgrade.KeyRedis:
		return []string{"redis-server"}
	case appupgrade.KeyProFTPD:
		return []string{"proftpd"}
	}
	return nil
}

// configDirs : configuration de l'application archivée avant la mise à jour (chemins relatifs
// à /, ceux qui existent).
func (r *upgradeRun) configDirs() []string {
	var dirs []string
	switch r.plan.app.Key {
	case appupgrade.KeyPHP:
		dirs = []string{"etc/php/" + r.plan.instance}
	case appupgrade.KeyRedis:
		dirs = []string{"etc/redis"}
	case appupgrade.KeyProFTPD:
		dirs = []string{"etc/proftpd"}
	case appupgrade.KeyUFW:
		dirs = []string{"etc/ufw", "etc/default/ufw"}
	}
	var out []string
	for _, d := range dirs {
		if _, err := os.Lstat(r.apps.fsPath("/" + d)); err == nil {
			out = append(out, d)
		}
	}
	return out
}

// activeUnits : services actifs parmi units.
func (r *upgradeRun) activeUnits(units []string) []string {
	var out []string
	for _, u := range units {
		if r.active(u) {
			out = append(out, u)
		}
	}
	return out
}

func (r *upgradeRun) active(unit string) bool {
	_, code, err := r.apps.Run(Command{Program: progSystemctl, Args: []string{"is-active", "--quiet", "--", unit + ".service"}})
	return err == nil && code == 0
}

// redisInstances : Redis des sites actifs (w3panel-redis@<compte>).
func (r *upgradeRun) redisInstances() []string {
	out, code, err := r.apps.Run(Command{Program: progSystemctl, Args: []string{"list-units", "--type=service", "--state=active", "--plain", "--no-legend", "--no-pager", "--", RedisUnitPrefix + "*.service"}})
	if err != nil || code != 0 {
		return nil
	}
	var units []string
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		unit := strings.TrimSuffix(f[0], ".service")
		if account, ok := strings.CutPrefix(unit, RedisUnitPrefix); ok && accountRe.MatchString(account) {
			units = append(units, unit)
		}
	}
	return units
}

// waitActive attend qu'un service soit actif (Wait au plus) ; une fois relancé s'il ne l'est pas.
func (r *upgradeRun) waitActive(unit string) bool {
	for attempt := 0; attempt < 2; attempt++ {
		for waited := time.Duration(0); ; waited += time.Second {
			if r.active(unit) {
				return true
			}
			if waited >= r.apps.wait() {
				break
			}
			r.apps.sleep(time.Second)
		}
		if attempt == 0 {
			r.logf("%s inactif : redémarrage", unit)
			r.run(Command{Program: progSystemctl, Args: []string{"restart", "--", unit + ".service"}})
		}
	}
	return false
}

// checks : contrôles de l'application (§3.4 du plan). failure non vide : échec (retour
// arrière) ; warning : avertissement d'une mise à jour réussie.
func (r *upgradeRun) checks() (warning, failure string) {
	key, instance := r.plan.app.Key, r.plan.instance
	switch key {
	case appupgrade.KeyPHP:
		if !ok(r.run(Command{Program: "/usr/sbin/php-fpm" + instance, Args: []string{"-t"}})) {
			return "", "configuration de PHP-FPM " + instance + " refusée (php-fpm" + instance + " -t)"
		}
	case appupgrade.KeyRedis:
		if !ok(r.run(Command{Program: progRedisServer, Args: []string{"--version"}})) {
			return "", "redis-server ne se lance plus (redis-server --version)"
		}
	case appupgrade.KeyProFTPD:
		if !ok(r.run(Command{Program: progProftpd, Args: []string{"-t"}})) {
			return "", "configuration de ProFTPD refusée (proftpd -t)"
		}
	case appupgrade.KeyUFW:
		if !ok(r.run(Command{Program: progUfw, Args: []string{"version"}})) {
			return "", "ufw ne se lance plus (ufw version)"
		}
	case appupgrade.KeyRclone:
		if !ok(r.run(Command{Program: progRclone, Args: []string{"version"}})) {
			return "", "rclone ne se lance plus (rclone version)"
		}
	}
	for _, u := range r.activeBefore {
		if !r.waitActive(u) {
			return "", u + " ne démarre plus"
		}
	}
	var warnings []string
	switch key {
	case appupgrade.KeyPHP:
		// Extensions interdites (G-090) et pool « www » du paquet (G-134) rejoués : une mise à
		// jour peut les avoir remis.
		if !ok(r.run(Command{Program: progPHPHelper, Args: []string{"extensions"}})) {
			warnings = append(warnings, "extensions interdites non toutes réappliquées")
		}
		if !ok(r.run(Command{Program: progPHPHelper, Args: []string{"default-pool"}})) {
			warnings = append(warnings, "pool « www » du paquet non neutralisé")
		}
		if slices.Contains(r.activeBefore, "php"+instance+"-fpm") {
			for _, sock := range r.phpSockets() {
				if !r.waitSocket(sock) {
					return "", "socket " + sock + " absent après la mise à jour"
				}
			}
		}
	case appupgrade.KeyRedis:
		// Redis des sites redémarrés (décision du §9) : leur cache est perdu.
		for _, u := range r.redis {
			r.run(Command{Program: progSystemctl, Args: []string{"restart", "--", u + ".service"}})
		}
		for _, u := range r.redis {
			if !r.waitActive(u) {
				return "", u + " ne démarre plus"
			}
		}
	}
	return strings.Join(warnings, " ; "), ""
}

// phpListenRe : « listen = /run/php/… » d'un pool.
var phpListenRe = regexp.MustCompile(`(?m)^\s*listen\s*=\s*(/\S+)\s*$`)

// phpSockets : sockets des pools de la version : services des sites (G-268, relancés par le
// crochet d'apt après la mise à jour) et pool.d de la distribution.
func (r *upgradeRun) phpSockets() []string {
	files, _ := filepath.Glob(r.apps.fsPath(filepath.Join("/etc/php", r.plan.instance, "fpm/pool.d/*.conf")))
	sites, _ := filepath.Glob(r.apps.fsPath(filepath.Join(PHPFPMSiteDir, r.plan.instance, "*.conf")))
	files = append(files, sites...)
	var socks []string
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, m := range phpListenRe.FindAllStringSubmatch(string(raw), -1) {
			socks = append(socks, m[1])
		}
	}
	return socks
}

// waitSocket attend qu'un socket existe (Wait au plus).
func (r *upgradeRun) waitSocket(path string) bool {
	for waited := time.Duration(0); ; waited += time.Second {
		if st, err := os.Lstat(r.apps.fsPath(path)); err == nil && st.Mode()&os.ModeSocket != 0 {
			return true
		}
		if waited >= r.apps.wait() {
			return false
		}
		r.apps.sleep(time.Second)
	}
}
