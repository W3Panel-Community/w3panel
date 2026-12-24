package rootop

// Modules externes officiels, côté root (todo_modules-officiels.md, lot O2 ; spécification dans
// docs/fr/modules/doc_modules-externes.md).
//
//	w3panel-root extmodule install <id> <version>   (cadre, catalogue, signature et paquet sur l'entrée)
//	w3panel-root extmodule update <id> <version>    (même entrée)
//	w3panel-root extmodule rollback <id>
//	w3panel-root extmodule remove <id> [--purge]
//	w3panel-root extmodule start|stop <id>
//	w3panel-root extmodule logs <id> [lignes]
//
// Root ne croit ni le panneau ni le paquet : il revérifie la signature du catalogue avec ses
// propres clés, la date du dernier catalogue accepté (qu'il garde lui-même), l'empreinte et la
// taille du paquet, puis son contenu (internal/extmodule). Les unités sont tirées de modèles
// figés : seuls l'identifiant et trois nombres bornés du manifeste y entrent.
//
// Un paquet sans catalogue (développement) n'est accepté que si ExtAllowUnsignedFile existe,
// fichier de root posé à la main (décision A du lot O2) : le panneau ne peut pas l'écrire.
//
// Toute erreur pendant une installation ou une mise à jour défait ce qui vient d'être fait.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"w3panel/internal/extmodule"
	systemdunits "w3panel/packaging/systemd"
)

const (
	// ExtModulesDir : code des modules (un dossier par module, une version par sous-dossier).
	ExtModulesDir = "/usr/lib/w3panel/modules"
	// ExtModulesStateDir : état propre à root (date du dernier catalogue accepté, verrou), 0700.
	ExtModulesStateDir = "/var/lib/w3panel-extmodules"
	// ExtAllowUnsignedFile : présent (fichier de root), un paquet sans catalogue est accepté.
	ExtAllowUnsignedFile = "/etc/w3panel/extmodule-allow-unsigned"
	// extIndexDateFile : date du dernier catalogue accepté (RFC 3339), contre le rejeu d'un
	// catalogue plus ancien, encore signé.
	extIndexDateFile = ExtModulesStateDir + "/index-date"
	// extTestIndexDateFile : la même, pour le catalogue d'essai (extmodule.TestCatalogFile) ;
	// gardée à part, sinon un essai récent ferait refuser le catalogue officiel (lot O3).
	extTestIndexDateFile = ExtModulesStateDir + "/index-date-test"
	extLockFile          = ExtModulesStateDir + "/lock"
	// extMaxSignature : taille maximale de la signature (base64 d'une signature ed25519).
	extMaxSignature = 4096
	// Journal : lignes rendues par défaut et au plus.
	extDefaultLogLines = 200
	extMaxLogLines     = 5000
	// extModuleGECOS : commentaire du compte d'un module.
	extModuleGECOS = "W3Panel external module"
	// extShell : shell du compte d'un module.
	extShell = "/usr/sbin/nologin"
)

// ExtModules : opérations root des modules externes.
type ExtModules struct {
	*Host
	// Version : version de W3Panel (min_w3panel_version du paquet).
	Version string
	// Arch : architecture du serveur (amd64, arm64).
	Arch string
	// Keys : clés de signature acceptées (extmodule.TrustedKeys en service).
	Keys []ed25519.PublicKey
	// Builtin : noms des modules compilés, refusés comme identifiants.
	Builtin []string
	// Out : sortie de « logs ».
	Out io.Writer
}

// extUsage : opérations connues.
const extUsage = "extmodule : « install|update <id> <version> », « rollback|start|stop <id> », « remove <id> [--purge] » ou « logs <id> [lignes] » attendu"

// Dispatch exécute une opération : args est la ligne reçue après « extmodule ».
func (x *ExtModules) Dispatch(args []string, stdin io.Reader) (int, error) {
	if err := cleanArgs(args); err != nil {
		return CodeRefused, err
	}
	if len(args) < 2 {
		return CodeRefused, refuse(extUsage)
	}
	op, id, rest := args[0], args[1], args[2:]
	if err := extmodule.ValidID(id, x.Builtin...); err != nil {
		return CodeRefused, refuse("%v", err)
	}
	switch {
	case (op == "install" || op == "update") && len(rest) == 1:
		if _, err := extmodule.ParseVersion(rest[0]); err != nil {
			return CodeRefused, refuse("%v", err)
		}
	case (op == "rollback" || op == "start" || op == "stop") && len(rest) == 0:
	case op == "remove" && (len(rest) == 0 || len(rest) == 1 && rest[0] == "--purge"):
	case op == "logs" && len(rest) <= 1:
	default:
		return CodeRefused, refuse(extUsage)
	}
	if err := x.makeDir(&accounts{}, &target{path: ExtModulesStateDir, mode: 0o700, parents: true}); err != nil {
		return 1, err
	}
	unlock, err := x.lock()
	if err != nil {
		return 1, err
	}
	defer unlock()
	switch op {
	case "install", "update":
		return x.install(op == "update", id, rest[0], stdin)
	case "rollback":
		return x.rollback(id)
	case "remove":
		return x.remove(id, len(rest) == 1)
	case "start", "stop":
		return x.startStop(op, id)
	default:
		return x.logs(id, rest)
	}
}

// lock : une seule opération de module à la fois.
func (x *ExtModules) lock() (func(), error) {
	f, err := os.OpenFile(x.fs(extLockFile), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// extFrame : entrée de install et update.
type extFrame struct {
	index, signature, pkg []byte
}

// readFrame lit « W3PMOD1 <taille du catalogue> <taille de la signature>\n », le catalogue, la
// signature, puis le paquet jusqu'à la fin. Tailles nulles : paquet sans catalogue.
func readFrame(r io.Reader) (*extFrame, error) {
	head := make([]byte, 0, 64)
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(r, one); err != nil {
			return nil, refuse("entrée : en-tête incomplet")
		}
		if one[0] == '\n' {
			break
		}
		if len(head) == cap(head) {
			return nil, refuse("entrée : en-tête trop long")
		}
		head = append(head, one[0])
	}
	f := strings.Split(string(head), " ")
	if len(f) != 3 || f[0] != extmodule.FrameMagic {
		return nil, refuse("entrée : en-tête « %s <catalogue> <signature> » attendu", extmodule.FrameMagic)
	}
	size := func(s string, max int) (int, error) {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > max || strconv.Itoa(n) != s {
			return 0, refuse("entrée : taille %q", s)
		}
		return n, nil
	}
	ni, err := size(f[1], extmodule.MaxIndexSize)
	if err != nil {
		return nil, err
	}
	ns, err := size(f[2], extMaxSignature)
	if err != nil {
		return nil, err
	}
	if (ni == 0) != (ns == 0) {
		return nil, refuse("entrée : catalogue sans signature, ou l'inverse")
	}
	fr := &extFrame{index: make([]byte, ni), signature: make([]byte, ns)}
	if _, err := io.ReadFull(r, fr.index); err != nil {
		return nil, refuse("entrée : catalogue incomplet")
	}
	if _, err := io.ReadFull(r, fr.signature); err != nil {
		return nil, refuse("entrée : signature incomplète")
	}
	fr.pkg, err = io.ReadAll(io.LimitReader(r, extmodule.MaxPackageSize+1))
	if err != nil {
		return nil, err
	}
	if len(fr.pkg) == 0 || len(fr.pkg) > extmodule.MaxPackageSize {
		return nil, refuse("entrée : paquet vide ou de plus de %d octets", extmodule.MaxPackageSize)
	}
	return fr, nil
}

// verify contrôle le paquet reçu et rend son contenu, et la date du catalogue (zéro sans
// catalogue).
func (x *ExtModules) verify(id, version string, fr *extFrame) (*extmodule.Package, time.Time, error) {
	var generated time.Time
	var entry *extmodule.IndexEntry
	if len(fr.index) == 0 {
		if err := x.allowUnsigned(); err != nil {
			return nil, generated, err
		}
	} else {
		notBefore, err := x.lastIndexDate()
		if err != nil {
			return nil, generated, err
		}
		ix, err := extmodule.ParseIndex(fr.index, fr.signature, x.Keys, notBefore, x.now(), x.Builtin...)
		if err != nil {
			return nil, generated, refuse("%v", err)
		}
		m := ix.Module(id)
		if m == nil {
			return nil, generated, refuse("module %q absent du catalogue", id)
		}
		if entry = m.Entry(version); entry == nil {
			return nil, generated, refuse("version %s de %q absente du catalogue", version, id)
		}
		want, ok := entry.Packages[x.Arch]
		if !ok {
			return nil, generated, refuse("aucun paquet %s pour %s %s", x.Arch, id, version)
		}
		sum := sha256.Sum256(fr.pkg)
		if int64(len(fr.pkg)) != want.Size || hex.EncodeToString(sum[:]) != want.SHA256 {
			return nil, generated, refuse("paquet différent de celui du catalogue (taille ou empreinte)")
		}
		generated = ix.GeneratedAt
	}
	p, err := extmodule.Inspect(bytes.NewReader(fr.pkg), x.Builtin...)
	if err != nil {
		return nil, generated, refuse("%v", err)
	}
	m := p.Manifest
	if entry != nil {
		if err := extmodule.CheckPackage(p, id, entry, x.Arch); err != nil {
			return nil, generated, refuse("%v", err)
		}
	}
	switch {
	case m.ID != id || m.Version != version:
		return nil, generated, refuse("paquet de %s %s au lieu de %s %s", m.ID, m.Version, id, version)
	case !slices.Contains(m.Architecture, x.Arch):
		return nil, generated, refuse("paquet sans l'architecture %s", x.Arch)
	case extmodule.CompareVersions(x.Version, m.MinW3PanelVersion) < 0:
		return nil, generated, refuse("W3Panel %s ou plus demandé (version %q)", m.MinW3PanelVersion, x.Version)
	}
	return p, generated, nil
}

// allowUnsigned : ExtAllowUnsignedFile est un fichier ordinaire de root, que ni le groupe ni
// les autres ne peuvent modifier.
func (x *ExtModules) allowUnsigned() error {
	if !x.rootMarker(ExtAllowUnsignedFile) {
		return refuse("paquet sans catalogue signé : refusé (développement seulement, %s absent, ou pas un fichier de root)", ExtAllowUnsignedFile)
	}
	return nil
}

// rootMarker : path est un fichier ordinaire de root, que ni le groupe ni les autres ne peuvent
// modifier.
func (x *ExtModules) rootMarker(path string) bool {
	st, err := os.Lstat(x.fs(path))
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 {
		return false
	}
	uid, err := x.owner(path)
	return err == nil && uid == 0
}

// indexDateFile : date à comparer et à retenir, selon le catalogue que ce serveur lit.
func (x *ExtModules) indexDateFile() string {
	if x.rootMarker(extmodule.TestCatalogFile) {
		return extTestIndexDateFile
	}
	return extIndexDateFile
}

// owner : propriétaire d'un chemin, sans suivre de lien.
func (x *ExtModules) owner(path string) (int, error) {
	if x.Owner != nil {
		return x.Owner(x.fs(path))
	}
	st, err := os.Lstat(x.fs(path))
	if err != nil {
		return -1, err
	}
	return int(st.Sys().(*syscall.Stat_t).Uid), nil
}

func (x *ExtModules) now() time.Time {
	if x.Now != nil {
		return x.Now()
	}
	return time.Now()
}

// lastIndexDate : date du dernier catalogue accepté (zéro s'il n'y en a jamais eu).
func (x *ExtModules) lastIndexDate() (time.Time, error) {
	path := x.indexDateFile()
	b, err := os.ReadFile(x.fs(path))
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
	if err != nil {
		return time.Time{}, fmt.Errorf("%s illisible : %v", path, err)
	}
	return t, nil
}

// keepIndexDate retient la date d'un catalogue accepté, si elle est plus récente.
func (x *ExtModules) keepIndexDate(t time.Time) error {
	if t.IsZero() {
		return nil
	}
	last, err := x.lastIndexDate()
	if err != nil || !t.After(last) {
		return err
	}
	return x.writeFile(&accounts{}, &target{path: x.indexDateFile(), mode: 0o600}, []byte(t.UTC().Format(time.RFC3339Nano)+"\n"))
}

// moduleDir : dossier du code d'un module.
func moduleDir(id string) string { return ExtModulesDir + "/" + id }

// previousLink : version précédente, gardée pour le retour arrière (décision B : une seule).
func previousLink(id string) string { return moduleDir(id) + "/previous" }

// dataBackup : sauvegarde des données prise avant la mise à jour depuis cette version.
func dataBackup(id, version string) string {
	return extmodule.BackupDir(id) + "/data-" + version + ".tar.gz"
}

// linkVersion : version visée par le lien current ou previous ("" : pas de lien).
func (x *ExtModules) linkVersion(link string) (string, error) {
	dest, err := os.Readlink(x.fs(link))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if _, err := extmodule.ParseVersion(dest); err != nil {
		return "", fmt.Errorf("%s : cible %q inattendue", link, dest)
	}
	return dest, nil
}

// setLink pose un lien vers une version, d'un seul coup (lien provisoire renommé).
func (x *ExtModules) setLink(link, version string) error {
	tmp := x.fs(link + ".new")
	os.Remove(tmp)
	if err := os.Symlink(version, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, x.fs(link)); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// removeLink retire un lien (absent : rien à faire).
func (x *ExtModules) removeLink(link string) error {
	if err := os.Remove(x.fs(link)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// installedManifest : manifeste de la version installée (relu et revérifié).
func (x *ExtModules) installedManifest(id, version string) (*extmodule.Manifest, error) {
	data, err := os.ReadFile(x.fs(extmodule.CodeDir(id, version) + "/module.json"))
	if err != nil {
		return nil, err
	}
	m, err := extmodule.ParseManifest(data, x.Builtin...)
	if err != nil {
		return nil, err
	}
	if m.ID != id || m.Version != version {
		return nil, fmt.Errorf("%s : manifeste de %s %s", extmodule.CodeDir(id, version), m.ID, m.Version)
	}
	return m, nil
}

// unitMarkRe : marque des modèles d'unités (@ID@…) ; « @system-service » est un groupe d'appels
// système de systemd, pas une marque.
var unitMarkRe = regexp.MustCompile(`@[A-Z_]+@`)

// ExtModuleUnits rend le socket et le service d'un module, tirés des modèles figés : seuls
// l'identifiant et les trois limites du manifeste y entrent.
func ExtModuleUnits(m *extmodule.Manifest) (socket, service string, err error) {
	if err := extmodule.ValidID(m.ID); err != nil {
		return "", "", err
	}
	r := m.Resources
	if r.MemoryMB < 1 || r.MemoryMB > extmodule.MaxMemoryMB || r.CPUPercent < 1 || r.CPUPercent > extmodule.MaxCPUPercent ||
		r.Tasks < 1 || r.Tasks > extmodule.MaxTasks {
		return "", "", fmt.Errorf("limites hors bornes : %+v", r)
	}
	header := "# Écrit par w3panel-root pour le module externe " + m.ID + " : ne pas modifier, retiré avec le module.\n"
	socket = header + unitBody(strings.ReplaceAll(systemdunits.ExtModuleSocket, "@ID@", m.ID))
	service = unitBody(strings.ReplaceAll(systemdunits.ExtModuleService, "@ID@", m.ID))
	for _, l := range [][2]string{
		{"MemoryMax=@MEMORY_MB@M", fmt.Sprintf("MemoryMax=%dM", r.MemoryMB)},
		{"CPUQuota=@CPU_PERCENT@%", fmt.Sprintf("CPUQuota=%d%%", r.CPUPercent)},
		{"TasksMax=@TASKS@", fmt.Sprintf("TasksMax=%d", r.Tasks)},
	} {
		if service, err = replaceLine(service, l[0], l[1]); err != nil {
			return "", "", err
		}
	}
	service = header + service
	if unitMarkRe.MatchString(socket) || unitMarkRe.MatchString(service) {
		return "", "", errors.New("modèle d'unité : marque @…@ restée")
	}
	return socket, service, nil
}

// writeUnits écrit les unités d'un module et recharge systemd.
func (x *ExtModules) writeUnits(m *extmodule.Manifest) error {
	socket, service, err := ExtModuleUnits(m)
	if err != nil {
		return err
	}
	changed := false
	for _, u := range []struct{ name, content string }{
		{extmodule.UnitName(m.ID, "socket"), socket}, {extmodule.UnitName(m.ID, "service"), service},
	} {
		c, err := x.writeIfChanged(SiteUnitDir+"/"+u.name, u.content)
		if err != nil {
			return err
		}
		changed = changed || c
	}
	if changed {
		return x.systemctl("daemon-reload")
	}
	return nil
}

// systemctl lance systemctl et rend une erreur si son code n'est pas nul.
func (x *ExtModules) systemctl(args ...string) error {
	code, err := x.Host.Run(progSystemctl, args, nil)
	if err == nil && code != 0 {
		err = fmt.Errorf("systemctl %s : code %d", strings.Join(args, " "), code)
	}
	return err
}

// moduleAccount : compte d'un module créé par w3panel-root (compte système, dossier = données,
// nologin, commentaire de W3Panel), ou erreur s'il existe sous une autre forme.
func moduleAccount(a *accounts, id string) (passwdEntry, bool, error) {
	name := extmodule.AccountName(id)
	u, ok := a.users[name]
	if !ok {
		return u, false, nil
	}
	if ordinary(u.UID) || u.UID == 0 || u.UID >= 65534 || u.Home != extmodule.StateDir(id) || u.Shell != extShell {
		return u, true, refuse("compte %q présent, mais pas sous la forme d'un compte de module", name)
	}
	for _, g := range rootGroups {
		if a.byGID[u.GID] == g || slices.Contains(a.groups[g].Members, name) {
			return u, true, refuse("compte %q : membre du groupe %s", name, g)
		}
	}
	return u, true, nil
}

// undo : retour arrière d'une installation ou d'une mise à jour, dans l'ordre inverse.
type undo []func() error

func (u *undo) push(f func() error) { *u = append(*u, f) }

// run défait tout et rend l'erreur d'origine (les erreurs du retour arrière y sont jointes).
func (u undo) run(cause error) error {
	errs := []error{cause}
	for i := len(u) - 1; i >= 0; i-- {
		if err := u[i](); err != nil {
			errs = append(errs, fmt.Errorf("retour arrière : %w", err))
		}
	}
	return errors.Join(errs...)
}

// failed : code de sortie d'un échec, tiré de sa cause seule (2 pour un refus, rien n'ayant été
// gardé), puis retour arrière.
func failed(u undo, cause error) (int, error) {
	code := 1
	if errors.Is(cause, ErrRefused) {
		code = CodeRefused
	}
	return code, u.run(cause)
}

// install installe un module ou le met à jour.
func (x *ExtModules) install(update bool, id, version string, stdin io.Reader) (int, error) {
	current, err := x.linkVersion(extmodule.CurrentLink(id))
	if err != nil {
		return 1, err
	}
	switch {
	case !update && current != "":
		return CodeRefused, refuse("module %q déjà installé (version %s) : « update » attendu", id, current)
	case update && current == "":
		return CodeRefused, refuse("module %q non installé : « install » attendu", id)
	case update && extmodule.CompareVersions(version, current) <= 0:
		return CodeRefused, refuse("version %s pas plus récente que %s", version, current)
	}
	a, err := x.load()
	if err != nil {
		return 1, err
	}
	_, exists, err := moduleAccount(a, id)
	if err != nil {
		return CodeRefused, err
	}
	name := extmodule.AccountName(id)
	if !update {
		if exists {
			return CodeRefused, refuse("compte %q déjà présent : « remove » d'abord", name)
		}
		if _, ok := a.groups[name]; ok {
			return CodeRefused, refuse("groupe %q déjà présent", name)
		}
	} else if !exists {
		return CodeRefused, refuse("compte %q absent : module à retirer puis réinstaller", name)
	}
	fr, err := readFrame(stdin)
	if err != nil {
		return CodeRefused, err
	}
	p, generated, err := x.verify(id, version, fr)
	if err != nil {
		return CodeRefused, err
	}
	// Catalogue vérifié : sa date est retenue avant tout, même si l'installation échoue ensuite.
	if err := x.keepIndexDate(generated); err != nil {
		return 1, err
	}
	var u undo
	if update {
		err = x.doUpdate(&u, id, current, version, p, fr.pkg)
	} else {
		err = x.doInstall(&u, id, p, fr.pkg)
	}
	if err != nil {
		return failed(u, err)
	}
	return 0, nil
}

// doInstall : compte, code, lien, unités, activation du socket.
func (x *ExtModules) doInstall(u *undo, id string, p *extmodule.Package, pkg []byte) error {
	name := extmodule.AccountName(id)
	if code, err := x.Host.Run(progUseradd, []string{"--system", "--no-create-home", "--home-dir", extmodule.StateDir(id),
		"--shell", extShell, "--comment", extModuleGECOS, "--user-group", "--", name}, nil); err != nil || code != 0 {
		return fmt.Errorf("useradd %s : code %d %v", name, code, err)
	}
	u.push(func() error { return x.deleteAccount(id) })
	for _, d := range []string{ExtModulesDir, moduleDir(id)} {
		if err := x.makeDir(&accounts{}, &target{path: d, mode: 0o755, parents: true}); err != nil {
			return err
		}
	}
	u.push(func() error { return os.RemoveAll(x.fs(moduleDir(id))) })
	if err := x.extract(id, p.Manifest.Version, pkg); err != nil {
		return err
	}
	if err := x.setLink(extmodule.CurrentLink(id), p.Manifest.Version); err != nil {
		return err
	}
	u.push(func() error { return x.removeUnits(id) })
	if err := x.writeUnits(p.Manifest); err != nil {
		return err
	}
	u.push(func() error { return x.systemctl("disable", "--now", "--", extmodule.UnitName(id, "socket")) })
	return x.systemctl("enable", "--now", "--", extmodule.UnitName(id, "socket"))
}

// doUpdate : sauvegarde des données, nouvelle version à côté de l'ancienne, bascule du lien,
// unités, relance. L'ancienne version devient « previous » ; les plus anciennes sont retirées.
func (x *ExtModules) doUpdate(u *undo, id, current, version string, p *extmodule.Package, pkg []byte) error {
	old, err := x.installedManifest(id, current)
	if err != nil {
		return err
	}
	service := extmodule.UnitName(id, "service")
	if err := x.systemctl("stop", "--", service); err != nil {
		return err
	}
	// Retour arrière : le socket relancé, le service démarre à la requête suivante.
	u.push(func() error { return x.systemctl("restart", "--", extmodule.UnitName(id, "socket")) })
	if err := x.backupData(id, current); err != nil {
		return err
	}
	if err := x.extract(id, version, pkg); err != nil {
		return err
	}
	u.push(func() error { return os.RemoveAll(x.fs(extmodule.CodeDir(id, version))) })
	if err := x.setLink(extmodule.CurrentLink(id), version); err != nil {
		return err
	}
	u.push(func() error { return x.setLink(extmodule.CurrentLink(id), current) })
	u.push(func() error { return x.writeUnits(old) })
	if err := x.writeUnits(p.Manifest); err != nil {
		return err
	}
	if err := x.systemctl("restart", "--", extmodule.UnitName(id, "socket")); err != nil {
		return err
	}
	// Plus de retour possible au-delà : l'ancienne version devient la précédente.
	if err := x.setLink(previousLink(id), current); err != nil {
		return err
	}
	*u = nil
	x.prune(id, version, current)
	return nil
}

// prune retire les versions et les sauvegardes autres que la courante et la précédente
// (décision B). Une erreur ici ne défait rien : le module est déjà à jour.
func (x *ExtModules) prune(id, current, previous string) {
	entries, _ := os.ReadDir(x.fs(moduleDir(id)))
	for _, e := range entries {
		if _, err := extmodule.ParseVersion(e.Name()); err == nil && e.IsDir() && e.Name() != current && e.Name() != previous {
			os.RemoveAll(x.fs(extmodule.CodeDir(id, e.Name())))
		}
	}
	backups, _ := os.ReadDir(x.fs(extmodule.BackupDir(id)))
	for _, e := range backups {
		if e.Name() != filepath.Base(dataBackup(id, previous)) {
			os.Remove(x.fs(extmodule.BackupDir(id) + "/" + e.Name()))
		}
	}
}

// extract écrit le code d'une version dans un dossier provisoire de root (0700), puis le met en
// place d'un seul coup : bin/<id> en 0755, le reste en 0644, dossiers en 0755, tout à root.
func (x *ExtModules) extract(id, version string, pkg []byte) error {
	final := extmodule.CodeDir(id, version)
	if _, err := os.Lstat(x.fs(final)); err == nil {
		return refuse("%s existe déjà", final)
	}
	tmp, err := os.MkdirTemp(x.fs(moduleDir(id)), ".new-")
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()
	bin := "bin/" + id
	err = extmodule.Walk(bytes.NewReader(pkg), id, func(e extmodule.Entry, content io.Reader) error {
		dst := filepath.Join(tmp, filepath.FromSlash(e.Name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if e.Name == bin {
			mode = 0o755
		}
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, content); err != nil {
			f.Close()
			return err
		}
		if err := f.Chmod(mode); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	})
	if err != nil {
		return err
	}
	if err := filepath.WalkDir(tmp, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if err := os.Chmod(path, 0o755); err != nil {
				return err
			}
		}
		return x.chownRoot(path)
	}); err != nil {
		return err
	}
	if err := os.Rename(tmp, x.fs(final)); err != nil {
		return err
	}
	ok = true
	return nil
}

// chownRoot donne un chemin à root, sans suivre de lien.
func (x *ExtModules) chownRoot(path string) error {
	if x.Chown != nil {
		return x.Chown(path, 0, 0)
	}
	return os.Lchown(path, 0, 0)
}

// backupData sauvegarde les données du module (arrêté) avant une mise à jour.
func (x *ExtModules) backupData(id, version string) error {
	if err := x.makeDir(&accounts{}, &target{path: extmodule.BackupDir(id), mode: 0o700, parents: true}); err != nil {
		return err
	}
	state := extmodule.StateDir(id)
	if st, err := os.Lstat(x.fs(state)); errors.Is(err, fs.ErrNotExist) {
		return nil // jamais démarré : rien à garder
	} else if err != nil {
		return err
	} else if !st.IsDir() {
		return fmt.Errorf("%s : pas un dossier", state)
	}
	code, err := x.Host.Run(progTar, []string{"--create", "--gzip", "--numeric-owner", "--file", dataBackup(id, version),
		"--directory", filepath.Dir(state), "--", filepath.Base(state)}, nil)
	if err == nil && code != 0 {
		err = fmt.Errorf("sauvegarde des données : tar, code %d", code)
	}
	return err
}

// restoreData remet les données sauvegardées avant la mise à jour depuis cette version : elles
// sont extraites dans un dossier neuf, puis prennent la place des données actuelles.
func (x *ExtModules) restoreData(id, version string) error {
	archive := dataBackup(id, version)
	if _, err := os.Lstat(x.fs(archive)); errors.Is(err, fs.ErrNotExist) {
		return nil // pas de données avant la mise à jour
	} else if err != nil {
		return err
	}
	state := extmodule.StateDir(id)
	work := state + ".restore"
	if err := os.RemoveAll(x.fs(work)); err != nil {
		return err
	}
	if err := x.makeDir(&accounts{}, &target{path: work, mode: 0o700}); err != nil {
		return err
	}
	code, err := x.Host.Run(progTar, []string{"--extract", "--gzip", "--numeric-owner", "--same-permissions", "--file", archive,
		"--directory", work, "--", filepath.Base(state)}, nil)
	if err == nil && code != 0 {
		err = fmt.Errorf("restauration des données : tar, code %d", code)
	}
	if err != nil {
		os.RemoveAll(x.fs(work))
		return err
	}
	if err := os.RemoveAll(x.fs(state)); err != nil {
		return err
	}
	if err := os.Rename(x.fs(work+"/"+filepath.Base(state)), x.fs(state)); err != nil {
		return err
	}
	return os.RemoveAll(x.fs(work))
}

// rollback revient à la version précédente et aux données d'avant la mise à jour.
func (x *ExtModules) rollback(id string) (int, error) {
	current, err := x.linkVersion(extmodule.CurrentLink(id))
	if err != nil {
		return 1, err
	}
	previous, err := x.linkVersion(previousLink(id))
	if err != nil {
		return 1, err
	}
	if current == "" || previous == "" {
		return CodeRefused, refuse("module %q : pas de version précédente", id)
	}
	old, err := x.installedManifest(id, previous)
	if err != nil {
		return 1, err
	}
	if err := x.systemctl("stop", "--", extmodule.UnitName(id, "service")); err != nil {
		return 1, err
	}
	if err := x.restoreData(id, previous); err != nil {
		return 1, err
	}
	if err := x.setLink(extmodule.CurrentLink(id), previous); err != nil {
		return 1, err
	}
	if err := x.removeLink(previousLink(id)); err != nil {
		return 1, err
	}
	if err := x.writeUnits(old); err != nil {
		return 1, err
	}
	if err := x.systemctl("restart", "--", extmodule.UnitName(id, "socket")); err != nil {
		return 1, err
	}
	os.RemoveAll(x.fs(extmodule.CodeDir(id, current)))
	os.Remove(x.fs(dataBackup(id, previous)))
	return 0, nil
}

// removeUnits arrête le module et retire ses unités (absentes : rien à faire).
func (x *ExtModules) removeUnits(id string) error {
	var present []string
	for _, s := range []string{"socket", "service"} {
		if _, err := os.Lstat(x.fs(SiteUnitDir + "/" + extmodule.UnitName(id, s))); err == nil {
			present = append(present, extmodule.UnitName(id, s))
		}
	}
	if len(present) == 0 {
		return nil
	}
	// Arrêt et désactivation : un échec (unité déjà arrêtée ou jamais chargée) n'empêche pas le
	// retrait des fichiers.
	x.Host.Run(progSystemctl, append([]string{"disable", "--now", "--"}, present...), nil)
	for _, n := range present {
		if err := os.Remove(x.fs(SiteUnitDir + "/" + n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return x.systemctl("daemon-reload")
}

// deleteAccount retire le compte d'un module (et son groupe), s'il a la forme attendue.
func (x *ExtModules) deleteAccount(id string) error {
	a, err := x.load()
	if err != nil {
		return err
	}
	name := extmodule.AccountName(id)
	if _, exists, err := moduleAccount(a, id); err != nil {
		return err
	} else if exists {
		if code, err := x.Host.Run(progUserdel, []string{"--", name}, nil); err != nil || code != 0 {
			return fmt.Errorf("userdel %s : code %d %v", name, code, err)
		}
		if a, err = x.load(); err != nil {
			return err
		}
	}
	if g, ok := a.groups[name]; ok && len(g.Members) == 0 && !ordinary(g.GID) {
		if code, err := x.Host.Run(progGroupdel, []string{"--", name}, nil); err != nil || code != 0 {
			return fmt.Errorf("groupdel %s : code %d %v", name, code, err)
		}
	}
	return nil
}

// remove retire un module : unités, code, compte. Les données sont gardées (à root, le compte
// n'existant plus), sauf avec --purge qui les efface avec leurs sauvegardes (décision D). Les
// sites ne sont jamais touchés. Rejouable : ce qui manque est ignoré.
func (x *ExtModules) remove(id string, purge bool) (int, error) {
	a, err := x.load()
	if err != nil {
		return 1, err
	}
	if _, _, err := moduleAccount(a, id); err != nil {
		return CodeRefused, err
	}
	if err := x.removeUnits(id); err != nil {
		return 1, err
	}
	if err := os.RemoveAll(x.fs(moduleDir(id))); err != nil {
		return 1, err
	}
	if err := x.deleteAccount(id); err != nil {
		return 1, err
	}
	state := extmodule.StateDir(id)
	if purge {
		for _, d := range []string{state, extmodule.BackupDir(id)} {
			if err := os.RemoveAll(x.fs(d)); err != nil {
				return 1, err
			}
		}
		return 0, nil
	}
	// Données gardées : à root, pour qu'un futur compte qui reprendrait l'UID n'y ait pas accès.
	if st, err := os.Lstat(x.fs(state)); err == nil && st.IsDir() {
		if err := filepath.WalkDir(x.fs(state), func(path string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return x.chownRoot(path)
		}); err != nil {
			return 1, err
		}
		if err := os.Chmod(x.fs(state), 0o700); err != nil {
			return 1, err
		}
	}
	return 0, nil
}

// startStop active et démarre le socket (le service suit à la première requête), ou désactive et
// arrête les deux : un module désactivé le reste après un redémarrage du serveur.
func (x *ExtModules) startStop(op, id string) (int, error) {
	if v, err := x.linkVersion(extmodule.CurrentLink(id)); err != nil {
		return 1, err
	} else if v == "" {
		return CodeRefused, refuse("module %q non installé", id)
	}
	if op == "start" {
		return x.Host.Run(progSystemctl, []string{"enable", "--now", "--", extmodule.UnitName(id, "socket")}, nil)
	}
	return x.Host.Run(progSystemctl, []string{"disable", "--now", "--", extmodule.UnitName(id, "socket"), extmodule.UnitName(id, "service")}, nil)
}

// logs rend les dernières lignes du journal du service du module.
func (x *ExtModules) logs(id string, rest []string) (int, error) {
	lines := extDefaultLogLines
	if len(rest) == 1 {
		n, err := strconv.Atoi(rest[0])
		if err != nil || n < 1 || n > extMaxLogLines || strconv.Itoa(n) != rest[0] {
			return CodeRefused, refuse("lignes : 1 à %d", extMaxLogLines)
		}
		lines = n
	}
	if x.Capture == nil || x.Out == nil {
		return 1, errors.New("journal indisponible")
	}
	out, code, err := x.Capture(progJournalctl, []string{"--unit", extmodule.UnitName(id, "service"), "--lines", strconv.Itoa(lines),
		"--no-pager", "--output", "short-iso", "--quiet"})
	if err != nil {
		return 1, err
	}
	if _, err := x.Out.Write(out); err != nil {
		return 1, err
	}
	return code, nil
}
