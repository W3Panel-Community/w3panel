package rootop

// Quarantaine de l'antivirus (lot A3 de docs/todo_antivirus.md, G-222) :
//
//	w3panel-root antivirus quarantine <compte du site> <chemin relatif>
//	w3panel-root antivirus restore <compte du site> <identifiant>
//	w3panel-root antivirus delete <compte du site> <identifiant>
//	w3panel-root antivirus purge
//
// Le panneau ne désigne qu'un compte de site et un chemin relatif à son dossier (sous htdocs ou
// tmp, le périmètre des analyses), ou l'identifiant d'une entrée de la quarantaine. Tout le
// reste vient d'ici :
//   - le fichier est ouvert relativement au dossier du site, sans suivre aucun lien (openat2 :
//     RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_XDEV), comme
//     w3panel-chown-tree ; un lien, un fichier à plusieurs liens physiques, autre chose qu'un
//     fichier ordinaire, un fichier ou un dossier qui n'appartient ni au site ni à l'un de ses
//     comptes (SSH, FTP) sont refusés ;
//   - le contenu est recopié dans QuarantineDir/<compte>/<identifiant>/ (root, 0700) avec ses
//     métadonnées (chemin, propriétaire, mode, date, empreinte SHA-256), puis le fichier est
//     retiré du site, seulement s'il est encore celui qui a été recopié ;
//   - la restauration relit ces métadonnées (jamais celles du panneau), recrée le fichier à sa
//     place sans rien écraser, avec son propriétaire (le site ou l'un de ses comptes, sinon le
//     site) et son mode sans setuid, setgid ni sticky ;
//   - purge retire les entrées de plus de QuarantineRetention ; elle écrit « <compte>
//     <identifiant> » par entrée retirée, pour que le panneau mette ses détections à jour.
//
// Rien n'est jamais lu ni écrit en suivant un chemin reçu : les opérations sur le dossier du site
// se font par descripteurs (appels *at), dans un dossier qui appartient au site, où le compte du
// site pourrait lui-même créer ou supprimer ces fichiers.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// DefaultQuarantineDir : entrées de la quarantaine, root seul (0700).
const DefaultQuarantineDir = "/var/lib/w3panel/quarantine"

// QuarantineRetention : une entrée plus ancienne est retirée par « antivirus purge » (§4.5 du
// plan : la quarantaine est vidée après 30 jours).
const QuarantineRetention = 30 * 24 * time.Hour

// MaxQuarantineSize : taille maximale d'un fichier mis en quarantaine. Les analyses ne signalent
// que des fichiers de 25 Mo au plus ; la marge couvre un fichier qui a grossi depuis.
const MaxQuarantineSize = 256 << 20

// Codes de sortie de « antivirus », en plus de CodeRefused.
const (
	CodeAVMissing = 3 // fichier, dossier d'origine ou entrée de la quarantaine absent
	CodeAVExists  = 4 // restauration : un fichier occupe déjà la place
	CodeAVChanged = 5 // fichier modifié ou remplacé pendant l'opération : rien n'a changé
)

// Fichiers d'une entrée de la quarantaine.
const (
	quarantineData = "data"
	quarantineMeta = "meta.json"
)

// quarantineRelRe : chemin relatif au dossier du site, sous htdocs ou tmp.
var quarantineRelRe = regexp.MustCompile(`^(htdocs|tmp)/`)

// quarantineIDRe : identifiant d'une entrée (16 octets aléatoires en hexadécimal).
var quarantineIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// QuarantineMeta : métadonnées d'une entrée, écrites et relues par root seulement.
type QuarantineMeta struct {
	Account     string    `json:"account"`
	Path        string    `json:"path"` // relatif au dossier du site
	UID         int       `json:"uid"`
	GID         int       `json:"gid"`
	Mode        uint32    `json:"mode"` // bits de droits (07777)
	Size        int64     `json:"size"`
	SHA256      string    `json:"sha256"`
	MTime       int64     `json:"mtime"` // nanosecondes Unix
	Quarantined time.Time `json:"quarantined"`
}

// QuarantineResult : réponse de « antivirus quarantine » (une ligne JSON).
type QuarantineResult struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

func (h *Host) quarantineDir() string {
	if h.QuarantineDir != "" {
		return h.QuarantineDir
	}
	return h.fs(DefaultQuarantineDir)
}

func (h *Host) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func (h *Host) fchown(fd, uid, gid int) error {
	if h.Fchown != nil {
		return h.Fchown(fd, uid, gid)
	}
	return unix.Fchown(fd, uid, gid)
}

// Antivirus exécute une opération de la quarantaine : args est la ligne reçue après
// « antivirus » ; out reçoit la réponse de quarantine et la liste de purge.
func (h *Host) Antivirus(args []string, out io.Writer) (int, error) {
	if len(args) == 0 {
		return CodeRefused, refuse("antivirus : opération manquante")
	}
	op, rest := args[0], args[1:]
	if op == "purge" {
		if len(rest) != 0 {
			return CodeRefused, refuse("antivirus purge : aucun argument attendu")
		}
		return h.quarantinePurge(out)
	}
	if len(rest) != 2 {
		return CodeRefused, refuse("antivirus %q : compte et chemin ou identifiant attendus", op)
	}
	a, err := h.load()
	if err != nil {
		return 1, err
	}
	site, err := a.site(rest[0])
	if err != nil {
		return CodeRefused, err
	}
	switch op {
	case "quarantine":
		return h.quarantine(a, site, rest[1], out)
	case "restore":
		return h.quarantineRestore(a, site, rest[1])
	case "delete":
		return h.quarantineDelete(site, rest[1])
	}
	return CodeRefused, refuse("antivirus : opération %q inconnue", op)
}

// checkQuarantineRel refuse un chemin qui n'est pas relatif au dossier du site, sous htdocs ou
// tmp, canonique, sans « . » ni « .. », ni octet nul ni saut de ligne.
func checkQuarantineRel(rel string) error {
	if len(rel) > 4096 || !quarantineRelRe.MatchString(rel) || path.Clean(rel) != rel || strings.ContainsAny(rel, "\x00\n\r") {
		return refuse("chemin %q : un chemin relatif sous htdocs ou tmp est attendu", rel)
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "." || part == ".." || part == "" {
			return refuse("chemin %q", rel)
		}
	}
	return nil
}

// siteMember : uid est celui du site ou d'un compte géré du site (compte SSH ou FTP, dont le
// groupe principal est celui du site).
func (a *accounts) siteMember(site passwdEntry, uid int) bool {
	if uid == site.UID {
		return true
	}
	for _, u := range a.users {
		if u.UID == uid && u.GID == site.GID {
			_, err := a.managed(u.Name)
			return err == nil
		}
	}
	return false
}

// openSiteDir ouvre le dossier qui contient rel, relativement au dossier du site, sans suivre
// aucun lien et sans quitter son système de fichiers. Le dossier du site et ce dossier doivent
// appartenir au site ou à l'un de ses comptes. Dossier absent : CodeAVMissing.
func (h *Host) openSiteDir(a *accounts, site passwdEntry, rel string) (int, int, error) {
	home, err := unix.Open(h.fs(site.Home), unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, 1, fmt.Errorf("dossier du site : %w", err)
	}
	defer unix.Close(home)
	var st unix.Stat_t
	if err := unix.Fstat(home, &st); err != nil {
		return -1, 1, err
	}
	if int(st.Uid) != site.UID {
		return -1, CodeRefused, refuse("dossier du site : propriétaire %d", st.Uid)
	}
	dir, err := unix.Openat2(home, path.Dir(rel), &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if errors.Is(err, unix.ENOENT) {
		return -1, CodeAVMissing, fmt.Errorf("dossier %s absent", path.Dir(rel))
	}
	if err != nil {
		return -1, CodeRefused, refuse("dossier %s : %v", path.Dir(rel), err)
	}
	if err := unix.Fstat(dir, &st); err != nil {
		unix.Close(dir)
		return -1, 1, err
	}
	if !a.siteMember(site, int(st.Uid)) {
		unix.Close(dir)
		return -1, CodeRefused, refuse("dossier %s : n'appartient pas au site", path.Dir(rel))
	}
	return dir, 0, nil
}

// ensureRootDir crée au besoin un dossier root en 0700 et refuse un lien ou autre chose qu'un
// dossier à sa place.
func ensureRootDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s : pas un dossier", dir)
	}
	return os.Chmod(dir, 0o700)
}

// sameFile : les deux états désignent le même fichier, inchangé (taille, dates).
func sameFile(a, b *unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

// quarantine recopie le fichier dans la quarantaine puis le retire du site.
func (h *Host) quarantine(a *accounts, site passwdEntry, rel string, out io.Writer) (int, error) {
	if err := checkQuarantineRel(rel); err != nil {
		return CodeRefused, err
	}
	dir, code, err := h.openSiteDir(a, site, rel)
	if err != nil {
		return code, err
	}
	defer unix.Close(dir)
	base := path.Base(rel)
	// État avant ouverture : ouvrir en root un fichier spécial (périphérique, tube) aurait des
	// effets ; seul un fichier ordinaire est ouvert.
	var before unix.Stat_t
	if err := unix.Fstatat(dir, base, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return CodeAVMissing, fmt.Errorf("fichier %s absent", rel)
		}
		return 1, err
	}
	switch {
	case before.Mode&unix.S_IFMT != unix.S_IFREG:
		return CodeRefused, refuse("%s : pas un fichier ordinaire", rel)
	case before.Nlink != 1:
		return CodeRefused, refuse("%s : fichier à plusieurs liens physiques", rel)
	case before.Size > MaxQuarantineSize:
		return CodeRefused, refuse("%s : fichier de plus de %d Mo", rel, MaxQuarantineSize>>20)
	case !a.siteMember(site, int(before.Uid)):
		return CodeRefused, refuse("%s : n'appartient pas au site", rel)
	}
	fd, err := unix.Openat(dir, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) {
			return CodeAVChanged, fmt.Errorf("%s remplacé pendant l'opération", rel)
		}
		return 1, err
	}
	src := os.NewFile(uintptr(fd), base)
	defer src.Close()
	var opened unix.Stat_t
	if err := unix.Fstat(fd, &opened); err != nil {
		return 1, err
	}
	if !sameFile(&before, &opened) {
		return CodeAVChanged, fmt.Errorf("%s remplacé pendant l'opération", rel)
	}

	root := h.quarantineDir()
	if err := ensureRootDir(root); err != nil {
		return 1, err
	}
	accountDir := filepath.Join(root, site.Name)
	if err := ensureRootDir(accountDir); err != nil {
		return 1, err
	}
	id, err := newQuarantineID()
	if err != nil {
		return 1, err
	}
	entry := filepath.Join(accountDir, id)
	if err := os.Mkdir(entry, 0o700); err != nil {
		return 1, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(entry)
		}
	}()
	sum, n, err := copyHashed(filepath.Join(entry, quarantineData), src, MaxQuarantineSize)
	if err != nil {
		return 1, err
	}
	// Le fichier n'a pas changé pendant la copie et porte toujours ce nom dans ce dossier : sinon
	// rien n'est retiré.
	var after, named unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil {
		return 1, err
	}
	if err := unix.Fstatat(dir, base, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil || n != opened.Size || !sameFile(&opened, &after) || !sameFile(&opened, &named) {
		return CodeAVChanged, fmt.Errorf("%s modifié pendant l'opération", rel)
	}
	meta := QuarantineMeta{Account: site.Name, Path: rel, UID: int(opened.Uid), GID: int(opened.Gid), Mode: opened.Mode & 0o7777,
		Size: n, SHA256: sum, MTime: opened.Mtim.Nano(), Quarantined: h.now()}
	if err := writeJSON(filepath.Join(entry, quarantineMeta), meta); err != nil {
		return 1, err
	}
	// Le dossier appartient au site : entre le dernier contrôle et ce retrait, seul le site (ou
	// l'un de ses comptes) a pu changer le fichier ; il aurait pu le supprimer lui-même.
	if err := unix.Unlinkat(dir, base, 0); err != nil {
		return 1, fmt.Errorf("retrait de %s : %w", rel, err)
	}
	keep = true
	_ = syncDir(accountDir)
	if err := json.NewEncoder(out).Encode(QuarantineResult{ID: id, SHA256: sum, Size: n}); err != nil {
		return 1, err
	}
	return 0, nil
}

// readQuarantine relit une entrée du compte ; absente : CodeAVMissing.
func (h *Host) readQuarantine(account, id string) (string, QuarantineMeta, int, error) {
	var meta QuarantineMeta
	if !quarantineIDRe.MatchString(id) {
		return "", meta, CodeRefused, refuse("identifiant %q", id)
	}
	entry := filepath.Join(h.quarantineDir(), account, id)
	fi, err := os.Lstat(entry)
	if errors.Is(err, os.ErrNotExist) {
		return "", meta, CodeAVMissing, fmt.Errorf("entrée %s absente de la quarantaine", id)
	}
	if err != nil {
		return "", meta, 1, err
	}
	if !fi.IsDir() {
		return "", meta, CodeRefused, refuse("entrée %s : pas un dossier", id)
	}
	b, err := os.ReadFile(filepath.Join(entry, quarantineMeta))
	if err != nil {
		return "", meta, 1, err
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return "", meta, 1, fmt.Errorf("entrée %s : %w", id, err)
	}
	if meta.Account != account {
		return "", meta, CodeRefused, refuse("entrée %s : autre compte", id)
	}
	if err := checkQuarantineRel(meta.Path); err != nil {
		return "", meta, CodeRefused, err
	}
	return entry, meta, 0, nil
}

// quarantineRestore remet le fichier à sa place, s'il n'y a rien à cette place.
func (h *Host) quarantineRestore(a *accounts, site passwdEntry, id string) (int, error) {
	entry, meta, code, err := h.readQuarantine(site.Name, id)
	if err != nil {
		return code, err
	}
	dir, code, err := h.openSiteDir(a, site, meta.Path)
	if err != nil {
		return code, err
	}
	defer unix.Close(dir)
	src, err := os.Open(filepath.Join(entry, quarantineData))
	if err != nil {
		return 1, err
	}
	defer src.Close()
	// Propriétaire : celui d'origine s'il est toujours le site ou l'un de ses comptes, sinon le
	// site ; groupe : celui du site. Mode : droits d'origine, sans setuid, setgid ni sticky.
	uid, gid := site.UID, site.GID
	if a.siteMember(site, meta.UID) {
		uid = meta.UID
	}
	mode := meta.Mode & 0o777
	base := path.Base(meta.Path)
	fd, err := unix.Openat(dir, base, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if errors.Is(err, unix.EEXIST) {
		return CodeAVExists, fmt.Errorf("%s : un fichier occupe déjà la place", meta.Path)
	}
	if err != nil {
		return 1, err
	}
	dst := os.NewFile(uintptr(fd), base)
	ok := false
	defer func() {
		if !ok {
			// Le fichier créé ici est retiré, seulement s'il porte toujours ce nom (contrôle fait
			// avant de fermer son descripteur).
			var st, named unix.Stat_t
			if unix.Fstat(fd, &st) == nil && unix.Fstatat(dir, base, &named, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Dev == named.Dev && st.Ino == named.Ino {
				_ = unix.Unlinkat(dir, base, 0)
			}
		}
		dst.Close()
	}()
	h256 := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h256), io.LimitReader(src, MaxQuarantineSize+1))
	if err != nil {
		return 1, err
	}
	if n != meta.Size || hex.EncodeToString(h256.Sum(nil)) != meta.SHA256 {
		return 1, fmt.Errorf("entrée %s : contenu altéré", id)
	}
	if err := h.fchown(fd, uid, gid); err != nil {
		return 1, err
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		return 1, err
	}
	if meta.MTime > 0 {
		// Date de modification d'origine (sans suivre de lien : au pire, celle d'un lien posé
		// entre-temps par le site change).
		ts := unix.NsecToTimespec(meta.MTime)
		_ = unix.UtimesNanoAt(dir, base, []unix.Timespec{{Nsec: unix.UTIME_OMIT}, ts}, unix.AT_SYMLINK_NOFOLLOW)
	}
	if err := dst.Sync(); err != nil {
		return 1, err
	}
	ok = true
	if err := os.RemoveAll(entry); err != nil {
		return 1, err
	}
	return 0, nil
}

// quarantineDelete retire une entrée de la quarantaine (définitif).
func (h *Host) quarantineDelete(site passwdEntry, id string) (int, error) {
	entry, _, code, err := h.readQuarantine(site.Name, id)
	if err != nil {
		return code, err
	}
	if err := os.RemoveAll(entry); err != nil {
		return 1, err
	}
	return 0, nil
}

// quarantinePurge retire les entrées plus anciennes que QuarantineRetention (date des
// métadonnées ; illisibles : date du dossier), y compris celles des sites supprimés, et les
// dossiers de comptes vides. Écrit « <compte> <identifiant> » par entrée retirée.
func (h *Host) quarantinePurge(out io.Writer) (int, error) {
	root := h.quarantineDir()
	accounts, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 1, err
	}
	limit := h.now().Add(-QuarantineRetention)
	var removed []string
	for _, acc := range accounts {
		if !acc.IsDir() || !accountRe.MatchString(acc.Name()) {
			continue
		}
		accountDir := filepath.Join(root, acc.Name())
		entries, err := os.ReadDir(accountDir)
		if err != nil {
			return 1, err
		}
		left := 0
		for _, e := range entries {
			if !e.IsDir() || !quarantineIDRe.MatchString(e.Name()) {
				left++
				continue
			}
			entry := filepath.Join(accountDir, e.Name())
			when := time.Time{}
			var meta QuarantineMeta
			if b, err := os.ReadFile(filepath.Join(entry, quarantineMeta)); err == nil && json.Unmarshal(b, &meta) == nil {
				when = meta.Quarantined
			} else if fi, err := e.Info(); err == nil {
				when = fi.ModTime()
			}
			if when.IsZero() || !when.Before(limit) {
				left++
				continue
			}
			if err := os.RemoveAll(entry); err != nil {
				return 1, err
			}
			removed = append(removed, acc.Name()+" "+e.Name())
		}
		if left == 0 {
			_ = os.Remove(accountDir)
		}
	}
	sort.Strings(removed)
	for _, r := range removed {
		fmt.Fprintln(out, r)
	}
	return 0, nil
}

func newQuarantineID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// copyHashed recopie src dans un nouveau fichier dst (0600), au plus max octets, et rend son
// empreinte SHA-256 et sa taille.
func copyHashed(dst string, src io.Reader, max int64) (string, int64, error) {
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(src, max+1))
	if err == nil && n > max {
		err = fmt.Errorf("fichier de plus de %d Mo", max>>20)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// writeJSON écrit v dans un nouveau fichier (0600).
func writeJSON(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
