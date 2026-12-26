// Package restorefiles : extraction et mise en place des fichiers d'un site restauré depuis une
// sauvegarde distante (décision G-067). Le code tourne toujours sous l'identité de l'utilisateur
// du site (commande w3panel-restore-files, lancée par runuser depuis w3panel-rclone ou par
// sudo -u depuis le panneau), jamais en root : une archive piégée ne peut pas dépasser les
// droits du site.
//
// L'archive est celle de w3panel-rclone site : membres « home/<utilisateur>/… » et le vhost
// « etc/nginx/sites-enabled/<domaine>.conf ». Les fichiers du site sont extraits dans
// ~/.w3panel-restore/files, puis Swap remplace les entrées de premier niveau du dossier
// personnel par celles de l'archive.
package restorefiles

import (
	"archive/tar"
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
	"syscall"
	"time"
)

// Dossiers de travail, sous le dossier personnel du site.
const (
	StagingName  = ".w3panel-restore" // dossier de travail (0700), supprimé à la fin
	FilesName    = "files"            // fichiers extraits de l'archive
	PreviousName = "previous"         // entrées remplacées, mises de côté pendant Swap
	// ManifestName : journal des renommages de Swap, écrit avant chacun (OPS-04, G-374), lu par
	// Rollback.
	ManifestName = "swap.json"
)

// Fichiers écrits à la racine du dossier personnel par la sauvegarde (réglages et modèle de
// vhost du site) : jamais remis en place, leur contenu est rendu dans le compte rendu.
const (
	SettingsFile = "site-settings.json"
	VhostFile    = "site-vhost"
)

// Protected : entrées de premier niveau du dossier personnel jamais remplacées par la
// restauration (clés SSH, journaux, fichiers temporaires, dumps locaux, contrôleur et réglages du
// cache de pages écrits par le panneau depuis sa base, ancien dossier de Varnish, dossier de
// travail). Leur copie archivée est ignorée.
var Protected = map[string]bool{".ssh": true, "logs": true, "tmp": true, "backups": true, ".varnish-cache": true, ".wpanel-cache": true, StagingName: true}

// Bornes du compte rendu.
const (
	maxListed      = 200     // noms gardés par liste (Ignored, Refused, Dumps)
	maxReportBytes = 1 << 20 // taille lue de site-vhost et site-settings.json
)

// ErrUnsafe : archive refusée (chemin absolu, « .. », lien physique sortant, membre sous un
// lien symbolique) : rien n'est remplacé.
var ErrUnsafe = errors.New("unsafe archive")

// ErrEmpty : aucun fichier du site dans l'archive.
var ErrEmpty = errors.New("the archive contains no file of this site")

// ErrPending : une restauration précédente du site n'est pas réglée : ses anciennes entrées sont
// encore dans .w3panel-restore/previous (retour arrière en échec ou interrompu). Rien n'est
// fait tant qu'elle n'est pas défaite ou abandonnée (OPS-04, G-374).
var ErrPending = errors.New("a previous restore of this site is not settled: its old files are still in ~/" + StagingName + "/" + PreviousName + " (wpanelctl site:restore:rollback or site:restore:discard)")

// ErrTruncated : archive sans sa fin (deux blocs nuls) : téléchargement interrompu.
var ErrTruncated = errors.New("the archive is truncated")

// trailerReader compte les octets nuls lus en dernier : une archive complète se termine par au
// moins deux blocs nuls de 512 octets, que le lecteur tar de Go ne vérifie pas (une archive
// coupée sur une limite de bloc passerait pour complète).
type trailerReader struct {
	r     io.Reader
	zeros int // octets nuls consécutifs à la fin de ce qui a été lu
}

// Read lit la suite de l'archive en tenant le compte des octets nuls finaux.
func (t *trailerReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	for _, b := range p[:n] {
		if b == 0 {
			t.zeros++
		} else {
			t.zeros = 0
		}
	}
	return n, err
}

// complete : la lecture s'est arrêtée sur la marque de fin d'archive.
func (t *trailerReader) complete() bool { return t.zeros >= 1024 }

// Report : compte rendu de l'extraction (JSON lu par le panneau).
type Report struct {
	Entries  int      `json:"entries"`            // membres extraits
	Ignored  []string `json:"ignored,omitempty"`  // membres hors du dossier du site (vhost nginx…)
	Refused  []string `json:"refused,omitempty"`  // liens sortants, fichiers spéciaux : non créés
	Dumps    []string `json:"dumps,omitempty"`    // dumps SQL, relatifs au dossier extrait
	Vhost    string   `json:"vhost,omitempty"`    // site-vhost archivé (non appliqué)
	Settings string   `json:"settings,omitempty"` // site-settings.json archivé (non appliqué)
	Omitted  int      `json:"omitted,omitempty"`  // noms non listés au-delà de maxListed
}

// add ajoute un nom à une liste du compte rendu, dans la limite de maxListed.
func (r *Report) add(list *[]string, name string) {
	if len(*list) >= maxListed {
		r.Omitted++
		return
	}
	*list = append(*list, name)
}

// StagingDir : dossier de travail de la restauration du site dont le dossier personnel est home.
func StagingDir(home string) string { return filepath.Join(home, StagingName) }

// dumpRe : dump de la sauvegarde locale des bases (backups/databases/<base>/<date>/<fichier>).
var dumpRe = regexp.MustCompile(`^backups/databases/[A-Za-z0-9_][-A-Za-z0-9_]{0,63}/\d{4}-\d{2}-\d{2}/[^/]+\.sql(\.gz)?$`)

// memberPath contrôle le nom d'un membre de l'archive et le renvoie nettoyé. Chemin absolu,
// composant « .. » ou NUL : ErrUnsafe.
func memberPath(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("%w: empty or invalid member name", ErrUnsafe)
	}
	if strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("%w: absolute path %q", ErrUnsafe, name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path with '..' %q", ErrUnsafe, name)
		}
	}
	return path.Clean(name), nil
}

// symlinkInside : la cible d'un lien symbolique reste dans le dossier personnel (lecture
// lexicale : cible relative qui ne remonte pas au-dessus de la racine extraite, ou cible
// absolue sous home).
func symlinkInside(rel, target, home string) bool {
	if target == "" || strings.ContainsRune(target, 0) {
		return false
	}
	if path.IsAbs(target) {
		t := path.Clean(target)
		return t == home || strings.HasPrefix(t, home+"/")
	}
	resolved := path.Join(path.Dir(rel), target)
	return resolved != ".." && !strings.HasPrefix(resolved, "../")
}

// prepareParents vérifie (et crée au besoin) les dossiers parents de rel sous root : un parent
// qui est un lien symbolique ou un fichier rend l'archive refusée (un membre écrit au travers
// d'un lien sortirait du dossier).
func prepareParents(root, rel string) error {
	dir := root
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		dir = filepath.Join(dir, p)
		fi, err := os.Lstat(dir)
		switch {
		case errors.Is(err, os.ErrNotExist):
			if err := os.Mkdir(dir, 0o750); err != nil {
				return err
			}
		case err != nil:
			return err
		case fi.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("%w: member %q is under a symbolic link", ErrUnsafe, rel)
		case !fi.IsDir():
			return fmt.Errorf("%w: member %q is under a file", ErrUnsafe, rel)
		}
	}
	return nil
}

// clearTarget retire une entrée déjà extraite au même nom (membre répété dans l'archive) ; un
// dossier n'est jamais remplacé par autre chose.
func clearTarget(target string) error {
	fi, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("%w: %q is both a directory and another entry", ErrUnsafe, target)
	}
	return os.Remove(target)
}

// dirMode : mode et date d'un dossier extrait, appliqués à la fin (un dossier en lecture seule
// empêcherait d'y extraire la suite).
type dirMode struct {
	path  string
	mode  os.FileMode
	mtime time.Time
}

// Extract lit l'archive tar r et extrait les fichiers du site (membres « home/<user>/… ») dans
// <home>/.w3panel-restore/files, recréé vide. Règles :
//   - chemin absolu, composant « .. », membre sous un lien symbolique ou un fichier, lien
//     physique hors du site : archive refusée (ErrUnsafe) ;
//   - lien symbolique dont la cible sort du dossier personnel, fichier spécial (périphérique,
//     tube) : non créé, signalé dans Refused ;
//   - membres hors du dossier du site (vhost nginx) : non extraits, signalés dans Ignored ;
//   - site-vhost et site-settings.json de premier niveau : non extraits, contenu dans le compte
//     rendu ;
//   - modes limités aux droits (ni setuid, ni setgid, ni sticky), propriétaire : l'utilisateur
//     qui extrait.
//
// Archive sans marque de fin : ErrTruncated ; aucun fichier du site : ErrEmpty.
func Extract(r io.Reader, home, user string) (*Report, error) {
	prefix := "home/" + user + "/"
	staging := StagingDir(home)
	files := filepath.Join(staging, FilesName)
	// Anciennes entrées d'une restauration non réglée : jamais effacées (une relance les jetait).
	if _, err := os.Lstat(filepath.Join(staging, PreviousName)); err == nil {
		return nil, ErrPending
	}
	if err := os.RemoveAll(staging); err != nil {
		return nil, err
	}
	if err := os.Mkdir(staging, 0o700); err != nil {
		return nil, err
	}
	if err := os.Mkdir(files, 0o700); err != nil {
		return nil, err
	}
	rep := &Report{}
	take := func(name string, hdr *tar.Header, r io.Reader) (bool, error) {
		if name == "." || strings.HasPrefix(prefix, name+"/") {
			return true, nil // « home/ », « home/<user>/ » : dossiers parents du site
		}
		if !strings.HasPrefix(name, prefix) {
			rep.add(&rep.Ignored, name)
			return true, nil
		}
		top, _, nested := strings.Cut(strings.TrimPrefix(name, prefix), "/")
		if top == StagingName {
			rep.add(&rep.Ignored, name)
			return true, nil
		}
		if !nested && hdr.Typeflag == tar.TypeReg && (top == VhostFile || top == SettingsFile) {
			b, err := io.ReadAll(io.LimitReader(r, maxReportBytes))
			if err != nil {
				return false, err
			}
			if top == VhostFile {
				rep.Vhost = string(b)
			} else {
				rep.Settings = string(b)
			}
			return true, nil
		}
		return false, nil
	}
	if err := ExtractInto(r, Destination{Dir: files, Prefix: prefix, Home: "/home/" + user, Mask: os.ModePerm, Take: take}, rep); err != nil {
		return nil, err
	}
	if rep.Entries == 0 {
		return nil, ErrEmpty
	}
	return rep, nil
}

// Destination : où et comment ExtractInto range les membres d'une archive.
type Destination struct {
	Dir    string // dossier existant et vide
	Prefix string // préfixe des membres à extraire, retiré de leur nom ; « / » final
	Home   string // dossier personnel : une cible de lien absolue y reste
	// Base : place de Dir dans Home une fois les fichiers en service, d'où partent les cibles
	// relatives des liens ; vide : Home lui-même.
	Base string
	Mask os.FileMode // droits gardés
	// Take reçoit chaque membre (nom contrôlé) avant l'extraction ; vrai : membre réglé, pas extrait.
	Take func(name string, hdr *tar.Header, r io.Reader) (bool, error)
}

// ExtractInto lit l'archive tar r et range ses membres dans d.Dir, selon les règles d'Extract ;
// membres et liens refusés comptés dans rep. Archive sans marque de fin : ErrTruncated.
func ExtractInto(r io.Reader, d Destination, rep *Report) error {
	var dirs []dirMode
	tail := &trailerReader{r: r}
	tr := tar.NewReader(tail)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}
		name, err := memberPath(hdr.Name)
		if err != nil {
			return err
		}
		if done, err := d.Take(name, hdr, tr); err != nil {
			return err
		} else if done {
			continue
		}
		rel := strings.TrimPrefix(name, d.Prefix)
		if err := prepareParents(d.Dir, rel); err != nil {
			return err
		}
		target := filepath.Join(d.Dir, rel)
		mode := os.FileMode(hdr.Mode) & os.ModePerm & d.Mask
		switch hdr.Typeflag {
		case tar.TypeDir:
			fi, err := os.Lstat(target)
			switch {
			case errors.Is(err, os.ErrNotExist):
				if err := os.Mkdir(target, 0o700); err != nil {
					return err
				}
			case err != nil:
				return err
			case !fi.IsDir():
				return fmt.Errorf("%w: %q is both a directory and another entry", ErrUnsafe, rel)
			}
			dirs = append(dirs, dirMode{target, mode, hdr.ModTime})
		case tar.TypeReg:
			if err := clearTarget(target); err != nil {
				return err
			}
			if err := writeFile(target, tr, mode, hdr.ModTime); err != nil {
				return err
			}
			if dumpRe.MatchString(rel) {
				rep.add(&rep.Dumps, rel)
			}
		case tar.TypeSymlink:
			if !symlinkInside(path.Join(d.Base, rel), hdr.Linkname, d.Home) {
				rep.add(&rep.Refused, rel+" -> "+hdr.Linkname)
				continue
			}
			if err := clearTarget(target); err != nil {
				return err
			}
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return err
			}
		case tar.TypeLink:
			src, err := memberPath(hdr.Linkname)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(src, d.Prefix) {
				return fmt.Errorf("%w: hard link %q points outside the site (%q)", ErrUnsafe, rel, hdr.Linkname)
			}
			srcRel := strings.TrimPrefix(src, d.Prefix)
			if err := prepareParents(d.Dir, srcRel); err != nil {
				return err
			}
			srcPath := filepath.Join(d.Dir, srcRel)
			fi, err := os.Lstat(srcPath)
			if err != nil || !fi.Mode().IsRegular() {
				return fmt.Errorf("%w: hard link %q to a missing or non-regular entry", ErrUnsafe, rel)
			}
			if err := clearTarget(target); err != nil {
				return err
			}
			if err := os.Link(srcPath, target); err != nil {
				return err
			}
		default:
			rep.add(&rep.Refused, rel+" (special file)")
			continue
		}
		rep.Entries++
	}
	if !tail.complete() {
		return ErrTruncated
	}
	// Modes des dossiers, des plus profonds aux moins profonds.
	sort.SliceStable(dirs, func(i, j int) bool { return len(dirs[i].path) > len(dirs[j].path) })
	for _, dm := range dirs {
		if err := os.Chmod(dm.path, dm.mode|0o700); err != nil {
			return err
		}
		_ = os.Chtimes(dm.path, dm.mtime, dm.mtime)
	}
	return nil
}

// writeFile crée un fichier neuf (sans suivre de lien) avec le contenu du membre courant.
func writeFile(target string, src io.Reader, mode os.FileMode, mtime time.Time) error {
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, src); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_ = os.Chtimes(target, mtime, mtime)
	return nil
}

// SwapReport : compte rendu du remplacement (JSON lu par le panneau).
type SwapReport struct {
	Replaced []string `json:"replaced"` // entrées de premier niveau remplacées par l'archive
	Kept     []string `json:"kept"`     // entrées protégées gardées (copie archivée ignorée)
	// Excluded : chemins exclus de la sauvegarde remis en place depuis l'ancien arbre (G-267).
	Excluded []string `json:"excluded"`
}

// manifest : journal des renommages de Swap, écrit avant chacun : une coupure entre deux
// renommages laisse un état que Rollback sait défaire. Saved : entrées actuelles mises de côté
// dans previous ; Added : entrées de l'archive mises en place ; Excluded : chemins exclus remis
// en place depuis previous.
type manifest struct {
	Saved    []string `json:"saved"`
	Added    []string `json:"added"`
	Excluded []string `json:"excluded"`
}

// write enregistre le journal (fichier temporaire, puis renommage).
func (m *manifest) write(staging string) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := filepath.Join(staging, ManifestName+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(staging, ManifestName))
}

// Swap remplace, dans le dossier personnel home, chaque entrée de premier niveau extraite par
// Extract (sauf les entrées protégées) : l'entrée actuelle est mise de côté dans
// .w3panel-restore/previous, puis l'entrée archivée prend sa place (renommages, même système
// de fichiers). Les entrées absentes de l'archive restent. Chaque renommage est noté dans le
// journal (swap.json) avant d'être fait ; en cas d'échec, Rollback défait ce qui a été fait.
// previous n'est jamais vidé ici : il est retiré avec le dossier de travail, une fois toute la
// restauration réussie (OPS-04, G-374).
//
// Chemins exclus de la sauvegarde (excludes, relatifs à home ; G-267, LP-AUDIT-147) : absents de
// l'archive, ils disparaissaient avec l'entrée de premier niveau remplacée (htdocs entier). Ils
// sont remis en place depuis l'ancien arbre, sauf si l'archive en apporte une version.
func Swap(home string, excludes ...string) (*SwapReport, error) {
	staging := StagingDir(home)
	files := filepath.Join(staging, FilesName)
	previous := filepath.Join(staging, PreviousName)
	entries, err := os.ReadDir(files)
	if err != nil {
		return nil, err
	}
	// previous existant : restauration précédente non réglée (Extract l'a déjà refusée) ; son
	// journal n'est pas touché.
	if err := os.Mkdir(previous, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, ErrPending
		}
		return nil, err
	}
	m := &manifest{Saved: []string{}, Added: []string{}, Excluded: []string{}}
	if err := m.write(staging); err != nil {
		os.Remove(previous)
		return nil, err
	}
	fail := func(cause error) error {
		if _, err := Rollback(home); err != nil {
			return errors.Join(cause, fmt.Errorf("rollback: %w", err))
		}
		return cause
	}
	note := func(list *[]string, name string) error {
		*list = append(*list, name)
		return m.write(staging)
	}
	rep := &SwapReport{Replaced: []string{}, Kept: []string{}, Excluded: []string{}}
	saved := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if Protected[name] {
			rep.Kept = append(rep.Kept, name)
			continue
		}
		live := filepath.Join(home, name)
		if _, err := os.Lstat(live); err == nil {
			if err := note(&m.Saved, name); err != nil {
				return nil, fail(err)
			}
			if err := os.Rename(live, filepath.Join(previous, name)); err != nil {
				return nil, fail(err)
			}
			saved[name] = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fail(err)
		}
		if err := note(&m.Added, name); err != nil {
			return nil, fail(err)
		}
		if err := os.Rename(filepath.Join(files, name), live); err != nil {
			return nil, fail(err)
		}
		rep.Replaced = append(rep.Replaced, name)
	}
	for _, rel := range excludes {
		if !keepablePath(rel) {
			continue
		}
		top, _, _ := strings.Cut(rel, "/")
		if !saved[top] || top == rel {
			continue // entrée de premier niveau pas remplacée, ou exclue en entier (gardée)
		}
		src, dst := filepath.Join(previous, rel), filepath.Join(home, rel)
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		if _, err := os.Lstat(dst); err == nil {
			continue // l'archive en apporte une version : gardée
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return nil, fail(fmt.Errorf("excluded path %s not put back: %w", rel, err))
		}
		if err := note(&m.Excluded, rel); err != nil {
			return nil, fail(err)
		}
		if err := os.Rename(src, dst); err != nil {
			return nil, fail(fmt.Errorf("excluded path %s not put back: %w", rel, err))
		}
		rep.Excluded = append(rep.Excluded, rel)
	}
	return rep, nil
}

// RollbackReport : compte rendu de Rollback.
type RollbackReport struct {
	PutBack []string `json:"put_back"` // entrées d'origine remises en place
	Removed []string `json:"removed"`  // entrées de l'archive retirées (rangées dans files)
}

// Rollback défait Swap d'après son journal et l'état des dossiers, si bien qu'il peut être
// relancé après une coupure (OPS-04, G-374) : chemins exclus rendus à previous, entrées de
// l'archive rangées dans files, entrées d'origine remises en place. Réussi : previous et le
// journal sont retirés, le reste du dossier de travail reste (dumps, copies des bases). Rien à
// défaire (pas de previous) : rien n'est fait. Une entrée d'origine qui ne peut pas revenir
// (place prise) laisse previous et rend une erreur.
func Rollback(home string) (*RollbackReport, error) {
	staging := StagingDir(home)
	files := filepath.Join(staging, FilesName)
	previous := filepath.Join(staging, PreviousName)
	rep := &RollbackReport{PutBack: []string{}, Removed: []string{}}
	if _, err := os.Lstat(previous); errors.Is(err, os.ErrNotExist) {
		return rep, nil
	}
	var m manifest
	if b, err := os.ReadFile(filepath.Join(staging, ManifestName)); err == nil {
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, fmt.Errorf("%s: %w", ManifestName, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	exists := func(p string) bool { _, err := os.Lstat(p); return err == nil }
	var errs []error
	// 1. Chemins exclus rendus à l'ancien arbre (avant que leur entrée de premier niveau parte).
	for i := len(m.Excluded) - 1; i >= 0; i-- {
		rel := m.Excluded[i]
		if !keepablePath(rel) {
			continue
		}
		src, dst := filepath.Join(home, rel), filepath.Join(previous, rel)
		if exists(src) && !exists(dst) {
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := os.Rename(src, dst); err != nil {
				errs = append(errs, fmt.Errorf("excluded path %s: %w", rel, err))
			}
		}
	}
	saved := map[string]bool{}
	for _, name := range m.Saved {
		saved[name] = true
	}
	// Entrées d'origine : celles du journal, et celles trouvées dans previous (coupure avant
	// l'écriture du journal).
	if list, err := os.ReadDir(previous); err == nil {
		for _, e := range list {
			if !saved[e.Name()] {
				saved[e.Name()] = true
				m.Saved = append(m.Saved, e.Name())
			}
		}
	}
	// 2. Entrées de l'archive rangées dans files : une entrée mise en place par Swap est dans le
	//    dossier personnel ; pour un nom qui existait avant, seulement si l'original est bien de
	//    côté (sinon l'entrée du dossier personnel est l'original : coupure avant son départ).
	if err := os.MkdirAll(files, 0o700); err != nil {
		errs = append(errs, err)
	}
	for i := len(m.Added) - 1; i >= 0; i-- {
		name := m.Added[i]
		if name == "" || strings.ContainsAny(name, "/\x00") || name == "." || name == ".." {
			continue
		}
		live := filepath.Join(home, name)
		if !exists(live) || (saved[name] && !exists(filepath.Join(previous, name))) {
			continue
		}
		dst := filepath.Join(files, name)
		if exists(dst) {
			errs = append(errs, fmt.Errorf("%s: %s already exists", name, dst))
			continue
		}
		if err := os.Rename(live, dst); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		rep.Removed = append(rep.Removed, name)
	}
	// 3. Entrées d'origine remises en place.
	for i := len(m.Saved) - 1; i >= 0; i-- {
		name := m.Saved[i]
		src, live := filepath.Join(previous, name), filepath.Join(home, name)
		if !exists(src) {
			continue
		}
		if exists(live) {
			errs = append(errs, fmt.Errorf("%s: cannot be put back, the place is taken", name))
			continue
		}
		if err := os.Rename(src, live); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		rep.PutBack = append(rep.PutBack, name)
	}
	if err := errors.Join(errs...); err != nil {
		return rep, err
	}
	if err := os.Remove(previous); err != nil {
		return rep, fmt.Errorf("%s not empty after the rollback: %w", previous, err)
	}
	if err := os.Remove(filepath.Join(staging, ManifestName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return rep, err
	}
	return rep, nil
}

// keepablePath : chemin exclu remis en place par Swap : relatif, propre, sans « .. » ni motif
// (les motifs de tar ne désignent pas un chemin précis).
func keepablePath(rel string) bool {
	return rel != "" && !filepath.IsAbs(rel) && filepath.Clean(rel) == rel && !strings.Contains(rel, "..") &&
		!strings.ContainsAny(rel, "*?[\\\n")
}
