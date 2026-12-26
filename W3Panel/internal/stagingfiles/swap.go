package stagingfiles

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"w3panel/internal/restorefiles"
)

// Dossier de travail du Staging, sous son dossier personnel (créé vide par le panneau, retiré à la
// fin). Distinct de celui des restaurations.
const (
	WorkName     = ".w3panel-staging"
	filesName    = "files"    // fichiers copiés, avant l'échange
	previousName = "previous" // ancien dossier du site ; présent : échange non réglé
	rejectedName = "rejected" // fichiers copiés, après un retour arrière
)

// modeMask : droits gardés par la copie, plafond 640 et 750 des sites.
const modeMask = 0o750

// maxReport : taille lue du compte rendu.
const maxReport = 32 << 20

// ErrPending : un échange précédent n'est pas réglé.
var ErrPending = errors.New("a previous copy is not settled: the old files are still in ~/" + WorkName + "/" + previousName)

// ErrIncomplete : flux coupé avant sa fin.
var ErrIncomplete = errors.New("the copy is incomplete")

// WorkDir : dossier de travail du Staging dont le dossier personnel est home.
func WorkDir(home string) string { return filepath.Join(home, WorkName) }

// Unpack extrait le flux de Pack dans le dossier de travail, à part du site. user : compte du
// Staging, folder : dossier du site sous htdocs.
func Unpack(r io.Reader, home, user, folder string) (*Report, error) {
	if !ValidFolder(folder) {
		return nil, fmt.Errorf("invalid site folder %q", folder)
	}
	work := WorkDir(home)
	if exists(filepath.Join(work, previousName)) {
		return nil, ErrPending
	}
	files := filepath.Join(work, filesName)
	if err := os.RemoveAll(files); err != nil {
		return nil, err
	}
	if err := os.Mkdir(files, 0o750); err != nil {
		return nil, err
	}
	var rep *Report
	dst := restorefiles.Destination{Dir: files, Prefix: filesPrefix, Home: "/home/" + user, Base: path.Join("htdocs", folder), Mask: modeMask,
		Take: func(name string, hdr *tar.Header, r io.Reader) (bool, error) {
			if strings.HasPrefix(name, filesPrefix) && rep == nil {
				return false, nil
			}
			if name != reportMember || hdr.Typeflag != tar.TypeReg || rep != nil {
				return false, fmt.Errorf("%w: unexpected member %q", restorefiles.ErrUnsafe, name)
			}
			rep = &Report{}
			return true, json.NewDecoder(io.LimitReader(r, maxReport)).Decode(rep)
		}}
	var ext restorefiles.Report
	if err := restorefiles.ExtractInto(r, dst, &ext); err != nil {
		return nil, err
	}
	if rep == nil {
		return nil, ErrIncomplete
	}
	rep.Links, rep.Omitted = ext.Refused, rep.Omitted+ext.Omitted
	b, err := json.Marshal(rep)
	if err != nil {
		return nil, err
	}
	return rep, os.WriteFile(filepath.Join(work, reportMember), b, 0o600)
}

// SwapReport : compte rendu de l'échange.
type SwapReport struct {
	Kept    []string `json:"kept,omitempty"` // gardés du Staging
	Omitted int      `json:"omitted,omitempty"`
}

// Swap met les fichiers copiés à la place du dossier du site. Ce qui n'est jamais copié et existe
// sur le Staging y reste : lié (liens physiques, sans copie des données) dans le nouveau dossier
// avant l'échange, qui ne tient plus qu'à deux renommages. L'ancien dossier attend dans previous
// jusqu'au retrait du dossier de travail. rootSub : racine web, créée si elle manque.
func Swap(home, folder, rootSub string) (*SwapReport, error) {
	if !ValidFolder(folder) {
		return nil, fmt.Errorf("invalid site folder %q", folder)
	}
	if rootSub != "" && (!filepath.IsLocal(rootSub) || path.Clean(rootSub) != rootSub) {
		return nil, fmt.Errorf("invalid web root %q", rootSub)
	}
	work, live := WorkDir(home), filepath.Join(home, "htdocs", folder)
	files, previous := filepath.Join(work, filesName), filepath.Join(work, previousName)
	if exists(previous) {
		return nil, ErrPending
	}
	b, err := os.ReadFile(filepath.Join(work, reportMember))
	if err != nil {
		return nil, err
	}
	var packed Report
	if err := json.Unmarshal(b, &packed); err != nil {
		return nil, fmt.Errorf("%s: %w", reportMember, err)
	}
	if fi, err := os.Lstat(live); errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(live, 0o750); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a folder", live)
	}
	rep := &SwapReport{}
	if err := keep(live, files, newFilter(append(packed.Excludes, packed.Secrets...)...), rep); err != nil {
		return nil, err
	}
	if root := filepath.Join(files, rootSub); !exists(root) {
		if err := os.MkdirAll(root, 0o750); err != nil {
			return nil, err
		}
	}
	if err := os.Rename(live, previous); err != nil {
		return nil, err
	}
	if err := os.Rename(files, live); err != nil {
		return nil, errors.Join(err, os.Rename(previous, live))
	}
	return rep, nil
}

// keep lie dans dst les entrées de live que f écarte de la copie.
func keep(live, dst string, f filter, rep *SwapReport) error {
	return filepath.WalkDir(live, func(full string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // disparu pendant le parcours (cache de l'application)
		}
		if err != nil {
			return err // rien n'est encore changé : une entrée illisible ne doit pas être perdue
		}
		if full == live {
			return nil
		}
		rel, err := filepath.Rel(live, full)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !f.skips(rel, full, d.IsDir()) {
			return nil
		}
		if err := parents(live, dst, rel); err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		// La production peut avoir, sous ce nom, un dossier ordinaire là où le Staging a son
		// environnement virtuel : celui du Staging l'emporte.
		if err := os.RemoveAll(target); err != nil {
			return err
		}
		if err := linkTree(full, target); err != nil {
			return fmt.Errorf("%s cannot be kept: %w", rel, err)
		}
		if len(rep.Kept) < maxListed {
			rep.Kept = append(rep.Kept, rel)
		} else {
			rep.Omitted++
		}
		if d.IsDir() {
			return fs.SkipDir
		}
		return nil
	})
}

// parents crée sous dst les dossiers parents de rel qui manquent, avec les droits de ceux du
// Staging. Un parent devenu un fichier ou un lien en production : refus.
func parents(live, dst, rel string) error {
	segs := strings.Split(rel, "/")
	for i := 1; i < len(segs); i++ {
		p := filepath.Join(segs[:i]...)
		fi, err := os.Lstat(filepath.Join(dst, p))
		if errors.Is(err, fs.ErrNotExist) {
			src, err := os.Lstat(filepath.Join(live, p))
			if err != nil {
				return err
			}
			if err := os.Mkdir(filepath.Join(dst, p), src.Mode().Perm()|0o700); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("%s cannot be kept: %s is no longer a folder in production", rel, p)
		}
	}
	return nil
}

// linkTree refait src en dst : dossiers et liens symboliques recréés, fichiers liés (copiés si le
// lien physique est refusé).
func linkTree(src, dst string) error {
	fi, err := os.Lstat(src)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	switch {
	case fi.IsDir():
		if err := os.Mkdir(dst, 0o700); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := linkTree(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		if err := os.Chmod(dst, fi.Mode().Perm()|0o700); err != nil {
			return err
		}
		return os.Chtimes(dst, fi.ModTime(), fi.ModTime())
	case fi.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(target, dst)
	case fi.Mode().IsRegular():
		if os.Link(src, dst) == nil {
			return nil
		}
		return copyFile(src, dst, fi)
	}
	return nil // socket ou tube : recréé par l'application
}

func copyFile(src, dst string, fi fs.FileInfo) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Chmod(fi.Mode().Perm()), out.Close(), os.Chtimes(dst, fi.ModTime(), fi.ModTime()))
}

// Rollback défait Swap : l'ancien dossier du site revient. Sans échange à défaire : rien.
// Rejouable après une coupure.
func Rollback(home, folder string) error {
	if !ValidFolder(folder) {
		return fmt.Errorf("invalid site folder %q", folder)
	}
	work, live := WorkDir(home), filepath.Join(home, "htdocs", folder)
	previous, rejected := filepath.Join(work, previousName), filepath.Join(work, rejectedName)
	if !exists(previous) {
		return nil
	}
	if exists(live) {
		if err := os.RemoveAll(rejected); err != nil {
			return err
		}
		if err := os.Rename(live, rejected); err != nil {
			return err
		}
	}
	return os.Rename(previous, live)
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }
