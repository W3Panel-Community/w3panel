// Package stagingfiles : fichiers copiés de la production vers son Staging (G-451,
// todo_deploiement-git-staging.md, §4 et §6). Le code tourne sous le compte de chaque site
// (commande w3panel-restore-files), jamais en root : Pack lit la production sous son compte et
// écarte ce qui ne doit pas être copié ; Unpack et Swap travaillent sous le compte du Staging.
// Aucun des deux comptes n'ouvre un fichier de l'autre : seul un flux tar passe entre eux.
package stagingfiles

import (
	"archive/tar"
	"bytes"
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
	"unicode"
	"unicode/utf8"
)

// Membres de l'archive : fichiers du site, puis compte rendu.
const (
	filesPrefix  = "site/"
	reportMember = "report.json"
)

// Bornes.
const (
	MaxExcludes   = 50
	maxExcludeLen = 1024
	maxListed     = 200     // noms gardés par liste d'affichage
	maxSecrets    = 10000   // fichiers contenant un mot de passe : liste complète, sinon échec
	maxFolders    = 500     // dossiers proposés à l'exclusion
	memoryFile    = 8 << 20 // au-delà, un fichier est relu au lieu d'être gardé en mémoire
)

// Report : compte rendu d'une copie, ou de l'examen qui la précède (Scan).
type Report struct {
	Files int64 `json:"files"`
	Bytes int64 `json:"bytes"`
	// Env : fichiers .env trouvés, jamais copiés.
	Env []string `json:"env,omitempty"`
	// Secrets : fichiers non copiés parce qu'ils contiennent un mot de passe SQL de la production.
	// Liste complète : Swap garde leur version du Staging.
	Secrets []string `json:"secrets,omitempty"`
	// Unreadable : entrées que le compte du site ne peut pas lire.
	Unreadable []string `json:"unreadable,omitempty"`
	// Links : liens dont la cible sort du site, non créés (Unpack).
	Links []string `json:"links,omitempty"`
	// Omitted : noms non listés au-delà de maxListed.
	Omitted int `json:"omitted,omitempty"`
	// Excludes : dossiers exclus par l'utilisateur.
	Excludes []string `json:"excludes,omitempty"`
	// Folders : dossiers du site, sur deux niveaux (Scan).
	Folders []string `json:"folders,omitempty"`
	// WordPress : la racine web est celle d'un WordPress configuré (Scan).
	WordPress bool `json:"wordpress,omitempty"`
}

func (r *Report) add(list *[]string, name string) {
	if len(*list) >= maxListed {
		r.Omitted++
		return
	}
	*list = append(*list, name)
}

// Request : ce qui est copié. Lue sur l'entrée standard, car elle porte les mots de passe.
type Request struct {
	// Folder : dossier du site sous htdocs ; Root : racine web dans ce dossier.
	Folder   string   `json:"folder"`
	Root     string   `json:"root,omitempty"`
	Excludes []string `json:"excludes,omitempty"`
	// Secrets : mots de passe SQL de la production, cherchés en clair dans chaque fichier.
	Secrets []string `json:"secrets,omitempty"`
	// TargetUser, TargetFolder : compte et dossier du Staging ; un lien absolu vers le dossier de
	// la production y est réécrit (« storage:link » de Laravel).
	TargetUser   string `json:"target_user,omitempty"`
	TargetFolder string `json:"target_folder,omitempty"`
}

// ErrExclude : dossier à exclure refusé.
var ErrExclude = errors.New("invalid folder to exclude")

// ExcludeError : ErrExclude, avec le dossier refusé (vide : plus de MaxExcludes dossiers).
type ExcludeError struct{ Folder string }

func (e *ExcludeError) Error() string {
	if e.Folder == "" {
		return fmt.Sprintf("%v: %d folders at most", ErrExclude, MaxExcludes)
	}
	return fmt.Sprintf("%v: %q", ErrExclude, e.Folder)
}

func (e *ExcludeError) Is(target error) bool { return target == ErrExclude }

// ErrVenv : le dossier du site est lui-même un environnement virtuel Python.
var ErrVenv = errors.New("the site folder is itself a Python virtual environment (pyvenv.cfg): nothing can be copied")

// ErrTooManySecrets : trop de fichiers contiennent un mot de passe de la production.
var ErrTooManySecrets = fmt.Errorf("more than %d files contain the production database password", maxSecrets)

// CleanExcludes contrôle les dossiers à exclure : relatifs au dossier du site, sans « .. », motif
// ni caractère de contrôle, MaxExcludes au plus, jamais le dossier entier. Rend la liste
// nettoyée, sans doublon.
func CleanExcludes(list []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range list {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		switch {
		case len(p) > maxExcludeLen, !utf8.ValidString(p), strings.HasPrefix(p, "/"),
			strings.ContainsAny(p, "*?[]\\"), strings.ContainsFunc(p, unicode.IsControl):
			return nil, &ExcludeError{Folder: p}
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == ".." {
				return nil, &ExcludeError{Folder: p}
			}
		}
		if p = path.Clean(p); p == "." {
			return nil, &ExcludeError{Folder: p}
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > MaxExcludes {
		return nil, &ExcludeError{}
	}
	return out, nil
}

// ValidFolder : nom d'un dossier de site sous htdocs.
func ValidFolder(name string) bool {
	return name != "" && name != "." && name != ".." && len(name) <= 255 && !strings.ContainsAny(name, "/\x00\n\r") && !strings.HasPrefix(name, "-")
}

// envFile : fichier d'environnement, porteur des accès ; ses modèles sont copiés.
func envFile(name string) bool {
	switch name {
	case ".env.example", ".env.sample", ".env.dist":
		return false
	}
	return name == ".env" || strings.HasPrefix(name, ".env.")
}

// venv : dossier contenant pyvenv.cfg ; ses scripts gardent les chemins de la production.
func venv(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, "pyvenv.cfg"))
	return err == nil
}

// filter reconnaît ce qui n'est pas copié et, sur le Staging, ce qui reste en place.
type filter struct{ paths map[string]bool }

func newFilter(paths ...string) filter {
	f := filter{paths: map[string]bool{}}
	for _, p := range paths {
		f.paths[p] = true
	}
	return f
}

// skips : l'entrée rel (chemin relatif au dossier du site) de full n'est pas copiée.
func (f filter) skips(rel, full string, dir bool) bool {
	name := path.Base(rel)
	return f.paths[rel] || name == ".git" || name == ".claude" || name == "wp-config.php" || envFile(name) || (dir && venv(full))
}

// siteDir : dossier du site, qui doit être un vrai dossier.
func siteDir(home, folder string) (string, error) {
	if !ValidFolder(folder) {
		return "", fmt.Errorf("invalid site folder %q", folder)
	}
	dir := filepath.Join(home, "htdocs", folder)
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a folder", dir)
	}
	return dir, nil
}

// walk parcourt les entrées copiées du dossier dir. Entrée disparue pendant le parcours : ignorée ;
// illisible : signalée.
func walk(dir string, f filter, rep *Report, fn func(rel, full string, fi fs.FileInfo) error) error {
	if venv(dir) {
		return ErrVenv
	}
	return filepath.WalkDir(dir, func(full string, d fs.DirEntry, err error) error {
		if full == dir {
			return err
		}
		rel, rerr := filepath.Rel(dir, full)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				rep.add(&rep.Unreadable, rel)
			}
			return nil
		}
		if f.skips(rel, full, d.IsDir()) {
			if envFile(path.Base(rel)) {
				rep.add(&rep.Env, rel)
			}
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		fi, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		return fn(rel, full, fi)
	})
}

// Scan examine le dossier du site sans rien copier : taille, fichiers .env et dossiers. Le
// contenu des fichiers n'est pas lu.
func Scan(home string, req Request) (*Report, error) {
	dir, err := siteDir(home, req.Folder)
	if err != nil {
		return nil, err
	}
	excludes, err := CleanExcludes(req.Excludes)
	if err != nil {
		return nil, err
	}
	rep := &Report{Excludes: excludes}
	if root := filepath.Join(dir, req.Root); req.Root == "" || filepath.IsLocal(req.Root) {
		rep.WordPress = exists(filepath.Join(root, "wp-config.php")) && exists(filepath.Join(root, "wp-includes", "version.php"))
	}
	err = walk(dir, newFilter(excludes...), rep, func(rel, _ string, fi fs.FileInfo) error {
		switch {
		case fi.IsDir():
			if strings.Count(rel, "/") < 2 && len(rep.Folders) < maxFolders && utf8.ValidString(rel) {
				rep.Folders = append(rep.Folders, rel)
			}
		case fi.Mode().IsRegular():
			rep.Files++
			rep.Bytes += fi.Size()
		}
		return nil
	})
	return rep, err
}

// Pack écrit sur w l'archive tar du dossier du site : ses fichiers, puis le compte rendu, dont la
// présence prouve que la lecture est allée au bout.
func Pack(w io.Writer, home, user string, req Request) error {
	dir, err := siteDir(home, req.Folder)
	if err != nil {
		return err
	}
	if !ValidFolder(req.TargetFolder) || req.TargetUser == "" {
		return errors.New("missing target of the copy")
	}
	excludes, err := CleanExcludes(req.Excludes)
	if err != nil {
		return err
	}
	from := path.Join("/home", user, "htdocs", req.Folder)
	to := path.Join("/home", req.TargetUser, "htdocs", req.TargetFolder)
	secrets := newNeedles(req.Secrets)
	rep := &Report{Excludes: excludes}
	tw := tar.NewWriter(w)
	err = walk(dir, newFilter(excludes...), rep, func(rel, full string, fi fs.FileInfo) error {
		switch {
		case fi.IsDir():
			return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: filesPrefix + rel + "/", Mode: int64(fi.Mode().Perm()), ModTime: fi.ModTime()})
		case fi.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(full)
			if err != nil {
				return nil // disparu ou remplacé
			}
			if t := path.Clean(target); path.IsAbs(target) && (t == from || strings.HasPrefix(t, from+"/")) {
				target = to + strings.TrimPrefix(t, from)
			}
			return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: filesPrefix + rel, Linkname: target, Mode: 0o777, ModTime: fi.ModTime()})
		case fi.Mode().IsRegular():
			return packFile(tw, rel, full, secrets, rep)
		}
		return nil // socket, tube, périphérique : rien à copier
	})
	if err != nil {
		return err
	}
	b, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: reportMember, Mode: 0o600, Size: int64(len(b))}); err != nil {
		return err
	}
	if _, err := tw.Write(b); err != nil {
		return err
	}
	return tw.Close()
}

// packFile ajoute un fichier, sauf s'il contient un mot de passe de la production.
func packFile(tw *tar.Writer, rel, full string, secrets needles, rep *Report) error {
	f, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		rep.add(&rep.Unreadable, rel)
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return nil // remplacé pendant le parcours
	}
	var body io.Reader
	size := fi.Size()
	var found bool
	if size <= memoryFile {
		b, err := io.ReadAll(io.LimitReader(f, memoryFile+1))
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		found, body, size = secrets.in(b), bytes.NewReader(b), int64(len(b))
	} else {
		if found, err = secrets.inReader(f); err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		body = f
	}
	if found {
		if len(rep.Secrets) >= maxSecrets {
			return ErrTooManySecrets
		}
		rep.Secrets = append(rep.Secrets, rel)
		return nil
	}
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: filesPrefix + rel, Mode: int64(fi.Mode().Perm()), Size: size, ModTime: fi.ModTime()}); err != nil {
		return err
	}
	n, err := io.CopyN(tw, body, size)
	if errors.Is(err, io.EOF) { // raccourci pendant la lecture : complété par des octets nuls, comme tar
		_, err = io.CopyN(tw, zeros{}, size-n)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", rel, err)
	}
	rep.Files++
	rep.Bytes += size
	return nil
}

// zeros : suite d'octets nuls.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// needles : textes cherchés dans les fichiers.
type needles struct {
	list [][]byte
	max  int
}

func newNeedles(texts []string) needles {
	var n needles
	for _, t := range texts {
		if t != "" {
			n.list = append(n.list, []byte(t))
			n.max = max(n.max, len(t))
		}
	}
	return n
}

func (n needles) in(b []byte) bool {
	for _, t := range n.list {
		if bytes.Contains(b, t) {
			return true
		}
	}
	return false
}

// inReader cherche dans un fichier lu par blocs, chacun repris avec la fin du précédent.
func (n needles) inReader(r io.Reader) (bool, error) {
	if n.max == 0 {
		return false, nil
	}
	buf := make([]byte, 1<<20+n.max)
	kept := 0
	for {
		got, err := io.ReadFull(r, buf[kept:])
		if n.in(buf[:kept+got]) {
			return true, nil
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		kept = copy(buf, buf[kept+got-(n.max-1):kept+got])
	}
}
