package panel

// Fichiers d'un site prêtés au point d'entrée d'un module (module.EndpointHost.Files, lot M3 du
// module MCP, G-416) : le gestionnaire de fichiers du panneau, enfermé dans
// /home/<compte>/htdocs (décision D1) au lieu de /home/<compte>. Tout est lancé sous le compte
// Linux du site ; chemins découpés et contrôlés, chemin réel vérifié sous la racine.

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/filemanager"
	"w3panel/internal/module"
)

// moduleFilesMax : taille maximale d'un fichier lu ou écrit par un module (D4 : 8 Mio).
const moduleFilesMax = 8 << 20

// siteFiles : module.SiteFiles d'un site.
type siteFiles struct {
	fm *filemanager.Manager
	j  filemanager.Jail
	// served : composants du dossier servi par le site, relatif à la racine (RootDirectory :
	// « www.exemple.com », « www.exemple.com/public ») ; lui, ses parents et la racine sont
	// protégés (G-420).
	served []string
}

func (h *endpointHost) Files(s module.SiteRef) (module.SiteFiles, error) {
	j, err := filemanager.NewJail(s.User)
	if err != nil {
		return nil, err
	}
	if h.p.ModuleHomeRoot != "" {
		j.Home = h.p.ModuleHomeRoot + "/" + s.User
	}
	j.Home += "/htdocs"
	fm := h.p.fileManager()
	if fm.MaxTransfer <= 0 || fm.MaxTransfer > moduleFilesMax {
		fm.MaxTransfer = moduleFilesMax
	}
	return &siteFiles{fm: fm, j: j, served: servedParts(s.RootDirectory)}, nil
}

// servedParts : composants du dossier servi ; s'arrête à un composant invalide (« .. »).
func servedParts(root string) []string {
	var parts []string
	for _, c := range strings.Split(root, "/") {
		if c == "" || c == "." {
			continue
		}
		if _, err := filemanager.ValidateName(c); err != nil || c == ".." {
			break
		}
		parts = append(parts, c)
	}
	return parts
}

// errProtected : dossier protégé du site (G-420).
var errProtected = &module.FileError{Code: module.FileProtected,
	Message: "This is the root directory of the website: it cannot be deleted, renamed or have its permissions changed."}

// protected : real (chemin réel) est la racine, le dossier servi ou l'un de ses parents. Les
// chemins protégés sont recalculés à chaque appel, sous leur forme écrite et résolue (un dossier
// servi qui serait un lien protège aussi sa cible) ; un chemin réel venu par un lien (« /a » vers
// « / », puis « /a/www.exemple.com ») est donc reconnu.
func (f *siteFiles) protected(ctx context.Context, real string) (bool, error) {
	home, err := f.fm.Resolve(ctx, f.j, "/", true)
	if err != nil {
		return false, fileError(err)
	}
	if real == home {
		return true, nil
	}
	for i := range f.served {
		rel := strings.Join(f.served[:i+1], "/")
		if real == home+"/"+rel {
			return true, nil
		}
		if r, err := f.fm.Resolve(ctx, f.j, id("/"+rel), true); err == nil && r == real {
			return true, nil
		}
	}
	return false, nil
}

// refuseProtected : erreur si l'entrée path (sans suivre son dernier lien) est protégée.
func (f *siteFiles) refuseProtected(ctx context.Context, t filemanager.Target) error {
	if t.IsRoot() {
		return errProtected
	}
	real, err := f.fm.Resolve(ctx, f.j, id(t.ID), false)
	if err != nil {
		return fileError(err)
	}
	if p, err := f.protected(ctx, real); err != nil {
		return err
	} else if p {
		return errProtected
	}
	return nil
}

// fileError : erreur du gestionnaire de fichiers traduite pour le module (message sans chemin).
func fileError(err error) error {
	if err == nil {
		return nil
	}
	var fe *module.FileError
	if errors.As(err, &fe) {
		return err
	}
	code := module.FileFailed
	switch {
	case errors.Is(err, filemanager.ErrInvalidPath):
		code = module.FileInvalidPath
	case errors.Is(err, filemanager.ErrInvalidName):
		code = module.FileInvalidName
	case errors.Is(err, filemanager.ErrInvalidMode):
		code = module.FileInvalidMode
	case errors.Is(err, filemanager.ErrNotFound):
		code = module.FileNotFound
	case errors.Is(err, filemanager.ErrAlreadyExists):
		code = module.FileAlreadyExists
	case errors.Is(err, filemanager.ErrTooLarge):
		code = module.FileTooLarge
	case errors.Is(err, filemanager.ErrInfected):
		return &module.FileError{Code: module.FileInfected, Message: string(filemanager.ErrInfected)}
	}
	var fme filemanager.Error
	if errors.As(err, &fme) {
		return &module.FileError{Code: code, Message: string(fme)}
	}
	return &module.FileError{Code: module.FileFailed, Message: string(filemanager.ErrFailed)}
}

// id : chemin du module en identifiant du gestionnaire. Le gestionnaire décode les entités HTML
// des identifiants venus du navigateur : le chemin est encodé avant, pour qu'un nom qui en
// contient (« a&amp;b ») reste lui-même.
func id(path string) string { return filemanager.HTMLEscape(path) }

// target : chemin analysé (« .. », caractères de contrôle et longueurs refusés).
func target(path string) (filemanager.Target, error) {
	t, err := filemanager.ParseTarget(id(path))
	return t, fileError(err)
}

func fileInfo(i filemanager.Info) module.FileInfo {
	return module.FileInfo{Name: i.Name, Path: i.ID, Dir: i.Dir, Link: i.Link, Size: i.Size, Modified: time.Unix(i.MTime, 0).UTC(), Mode: i.Mode}
}

func (f *siteFiles) MaxSize() int { return f.fm.MaxTransfer }

func (f *siteFiles) List(ctx context.Context, dir string, limit int) ([]module.FileInfo, bool, error) {
	list, err := f.fm.List(ctx, f.j, id(dir))
	if err != nil {
		return nil, false, fileError(err)
	}
	more := false
	if limit > 0 && len(list) > limit {
		list, more = list[:limit], true
	}
	out := make([]module.FileInfo, 0, len(list))
	for _, i := range list {
		out = append(out, fileInfo(i))
	}
	return out, more, nil
}

func (f *siteFiles) Stat(ctx context.Context, path string) (module.FileInfo, error) {
	i, err := f.fm.Stat(ctx, f.j, id(path))
	if err != nil {
		return module.FileInfo{}, fileError(err)
	}
	return fileInfo(i), nil
}

func (f *siteFiles) Read(ctx context.Context, path string) ([]byte, error) {
	i, err := f.Stat(ctx, path)
	if err != nil {
		return nil, err
	}
	if i.Dir {
		return nil, &module.FileError{Code: module.FileIsDirectory, Message: "This is a directory."}
	}
	c, err := f.fm.Read(ctx, f.j, id(path))
	if err != nil {
		return nil, fileError(err)
	}
	return c.Data, nil
}

// Write : l'envoi du gestionnaire (antivirus, dossiers manquants créés, lien final contrôlé),
// depuis la racine ; un dossier à la place du fichier est refusé.
func (f *siteFiles) Write(ctx context.Context, path string, data []byte) error {
	t, err := target(path)
	if err != nil {
		return err
	}
	if t.IsRoot() {
		return &module.FileError{Code: module.FileInvalidPath, Message: string(filemanager.ErrInvalidPath)}
	}
	if i, err := f.Stat(ctx, path); err == nil && i.Dir {
		return &module.FileError{Code: module.FileIsDirectory, Message: "This is a directory."}
	}
	_, err = f.fm.Upload(ctx, f.j, "/", strings.TrimPrefix(t.ID, "/"), data)
	return fileError(err)
}

func (f *siteFiles) MakeDir(ctx context.Context, path string) error {
	t, err := target(path)
	if err != nil {
		return err
	}
	if t.IsRoot() {
		return &module.FileError{Code: module.FileAlreadyExists, Message: string(filemanager.ErrAlreadyExists)}
	}
	_, err = f.fm.MakeDir(ctx, f.j, id(t.Parent().ID), t.Name())
	return fileError(err)
}

// Move : renommage dans le même dossier ; sinon déplacement, puis renommage si le nom change
// (deux étapes : si la seconde échoue, l'entrée reste déplacée sous son ancien nom, et l'erreur
// le dit).
func (f *siteFiles) Move(ctx context.Context, from, to string) error {
	src, err := target(from)
	if err != nil {
		return err
	}
	dst, err := target(to)
	if err != nil {
		return err
	}
	if err := f.refuseProtected(ctx, src); err != nil {
		return err
	}
	if dst.IsRoot() {
		return &module.FileError{Code: module.FileInvalidPath, Message: string(filemanager.ErrInvalidPath)}
	}
	if src.Parent().ID == dst.Parent().ID {
		_, err := f.fm.Rename(ctx, f.j, id(src.ID), dst.Name())
		return fileError(err)
	}
	if _, err := filemanager.ValidateName(dst.Name()); err != nil {
		return fileError(err)
	}
	// Destination prise : refusé avant toute étape (sinon l'entrée serait déplacée, puis le
	// renommage refusé).
	if _, err := f.fm.Stat(ctx, f.j, id(dst.ID)); err == nil {
		return fileError(filemanager.ErrAlreadyExists)
	}
	if _, err := f.fm.Move(ctx, f.j, id(src.ID), id(dst.Parent().ID)); err != nil {
		return fileError(err)
	}
	if src.Name() == dst.Name() {
		return nil
	}
	moved := dst.Parent().Child(src.Name())
	if _, err := f.fm.Rename(ctx, f.j, id(moved.ID), dst.Name()); err != nil {
		fe, _ := fileError(err).(*module.FileError)
		return &module.FileError{Code: fe.Code, Message: "Moved to " + moved.ID + ", but not renamed: " + fe.Message}
	}
	return nil
}

func (f *siteFiles) Delete(ctx context.Context, path string, recursive bool) error {
	t, err := target(path)
	if err != nil {
		return err
	}
	i, err := f.Stat(ctx, path)
	if err != nil {
		return err
	}
	if err := f.refuseProtected(ctx, t); err != nil {
		return err
	}
	if i.Dir && !i.Link && !recursive {
		list, err := f.fm.List(ctx, f.j, id(t.ID))
		if err != nil {
			return fileError(err)
		}
		if len(list) > 0 {
			return &module.FileError{Code: module.FileNotEmpty, Message: "The directory is not empty: set recursive to delete it with its content."}
		}
	}
	_, err = f.fm.Delete(ctx, f.j, id(t.ID))
	return fileError(err)
}

// Chmod : une seule entrée (lien suivi, cible sous la racine), seulement à la baisse, jamais un
// dossier protégé (G-420). Le gestionnaire de fichiers du panneau reste récursif et libre.
func (f *siteFiles) Chmod(ctx context.Context, path, mode string) error {
	m, err := filemanager.ValidateMode(mode)
	if err != nil {
		return fileError(err)
	}
	want, err := strconv.ParseUint(m, 8, 32)
	if err != nil {
		return fileError(filemanager.ErrInvalidMode)
	}
	err = f.fm.ChmodEntry(ctx, f.j, id(path), m, func(real string, current uint32) error {
		if p, err := f.protected(ctx, real); err != nil {
			return err
		} else if p {
			return errProtected
		}
		if uint32(want)&^current != 0 {
			return &module.FileError{Code: module.FilePermissionsRaise,
				Message: fmt.Sprintf("Permissions can only be lowered: current mode %04o.", current)}
		}
		return nil
	})
	return fileError(err)
}
