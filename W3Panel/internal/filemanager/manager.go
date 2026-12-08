package filemanager

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/system"
)

const (
	longTimeout    = 600 * time.Second  // copie, droits, archive (600 s dans le PHP)
	extractTimeout = 3600 * time.Second // extraction (3600 s dans le PHP)
)

// Manager : opérations, toutes exécutées sous l'utilisateur du site.
type Manager struct {
	Run         system.Runner
	MaxTransfer int // taille maximale d'un fichier chargé, lu ou téléchargé (octets)
	Log         *slog.Logger
	// Scanner : analyse antivirus des envois avant leur écriture (G-223) ; nil : aucune.
	Scanner Scanner
}

// Scanner : antivirus des envois (antivirus.UploadScanner). ScanUpload rend la signature
// trouvée dans content, ou "" (rien trouvé ou pas analysé).
type Scanner interface {
	ScanUpload(ctx context.Context, user string, content []byte) string
}

// InfectedError : envoi refusé par l'antivirus (G-223) ; rien n'a été écrit. Se compare à
// ErrInfected (errors.Is, errors.As).
type InfectedError struct{ Signature string }

func (e *InfectedError) Error() string { return string(ErrInfected) }
func (e *InfectedError) Unwrap() error { return ErrInfected }

// transferLimit renvoie la taille maximale d'un transfert (réglage ou valeur par défaut).
func (m *Manager) transferLimit() int {
	if m.MaxTransfer <= 0 {
		return DefaultMaxTransfer
	}
	return m.MaxTransfer
}

// Jail : racine autorisée /home/<utilisateur>, sous l'identité duquel tout s'exécute.
type Jail struct{ User, Home string }

// NewJail renvoie la racine du compte user ; refuse (ErrInvalidPath) un nom vide, root,
// wpanel, un nom de plus de 32 octets ou contenant « / », une espace ou NUL.
func NewJail(user string) (Jail, error) {
	if user == "" || user == "root" || user == "wpanel" || strings.ContainsAny(user, "/ \x00") || len(user) > 32 {
		return Jail{}, ErrInvalidPath
	}
	return Jail{User: user, Home: HomeRoot + "/" + user}, nil
}

// commandAs construit une commande lancée sous l'utilisateur du site.
func (m *Manager) commandAs(j Jail, prog string, timeout time.Duration, args ...string) system.Cmd {
	return system.Cmd{Name: "gestionnaire de fichiers : " + prog[strings.LastIndexByte(prog, '/')+1:], Program: prog, Args: args, As: j.User, Timeout: timeout}
}

// wrapFailure journalise une commande en échec et la remplace par une erreur générique.
func (m *Manager) wrapFailure(err error) error {
	if m.Log != nil {
		m.Log.Warn("gestionnaire de fichiers : commande en échec", "erreur", err)
	}
	return ErrFailed
}

// run lance une commande et traduit son échec en erreur du gestionnaire.
func (m *Manager) run(ctx context.Context, c system.Cmd) (system.Result, error) {
	res, err := m.Run.Run(ctx, c)
	if err != nil {
		return res, m.wrapFailure(err)
	}
	return res, nil
}

// exitFailure : la commande s'est terminée avec un code non nul (fichier absent…).
func exitFailure(err error) bool {
	var se *system.Error
	return errors.As(err, &se) && se.Code > 0 && !se.TimedOut
}

// resolve : chemins existants résolus (realpath -e -z, sous l'utilisateur du site), chacun
// dans la racine résolue.
func (m *Manager) resolve(ctx context.Context, j Jail, paths []string) ([]string, error) {
	args := append([]string{"-e", "-z", "--", j.Home}, paths...)
	res, err := m.Run.Run(ctx, m.commandAs(j, system.ProgRealpath, system.DefaultTimeout, args...))
	if err != nil {
		if exitFailure(err) {
			return nil, ErrNotFound
		}
		return nil, m.wrapFailure(err)
	}
	var items []string
	for _, s := range strings.Split(string(res.Stdout), "\x00") {
		if s != "" {
			items = append(items, s)
		}
	}
	if len(items) == 0 {
		return nil, ErrFailed
	}
	home := items[0]
	if !strings.HasPrefix(home, "/") || len(splitPath(home)) < 2 {
		return nil, ErrInvalidPath
	}
	resolved := items[1:]
	if len(resolved) != len(paths) {
		return nil, ErrFailed
	}
	for _, p := range resolved {
		if !IsWithin(home, p) {
			return nil, ErrInvalidPath
		}
	}
	return resolved, nil
}

// resolveOne résout un chemin (realpath) et vérifie qu'il reste dans le dossier du site.
func (m *Manager) resolveOne(ctx context.Context, j Jail, p string) (string, error) {
	r, err := m.resolve(ctx, j, []string{p})
	if err != nil {
		return "", err
	}
	return r[0], nil
}

// contentPath : chemin complet résolu (lien suivi).
func (m *Manager) contentPath(ctx context.Context, j Jail, t Target) (string, error) {
	return m.resolveOne(ctx, j, t.path(j.Home))
}

// entryPath : parent résolu + dernier composant (un lien n'est pas suivi).
func (m *Manager) entryPath(ctx context.Context, j Jail, t Target) (string, error) {
	if t.IsRoot() {
		return "", ErrInvalidPath
	}
	parent, err := m.contentPath(ctx, j, t.Parent())
	if err != nil {
		return "", err
	}
	return parent + "/" + t.Name(), nil
}

// exists indique si le chemin existe (un lien cassé compte comme existant).
func (m *Manager) exists(ctx context.Context, j Jail, p string) (bool, error) {
	c := m.commandAs(j, system.ProgTest, system.DefaultTimeout, "-e", p, "-o", "-L", p)
	c.OKCodes = []int{0, 1}
	res, err := m.run(ctx, c)
	if err != nil {
		return false, err
	}
	return res.Code == 0, nil
}

// listRaw liste le contenu brut d'un dossier (find).
func (m *Manager) listRaw(ctx context.Context, j Jail, dir string) ([]RawEntry, error) {
	c := m.commandAs(j, system.ProgFind, system.LongTimeout, "-P", dir, "-mindepth", "1", "-maxdepth", "1", "-printf", entryFormat)
	c.OKCodes, c.MaxOutput = []int{0, 1}, listMaxOutput
	res, err := m.run(ctx, c)
	if err != nil {
		return nil, err
	}
	return ParseEntries(string(res.Stdout)), nil
}

// stat décrit une entrée sans suivre un lien (ok : elle existe et a pu être lue).
func (m *Manager) stat(ctx context.Context, j Jail, p string) (RawEntry, bool) {
	c := m.commandAs(j, system.ProgFind, system.DefaultTimeout, "-P", p, "-maxdepth", "0", "-printf", entryFormat)
	c.OKCodes = []int{0, 1}
	res, err := m.Run.Run(ctx, c)
	if err != nil {
		return RawEntry{}, false
	}
	e := ParseEntries(string(res.Stdout))
	if len(e) == 0 {
		return RawEntry{}, false
	}
	return e[0], true
}

// entryAfter décrit l'entrée après une opération (repli sur une description minimale).
func (m *Manager) entryAfter(ctx context.Context, j Jail, p string, t Target, isDir bool) Entry {
	if r, ok := m.stat(ctx, j, p); ok {
		return fileEntry(r, t.ID)
	}
	return fallbackEntry(t.Name(), t.ID, isDir)
}

// Folders : sous-dossiers directs (liens vers un dossier compris), triés par nom.
func (m *Manager) Folders(ctx context.Context, j Jail, id string) ([]Entry, error) {
	t, err := ParseTarget(id)
	if err != nil {
		return nil, err
	}
	dir, err := m.contentPath(ctx, j, t)
	if err != nil {
		return nil, err
	}
	raw, err := m.listRaw(ctx, j, dir)
	if err != nil {
		return nil, err
	}
	out := []Entry{}
	for _, r := range raw {
		if r.IsDir() {
			out = append(out, folderEntry(r, joinID(t.ID, r.Name)))
		}
	}
	sortFolders(out)
	return out, nil
}

// DirsCommand : nom de la commande de Dirs (lecture seule).
const DirsCommand = "gestionnaire de fichiers : dossiers"

// Dirs : vrais dossiers sous <dossier du site>/rel, sur depth niveaux (liens et dossiers cachés
// exclus, ni suivis ni parcourus ; rel lui-même peut être un lien), en chemins relatifs à rel, triés ; au plus limit. Lus sous le
// compte du site (G-406 : dossier de travail d'une action personnalisée).
func (m *Manager) Dirs(ctx context.Context, j Jail, rel string, depth, limit int) ([]string, error) {
	t, err := ParseTarget(rel)
	if err != nil || t.IsRoot() || depth < 1 {
		return nil, ErrInvalidPath
	}
	c := m.commandAs(j, system.ProgFind, system.DefaultTimeout, "-H", t.path(j.Home), "-mindepth", "1", "-maxdepth", strconv.Itoa(depth),
		"-name", ".*", "-prune", "-o", "-type", "d", "-printf", `%P\0`)
	c.Name = DirsCommand
	c.OKCodes, c.MaxOutput = []int{0, 1}, listMaxOutput
	res, err := m.run(ctx, c)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 && len(res.Stdout) == 0 { // rel absent ou illisible (un sous-dossier illisible : code 1 aussi)
		return nil, ErrInvalidPath
	}
	out := []string{}
	for _, d := range strings.Split(string(res.Stdout), "\x00") {
		if d != "" && !hasControl(d) {
			out = append(out, d)
		}
	}
	// Ordre de l'arbre : un dossier, puis ses sous-dossiers, avant son voisin « a-b ».
	sort.Slice(out, func(a, b int) bool {
		return strings.ReplaceAll(out[a], "/", "\x00") < strings.ReplaceAll(out[b], "/", "\x00")
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Files : contenu d'un dossier (dossiers d'abord, ordre naturel), ou recherche récursive par
// nom limitée à SearchLimit résultats.
func (m *Manager) Files(ctx context.Context, j Jail, id, search string) ([]Entry, error) {
	t, err := ParseTarget(id)
	if err != nil {
		return nil, err
	}
	dir, err := m.contentPath(ctx, j, t)
	if err != nil {
		return nil, err
	}
	search = strings.TrimSpace(search)
	var raw []RawEntry
	if search == "" {
		if raw, err = m.listRaw(ctx, j, dir); err != nil {
			return nil, err
		}
	} else {
		if hasControl(search) || len(search) > maxNameLen {
			return nil, ErrInvalidName
		}
		c := m.commandAs(j, system.ProgFind, longTimeout, "-P", dir, "-mindepth", "1", "-iname", "*"+globEscape(search)+"*", "-printf", searchFormat)
		c.OKCodes, c.MaxOutput = []int{0, 1}, listMaxOutput
		res, err := m.run(ctx, c)
		if err != nil {
			return nil, err
		}
		raw = ParseEntries(string(res.Stdout))
		if len(raw) > SearchLimit {
			raw = raw[:SearchLimit]
		}
	}
	var dirs, files []RawEntry
	for _, r := range raw {
		if r.IsDir() {
			dirs = append(dirs, r)
		} else {
			files = append(files, r)
		}
	}
	sortRaw := func(l []RawEntry) {
		for i := 1; i < len(l); i++ {
			for k := i; k > 0 && NaturalLess(l[k].Name, l[k-1].Name); k-- {
				l[k], l[k-1] = l[k-1], l[k]
			}
		}
	}
	sortRaw(dirs)
	sortRaw(files)
	out := []Entry{}
	for _, r := range append(dirs, files...) {
		out = append(out, fileEntry(r, joinID(t.ID, r.Name)))
	}
	return out, nil
}

// Content : fichier lu.
type Content struct {
	Name string
	Data []byte
}

// Read lit un fichier (lien suivi) par base64 sous l'utilisateur du site (binaire intact) ;
// ErrTooLarge au-delà de MaxTransfer.
func (m *Manager) Read(ctx context.Context, j Jail, id string) (*Content, error) {
	t, err := ParseTarget(id)
	if err != nil {
		return nil, err
	}
	if t.IsRoot() {
		return nil, ErrInvalidPath
	}
	p, err := m.contentPath(ctx, j, t)
	if err != nil {
		return nil, err
	}
	limit := (m.transferLimit() + 2) / 3 * 4
	c := m.commandAs(j, system.ProgBase64, longTimeout, "-w", "0", "--", p)
	c.MaxOutput = limit + 4
	res, err := m.run(ctx, c)
	if err != nil {
		return nil, err
	}
	out := strings.TrimSpace(string(res.Stdout))
	if res.Truncated || len(out) > limit {
		return nil, ErrTooLarge
	}
	data, err := base64.StdEncoding.DecodeString(out)
	if err != nil {
		return nil, ErrFailed
	}
	// La longueur en base64 laisse passer jusqu'à deux octets de trop (G-369).
	if len(data) > m.transferLimit() {
		return nil, ErrTooLarge
	}
	return &Content{Name: t.Name(), Data: data}, nil
}

// writeBytes écrit un fichier sous l'utilisateur du site (dd, contenu passé sur l'entrée
// standard) ; un fichier existant est écrasé.
func (m *Manager) writeBytes(ctx context.Context, j Jail, p string, content []byte) error {
	c := m.commandAs(j, system.ProgDd, longTimeout, "of="+p, "bs=1M", "status=none")
	c.Stdin = content
	if c.Stdin == nil {
		c.Stdin = []byte{}
	}
	_, err := m.run(ctx, c)
	return err
}

// Write remplace le contenu d'un fichier existant (text en POST) ; ErrTooLarge au-delà de
// MaxTransfer.
func (m *Manager) Write(ctx context.Context, j Jail, id string, content []byte) (Entry, error) {
	t, err := ParseTarget(id)
	if err != nil {
		return Entry{}, err
	}
	if t.IsRoot() {
		return Entry{}, ErrInvalidPath
	}
	if len(content) > m.transferLimit() {
		return Entry{}, ErrTooLarge
	}
	p, err := m.contentPath(ctx, j, t)
	if err != nil {
		return Entry{}, err
	}
	if err := m.writeBytes(ctx, j, p, content); err != nil {
		return Entry{}, err
	}
	return m.entryAfter(ctx, j, p, t, false), nil
}

// ActionResult : réponse d'un renommage ou d'un changement de droits.
type ActionResult struct {
	Invalid     bool    `json:"invalid"`
	Error       string  `json:"error"`
	ID          string  `json:"id"`
	Permissions *string `json:"permissions,omitempty"`
}

// okResult construit la réponse de succès d'une action.
func okResult(id string) ActionResult { return ActionResult{ID: HTMLEscape(id)} }

// parentOf renvoie le dossier parent d'un chemin.
func parentOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}

// Rename : dans le même dossier ; n'écrase rien (ErrAlreadyExists).
func (m *Manager) Rename(ctx context.Context, j Jail, id, name string) (ActionResult, error) {
	t, err := ParseTarget(id)
	if err != nil {
		return ActionResult{}, err
	}
	if name, err = ValidateName(name); err != nil {
		return ActionResult{}, err
	}
	src, err := m.entryPath(ctx, j, t)
	if err != nil {
		return ActionResult{}, err
	}
	renamed := t.Parent().Child(name)
	dst := parentOf(src) + "/" + name
	if dst == src {
		return okResult(renamed.ID), nil
	}
	if ok, err := m.exists(ctx, j, src); err != nil {
		return ActionResult{}, err
	} else if !ok {
		return ActionResult{}, ErrNotFound
	}
	if ok, err := m.exists(ctx, j, dst); err != nil {
		return ActionResult{}, err
	} else if ok {
		return ActionResult{}, ErrAlreadyExists
	}
	if _, err := m.run(ctx, m.commandAs(j, system.ProgMv, system.DefaultTimeout, "-n", "-T", "--", src, dst)); err != nil {
		return ActionResult{}, err
	}
	return okResult(renamed.ID), nil
}

// Delete : récursive pour un dossier ; un lien est supprimé, pas sa cible ; jamais la racine.
func (m *Manager) Delete(ctx context.Context, j Jail, id string) (ActionResult, error) {
	t, err := ParseTarget(id)
	if err != nil {
		return ActionResult{}, err
	}
	p, err := m.entryPath(ctx, j, t)
	if err != nil {
		return ActionResult{}, err
	}
	if ok, err := m.exists(ctx, j, p); err != nil {
		return ActionResult{}, err
	} else if !ok {
		return ActionResult{}, ErrNotFound
	}
	if _, err := m.run(ctx, m.commandAs(j, system.ProgRm, longTimeout, "-rf", "--", p)); err != nil {
		return ActionResult{}, err
	}
	return okResult(""), nil
}

// Upload : fichier dans le dossier id ; relative (upload_fullpath) peut contenir des
// sous-dossiers, créés au besoin ; un fichier existant est remplacé (comme le PHP). Avec un
// Scanner, un contenu détecté par l'antivirus est refusé (*InfectedError), rien n'est écrit.
func (m *Manager) Upload(ctx context.Context, j Jail, id, relative string, content []byte) (Entry, error) {
	dt, err := ParseTarget(id)
	if err != nil {
		return Entry{}, err
	}
	if len(content) > m.transferLimit() {
		return Entry{}, ErrTooLarge
	}
	parts := splitPath(relative)
	if len(parts) == 0 {
		return Entry{}, ErrInvalidName
	}
	for _, p := range parts {
		if _, err := ValidateName(p); err != nil {
			return Entry{}, err
		}
	}
	fileName, subdirs := parts[len(parts)-1], parts[:len(parts)-1]
	dir, err := m.contentPath(ctx, j, dt)
	if err != nil {
		return Entry{}, err
	}
	// Antivirus (G-223) : analysé avant toute écriture, sous-dossiers compris.
	if m.Scanner != nil {
		if sig := m.Scanner.ScanUpload(ctx, j.User, content); sig != "" {
			return Entry{}, &InfectedError{Signature: sig}
		}
	}
	t := dt
	if len(subdirs) > 0 {
		wanted := dir + "/" + strings.Join(subdirs, "/")
		if _, err := m.run(ctx, m.commandAs(j, system.ProgMkdir, system.DefaultTimeout, "-p", "--", wanted)); err != nil {
			return Entry{}, err
		}
		// Un composant existant peut être un lien : la destination est revérifiée.
		if dir, err = m.resolveOne(ctx, j, wanted); err != nil {
			return Entry{}, err
		}
		for _, s := range subdirs {
			t = t.Child(s)
		}
	}
	file := dir + "/" + fileName
	t = t.Child(fileName)
	// Fichier existant : c'est peut-être un lien, que dd suivrait. Sa cible doit exister et
	// rester dans la racine ; un lien cassé est refusé (dd créerait sa cible, où qu'elle soit).
	if ok, err := m.exists(ctx, j, file); err != nil {
		return Entry{}, err
	} else if ok {
		if _, err := m.resolveOne(ctx, j, file); err != nil {
			return Entry{}, err
		}
	}
	if err := m.writeBytes(ctx, j, file, content); err != nil {
		return Entry{}, err
	}
	return m.entryAfter(ctx, j, file, t, false), nil
}

// MakeFile crée un fichier vide ; un nom déjà pris est refusé (le PHP mettait la date à jour).
func (m *Manager) MakeFile(ctx context.Context, j Jail, id, name string) (Entry, error) {
	return m.createEntry(ctx, j, id, name, false)
}

// MakeDir crée un dossier.
func (m *Manager) MakeDir(ctx context.Context, j Jail, id, name string) (Entry, error) {
	return m.createEntry(ctx, j, id, name, true)
}

// createEntry crée un fichier vide ou un dossier ; un nom déjà pris est refusé.
func (m *Manager) createEntry(ctx context.Context, j Jail, id, name string, dir bool) (Entry, error) {
	parent, err := ParseTarget(id)
	if err != nil {
		return Entry{}, err
	}
	if name, err = ValidateName(name); err != nil {
		return Entry{}, err
	}
	base, err := m.contentPath(ctx, j, parent)
	if err != nil {
		return Entry{}, err
	}
	p := base + "/" + name
	if ok, err := m.exists(ctx, j, p); err != nil {
		return Entry{}, err
	} else if ok {
		return Entry{}, ErrAlreadyExists
	}
	prog := system.ProgTouch
	if dir {
		prog = system.ProgMkdir
	}
	if _, err := m.run(ctx, m.commandAs(j, prog, system.DefaultTimeout, "--", p)); err != nil {
		return Entry{}, err
	}
	return m.entryAfter(ctx, j, p, parent.Child(name), dir), nil
}

// Copy : copie dans le dossier to sous <nom>_copy[.ext] (cp -a : liens copiés comme liens).
func (m *Manager) Copy(ctx context.Context, j Jail, id, to string) (Entry, error) {
	st, err := ParseTarget(id)
	if err != nil {
		return Entry{}, err
	}
	dt, err := ParseTarget(to)
	if err != nil {
		return Entry{}, err
	}
	src, err := m.entryPath(ctx, j, st)
	if err != nil {
		return Entry{}, err
	}
	dir, err := m.contentPath(ctx, j, dt)
	if err != nil {
		return Entry{}, err
	}
	raw, ok := m.stat(ctx, j, src)
	if !ok {
		return Entry{}, ErrNotFound
	}
	isDir := raw.OwnType == 'd'
	name := CopyName(st.Name(), isDir)
	if _, err := ValidateName(name); err != nil {
		return Entry{}, err
	}
	dst := dir + "/" + name
	if _, err := m.run(ctx, m.commandAs(j, system.ProgCp, longTimeout, "-a", "-T", "--", src, dst)); err != nil {
		return Entry{}, err
	}
	return m.entryAfter(ctx, j, dst, dt.Child(name), isDir), nil
}

// Move : dans le dossier to ; n'écrase rien (ErrAlreadyExists), refuse un dossier déplacé
// en lui-même et un déplacement vers son propre dossier (ErrInvalidPath).
func (m *Manager) Move(ctx context.Context, j Jail, id, to string) (Entry, error) {
	st, err := ParseTarget(id)
	if err != nil {
		return Entry{}, err
	}
	dt, err := ParseTarget(to)
	if err != nil {
		return Entry{}, err
	}
	src, err := m.entryPath(ctx, j, st)
	if err != nil {
		return Entry{}, err
	}
	dir, err := m.contentPath(ctx, j, dt)
	if err != nil {
		return Entry{}, err
	}
	name := st.Name()
	dst := dir + "/" + name
	if dst == src || IsWithin(src, dir) {
		return Entry{}, ErrInvalidPath
	}
	if ok, err := m.exists(ctx, j, src); err != nil {
		return Entry{}, err
	} else if !ok {
		return Entry{}, ErrNotFound
	}
	if ok, err := m.exists(ctx, j, dst); err != nil {
		return Entry{}, err
	} else if ok {
		return Entry{}, ErrAlreadyExists
	}
	if _, err := m.run(ctx, m.commandAs(j, system.ProgMv, longTimeout, "-n", "-T", "--", src, dst)); err != nil {
		return Entry{}, err
	}
	r, ok := m.stat(ctx, j, dst)
	return m.entryAfter(ctx, j, dst, dt.Child(name), ok && r.IsDir()), nil
}

// Permissions : mode octal, récursif pour un dossier ; la cible est résolue (lien suivi),
// puis seuls dossiers et fichiers sont modifiés, sans suivre les liens rencontrés ; plus
// de chown (les fichiers appartiennent déjà à l'utilisateur).
func (m *Manager) Permissions(ctx context.Context, j Jail, id, mode string) (ActionResult, error) {
	t, err := ParseTarget(id)
	if err != nil {
		return ActionResult{}, err
	}
	if mode, err = ValidateMode(mode); err != nil {
		return ActionResult{}, err
	}
	p, err := m.contentPath(ctx, j, t)
	if err != nil {
		return ActionResult{}, err
	}
	if _, err := m.run(ctx, m.commandAs(j, system.ProgFind, longTimeout, "-P", p, "(", "-type", "d", "-o", "-type", "f", ")", "-exec", system.ProgChmod, mode, "--", "{}", "+")); err != nil {
		return ActionResult{}, err
	}
	r := okResult(t.ID)
	r.Permissions = &mode
	return r, nil
}

// Resolve : chemin réel d'une entrée, vérifié sous la racine. follow : lien final suivi (la
// racine l'est toujours) ; sinon, parent résolu suivi du dernier composant.
func (m *Manager) Resolve(ctx context.Context, j Jail, id string, follow bool) (string, error) {
	t, err := ParseTarget(id)
	if err != nil {
		return "", err
	}
	if follow || t.IsRoot() {
		return m.contentPath(ctx, j, t)
	}
	return m.entryPath(ctx, j, t)
}

// ChmodEntry : droits d'une seule entrée, sans récursion (module MCP, G-420). Un lien est suivi :
// sa cible, vérifiée sous la racine, est modifiée. check reçoit le chemin réel et le mode actuel
// (bits de droits, spéciaux compris) avant le changement ; une erreur arrête tout.
func (m *Manager) ChmodEntry(ctx context.Context, j Jail, id, mode string, check func(real string, current uint32) error) error {
	t, err := ParseTarget(id)
	if err != nil {
		return err
	}
	if mode, err = ValidateMode(mode); err != nil {
		return err
	}
	p, err := m.contentPath(ctx, j, t)
	if err != nil {
		return err
	}
	r, ok := m.stat(ctx, j, p)
	if !ok {
		return ErrNotFound
	}
	current, err := strconv.ParseUint(r.Mode, 8, 32)
	if err != nil {
		return ErrFailed
	}
	if check != nil {
		if err := check(p, uint32(current)); err != nil {
			return err
		}
	}
	_, err = m.run(ctx, m.commandAs(j, system.ProgChmod, system.DefaultTimeout, mode, "--", p))
	return err
}

// Extract : archive extraite dans <dossier de l'archive>/<destination>, créé au besoin
// (bsdtar, propriétaires et droits de l'archive ignorés ; un .gz seul est copié puis
// décompressé par gunzip) ; renvoie l'identifiant du dossier de l'archive.
func (m *Manager) Extract(ctx context.Context, j Jail, id, destination string) (string, error) {
	t, err := ParseTarget(id)
	if err != nil {
		return "", err
	}
	if destination, err = ValidateName(strings.TrimRight(destination, "/")); err != nil {
		return "", err
	}
	kind := archiveKind(t.Name())
	if kind == archiveNone {
		return "", ErrUnsupportedArchive
	}
	archive, err := m.contentPath(ctx, j, t)
	if err != nil {
		return "", err
	}
	parent := t.Parent()
	base, err := m.contentPath(ctx, j, parent)
	if err != nil {
		return "", err
	}
	wanted := base + "/" + destination
	if _, err := m.run(ctx, m.commandAs(j, system.ProgMkdir, system.DefaultTimeout, "-p", "--", wanted)); err != nil {
		return "", err
	}
	dest, err := m.resolveOne(ctx, j, wanted)
	if err != nil {
		return "", err
	}
	if kind == archiveBsdtar {
		_, err = m.run(ctx, m.commandAs(j, system.ProgBsdtar, extractTimeout, "-x", "--no-same-owner", "--no-same-permissions", "-f", archive, "-C", dest))
		if err != nil {
			return "", err
		}
		return parent.ID, nil
	}
	cp := dest + "/" + t.Name()
	if _, err := m.run(ctx, m.commandAs(j, system.ProgCp, longTimeout, "--", archive, cp)); err != nil {
		return "", err
	}
	if _, err := m.run(ctx, m.commandAs(j, system.ProgGunzip, extractTimeout, "--", cp)); err != nil {
		return "", err
	}
	return parent.ID, nil
}

// Compress : <target>/archive.zip avec les entrées ids (chacune contrôlée, liens stockés
// comme liens, archive existante remplacée) ; ErrTooManyFiles au-delà de
// MaxFilesToCompress fichiers (la limite elle-même est admise, comme l'annonce le
// message) ; renvoie l'identifiant du dossier cible.
func (m *Manager) Compress(ctx context.Context, j Jail, ids []string, targetID string) (string, error) {
	t, err := ParseTarget(targetID)
	if err != nil {
		return "", err
	}
	if len(ids) == 0 {
		return "", ErrNotFound
	}
	var entries []Target
	for _, id := range ids {
		e, err := ParseTarget(id)
		if err != nil {
			return "", err
		}
		if e.IsRoot() {
			return "", ErrInvalidPath
		}
		entries = append(entries, e)
	}
	dir, err := m.contentPath(ctx, j, t)
	if err != nil {
		return "", err
	}
	var parents []string
	for _, e := range entries {
		parents = append(parents, e.Parent().path(j.Home))
	}
	resolved, err := m.resolve(ctx, j, parents)
	if err != nil {
		return "", err
	}
	var paths []string
	for i, e := range entries {
		paths = append(paths, resolved[i]+"/"+e.Name())
	}
	count := m.commandAs(j, system.ProgFind, longTimeout, append(append([]string{"-P"}, paths...), "-type", "f", "-printf", ".")...)
	count.MaxOutput = MaxFilesToCompress + 1
	res, err := m.Run.Run(ctx, count)
	if err != nil {
		if exitFailure(err) {
			return "", ErrNotFound
		}
		return "", m.wrapFailure(err)
	}
	if len(res.Stdout) > MaxFilesToCompress {
		return "", ErrTooManyFiles
	}
	args := []string{"-c", "--format", "zip", "-s", `,^\./,,`, "-f", dir + "/" + ArchiveName}
	for i, e := range entries {
		// « ./ » : un nom commençant par « - » ou « @ » n'est pas lu comme une option.
		args = append(args, "-C", resolved[i], "./"+e.Name())
	}
	if _, err := m.run(ctx, m.commandAs(j, system.ProgBsdtar, longTimeout, args...)); err != nil {
		return "", err
	}
	return t.ID, nil
}

// MaxDirectories : dossiers rendus au plus par Directories.
const MaxDirectories = 500

// Directories : dossiers sous base (base compris, nom vide), jusqu'à depth niveaux, triés,
// MaxDirectories au plus, lus sous l'utilisateur du site. Les liens symboliques ne sont ni
// suivis ni rendus (find -P -type d) : le choix du dossier d'un compte FTPS (G-247) ne propose
// que de vrais dossiers. Rend les chemins relatifs à base.
func (m *Manager) Directories(ctx context.Context, j Jail, base string, depth int) ([]string, error) {
	if !IsWithin(j.Home, base) || hasControl(base) {
		return nil, ErrInvalidPath
	}
	c := m.commandAs(j, system.ProgFind, system.DefaultTimeout, "-P", base, "-mindepth", "0", "-maxdepth", strconv.Itoa(depth), "-type", "d", "-printf", `%P\0`)
	c.OKCodes, c.MaxOutput = []int{0, 1}, listMaxOutput
	res, err := m.run(ctx, c)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, d := range strings.Split(string(res.Stdout), "\x00") {
		if d == "" && len(out) > 0 {
			continue
		}
		out = append(out, d)
	}
	sort.Strings(out)
	if len(out) > MaxDirectories {
		out = out[:MaxDirectories]
	}
	return out, nil
}

// Info : description d'une entrée pour le module MCP (G-416). Dir : la cible est un dossier
// (lien vers un dossier compris) ; Link : l'entrée elle-même est un lien symbolique.
type Info struct {
	Name      string
	ID        string // « / » suivi des composants, non échappé
	Dir, Link bool
	Size      int64
	MTime     int64
	Mode      string
}

func infoOf(r RawEntry, id string) Info {
	name := r.Name
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	return Info{Name: name, ID: id, Dir: r.IsDir(), Link: r.OwnType == 'l', Size: r.Size, MTime: r.MTime, Mode: r.Mode}
}

// Stat décrit une entrée sans suivre un lien (la racine : son dossier résolu).
func (m *Manager) Stat(ctx context.Context, j Jail, id string) (Info, error) {
	t, err := ParseTarget(id)
	if err != nil {
		return Info{}, err
	}
	var p string
	if t.IsRoot() {
		p, err = m.contentPath(ctx, j, t)
	} else {
		p, err = m.entryPath(ctx, j, t)
	}
	if err != nil {
		return Info{}, err
	}
	r, ok := m.stat(ctx, j, p)
	if !ok {
		return Info{}, ErrNotFound
	}
	info := infoOf(r, t.ID)
	if t.IsRoot() {
		info.Name = "/"
	}
	return info, nil
}

// List : entrées directes du dossier id (lien suivi pour le dossier lui-même), dossiers puis
// fichiers, par nom.
func (m *Manager) List(ctx context.Context, j Jail, id string) ([]Info, error) {
	t, err := ParseTarget(id)
	if err != nil {
		return nil, err
	}
	dir, err := m.contentPath(ctx, j, t)
	if err != nil {
		return nil, err
	}
	if r, ok := m.stat(ctx, j, dir); !ok || !r.IsDir() {
		return nil, ErrNotFound
	}
	raw, err := m.listRaw(ctx, j, dir)
	if err != nil {
		return nil, err
	}
	out := make([]Info, 0, len(raw))
	for _, r := range raw {
		out = append(out, infoOf(r, joinID(t.ID, r.Name)))
	}
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].Dir != out[b].Dir {
			return out[a].Dir
		}
		return NaturalLess(out[a].Name, out[b].Name)
	})
	return out, nil
}
