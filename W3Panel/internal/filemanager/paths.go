// Package filemanager : gestionnaire de fichiers d'un site (dorsal Webix FileManager).
//
// Règles de sécurité (docs/doc_limites-et-constats.md, C18) :
//   - aucune opération en root : chaque lecture, écriture, liste, copie, suppression,
//     archive ou extraction est une commande lancée sous l'utilisateur du site ;
//   - confinement par composants : « .. » est refusé et tout chemin résolu (realpath -e sous
//     l'utilisateur du site) doit être la racine /home/<utilisateur> ou se trouver dessous,
//     composant par composant (une comparaison de préfixes ferait passer /home/web2 pour web) ;
//   - chaque chemin est contrôlé, y compris chaque fichier d'une archive à créer ;
//   - liens symboliques : une opération sur une entrée (suppression, renommage, copie,
//     archive) résout le parent et agit sur le lien lui-même ; une opération sur un contenu
//     (lecture, écriture, liste, extraction) résout le chemin complet ;
//   - messages d'erreur sans chemin résolu.
package filemanager

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// Limites, noms fixes et formats find -printf (%Y : type de la cible, %y : type propre).
const (
	HomeRoot           = "/home"
	MaxFilesToCompress = 100_000
	SearchLimit        = 1_000
	ArchiveName        = "archive.zip"
	DefaultMaxTransfer = 512 << 20
	// MaxEditorBytes : taille maximale d'un fichier ouvert ou enregistré par l'éditeur de texte
	// (PERF-01, G-369). L'éditeur suivait la limite des transferts : le contenu, encodé dans le
	// formulaire, montait jusqu'à 1,5 Gio par requête, lu en mémoire plusieurs fois.
	MaxEditorBytes      = 16 << 20
	maxIDLen            = 4096
	maxNameLen          = 255
	listMaxOutput       = 8 << 20
	entryFormat         = `%Y\t%y\t%s\t%T@\t%m\t%u:%g\t%f\0`
	searchFormat        = `%Y\t%y\t%s\t%T@\t%m\t%u:%g\t%P\0`
	errTooManyFilesText = `Too many files, maximum of "100000" files are allowed.`
)

// Error : erreur renvoyée au navigateur (message sans chemin).
type Error string

// Error renvoie le message de l'erreur.
func (e Error) Error() string { return string(e) }

// Erreurs.
const (
	ErrInvalidPath        Error = "Invalid path."
	ErrInvalidName        Error = "Invalid name."
	ErrInvalidMode        Error = "Invalid permissions."
	ErrNotFound           Error = "File not found."
	ErrAlreadyExists      Error = "A file with this name already exists."
	ErrTooLarge           Error = "The file is too large."
	ErrTooLargeForEditor  Error = "This file is too large for the text editor: download it instead."
	ErrNotUTF8            Error = "This file is not UTF-8 text: the editor would damage it. Download it instead."
	ErrTooManyFiles       Error = errTooManyFilesText
	ErrUnsupportedArchive Error = "Unsupported archive type."
	ErrFailed             Error = "The operation failed."
	ErrInfected           Error = "The antivirus detected a threat in this file: it was not saved."
)

// hasControl indique si la chaîne contient des caractères de contrôle.
func hasControl(s string) bool { return strings.ContainsFunc(s, unicode.IsControl) }

// Components : composants d'un identifiant (relatif à la racine du site). Composants vides
// et « . » ignorés ; « .. », caractère de contrôle ou longueur excessive refusés
// (ErrInvalidPath).
func Components(id string) ([]string, error) {
	if len(id) > maxIDLen || hasControl(id) {
		return nil, ErrInvalidPath
	}
	var out []string
	for _, c := range strings.Split(id, "/") {
		switch {
		case c == "" || c == ".":
		case c == "..":
			return nil, ErrInvalidPath
		case len(c) > maxNameLen:
			return nil, ErrInvalidPath
		default:
			out = append(out, c)
		}
	}
	return out, nil
}

// splitPath découpe un chemin en composants (sans les vides).
func splitPath(p string) []string {
	var out []string
	for _, c := range strings.Split(p, "/") {
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

// IsWithin : path est base ou se trouve dessous, composant par composant ; faux si l'un
// des deux n'est pas absolu ou contient « . » ou « .. ».
func IsWithin(base, path string) bool {
	if !strings.HasPrefix(base, "/") || !strings.HasPrefix(path, "/") {
		return false
	}
	b, p := splitPath(base), splitPath(path)
	for _, c := range append(append([]string{}, b...), p...) {
		if c == "." || c == ".." {
			return false
		}
	}
	if len(p) < len(b) {
		return false
	}
	for i := range b {
		if b[i] != p[i] {
			return false
		}
	}
	return true
}

// ValidateName : un seul composant, sans « / », ni « . »/« .. », ni caractère de contrôle.
func ValidateName(name string) (string, error) {
	if name == "" || len(name) > maxNameLen || name == "." || name == ".." || strings.Contains(name, "/") || hasControl(name) {
		return "", ErrInvalidName
	}
	return name, nil
}

// ValidateMode : mode octal de 3 ou 4 chiffres (644, 0755), espaces retirés ; aucune autre
// valeur n'est passée à chmod.
func ValidateMode(mode string) (string, error) {
	mode = strings.TrimSpace(mode)
	if len(mode) < 3 || len(mode) > 4 || strings.Trim(mode, "01234567") != "" {
		return "", ErrInvalidMode
	}
	return mode, nil
}

// joinID concatène un identifiant et un chemin relatif.
func joinID(id, rel string) string {
	return strings.TrimRight(id, "/") + "/" + strings.TrimLeft(rel, "/")
}

var htmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#039;")

// HTMLEscape : htmlspecialchars(ENT_QUOTES) (Webix insère value dans le HTML de la liste).
func HTMLEscape(s string) string { return htmlEscaper.Replace(s) }

var htmlUnescaper = strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#039;", "'", "&#39;", "'")

// HTMLUnescape : inverse de HTMLEscape pour les identifiants renvoyés par le navigateur.
func HTMLUnescape(s string) string { return htmlUnescaper.Replace(s) }

// Extension : ce qui suit le dernier point, casse conservée (comme SplFileInfo::getExtension).
func Extension(name string) string {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return ""
}

var iconMap = map[string]string{
	"ai": "ai", "aut": "aut", "avi": "avi", "bin": "bin", "bmp": "bmp", "cad": "cad", "cdr": "cdr", "css": "css", "csv": "csv", "db": "db",
	"doc": "doc", "docx": "docx", "eps": "eps", "exe": "exe", "flv": "flv", "gif": "gif", "hlp": "hlp", "htm": "htm", "ini": "ini", "iso": "iso",
	"java": "java", "jpg": "jpg", "jpeg": "jpg", "js": "js", "mkv": "mkv", "mov": "mov", "mp3": "mp3", "mp4": "mp4", "mpg": "mpg", "mpeg": "mpeg",
	"html": "html", "php": "php", "phtml": "php", "pdf": "pdf", "png": "png", "ppt": "ppt", "ps": "ps", "psd": "psd", "rar": "rar", "rss": "rss",
	"rtf": "rtf", "sql": "sql", "svg": "svg", "swf": "swf", "sys": "sys", "txt": "txt", "wma": "wma", "xls": "xls", "xml": "xml", "gz": "gz",
	"tgz": "gz", "tar": "tar", "zip": "zip",
}

// MapExtension : icône Webix de l'extension, « default » sinon.
func MapExtension(name string) string {
	if v, ok := iconMap[Extension(name)]; ok {
		return v
	}
	return "default"
}

var typeGroups = []struct {
	kind string
	exts []string
}{
	{"code", []string{"html", "htm", "js", "json", "css", "scss", "sass", "less", "php", "phtml", "sh", "coffee", "txt", "log", "md", "go", "yml", "files"}},
	{"document", []string{"docx", "doc", "odt", "xls", "xslx", "pdf", "djvu", "djv", "pptx", "ppt"}},
	{"archive", []string{"rar", "tar", "tgz", "gz", "zip"}},
	{"audio", []string{"mp3", "ogg", "flac", "wav"}},
	{"video", []string{"mpg", "mp4", "avi", "mkv", "ogv"}},
	{"image", []string{"png", "jpg", "jpeg", "webp", "gif", "tiff", "tif", "svg"}},
}

// FileType : type Webix (folder, code, document, archive, audio, video, image) ; « code »
// pour une extension inconnue.
func FileType(name string, isDir bool) string {
	if isDir {
		return "folder"
	}
	ext := Extension(name)
	for _, g := range typeGroups {
		for _, e := range g.exts {
			if e == ext {
				return g.kind
			}
		}
	}
	return "code"
}

// CopyName : <base>_copy.<ext> pour un fichier avec extension, <nom>_copy sinon (dossier,
// fichier sans extension ou dont le seul point est en tête, comme .bashrc).
func CopyName(name string, isDir bool) string {
	if i := strings.LastIndexByte(name, '.'); !isDir && i > 0 {
		return name[:i] + "_copy." + name[i+1:]
	}
	return name + "_copy"
}

// Types d'archives d'extract.
const (
	archiveNone = iota
	archiveBsdtar
	archiveGzip
)

// archiveKind renvoie le type d'archive d'après le nom (0 : aucune).
func archiveKind(name string) int {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".tar.gz") {
		return archiveBsdtar
	}
	switch Extension(lower) {
	case "tar", "tgz", "rar", "zip":
		return archiveBsdtar
	case "gz":
		return archiveGzip
	}
	return archiveNone
}

// NaturalLess : ordre naturel sans tenir compte de la casse (équivalent de
// strnatcasecmp(a, b) < 0).
func NaturalLess(a, b string) bool { return naturalCmp(a, b) < 0 }

// naturalCmp compare deux noms en ordre naturel (« a2 » avant « a10 »).
func naturalCmp(a, b string) int {
	x, y := strings.ToLower(a), strings.ToLower(b)
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	for {
		switch {
		case x == "" && y == "":
			return 0
		case x == "":
			return -1
		case y == "":
			return 1
		}
		if isDigit(x[0]) && isDigit(y[0]) {
			ex, ey := 0, 0
			for ex < len(x) && isDigit(x[ex]) {
				ex++
			}
			for ey < len(y) && isDigit(y[ey]) {
				ey++
			}
			nx, ny := strings.TrimLeft(x[:ex], "0"), strings.TrimLeft(y[:ey], "0")
			if len(nx) != len(ny) {
				if len(nx) < len(ny) {
					return -1
				}
				return 1
			}
			if c := strings.Compare(nx, ny); c != 0 {
				return c
			}
			x, y = x[ex:], y[ey:]
			continue
		}
		rx, sx := firstRune(x)
		ry, sy := firstRune(y)
		if rx != ry {
			if rx < ry {
				return -1
			}
			return 1
		}
		x, y = x[sx:], y[sy:]
	}
}

// firstRune renvoie le premier caractère et sa taille en octets.
func firstRune(s string) (rune, int) {
	for _, r := range s {
		return r, len(string(r))
	}
	return 0, 0
}

// DownloadType : type MIME et affichage sans risque dans le navigateur (images
// matricielles, PDF, texte en text/plain) ; tout le reste en pièce jointe.
func DownloadType(name string) (string, bool) {
	switch Extension(strings.ToLower(name)) {
	case "png":
		return "image/png", true
	case "jpg", "jpeg":
		return "image/jpeg", true
	case "gif":
		return "image/gif", true
	case "webp":
		return "image/webp", true
	case "bmp":
		return "image/bmp", true
	case "ico":
		return "image/x-icon", true
	case "pdf":
		return "application/pdf", true
	case "txt", "log", "md", "ini", "conf", "csv", "json", "yml", "yaml", "sql", "php", "phtml", "js", "css", "scss", "less", "sh", "py", "go", "env",
		"htaccess", "xml", "html", "htm", "svg":
		return "text/plain; charset=utf-8", true
	case "zip":
		return "application/zip", false
	case "gz", "tgz":
		return "application/gzip", false
	case "tar":
		return "application/x-tar", false
	case "mp3":
		return "audio/mpeg", false
	case "mp4":
		return "video/mp4", false
	}
	return "application/octet-stream", false
}

// ContentDisposition : nom ASCII de repli entre guillemets et nom exact en filename*
// (RFC 6266) ; le PHP écrivait le nom brut sans guillemets.
func ContentDisposition(name string, inline bool) string {
	var fb strings.Builder
	for _, c := range name {
		if c == ' ' || (c > 0x20 && c < 0x7f && !strings.ContainsRune(`"\;%`, c)) {
			fb.WriteRune(c)
		} else {
			fb.WriteByte('_')
		}
	}
	var enc strings.Builder
	for i := 0; i < len(name); i++ {
		b := name[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || strings.IndexByte("!#$&+-.^_`|~", b) >= 0 {
			enc.WriteByte(b)
		} else {
			fmt.Fprintf(&enc, "%%%02X", b)
		}
	}
	kind := "attachment"
	if inline {
		kind = "inline"
	}
	return fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`, kind, fb.String(), enc.String())
}

// globEscape protège les caractères spéciaux d'un motif de recherche.
func globEscape(s string) string {
	var b strings.Builder
	for _, c := range s {
		if strings.ContainsRune(`*?[]\`, c) {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// RawEntry : entrée produite par find -printf.
type RawEntry struct {
	TargetType, OwnType byte
	Size                int64
	MTime               int64
	Mode, Owner, Name   string
}

// IsDir : la cible est un dossier (un lien vers un dossier compte comme dossier).
func (r RawEntry) IsDir() bool { return r.TargetType == 'd' }

// ParseEntries : enregistrements de find -printf (entryFormat ou searchFormat) séparés par
// NUL ; un enregistrement incomplet ou illisible est ignoré ; mode complété à 4 chiffres.
func ParseEntries(out string) []RawEntry {
	var res []RawEntry
	for _, rec := range strings.Split(out, "\x00") {
		f := strings.SplitN(rec, "\t", 7)
		if len(f) != 7 || f[0] == "" || f[1] == "" || f[6] == "" {
			continue
		}
		var size int64
		if _, err := fmt.Sscan(f[2], &size); err != nil {
			continue
		}
		var mtime int64
		sec, _, _ := strings.Cut(f[3], ".")
		if _, err := fmt.Sscan(sec, &mtime); err != nil {
			continue
		}
		mode := f[4]
		for len(mode) < 4 {
			mode = "0" + mode
		}
		res = append(res, RawEntry{TargetType: f[0][0], OwnType: f[1][0], Size: size, MTime: mtime, Mode: mode, Owner: f[5], Name: f[6]})
	}
	return res
}

// Entry : entrée au format de Webix FileManager.
type Entry struct {
	Value       string  `json:"value"`
	ID          string  `json:"id"`
	Size        int64   `json:"size"`
	Owner       *string `json:"owner,omitempty"`
	Permissions string  `json:"permissions"`
	Date        int64   `json:"date"`
	Type        string  `json:"type"`
	Ext         *string `json:"ext,omitempty"`
}

// strPtr renvoie un pointeur vers une copie de la chaîne.
func strPtr(s string) *string { return &s }

// fileEntry convertit une entrée brute de fichier au format de l'API.
func fileEntry(r RawEntry, id string) Entry {
	name := r.Name
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	e := Entry{Value: HTMLEscape(name), ID: HTMLEscape(id), Size: r.Size, Owner: strPtr(r.Owner), Permissions: r.Mode, Date: r.MTime, Type: FileType(name, r.IsDir())}
	if !r.IsDir() {
		e.Ext = strPtr(MapExtension(name))
	}
	return e
}

// folderEntry convertit une entrée brute de dossier au format de l'API.
func folderEntry(r RawEntry, id string) Entry {
	return Entry{Value: HTMLEscape(r.Name), ID: HTMLEscape(id), Size: 4096, Permissions: r.Mode, Date: r.MTime, Type: "folder"}
}

// fallbackEntry décrit une entrée sans ses métadonnées (taille, droits, date).
func fallbackEntry(name, id string, isDir bool) Entry {
	e := Entry{Value: HTMLEscape(name), ID: HTMLEscape(id), Type: FileType(name, isDir)}
	if !isDir {
		e.Ext = strPtr(MapExtension(name))
	}
	return e
}

// sortFolders trie les dossiers par nom, sans tenir compte de la casse.
func sortFolders(es []Entry) {
	sort.SliceStable(es, func(i, j int) bool {
		a, b := strings.ToLower(es[i].Value), strings.ToLower(es[j].Value)
		if a != b {
			return a < b
		}
		return es[i].Value < es[j].Value
	})
}

// Target : identifiant analysé (« / » suivi des composants, racine du site : « / »).
type Target struct {
	ID    string
	parts []string
}

// ParseTarget : identifiant reçu du navigateur (entités HTML décodées).
func ParseTarget(raw string) (Target, error) {
	parts, err := Components(HTMLUnescape(raw))
	if err != nil {
		return Target{}, err
	}
	return Target{ID: "/" + strings.Join(parts, "/"), parts: parts}, nil
}

// IsRoot : racine du site.
func (t Target) IsRoot() bool { return len(t.parts) == 0 }

// Name : dernier composant.
func (t Target) Name() string {
	if len(t.parts) == 0 {
		return ""
	}
	return t.parts[len(t.parts)-1]
}

// Parent : identifiant du parent (la racine est son propre parent).
func (t Target) Parent() Target {
	if len(t.parts) == 0 {
		return t
	}
	p := append([]string{}, t.parts[:len(t.parts)-1]...)
	return Target{ID: "/" + strings.Join(p, "/"), parts: p}
}

// Child : identifiant d'un enfant.
func (t Target) Child(name string) Target {
	p := append(append([]string{}, t.parts...), name)
	return Target{ID: "/" + strings.Join(p, "/"), parts: p}
}

// path renvoie le chemin absolu de la cible dans le dossier personnel donné.
func (t Target) path(home string) string {
	if len(t.parts) == 0 {
		return home
	}
	return home + "/" + strings.Join(t.parts, "/")
}
