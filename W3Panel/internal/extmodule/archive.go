package extmodule

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"image/png"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Bornes d'un paquet (§5).
const (
	MaxPackageSize = 64 << 20  // archive compressée
	MaxUnpacked    = 256 << 20 // total décompressé
	MaxFileSize    = 128 << 20 // un fichier
	MaxEntries     = 2000
	MaxLangSize    = 256 << 10
	MaxIconSize    = 64 << 10
	MaxIconSide    = 256
	MinIconSide    = 16
	maxShareDepth  = 8
)

var (
	nameSegRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`)
	langFile  = regexp.MustCompile(`^lang/([a-z]{2}(?:_[A-Za-z]{2,4})?)\.json$`)
)

// Entry : un élément du paquet.
type Entry struct {
	Name string // chemin relatif propre (sans « ./ » ni « / » final)
	Dir  bool
	Size int64
}

// Package : contenu contrôlé d'un paquet.
type Package struct {
	Manifest *Manifest
	// Lang : libellés par langue (lang/<langue>.json), l'anglais toujours présent.
	Lang map[string]map[string]string
	// Icon : icon.png vérifiée, ou nil.
	Icon    []byte
	Entries []Entry
}

// Walk parcourt un paquet tar.gz et refuse tout ce qui n'est pas un fichier ordinaire ou un
// dossier, bien nommé, à sa place, dans les bornes. fn reçoit chaque fichier ordinaire et son
// contenu (lu au plus Size octets) ; les dossiers ne lui sont pas passés. id : identifiant
// attendu du module (bin/<id>) ; vide : accepté quel qu'il soit (première lecture).
func Walk(r io.Reader, id string, fn func(e Entry, content io.Reader) error) error {
	gz, err := gzip.NewReader(&cappedReader{r: r, left: MaxPackageSize})
	if err != nil {
		return invalid("paquet : gzip illisible : %v", err)
	}
	gz.Multistream(false)
	tr := tar.NewReader(gz)
	seen := map[string]bool{}
	var total int64
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return invalid("paquet : tar illisible : %v", err)
		}
		if n >= MaxEntries {
			return invalid("paquet : plus de %d éléments", MaxEntries)
		}
		e, err := checkEntry(h, id)
		if err != nil {
			return err
		}
		if seen[e.Name] {
			return invalid("paquet : %q en double", e.Name)
		}
		seen[e.Name] = true
		if e.Dir {
			continue
		}
		total += e.Size
		if total > MaxUnpacked {
			return invalid("paquet : plus de %d octets décompressés", MaxUnpacked)
		}
		lr := &io.LimitedReader{R: readErr{name: e.Name, r: tr}, N: e.Size}
		if err := fn(e, lr); err != nil {
			return err
		}
		if _, err := io.Copy(io.Discard, lr); err != nil {
			return invalid("paquet : %s : %v", e.Name, err)
		}
	}
	// Fin du flux gzip : rien après l'archive.
	if _, err := io.Copy(io.Discard, io.LimitReader(gz, 1<<20)); err != nil {
		return invalid("paquet : fin de gzip : %v", err)
	}
	return nil
}

// checkEntry : type, nom et place d'un élément.
func checkEntry(h *tar.Header, id string) (Entry, error) {
	name := strings.TrimPrefix(h.Name, "./")
	isDir := h.Typeflag == tar.TypeDir
	if isDir {
		name = strings.TrimSuffix(name, "/")
	}
	switch h.Typeflag {
	case tar.TypeReg, tar.TypeDir:
	default:
		return Entry{}, invalid("paquet : %q n'est ni un fichier ordinaire ni un dossier (type %q)", h.Name, h.Typeflag)
	}
	if name == "" || !utf8.ValidString(name) || path.IsAbs(name) || path.Clean(name) != name || strings.Contains(name, "\\") {
		return Entry{}, invalid("paquet : nom %q refusé", h.Name)
	}
	segs := strings.Split(name, "/")
	for _, s := range segs {
		if s == ".." || !nameSegRe.MatchString(s) {
			return Entry{}, invalid("paquet : nom %q refusé", h.Name)
		}
	}
	if h.Size < 0 || h.Size > MaxFileSize || (isDir && h.Size != 0) {
		return Entry{}, invalid("paquet : %q : taille %d", name, h.Size)
	}
	e := Entry{Name: name, Dir: isDir, Size: h.Size}
	if isDir {
		switch {
		case name == "bin", name == "lang", name == "share":
		case segs[0] == "share" && len(segs) <= maxShareDepth:
		default:
			return Entry{}, invalid("paquet : dossier %q hors de bin/, lang/, share/", name)
		}
		return e, nil
	}
	switch {
	case name == "module.json", name == "icon.png":
	case len(segs) == 2 && segs[0] == "bin":
		if id != "" && segs[1] != id {
			return Entry{}, invalid("paquet : %q : seul bin/%s est permis", name, id)
		}
	case langFile.MatchString(name):
	case segs[0] == "share" && len(segs) >= 2 && len(segs) <= maxShareDepth:
	default:
		return Entry{}, invalid("paquet : fichier %q hors de module.json, icon.png, bin/, lang/, share/", name)
	}
	return e, nil
}

// Inspect lit un paquet en entier et rend son contenu contrôlé : manifeste valide (builtin :
// modules intégrés, dont les identifiants sont refusés), bin/<id> présent, libellés anglais,
// icône PNG vérifiée. Le contenu des fichiers de bin/ et share/ n'est pas gardé.
func Inspect(r io.Reader, builtin ...string) (*Package, error) {
	var manifest []byte
	bins := []string{}
	p := &Package{Lang: map[string]map[string]string{}}
	err := Walk(r, "", func(e Entry, c io.Reader) error {
		p.Entries = append(p.Entries, e)
		switch {
		case e.Name == "module.json":
			if e.Size > MaxManifestSize {
				return invalid("module.json : plus de %d octets", MaxManifestSize)
			}
			b, err := io.ReadAll(c)
			manifest = b
			return err
		case e.Name == "icon.png":
			b, err := readIcon(e, c)
			p.Icon = b
			return err
		case strings.HasPrefix(e.Name, "bin/"):
			bins = append(bins, strings.TrimPrefix(e.Name, "bin/"))
		case strings.HasPrefix(e.Name, "lang/"):
			lang := langFile.FindStringSubmatch(e.Name)[1]
			labels, err := readLang(e, c)
			if err != nil {
				return err
			}
			p.Lang[lang] = labels
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if manifest == nil {
		return nil, invalid("paquet : module.json absent")
	}
	if p.Manifest, err = ParseManifest(manifest, builtin...); err != nil {
		return nil, err
	}
	id := p.Manifest.ID
	if len(bins) != 1 || bins[0] != id {
		return nil, invalid("paquet : bin/ doit contenir le seul programme bin/%s", id)
	}
	for _, e := range p.Entries {
		if e.Name == "bin/"+id && e.Size == 0 {
			return nil, invalid("paquet : bin/%s vide", id)
		}
	}
	if p.Lang["en"] == nil {
		return nil, invalid("paquet : lang/en.json absent")
	}
	return p, nil
}

// readLang : objet JSON de libellés (clé → texte), sans doublon.
func readLang(e Entry, c io.Reader) (map[string]string, error) {
	if e.Size > MaxLangSize {
		return nil, invalid("%s : plus de %d octets", e.Name, MaxLangSize)
	}
	b, err := io.ReadAll(c)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(b) {
		return nil, invalid("%s : UTF-8 invalide", e.Name)
	}
	if err := checkDuplicateKeys(b); err != nil {
		return nil, invalid("%s : %v", e.Name, err)
	}
	var labels map[string]string
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&labels); err != nil || labels == nil {
		return nil, invalid("%s : objet JSON de textes attendu", e.Name)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalid("%s : contenu après l'objet", e.Name)
	}
	if len(labels) > 2000 {
		return nil, invalid("%s : 2000 libellés au plus", e.Name)
	}
	for k, v := range labels {
		if k == "" || utf8.RuneCountInString(k) > 200 || utf8.RuneCountInString(v) > 2000 {
			return nil, invalid("%s : libellé %q trop long ou vide", e.Name, k)
		}
		for _, r := range k + v {
			if r < 0x20 && r != '\n' {
				return nil, invalid("%s : caractère de contrôle dans %q", e.Name, k)
			}
		}
	}
	return labels, nil
}

// readIcon : PNG décodé en entier, côtés de 16 à 256 pixels.
func readIcon(e Entry, c io.Reader) ([]byte, error) {
	if e.Size > MaxIconSize {
		return nil, invalid("icon.png : plus de %d octets", MaxIconSize)
	}
	b, err := io.ReadAll(c)
	if err != nil {
		return nil, err
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return nil, invalid("icon.png : PNG illisible : %v", err)
	}
	if cfg.Width < MinIconSide || cfg.Height < MinIconSide || cfg.Width > MaxIconSide || cfg.Height > MaxIconSide {
		return nil, invalid("icon.png : %d × %d (de %d à %d pixels de côté)", cfg.Width, cfg.Height, MinIconSide, MaxIconSide)
	}
	if _, err := png.Decode(bytes.NewReader(b)); err != nil {
		return nil, invalid("icon.png : PNG illisible : %v", err)
	}
	return b, nil
}

// readErr : une erreur de lecture du contenu (archive tronquée, gzip corrompu) est un refus
// du paquet.
type readErr struct {
	name string
	r    io.Reader
}

func (e readErr) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF && !IsInvalid(err) {
		err = invalid("paquet : %s : %v", e.name, err)
	}
	return n, err
}

// cappedReader : erreur explicite au-delà de MaxPackageSize octets compressés.
type cappedReader struct {
	r    io.Reader
	left int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		if n, _ := c.r.Read(one[:]); n > 0 {
			return 0, invalid("paquet : plus de %d octets", MaxPackageSize)
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

// IsInvalid : erreur de contrôle (et non d'entrée-sortie).
func IsInvalid(err error) bool { return errors.Is(err, ErrInvalid) }
