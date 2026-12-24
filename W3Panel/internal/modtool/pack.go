package modtool

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"w3panel/internal/extmodule"
)

// packTime : date de tous les fichiers d'un paquet (paquet reproductible : même contenu, même
// empreinte).
var packTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// Report : paquet contrôlé.
type Report struct {
	Manifest *extmodule.Manifest
	Arch     string // architecture du programme (bin/<id>)
	SHA256   string
	Size     int64
	Icon     []byte
	// Warnings : défauts qui n'empêchent pas l'installation (libellés manquants dans une langue).
	Warnings []string
}

// Pack empaquette un dossier de module : fichiers triés, à root, en 0755 (programme) ou 0644,
// tous datés de packTime. bin : programme déjà compilé pour arch ; vide, il est pris dans
// <dossier>/bin/<id>.
//   - Sans bin, le dossier est le contenu exact du paquet : rien n'est écarté en silence, un
//     fichier hors des places permises fait refuser le paquet par Check.
//   - Avec bin, le dossier est celui des sources du module : seuls module.json, icon.png, lang/
//     et share/ en sont pris (le code Go et le reste restent dehors).
//
// Le paquet est contrôlé avant d'être rendu.
func Pack(dir, arch, bin string) ([]byte, *Report, error) {
	data, err := os.ReadFile(filepath.Join(dir, "module.json"))
	if err != nil {
		return nil, nil, err
	}
	m, err := extmodule.ParseManifest(data)
	if err != nil {
		return nil, nil, err
	}
	var names []string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s : pas un fichier ordinaire (lien ou fichier spécial)", rel)
		}
		rel = filepath.ToSlash(rel)
		if bin != "" && rel != "module.json" && rel != "icon.png" && !strings.HasPrefix(rel, "lang/") && !strings.HasPrefix(rel, "share/") {
			return nil // sources du module : seules les places du paquet sont prises
		}
		names = append(names, rel)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if bin != "" {
		names = append(names, "bin/"+m.ID)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, nil, err
	}
	tw := tar.NewWriter(gz)
	for _, name := range names {
		src := filepath.Join(dir, filepath.FromSlash(name))
		if bin != "" && name == "bin/"+m.ID {
			src = bin
		}
		content, err := os.ReadFile(src)
		if err != nil {
			return nil, nil, err
		}
		mode := int64(0o644)
		if name == "bin/"+m.ID {
			mode = 0o755
		}
		h := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(content)), ModTime: packTime,
			Uname: "root", Gname: "root", Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return nil, nil, err
		}
		if _, err := tw.Write(content); err != nil {
			return nil, nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, nil, err
	}
	pkg := buf.Bytes()
	r, err := Check(pkg)
	if err != nil {
		return nil, nil, err
	}
	if r.Arch != arch {
		return nil, nil, fmt.Errorf("bin/%s est compilé pour %s, pas pour %s", m.ID, r.Arch, arch)
	}
	return pkg, r, nil
}

// FileName : nom du paquet sur le site de distribution.
func (r *Report) FileName() string {
	return extmodule.PackageFileName(r.Manifest.ID, r.Manifest.Version, r.Arch)
}

// Check contrôle un paquet comme w3panel-root à l'installation (extmodule.Inspect), et en plus :
// le programme est un binaire ELF statique d'une architecture prise en charge et déclarée par le
// manifeste ; les langues autres que l'anglais ont les mêmes libellés (avertissements).
func Check(pkg []byte) (*Report, error) {
	if len(pkg) > extmodule.MaxPackageSize {
		return nil, fmt.Errorf("paquet de plus de %d octets", extmodule.MaxPackageSize)
	}
	p, err := extmodule.Inspect(bytes.NewReader(pkg))
	if err != nil {
		return nil, err
	}
	m := p.Manifest
	var bin []byte
	if err := extmodule.Walk(bytes.NewReader(pkg), m.ID, func(e extmodule.Entry, c io.Reader) error {
		if e.Name == "bin/"+m.ID {
			bin, err = io.ReadAll(c)
			return err
		}
		return nil
	}); err != nil {
		return nil, err
	}
	arch, err := binaryArch(bin)
	if err != nil {
		return nil, fmt.Errorf("bin/%s : %w", m.ID, err)
	}
	if !slices.Contains(m.Architecture, arch) {
		return nil, fmt.Errorf("bin/%s est compilé pour %s, absent de « architecture » du manifeste", m.ID, arch)
	}
	sum := sha256.Sum256(pkg)
	r := &Report{Manifest: m, Arch: arch, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(pkg)), Icon: p.Icon}
	en := p.Lang["en"]
	langs := make([]string, 0, len(p.Lang))
	for l := range p.Lang {
		langs = append(langs, l)
	}
	sort.Strings(langs)
	for _, l := range langs {
		if l == "en" {
			continue
		}
		var missing, extra []string
		for k := range en {
			if _, ok := p.Lang[l][k]; !ok {
				missing = append(missing, k)
			}
		}
		for k := range p.Lang[l] {
			if _, ok := en[k]; !ok {
				extra = append(extra, k)
			}
		}
		sort.Strings(missing)
		sort.Strings(extra)
		if len(missing) > 0 {
			r.Warnings = append(r.Warnings, fmt.Sprintf("lang/%s.json : %d libellé(s) absent(s) (%s)", l, len(missing), strings.Join(missing, ", ")))
		}
		if len(extra) > 0 {
			r.Warnings = append(r.Warnings, fmt.Sprintf("lang/%s.json : %d libellé(s) inconnu(s) de lang/en.json (%s)", l, len(extra), strings.Join(extra, ", ")))
		}
	}
	return r, nil
}

// binaryArch : architecture d'un programme ELF statique (aucun interpréteur, aucune
// bibliothèque partagée : le module tourne sans rien d'autre que son paquet).
func binaryArch(bin []byte) (string, error) {
	f, err := elf.NewFile(bytes.NewReader(bin))
	if err != nil {
		return "", errors.New("pas un programme ELF")
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return "", errors.New("programme lié dynamiquement (compiler avec CGO_ENABLED=0)")
		}
	}
	if libs, _ := f.ImportedLibraries(); len(libs) > 0 {
		return "", fmt.Errorf("programme lié à %s (compiler avec CGO_ENABLED=0)", strings.Join(libs, ", "))
	}
	if f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return "", errors.New("pas un programme exécutable")
	}
	switch f.Machine {
	case elf.EM_X86_64:
		return "amd64", nil
	case elf.EM_AARCH64:
		return "arm64", nil
	}
	return "", fmt.Errorf("architecture %v non prise en charge (amd64 ou arm64)", f.Machine)
}
