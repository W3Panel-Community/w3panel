package modtool

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"w3panel/internal/extmodule"
)

// Fichiers du catalogue, à la racine du dossier publié (/modules/ ou /modules-test/).
const (
	IndexFile     = "index.json"
	SignatureFile = "index.json.sig"
)

// PublishOptions : publication d'une ou plusieurs versions.
type PublishOptions struct {
	// Dir : dossier du catalogue (htdocs/modules du site de distribution).
	Dir string
	Key ed25519.PrivateKey
	// Packages : paquets à publier (une version peut en avoir un par architecture).
	Packages [][]byte
	// Notes : notes de version par langue, l'anglais obligatoire pour une nouvelle version.
	Notes map[string]string
	Now   time.Time
	// DryRun : rien n'est écrit, Changes dit ce qui le serait.
	DryRun bool
}

// PublishResult : ce qui a été (ou serait) publié.
type PublishResult struct {
	Changes     []string
	GeneratedAt time.Time
}

// readIndex lit le catalogue publié et vérifie sa signature par la clé publique de l'éditeur ;
// absent (premier module) : catalogue vide.
func readIndex(dir string, pub ed25519.PublicKey, now time.Time) (*extmodule.Index, error) {
	data, err1 := os.ReadFile(filepath.Join(dir, IndexFile))
	sig, err2 := os.ReadFile(filepath.Join(dir, SignatureFile))
	switch {
	case errors.Is(err1, fs.ErrNotExist) && errors.Is(err2, fs.ErrNotExist):
		return &extmodule.Index{IndexVersion: extmodule.IndexVersion}, nil
	case err1 != nil:
		return nil, err1
	case err2 != nil:
		return nil, err2
	}
	ix, err := extmodule.ParseIndex(data, sig, []ed25519.PublicKey{pub}, time.Time{}, now)
	if err != nil {
		return nil, fmt.Errorf("catalogue publié refusé, rien n'est écrasé : %w", err)
	}
	return ix, nil
}

// Publish ajoute des versions au catalogue, le signe et écrit les paquets, l'icône, puis
// l'index et sa signature. Une version publiée n'est jamais modifiée ni retirée : la republier
// avec le même contenu ne change rien, avec un autre contenu est refusé.
func Publish(o PublishOptions) (*PublishResult, error) {
	pub := o.Key.Public().(ed25519.PublicKey)
	now := o.Now.UTC().Truncate(time.Second)
	ix, err := readIndex(o.Dir, pub, now)
	if err != nil {
		return nil, err
	}
	previous := ix.GeneratedAt
	res := &PublishResult{}
	type file struct {
		path    string
		content []byte
	}
	var files []file
	latestOf := map[string]*Report{} // plus haute version publiée ici, par module (nom, description, icône)
	for _, pkg := range o.Packages {
		r, err := Check(pkg)
		if err != nil {
			return nil, err
		}
		m := r.Manifest
		mod := ix.Module(m.ID)
		if mod == nil {
			ix.Modules = append(ix.Modules, extmodule.IndexModule{ID: m.ID})
			mod = &ix.Modules[len(ix.Modules)-1]
			res.Changes = append(res.Changes, "nouveau module "+m.ID)
		}
		e := mod.Entry(m.Version)
		if e == nil {
			if o.Notes["en"] == "" {
				return nil, fmt.Errorf("%s %s : notes de version en anglais exigées", m.ID, m.Version)
			}
			mod.Versions = append(mod.Versions, extmodule.IndexEntry{Version: m.Version, Date: now.Format(time.DateOnly),
				Notes: o.Notes, MinW3PanelVersion: m.MinW3PanelVersion, Permissions: slices.Clone(m.Permissions), Hosts: m.Hosts,
				Packages: map[string]extmodule.IndexPackage{}})
			e = &mod.Versions[len(mod.Versions)-1]
			res.Changes = append(res.Changes, fmt.Sprintf("nouvelle version %s %s", m.ID, m.Version))
		} else if e.MinW3PanelVersion != m.MinW3PanelVersion || !sameStrings(e.Permissions, m.Permissions) ||
			!sameStrings(e.Hosts.Fetch, m.Hosts.Fetch) || !sameStrings(e.Hosts.Archives, m.Hosts.Archives) {
			return nil, fmt.Errorf("%s %s déjà publiée avec d'autres permissions, hôtes ou version minimale : publier une nouvelle version", m.ID, m.Version)
		}
		path := filepath.Join(o.Dir, m.ID, r.FileName())
		if old, ok := e.Packages[r.Arch]; ok {
			if old.SHA256 != r.SHA256 {
				return nil, fmt.Errorf("%s déjà publié avec un autre contenu : une version publiée ne change jamais", r.FileName())
			}
		} else {
			e.Packages[r.Arch] = extmodule.IndexPackage{SHA256: r.SHA256, Size: r.Size}
			res.Changes = append(res.Changes, "paquet "+r.FileName())
		}
		if existing, err := os.ReadFile(path); err == nil {
			if !bytes.Equal(existing, pkg) {
				return nil, fmt.Errorf("%s : un autre fichier est déjà en ligne sous ce nom", path)
			}
		} else if errors.Is(err, fs.ErrNotExist) {
			files = append(files, file{path, pkg})
		} else {
			return nil, err
		}
		// Nom et description du module : ceux de sa plus haute version.
		if best := latestOf[m.ID]; best == nil || extmodule.CompareVersions(m.Version, best.Manifest.Version) > 0 {
			latestOf[m.ID] = r
		}
	}
	if len(res.Changes) == 0 && len(files) == 0 {
		return nil, errors.New("rien à publier : ces paquets sont déjà en ligne")
	}
	for id, r := range latestOf {
		mod := ix.Module(id)
		latest := r.Manifest.Version
		for _, v := range mod.Versions {
			if extmodule.CompareVersions(v.Version, latest) > 0 {
				latest = v.Version
			}
		}
		if latest == r.Manifest.Version {
			mod.Name, mod.Description = r.Manifest.Name, r.Manifest.Description
			if r.Icon != nil {
				files = append(files, file{filepath.Join(o.Dir, id, "icon.png"), r.Icon})
			}
		}
	}
	for i := range ix.Modules {
		v := ix.Modules[i].Versions
		sort.Slice(v, func(a, b int) bool { return extmodule.CompareVersions(v[a].Version, v[b].Version) < 0 })
	}
	sort.Slice(ix.Modules, func(a, b int) bool { return ix.Modules[a].ID < ix.Modules[b].ID })
	// Date strictement plus récente que le catalogue remplacé : les serveurs refusent un catalogue
	// plus ancien que le dernier accepté.
	ix.GeneratedAt = now
	if !ix.GeneratedAt.After(previous) {
		ix.GeneratedAt = previous.Add(time.Second)
	}
	res.GeneratedAt = ix.GeneratedAt
	data, err := json.MarshalIndent(ix, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	sig := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(o.Key, data)) + "\n")
	// Relu comme le ferait un serveur : signature, règles, et chaque paquet face à son entrée.
	check, err := extmodule.ParseIndex(data, sig, []ed25519.PublicKey{pub}, previous, now)
	if err != nil {
		return nil, fmt.Errorf("catalogue produit refusé par la lecture du panneau : %w", err)
	}
	for _, pkg := range o.Packages {
		p, err := extmodule.Inspect(bytes.NewReader(pkg))
		if err != nil {
			return nil, err
		}
		r, _ := Check(pkg)
		if err := extmodule.CheckPackage(p, p.Manifest.ID, check.Module(p.Manifest.ID).Entry(p.Manifest.Version), r.Arch); err != nil {
			return nil, err
		}
	}
	if o.DryRun {
		return res, nil
	}
	files = append(files, file{filepath.Join(o.Dir, IndexFile), data}, file{filepath.Join(o.Dir, SignatureFile), sig})
	for _, f := range files {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			return nil, err
		}
		if err := writeAtomic(f.path, f.content); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func sameStrings(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// writeAtomic écrit un fichier en 0644 sous un nom provisoire, puis le renomme : un
// téléchargement en cours ne voit jamais un fichier à moitié écrit.
func writeAtomic(path string, content []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".publish-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(content); err == nil {
		err = f.Chmod(0o644)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Verify relit un catalogue publié comme un serveur : signature par la clé publique, règles,
// puis chaque paquet (taille, empreinte, contenu, accord avec son entrée). base : dossier, ou
// adresse https:// du catalogue (https://w3panel.siladel.fr/modules).
func Verify(base string, pub ed25519.PublicKey, now time.Time) ([]string, error) {
	get := func(name string) ([]byte, error) { return readLocal(filepath.Join(base, filepath.FromSlash(name))) }
	if strings.HasPrefix(base, "https://") {
		get = func(name string) ([]byte, error) { return fetch(strings.TrimSuffix(base, "/") + "/" + name) }
	} else if strings.Contains(base, "://") {
		return nil, errors.New("adresse https:// ou dossier attendu")
	}
	data, err := get(IndexFile)
	if err != nil {
		return nil, err
	}
	sig, err := get(SignatureFile)
	if err != nil {
		return nil, err
	}
	ix, err := extmodule.ParseIndex(data, sig, []ed25519.PublicKey{pub}, time.Time{}, now)
	if err != nil {
		return nil, err
	}
	lines := []string{fmt.Sprintf("catalogue du %s : signature bonne, %d module(s)", ix.GeneratedAt.UTC().Format(time.RFC3339), len(ix.Modules))}
	var errs []error
	for _, m := range ix.Modules {
		for _, e := range m.Versions {
			archs := make([]string, 0, len(e.Packages))
			for a := range e.Packages {
				archs = append(archs, a)
			}
			sort.Strings(archs)
			for _, arch := range archs {
				want := e.Packages[arch]
				name := m.ID + "/" + extmodule.PackageFileName(m.ID, e.Version, arch)
				pkg, err := get(name)
				if err == nil {
					err = checkPublished(pkg, m.ID, &e, arch, want)
				}
				if err != nil {
					errs = append(errs, fmt.Errorf("%s : %w", name, err))
					continue
				}
				lines = append(lines, "ok "+name)
			}
		}
	}
	return lines, errors.Join(errs...)
}

func checkPublished(pkg []byte, id string, e *extmodule.IndexEntry, arch string, want extmodule.IndexPackage) error {
	r, err := Check(pkg)
	if err != nil {
		return err
	}
	if r.Size != want.Size || r.SHA256 != want.SHA256 {
		return errors.New("taille ou empreinte différente du catalogue")
	}
	if r.Arch != arch {
		return fmt.Errorf("programme compilé pour %s", r.Arch)
	}
	p, err := extmodule.Inspect(bytes.NewReader(pkg))
	if err != nil {
		return err
	}
	return extmodule.CheckPackage(p, id, e, arch)
}

func readLocal(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return limited(f)
}

func limited(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, extmodule.MaxPackageSize+1))
	if err == nil && len(b) > extmodule.MaxPackageSize {
		err = errors.New("fichier trop gros")
	}
	return b, err
}

// httpClient : téléchargements de Verify.
var httpClient = &http.Client{Timeout: 2 * time.Minute}

func fetch(url string) ([]byte, error) {
	resp, err := httpClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s : HTTP %d", url, resp.StatusCode)
	}
	return limited(resp.Body)
}
