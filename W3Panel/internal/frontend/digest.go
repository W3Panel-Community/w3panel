package frontend

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// SourceDigest calcule l'empreinte des sources du front (dossier web/), comme
// sourceDigest de web/plugins/w3panel-templates.js : SHA-256 de
// « chemin\0sha256(contenu)\n » pour chaque fichier hors node_modules, triés par chemin.
func SourceDigest(root string) (string, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(files)
	h := sha256.New()
	for _, rel := range files {
		f, err := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return "", err
		}
		fh := sha256.New()
		_, err = io.Copy(fh, f)
		f.Close()
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%s\x00%s\n", rel, hex.EncodeToString(fh.Sum(nil)))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Stamp est le fichier dist/build.json écrit par le plugin Vite.
type Stamp struct {
	Sources   string `json:"sources"`
	Templates int    `json:"templates"`
	Entries   map[string]struct {
		File string   `json:"file"`
		CSS  []string `json:"css"`
	} `json:"entries"`
}

// ReadStamp lit dist/build.json (sur le disque : sert aux tests et aux contrôles de build).
func ReadStamp(distDir string) (Stamp, error) {
	var s Stamp
	b, err := os.ReadFile(filepath.Join(distDir, "build.json"))
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}
