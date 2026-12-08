package view

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/nikolalohinski/gonja/v2/loaders"
)

// rootLoader lit les gabarits dans un fs.FS et résout tous les noms depuis la racine,
// comme Twig (« Partial/x.html.twig » désigne le même fichier quel que soit le gabarit
// appelant). Les chemins contenant « .. » sont refusés.
type rootLoader struct{ fsys fs.FS }

var _ loaders.Loader = rootLoader{}

// Resolve normalise le nom du gabarit depuis la racine ; les noms avec « .. » sont refusés.
func (l rootLoader) Resolve(name string) (string, error) {
	clean := path.Clean("/" + strings.TrimPrefix(name, "/"))
	if strings.Contains(name, "..") || clean == "/" {
		return "", fmt.Errorf("nom de gabarit invalide : %q", name)
	}
	return clean, nil
}

// Read lit le gabarit dans les gabarits intégrés.
func (l rootLoader) Read(name string) (io.Reader, error) {
	p, err := l.Resolve(name)
	if err != nil {
		return nil, err
	}
	data, err := fs.ReadFile(l.fsys, strings.TrimPrefix(p, "/"))
	if err != nil {
		return nil, fmt.Errorf("gabarit %s : %w", p, err)
	}
	return bytes.NewReader(data), nil
}

// Inherit renvoie le même chargeur (tous les noms sont résolus depuis la racine).
func (l rootLoader) Inherit(string) (loaders.Loader, error) { return l, nil }
