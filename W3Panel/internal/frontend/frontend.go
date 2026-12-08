// Package frontend intègre au binaire le front compilé par Vite (décision G-038) :
// gabarits gonja et ressources statiques, produits depuis W3Panel/web par
// `npm run build` (ou `make front`) dans internal/frontend/dist.
//
// Gabarits et ressources sont deux intégrations distinctes : un binaire qui n'utilise
// que les gabarits (w3panel-api) n'embarque pas les ressources (l'éditeur de liens
// écarte les variables jamais lues).
//
// Sans build, les dossiers ne contiennent que leur fichier .keep, versionné pour que
// l'intégration (embed) compile : Templates et Assets renvoient alors ErrNotBuilt.
package frontend

import (
	"embed"
	"errors"
	"io/fs"
)

// ErrNotBuilt signale un binaire compilé sans le front.
var ErrNotBuilt = errors.New("front non compilé : lancer « make front » dans W3Panel/ (ou « npm ci && npm run build » dans W3Panel/web), puis recompiler")

//go:embed all:dist/templates
var templatesFS embed.FS

//go:embed all:dist/assets
var assetsFS embed.FS

// Templates renvoie les gabarits compilés (racine : Admin/, Frontend/, Partial/…).
func Templates() (fs.FS, error) { return subFS(templatesFS, "dist/templates") }

// Assets renvoie les ressources servies sous /assets/ (racine : css/, js/, build/…).
func Assets() (fs.FS, error) { return subFS(assetsFS, "dist/assets") }

// subFS renvoie le sous-dossier dir de f, ou ErrNotBuilt s'il ne contient que le fichier .keep.
func subFS(f fs.FS, dir string) (fs.FS, error) {
	s, err := fs.Sub(f, dir)
	if err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(s, ".")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Name() != ".keep" {
			return s, nil
		}
	}
	return nil, ErrNotBuilt
}
