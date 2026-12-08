// Package chowntree change le propriétaire d'un arbre de fichiers sous un dossier personnel,
// sans jamais suivre de lien symbolique (audit AE-6).
//
// Contrôler le chemin (realpath) puis lancer « chown -R » en root laisse une course :
// entre les deux, l'utilisateur peut remplacer un composant du chemin par un lien et faire
// changer le propriétaire d'un arbre hors de son dossier. Ici, le chemin est ouvert une
// seule fois, relativement au dossier personnel, avec openat2 (RESOLVE_BENEATH,
// RESOLVE_NO_SYMLINKS, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_XDEV), puis tout
// se fait par descripteurs de fichiers et appels *at sans suivre les liens. Les fichiers à
// plusieurs liens physiques sont ignorés (un lien vers un fichier système ne doit pas en
// changer le propriétaire).
package chowntree

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Result compte les entrées traitées.
type Result struct {
	Changed int // entrées dont le propriétaire a été posé
	Skipped int // entrées ignorées (plusieurs liens physiques, autre système de fichiers)
}

// ErrOutside : chemin relatif invalide (vide, absolu, « .. » sortant, lien symbolique,
// autre système de fichiers) ou refusé par openat2.
var ErrOutside = errors.New("chemin hors du dossier")

// Chown pose uid:gid sur base/rel et, si c'est un dossier, sur tout son contenu.
// base est un dossier personnel (/home/<compte>), qui ne doit pas être un lien ; rel est
// relatif à base (« . » : base). Un rel absent renvoie os.ErrNotExist.
func Chown(base, rel string, uid, gid int) (Result, error) {
	var res Result
	if filepath.IsAbs(rel) || rel == "" || strings.ContainsRune(rel, 0) {
		return res, ErrOutside
	}
	baseFD, err := unix.Open(base, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return res, fmt.Errorf("ouverture de %s : %w", base, err)
	}
	defer unix.Close(baseFD)
	var baseStat unix.Stat_t
	if err := unix.Fstat(baseFD, &baseStat); err != nil {
		return res, err
	}
	target, err := unix.Openat2(baseFD, rel, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return res, os.ErrNotExist
		}
		return res, fmt.Errorf("%w : %v", ErrOutside, err)
	}
	defer unix.Close(target)
	var st unix.Stat_t
	if err := unix.Fstat(target, &st); err != nil {
		return res, err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		// Avec O_PATH|O_NOFOLLOW, openat2 renvoie le lien final lui-même : refusé.
		return res, fmt.Errorf("%w : %s est un lien symbolique", ErrOutside, rel)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR && st.Nlink > 1 {
		res.Skipped++
		return res, nil
	}
	if err := unix.Fchownat(target, "", uid, gid, unix.AT_EMPTY_PATH); err != nil {
		return res, err
	}
	res.Changed++
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return res, nil
	}
	dir, err := unix.Openat(target, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return res, err
	}
	err = walk(dir, baseStat.Dev, uid, gid, &res)
	return res, err
}

// walk parcourt le dossier ouvert dirFD (qu'il ferme) et pose uid:gid sur chaque entrée,
// sans suivre les liens et sans quitter le système de fichiers dev. Chaque entrée est ouverte
// une seule fois (O_PATH|O_NOFOLLOW) ; contrôle (type, système de fichiers, liens physiques) et
// changement de propriétaire se font sur ce même descripteur (SEC-08 de l'audit du 3 déc. 2026) :
// avant, l'entrée était contrôlée puis changée par son nom, et le compte du site, propriétaire du
// dossier, pouvait mettre entre les deux un lien physique vers un fichier étranger à sa place.
func walk(dirFD int, dev uint64, uid, gid int, res *Result) error {
	f := os.NewFile(uintptr(dirFD), "dossier")
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := entry(dirFD, name, dev, uid, gid, res); err != nil {
			return err
		}
	}
	return nil
}

// entry traite une entrée du dossier dirFD (voir walk).
func entry(dirFD int, name string, dev uint64, uid, gid int, res *Result) error {
	fd, err := unix.Openat(dirFD, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil // supprimé pendant le parcours
		}
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	kind := st.Mode & unix.S_IFMT
	if st.Dev != dev || (kind != unix.S_IFDIR && kind != unix.S_IFLNK && st.Nlink > 1) {
		res.Skipped++
		return nil
	}
	// AT_EMPTY_PATH : le fichier du descripteur, lien symbolique compris (jamais sa cible).
	if err := unix.Fchownat(fd, "", uid, gid, unix.AT_EMPTY_PATH); err != nil {
		return err
	}
	res.Changed++
	if kind != unix.S_IFDIR {
		return nil
	}
	child, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	return walk(child, dev, uid, gid, res)
}
