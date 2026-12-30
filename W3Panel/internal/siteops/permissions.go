package siteops

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"w3panel/internal/sitelock"
	"w3panel/internal/system"
)

// PermissionsTimeout : délai de chown et de chmod (1800 s dans le PHP).
const PermissionsTimeout = 1800 * time.Second

var octalModeRe = regexp.MustCompile(`^[0-7]{3,4}$`)

// ValidMode : mode octal (770, 0660…).
func ValidMode(m string) bool { return octalModeRe.MatchString(m) }

// ErrOutsideHomes : le chemin réel sort des dossiers autorisés (aucune action).
var ErrOutsideHomes = errors.New("chemin hors des dossiers autorisés")

// ErrPathNotFound : chemin absent dans un dossier autorisé.
type ErrPathNotFound struct{ Path string }

// Error signale le chemin absent.
func (e ErrPathNotFound) Error() string { return fmt.Sprintf("Path \"%s\" does not exist.", e.Path) }

// Within : path est l'un des dossiers ou se trouve dessous.
func Within(path string, homes []string) bool {
	for _, h := range homes {
		if path == h || strings.HasPrefix(path, h+"/") {
			return true
		}
	}
	return false
}

// homeOf renvoie le dossier de homes qui contient path (le plus long), ou "".
func homeOf(path string, homes []string) string {
	best := ""
	for _, h := range homes {
		if (path == h || strings.HasPrefix(path, h+"/")) && len(h) > len(best) {
			best = h
		}
	}
	return best
}

// PermissionsRequest : system:permissions:reset (CLI) et POST /system/permissions/reset (API).
type PermissionsRequest struct {
	Owner, Group string
	// Homes : dossiers dans lesquels le chemin réel doit rester.
	Homes []string
	// Path : chemin absolu demandé (résolu sous l'identité du propriétaire).
	Path string
	// DirMode, FileMode : modes octaux ; vide : règle de la création du site (system.SiteModes),
	// qui garde le droit d'exécution des programmes.
	DirMode, FileMode string
}

// privateDirs : dossiers du compte dont les droits ne sont jamais remis avec ceux du site. OpenSSH
// et GnuPG refusent leurs clés dès que le groupe peut y écrire (ARC2-108) : la connexion par clé
// était perdue.
var privateDirs = []string{".ssh", ".gnupg"}

// ResetPermissions : chemin réel résolu sous l'identité du propriétaire (liens symboliques
// suivis par lui, pas par root), contrôlé dans Homes (sinon ErrPathNotFound ou
// ErrOutsideHomes), puis propriétaires posés par w3panel-chown-tree et chmod des dossiers
// et des fichiers sous l'identité du propriétaire. privateDirs gardent leurs modes, sauf si le
// chemin demandé s'y trouve et que des modes sont donnés.
func (o *Ops) ResetPermissions(ctx context.Context, r PermissionsRequest) error {
	modes := []struct{ kind, mode string }{{"d", r.DirMode}, {"f", r.FileMode}}
	for i := range modes {
		if modes[i].mode == "" {
			modes[i].mode = system.SiteModes
		} else if !ValidMode(modes[i].mode) {
			return fmt.Errorf("mode octal attendu (par exemple 750)")
		}
	}
	// Verrou du site : son compte est le groupe des fichiers (compte SSH d'avant G-240 compris).
	ctx, unlock, err := sitelock.LockCtx(ctx, r.Group, sitelock.Wait)
	if err != nil {
		return err
	}
	defer unlock()
	run := func(c system.Cmd, err error) (system.Result, error) {
		if err != nil {
			return system.Result{}, err
		}
		return o.Run.Run(ctx, c)
	}
	res, err := run(system.RealPath(r.Path, r.Owner))
	if err != nil {
		if Within(strings.TrimRight(r.Path, "/"), r.Homes) {
			return ErrPathNotFound{r.Path}
		}
		return ErrOutsideHomes
	}
	real := strings.TrimSpace(string(res.Stdout))
	if !Within(real, r.Homes) {
		return ErrOutsideHomes
	}
	// Propriétaires posés par w3panel-chown-tree, relativement au dossier personnel et sans
	// suivre de lien (audit AE-6) : le chemin réel n'est qu'indicatif, il peut changer après
	// le contrôle.
	home := homeOf(real, r.Homes)
	rel := "."
	if real != home {
		rel = strings.TrimPrefix(real, home+"/")
	}
	chown, err := system.ChownTree(r.Owner, r.Group, strings.TrimPrefix(home, "/home/"), rel)
	if err != nil {
		return err
	}
	chown.Timeout = PermissionsTimeout
	if _, err := run(chown, nil); err != nil {
		return err
	}
	var skip []string
	for _, h := range r.Homes {
		for _, d := range privateDirs {
			d = h + "/" + d
			switch {
			case Within(real, []string{d}): // demandé lui-même : modes donnés seulement
				if r.DirMode == "" && r.FileMode == "" {
					return nil
				}
			case Within(d, []string{real}):
				skip = append(skip, d)
			}
		}
	}
	for _, k := range modes {
		c, err := system.ChmodTree(real, k.kind, k.mode, r.Owner, skip...)
		if err != nil {
			return err
		}
		c.Timeout = PermissionsTimeout
		if _, err := run(c, nil); err != nil {
			return err
		}
	}
	return nil
}
