package siteops

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// NvmSkeleton : copie de nvm livrée par le paquet, sous le dossier des ressources (la même que
// pour les sites Node.js, copiée dans ~/.nvm à leur création).
func NvmSkeleton(resourcesDir string) string {
	return filepath.Join(resourcesDir, "etc", "skel", "nvm")
}

// PHPNvmScript : nvm copié dans ~/.nvm s'il n'y est pas encore (une copie déjà là, même posée par
// le compte lui-même, est gardée telle quelle), puis la version installée et choisie par défaut.
// Script fixe ; la version ($1) et la copie de nvm ($2) sont des arguments séparés.
const PHPNvmScript = `if [ ! -s "$HOME/.nvm/nvm.sh" ]; then cp -R -T --no-preserve=ownership -- "$2" "$HOME/.nvm" || exit 1; fi
. "$HOME/.nvm/nvm.sh" && cd "$HOME" && nvm install "$1" && nvm alias default "$1"`

// ErrNodejsVersion : version de Node.js hors de la liste proposée.
var ErrNodejsVersion = errors.New("version de Node.js non proposée")

// UpdatePHPNodejs : Node.js d'un site PHP (G-387), pour ses outils de construction (npm, Vite)
// dans la console et en SSH ; rien ne change pour nginx ni PHP-FPM. Sous le verrou du site
// (G-376) et sous son compte :
//   - version choisie et différente : nvm copié au besoin, version installée par nvm (180 s) et
//     choisie par défaut ;
//   - « aucune » après une version : ~/.nvm supprimé (décision 2c de l'utilisateur, 4 déc. 2026 :
//     il ne contient que ce que nvm a installé, versions et paquets npm globaux) ;
//   - même valeur : rien.
//
// La base n'est écrite qu'après la réussite de l'opération.
func (o *Ops) UpdatePHPNodejs(ctx context.Context, s *site.Site, resourcesDir, cur, next string) error {
	if next != "" && !validNodejsVersion(next) {
		return ErrNodejsVersion
	}
	if next == cur {
		return nil
	}
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s)
	if err != nil {
		return err
	}
	defer unlock()
	if next == "" {
		c, err := system.Remove("/home/"+s.User+"/.nvm", true, s.User)
		if err != nil {
			return err
		}
		if _, err := o.Run.Run(ctx, c); err != nil {
			return err
		}
	} else if _, err := o.Run.Run(ctx, system.Cmd{Name: "nvm install", Program: system.ProgBash,
		Args: []string{"-c", PHPNvmScript, "w3panel-nvm", next, NvmSkeleton(resourcesDir)}, As: s.User, Timeout: 180 * time.Second}); err != nil {
		return err
	}
	_, err = o.DB.ExecContext(ctx, `UPDATE php_settings SET nodejs_version = ?, updated_at = ? WHERE site_id = ?`,
		next, store.FormatTime(o.Now()), s.ID)
	return err
}

func validNodejsVersion(v string) bool {
	for _, nv := range site.NodejsVersions {
		if nv[0] == v {
			return true
		}
	}
	return false
}
