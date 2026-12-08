// Commande w3panel-chown-tree : change le propriétaire d'un arbre sous un dossier personnel,
// sans suivre les liens (internal/chowntree, audit AE-6). Seul moyen pour le panneau de
// changer un propriétaire en root (/usr/lib/w3panel/libexec/, autorisée par le sudoers) :
//
//	w3panel-chown-tree <propriétaire> <groupe> <compte du dossier> <chemin relatif>
//
// Le dossier est /home/<compte du dossier>, qui doit être le propriétaire ou le groupe ; le
// propriétaire est un compte géré par le panneau (groupe w3panel-sites), le groupe celui du
// compte d'un site (rootop.TreeOwners).
package main

import (
	"errors"
	"fmt"
	"os"
	"regexp"

	"w3panel/internal/chowntree"
	"w3panel/internal/rootop"
)

// accountRe : nom de compte accepté (comme system.checkUser).
var accountRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// reserved : comptes jamais visés.
var reserved = map[string]bool{"root": true, "wpanel": true, "nobody": true, "www-data": true, "mysql": true, "proftpd": true, "varnish": true, "nginx": true, "redis": true}

// main lance la commande et sort avec son code (2 : arguments ou comptes refusés, 3 : chemin
// absent, 1 : autre erreur).
func main() {
	os.Exit(run(os.Args[1:]))
}

// run vérifie les arguments, résout les comptes et change les propriétaires.
func run(args []string) int {
	if len(args) != 4 {
		fmt.Fprintln(os.Stderr, "usage : w3panel-chown-tree <propriétaire> <groupe> <compte du dossier> <chemin relatif>")
		return 2
	}
	owner, group, home, rel := args[0], args[1], args[2], args[3]
	for _, n := range []string{owner, group, home} {
		if !accountRe.MatchString(n) || reserved[n] {
			fmt.Fprintf(os.Stderr, "compte refusé : %q\n", n)
			return 2
		}
	}
	if home != owner && home != group {
		fmt.Fprintln(os.Stderr, "le dossier doit être celui du propriétaire ou du groupe")
		return 2
	}
	// Comptes gérés par le panneau seulement (rootop, audits AE-7 et AM-19) : « UID ≥ 1000 » ne
	// suffisait pas, le compte d'une personne (sudoer d'une image cloud) y satisfait aussi.
	host := &rootop.Host{PasswdFile: "/etc/passwd", GroupFile: "/etc/group"}
	uid, gid, err := host.TreeOwners(owner, group, home)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	res, err := chowntree.Chown("/home/"+home, rel, uid, gid)
	switch {
	case errors.Is(err, os.ErrNotExist):
		fmt.Fprintln(os.Stderr, "chemin absent")
		return 3
	case err != nil:
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if res.Skipped > 0 {
		fmt.Fprintf(os.Stderr, "%d entrée(s) ignorée(s) (liens physiques multiples ou autre système de fichiers)\n", res.Skipped)
	}
	return 0
}
