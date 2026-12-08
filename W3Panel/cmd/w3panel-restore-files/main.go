// Commande w3panel-restore-files : fichiers d'un site restauré depuis une sauvegarde distante
// (internal/restorefiles, décision G-067). Toujours lancée sous l'identité de l'utilisateur du
// site, jamais en root (refus) :
//
//	w3panel-restore-files extract <utilisateur>   archive tar sur l'entrée standard
//	w3panel-restore-files swap <utilisateur> [exclusion...]   chemins exclus remis en place (G-267)
//	w3panel-restore-files rollback <utilisateur>   échange défait (OPS-04, G-374)
//
// extract est lancée par w3panel-rclone fetch (runuser), swap et rollback par le panneau
// (sudo -u). Le
// compte rendu est écrit en JSON sur la sortie standard.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"syscall"

	"w3panel/internal/restorefiles"
)

// accountRe : nom de compte de site accepté (comme system.checkUser).
var accountRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// reserved : comptes jamais visés.
var reserved = map[string]bool{"root": true, "wpanel": true, "nobody": true, "www-data": true, "mysql": true, "proftpd": true, "varnish": true, "nginx": true, "redis": true, "postgres": true}

// homeRoot : dossier des dossiers personnels (remplacé dans les tests).
var homeRoot = "/home"

// main lance la commande et sort avec son code (2 : arguments ou identité refusés, 1 :
// échec de l'extraction ou du remplacement).
func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run vérifie les arguments et l'identité, puis extrait ou remplace les fichiers.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 2 || (args[0] != "extract" && args[0] != "swap" && args[0] != "rollback") || (args[0] != "swap" && len(args) != 2) {
		fmt.Fprintln(stderr, "usage : w3panel-restore-files extract <utilisateur> | swap <utilisateur> [exclusion...] | rollback <utilisateur>")
		return 2
	}
	name := args[1]
	if !accountRe.MatchString(name) || reserved[name] {
		fmt.Fprintf(stderr, "compte refusé : %q\n", name)
		return 2
	}
	home := filepath.Join(homeRoot, name)
	if err := checkIdentity(name, home); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	var report any
	var err error
	switch args[0] {
	case "extract":
		report, err = restorefiles.Extract(stdin, home, name)
	case "swap":
		report, err = restorefiles.Swap(home, args[2:]...)
	default:
		report, err = restorefiles.Rollback(home)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(report); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// checkIdentity : la commande tourne sous le compte name (jamais root) et le dossier home lui
// appartient.
func checkIdentity(name, home string) error {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return errors.New("refusé en root : lancer sous l'identité de l'utilisateur du site")
	}
	cur, err := user.Current()
	if err != nil {
		return err
	}
	if cur.Username != name {
		return fmt.Errorf("identité %q au lieu de %q", cur.Username, name)
	}
	fi, err := os.Lstat(home)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s n'est pas un dossier de %s", home, name)
	}
	return nil
}
