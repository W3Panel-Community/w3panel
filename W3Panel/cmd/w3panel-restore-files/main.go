// Commande w3panel-restore-files : fichiers d'un site restauré depuis une sauvegarde distante
// (internal/restorefiles, décision G-067). Toujours lancée sous l'identité de l'utilisateur du
// site, jamais en root (refus) :
//
//	w3panel-restore-files extract <utilisateur>   archive tar sur l'entrée standard
//	w3panel-restore-files swap <utilisateur> [exclusion...]   chemins exclus remis en place (G-267)
//	w3panel-restore-files rollback <utilisateur>   échange défait (OPS-04, G-374)
//
// Copie de la production vers son Staging (internal/stagingfiles, G-451). Les deux premières
// tournent sous le compte de la production, les autres sous celui du Staging :
//
//	w3panel-restore-files staging-scan <utilisateur>      demande JSON sur l'entrée, examen
//	w3panel-restore-files staging-pack <utilisateur>      demande JSON sur l'entrée, archive en sortie
//	w3panel-restore-files staging-unpack <utilisateur> <dossier>          archive sur l'entrée
//	w3panel-restore-files staging-swap <utilisateur> <dossier> [racine]   fichiers mis en place
//	w3panel-restore-files staging-rollback <utilisateur> <dossier>        échange défait
//	w3panel-restore-files staging-sql <utilisateur> <export> <résultat>   export sans DEFINER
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
	"w3panel/internal/stagingfiles"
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

// action : une commande et son nombre d'arguments, après le nom du compte (max -1 : sans limite).
type action struct {
	min, max int
	do       func(home, name string, args []string, stdin io.Reader, stdout io.Writer) (any, error)
}

// actions : commandes permises.
var actions = map[string]action{
	"extract": {0, 0, func(home, name string, _ []string, in io.Reader, _ io.Writer) (any, error) {
		return restorefiles.Extract(in, home, name)
	}},
	"swap": {0, -1, func(home, _ string, args []string, _ io.Reader, _ io.Writer) (any, error) {
		return restorefiles.Swap(home, args...)
	}},
	"rollback": {0, 0, func(home, _ string, _ []string, _ io.Reader, _ io.Writer) (any, error) {
		return restorefiles.Rollback(home)
	}},
	"staging-scan": {0, 0, func(home, _ string, _ []string, in io.Reader, _ io.Writer) (any, error) {
		req, err := stagingRequest(in)
		if err != nil {
			return nil, err
		}
		return stagingfiles.Scan(home, req)
	}},
	"staging-pack": {0, 0, func(home, name string, _ []string, in io.Reader, out io.Writer) (any, error) {
		req, err := stagingRequest(in)
		if err != nil {
			return nil, err
		}
		return nil, stagingfiles.Pack(out, home, name, req) // compte rendu dans l'archive
	}},
	"staging-unpack": {1, 1, func(home, name string, args []string, in io.Reader, _ io.Writer) (any, error) {
		return stagingfiles.Unpack(in, home, name, args[0])
	}},
	"staging-swap": {1, 2, func(home, _ string, args []string, _ io.Reader, _ io.Writer) (any, error) {
		root := ""
		if len(args) == 2 {
			root = args[1]
		}
		return stagingfiles.Swap(home, args[0], root)
	}},
	"staging-rollback": {1, 1, func(home, _ string, args []string, _ io.Reader, _ io.Writer) (any, error) {
		return struct{}{}, stagingfiles.Rollback(home, args[0])
	}},
	"staging-sql": {2, 2, func(home, _ string, args []string, _ io.Reader, _ io.Writer) (any, error) {
		return struct{}{}, stagingfiles.StripDefiners(home, args[0], args[1])
	}},
}

// stagingRequest lit la demande JSON de l'entrée standard.
func stagingRequest(in io.Reader) (stagingfiles.Request, error) {
	var req stagingfiles.Request
	dec := json.NewDecoder(io.LimitReader(in, 1<<20))
	dec.DisallowUnknownFields()
	return req, dec.Decode(&req)
}

// run vérifie les arguments et l'identité, puis lance la commande demandée.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var act action
	if len(args) >= 2 {
		act = actions[args[0]]
	}
	if act.do == nil || len(args)-2 < act.min || (act.max >= 0 && len(args)-2 > act.max) {
		fmt.Fprintln(stderr, "usage : w3panel-restore-files extract|swap|rollback|staging-scan|staging-pack|staging-unpack|staging-swap|staging-rollback|staging-sql <utilisateur> [arguments]")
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
	report, err := act.do(home, name, args[2:], stdin, stdout)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if report == nil {
		return 0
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
