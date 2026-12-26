package system

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// Copie de la production vers son Staging (G-451) : sous-commandes de w3panel-restore-files, chacune
// sous le compte de son site, jamais en root.

// StagingCopyTimeout : durée maximale de la lecture et de l'extraction des fichiers.
const StagingCopyTimeout = 3 * time.Hour

// stagingReport : taille lue d'un compte rendu.
const stagingReport = 32 << 20

func stagingCmd(op, user string, timeout time.Duration, args ...string) (Cmd, error) {
	if err := checkUser(user); err != nil {
		return Cmd{}, err
	}
	for _, a := range args {
		if a == "" || strings.HasPrefix(a, "-") || strings.ContainsAny(a, "\x00\n\r") {
			return Cmd{}, fmt.Errorf("%w : argument %q", ErrNotAllowed, a)
		}
	}
	return Cmd{Name: op, Program: ProgRestoreFiles, Args: append([]string{op, user}, args...), As: user, Timeout: timeout, MaxOutput: stagingReport}, nil
}

// StagingScan examine le dossier de la production (demande JSON sur l'entrée standard).
func StagingScan(user string, request []byte) (Cmd, error) {
	c, err := stagingCmd("staging-scan", user, 10*time.Minute)
	c.Stdin = request
	return c, err
}

// StagingPack écrit dans out l'archive des fichiers de la production. La demande porte ses mots de
// passe SQL : entrée standard, jamais en argument.
func StagingPack(user string, request []byte, out io.Writer) (Cmd, error) {
	c, err := stagingCmd("staging-pack", user, StagingCopyTimeout)
	c.Stdin, c.Output = request, out
	return c, err
}

// StagingUnpack extrait l'archive lue dans in, à part du Staging.
func StagingUnpack(user, folder string, in io.Reader) (Cmd, error) {
	c, err := stagingCmd("staging-unpack", user, StagingCopyTimeout, folder)
	c.Input = in
	return c, err
}

// StagingSwap met en place les fichiers extraits ; rootSub : racine web dans le dossier du site.
func StagingSwap(user, folder, rootSub string) (Cmd, error) {
	args := []string{folder}
	if rootSub != "" {
		args = append(args, rootSub)
	}
	return stagingCmd("staging-swap", user, 30*time.Minute, args...)
}

// StagingRollback remet l'ancien dossier du Staging.
func StagingRollback(user, folder string) (Cmd, error) {
	return stagingCmd("staging-rollback", user, 10*time.Minute, folder)
}

// StagingSQL retire les clauses DEFINER d'un export du dossier de travail.
func StagingSQL(user, src, dst string) (Cmd, error) {
	return stagingCmd("staging-sql", user, time.Hour, src, dst)
}
