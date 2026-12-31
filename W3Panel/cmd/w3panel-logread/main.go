// Commande w3panel-logread : lecture des journaux de la machine pour la page Logs (lot J2,
// internal/logread). Lecture seule.
//
//	w3panel-logread <mode>            en root : journald, journaux du système, erreurs nginx des sites
//	w3panel-logread <mode> <compte>   sous le compte d'un site : ses erreurs nginx et PHP
//
// Modes : query, export, count, since, follow. La demande est une ligne JSON sur l'entrée standard
// (logread.Request) : en argument, sudo écrirait le texte recherché dans le journal
// d'authentification. Sortie : une ligne JSON par événement, secrets masqués, puis une ligne de fin.
//
// follow s'arrête quand l'entrée standard se ferme : le panneau peut disparaître sans laisser de
// lecture derrière lui.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"slices"
	"syscall"
	"time"

	"w3panel/internal/logread"
)

func main() {
	os.Exit(run(os.Args[1:], os.Geteuid(), os.Stdin, os.Stdout, os.Stderr))
}

// identity contrôle l'identité : root sans compte, ou un compte ordinaire qui se nomme lui-même.
func identity(args []string, uid int) (*logread.Env, error) {
	e := &logread.Env{LogDir: "/var/log", Journalctl: "/usr/bin/journalctl", Loc: time.Local, Now: time.Now, Poll: time.Second}
	if len(args) < 1 || len(args) > 2 || !slices.Contains(logread.Modes, args[0]) {
		return nil, errors.New("usage : w3panel-logread query|export|count|since|follow [compte]")
	}
	if uid == 0 {
		if len(args) != 1 {
			return nil, errors.New("en root, aucun compte : les journaux d'un site se lisent sous son compte")
		}
		return e, nil
	}
	u, err := user.LookupId(fmt.Sprint(uid))
	if err != nil {
		return nil, err
	}
	if uid < 1000 || uid == 65534 || len(args) != 2 || args[1] != u.Username || !logread.AccountRe.MatchString(u.Username) {
		return nil, errors.New("identité refusée")
	}
	e.Account, e.Home = u.Username, u.HomeDir
	return e, nil
}

// run : code 0 lecture finie, 1 échec, 2 demande ou identité refusée.
func run(args []string, uid int, stdin io.Reader, stdout, stderr io.Writer) int {
	e, err := identity(args, uid)
	if err != nil {
		fmt.Fprintln(stderr, "w3panel-logread :", err)
		return 2
	}
	in := bufio.NewReader(io.LimitReader(stdin, logread.MaxRequest))
	line, err := in.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintln(stderr, "w3panel-logread :", err)
		return 1
	}
	var r logread.Request
	if err := json.Unmarshal(line, &r); err != nil {
		fmt.Fprintln(stderr, "w3panel-logread : demande illisible")
		return 2
	}
	// Une recherche dans les journaux passe après les sites.
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer stop()
	if args[0] == logread.ModeFollow {
		go func() {
			_, _ = io.Copy(io.Discard, stdin)
			stop()
		}()
	}
	out := bufio.NewWriterSize(stdout, 64<<10)
	var w io.Writer = out
	if args[0] == logread.ModeFollow {
		w = stdout // chaque événement part tout de suite
	}
	err = logread.Run(ctx, e, args[0], r, w)
	if ferr := out.Flush(); err == nil {
		err = ferr
	}
	if err != nil {
		fmt.Fprintln(stderr, "w3panel-logread :", err)
		if errors.Is(err, logread.ErrRequest) {
			return 2
		}
		return 1
	}
	return 0
}
