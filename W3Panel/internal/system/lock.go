package system

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"time"
)

// Verrous de fichier partagés entre les processus (panneau, API, wpanelctl, scripts root) : AM-22.
//
// NginxLockFile sérialise toute séquence « écrire dans la configuration de nginx, nginx -t,
// recharger, défaire en cas de refus ». Sans lui, nginx -t (qui contrôle toute la
// configuration) voyait le fichier en transit d'un autre site : un changement valide était
// refusé et défait à cause du vhost invalide d'un voisin. Le fichier est créé par
// w3panel-setup (root:wpanel 0660, dans un dossier de root) et pris aussi par
// w3panel-nginx-modules ; absent (installation sans le fichier, tests) : pas de verrou.

// NginxLockFile : fichier du verrou de la configuration de nginx.
var NginxLockFile = "/var/lib/w3panel/nginx.lock"

// NginxLockWait : attente maximale du verrou de nginx (une séquence dure quelques secondes).
const NginxLockWait = 2 * time.Minute

// ErrLockBusy : verrou toujours tenu par une autre opération à l'échéance.
var ErrLockBusy = errors.New("une autre opération est en cours, réessayer dans un instant")

type nginxLockKey struct{}

// LockNginx prend le verrou de la configuration de nginx et renvoie un contexte qui le porte :
// un appel imbriqué avec ce contexte (ou un contexte dérivé) ne le reprend pas. La fonction
// rendue le libère ; elle est toujours non nulle.
func LockNginx(ctx context.Context) (context.Context, func(), error) {
	if ctx.Value(nginxLockKey{}) != nil {
		return ctx, func() {}, nil
	}
	unlock, err := LockFile(ctx, NginxLockFile, false, NginxLockWait)
	if err != nil {
		return ctx, func() {}, fmt.Errorf("configuration de nginx : %w", err)
	}
	return context.WithValue(ctx, nginxLockKey{}, true), unlock, nil
}

// FTPUsersLockFile sérialise la synchronisation des comptes FTPS (LP-AUDIT-153) : « lire la
// base, puis faire réécrire par root le fichier d'utilisateurs de ProFTPD », avec ce qui doit se
// faire entre les deux (suppression d'un compte après le retrait de son entrée). Sans lui, une
// synchronisation partie avec une photo plus ancienne de la base pouvait écraser une suppression
// ou un nouveau mot de passe. Pris par le panneau, l'API et wpanelctl ; créé par
// w3panel-setup (root:wpanel 0660, dans un dossier de root) ; absent : pas de verrou.
var FTPUsersLockFile = "/var/lib/w3panel/ftp-users.lock"

// FTPUsersLockWait : attente maximale du verrou des comptes FTPS (une synchronisation dure
// moins d'une seconde ; la révocation d'un site en tête de sa suppression aussi).
const FTPUsersLockWait = time.Minute

type ftpUsersLockKey struct{}

// LockFTPUsers prend le verrou des comptes FTPS et renvoie un contexte qui le porte : un appel
// imbriqué avec ce contexte ne le reprend pas. La fonction rendue le libère ; elle est toujours
// non nulle.
func LockFTPUsers(ctx context.Context) (context.Context, func(), error) {
	if ctx.Value(ftpUsersLockKey{}) != nil {
		return ctx, func() {}, nil
	}
	unlock, err := LockFile(ctx, FTPUsersLockFile, false, FTPUsersLockWait)
	if err != nil {
		return ctx, func() {}, fmt.Errorf("comptes FTPS : %w", err)
	}
	return context.WithValue(ctx, ftpUsersLockKey{}, true), unlock, nil
}

// LockFile prend un verrou exclusif (flock) sur path, en attendant au plus wait (ou la fin de
// ctx). create : le fichier est créé s'il manque (0600) ; sinon, un fichier absent ou illisible
// ne donne aucun verrou (fonction vide, sans erreur). La fonction rendue libère le verrou.
func LockFile(ctx context.Context, path string, create bool, wait time.Duration) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if !create && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission)) {
			return func() {}, nil
		}
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			f.Close()
			return nil, err
		}
		if time.Now().After(deadline) {
			f.Close()
			return nil, ErrLockBusy
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
