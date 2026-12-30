// Package sitelock : verrou d'un site commun au panneau, à l'API et à wpanelctl (G-204, AG-26).
//
// Les opérations longues qui ne doivent pas se croiser sur un même site le prennent : suppression
// du site, restauration d'une sauvegarde, émission et renouvellement d'un certificat, conversion
// aux droits 640 / 750 et pose des ACL de nginx (G-258) ; depuis G-376 (OPS-07, OPS-08), aussi
// les tâches cron, la création et la suppression d'une base et l'installation de WordPress ;
// depuis ARC2-042 et ARC2-043, toute opération qui réécrit le vhost ou le pool PHP-FPM d'un site,
// ses certificats et ses utilisateurs SQL. Les opérations qui ont chargé le site avant de le
// verrouiller passent par site.Repo.Lock, qui le recharge sous le verrou. Sans lui,
// chaque processus ne voyait que ses propres opérations (verrous en mémoire de l'API et des
// certificats) : un site pouvait être supprimé pendant sa restauration ou l'émission de son
// certificat, lancées ailleurs.
//
// Un fichier par site dans Dir, verrou flock exclusif. Le dossier est créé par w3panel-setup
// (root:wpanel 0770) : le panneau et l'API (wpanel) comme wpanelctl en root y créent les
// fichiers ; ouverts en lecture seule (0644), ils se verrouillent quel que soit leur
// propriétaire. Dossier absent (installation pas encore mise à jour, tests) : pas de verrou.
package sitelock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

// Dir : dossier des verrous ; vide : pas de verrou.
var Dir = "/var/lib/w3panel/site-locks"

// Wait : attente par défaut avant d'abandonner (une opération déjà lancée dure souvent des
// minutes : mieux vaut le dire tout de suite que bloquer la page).
const Wait = 5 * time.Second

// ErrBusy : une autre opération tient le verrou du site.
var ErrBusy = errors.New("another operation is running on this site; try again when it has finished")

// ErrGone : le site a été supprimé pendant l'attente de son verrou (site.Repo.Lock, G-376).
var ErrGone = errors.New("this site no longer exists")

// domainRe : nom de fichier sûr : compte du site (G-358, todo_identifiant-site.md : le verrou
// suit le compte, qui ne change jamais, et non le domaine principal, qui peut changer), ou nom
// de domaine (verrous d'avant G-358).
var domainRe = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]{0,252}|[a-z_][a-z0-9_-]{0,31})$`)

// heldKey : clé de contexte d'un verrou de site déjà tenu (une par domaine).
type heldKey string

// LockCtx prend le verrou du site comme Lock et rend un contexte qui le porte : un appel
// imbriqué avec ce contexte (ou un contexte dérivé) ne le reprend pas (G-258, LP-AUDIT-152 :
// la conversion d'un site tient le verrou et appelle webaccess, qui le prend aussi). La fonction
// rendue le libère ; elle n'est jamais nulle quand err est nil.
func LockCtx(ctx context.Context, domain string, wait time.Duration) (context.Context, func(), error) {
	if IsHeld(ctx, domain) {
		return ctx, func() {}, nil
	}
	unlock, err := Lock(ctx, domain, wait)
	if err != nil {
		return ctx, nil, err
	}
	return context.WithValue(ctx, heldKey(domain), true), unlock, nil
}

// IsHeld dit si ctx porte déjà le verrou du site (LockCtx ou Held).
func IsHeld(ctx context.Context, domain string) bool { return ctx.Value(heldKey(domain)) != nil }

// Held marque ctx comme porteur du verrou du site, que l'appelant a déjà pris dans un autre
// contexte et tient encore (opération préparée sous le verrou, puis lancée en arrière-plan avec
// un contexte neuf, comme une restauration) : LockCtx ne le reprend pas.
func Held(ctx context.Context, domain string) context.Context {
	return context.WithValue(ctx, heldKey(domain), true)
}

// Lock prend le verrou du site domain en attendant au plus wait (ou la fin de ctx) ; ErrBusy à
// l'échéance. La fonction rendue le libère ; elle n'est jamais nulle quand err est nil.
func Lock(ctx context.Context, domain string, wait time.Duration) (func(), error) {
	noop := func() {}
	if Dir == "" {
		return noop, nil
	}
	if st, err := os.Stat(Dir); err != nil || !st.IsDir() {
		return noop, nil
	}
	if !domainRe.MatchString(domain) || filepath.Base(domain) != domain {
		return nil, errors.New("site lock: invalid domain name")
	}
	f, err := os.OpenFile(filepath.Join(Dir, domain+".lock"), os.O_RDONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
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
		if !time.Now().Before(deadline) {
			f.Close()
			return nil, ErrBusy
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
