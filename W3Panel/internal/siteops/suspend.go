package siteops

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"

	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Suspension d'un site (G-412, todo_suspension-sites.md). L'état est en base (site.suspended_at) ;
// le modèle du vhost n'est jamais modifié : vhost.Render ajoute le bloc 503 à chaque bloc server
// tant que le site est suspendu, et toute réécriture du vhost (VhostSite lit l'état en base) le
// garde. Rien d'autre n'est touché : fichiers, bases, certificats, PHP-FPM, applications, SSH,
// SFTP, FTP, tâches cron, sauvegardes.

// Suspend suspend le site : vhost réécrit avec le bloc 503 (nginx -t, rechargement, ancien
// vhost remis en cas d'échec), puis état enregistré. Si l'enregistrement échoue, le vhost du
// site actif est remis. Déjà suspendu : rien ne change, changed vaut false. by : auteur gardé
// en base (compte du panneau, clé d'API, wpanelctl).
func (o *Ops) Suspend(ctx context.Context, s *site.Site, by string) (changed bool, err error) {
	return o.setSuspended(ctx, s, true, by)
}

// Reactivate réactive le site : vhost réécrit sans le bloc 503, puis état effacé ; même
// séquence et même retour arrière que Suspend. Déjà actif : rien ne change.
func (o *Ops) Reactivate(ctx context.Context, s *site.Site) (changed bool, err error) {
	return o.setSuspended(ctx, s, false, "")
}

func (o *Ops) setSuspended(ctx context.Context, s *site.Site, suspend bool, by string) (bool, error) {
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s)
	if err != nil {
		return false, err
	}
	defer unlock()
	current, err := o.suspended(ctx, s.ID)
	if err != nil {
		return false, err
	}
	if current == suspend {
		s.Suspended = current
		return false, nil
	}
	vs, err := o.VhostSite(ctx, s)
	if err != nil {
		return false, err
	}
	vs.Suspended = suspend
	if err := o.ApplyVhost(ctx, s, vs); err != nil {
		return false, err
	}
	var at, author any // NULL à la réactivation
	if suspend {
		at, author = store.FormatTime(o.Now()), by
	}
	if _, err := o.DB.ExecContext(ctx, `UPDATE site SET suspended_at = ?, suspended_by = ?, updated_at = ? WHERE id = ?`,
		at, author, store.FormatTime(o.Now()), s.ID); err != nil {
		// Base non modifiée : le vhost de l'état enregistré est remis en service.
		undoCtx, cancel := system.UndoContext(ctx)
		defer cancel()
		vs.Suspended = current
		if rerr := o.ApplyVhost(undoCtx, s, vs); rerr != nil {
			return false, errors.Join(err, fmt.Errorf("remise de l'ancien vhost : %w", rerr))
		}
		return false, err
	}
	// Sonde de disponibilité (G-306) : le site suspendu n'est pas sondé ; état repris à zéro des
	// deux côtés (pas de « Site back up » pour une panne d'avant la suspension).
	if _, err := o.DB.ExecContext(ctx, `DELETE FROM w3panel_site_uptime WHERE site_id = ?`, s.ID); err != nil {
		slog.Warn("état de la sonde de disponibilité non effacé", "site", s.DomainName, "erreur", err)
	}
	s.Suspended = suspend
	return true, nil
}

// suspended : état enregistré du site, relu en base (un site chargé avant une suspension
// garde Suspended à false : la réécriture de son vhost ne doit pas lever la suspension).
func (o *Ops) suspended(ctx context.Context, id int64) (bool, error) {
	var v bool
	err := o.DB.QueryRowContext(ctx, `SELECT suspended_at IS NOT NULL FROM site WHERE id = ?`, id).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // site en cours de création (sitecreate) ; Lock a vérifié sinon
	}
	return v, err
}
