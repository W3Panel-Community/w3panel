package sitemcp

import (
	"context"
	"errors"
	"fmt"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/waf"
)

// Service : réglage de l'accès MCP par le domaine d'un site.
type Service struct {
	Ops *siteops.Ops
	WAF *waf.Service
	Now func() time.Time
}

// Enabled : accès activé pour le site.
func (s *Service) Enabled(ctx context.Context, siteID int64) (on bool, err error) {
	err = s.Ops.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM w3panel_site_mcp_domain WHERE site_id = ?)`, siteID).Scan(&on)
	return on, err
}

// Set active ou coupe l'accès, sous le verrou du site : vhost et pare-feu applicatif d'abord,
// contrôlés par nginx, base ensuite. L'exception du pare-feu n'existe jamais sans le bloc du vhost
// qu'elle sert : écrite après lui, retirée avant lui. Un échec remet l'état d'avant. by : auteur
// gardé en base. changed est faux si l'accès était déjà dans cet état.
func (s *Service) Set(ctx context.Context, st *site.Site, on bool, by string) (changed bool, err error) {
	ctx, unlock, err := site.Repo{DB: s.Ops.DB}.Lock(ctx, st)
	if err != nil {
		return false, err
	}
	defer unlock()
	current, err := s.Enabled(ctx, st.ID)
	if err != nil || current == on {
		return false, err
	}
	steps := []func(context.Context, bool) error{
		func(ctx context.Context, on bool) error { return s.vhost(ctx, st, on) },
		func(ctx context.Context, on bool) error { return s.WAF.SetMCPDomain(ctx, st, on) },
	}
	if !on {
		steps[0], steps[1] = steps[1], steps[0]
	}
	undo := func(cause error, done int) error {
		undoCtx, cancel := system.UndoContext(ctx)
		defer cancel()
		for i := done - 1; i >= 0; i-- {
			if err := steps[i](undoCtx, !on); err != nil {
				cause = errors.Join(cause, fmt.Errorf("retour à l'état d'avant : %w", err))
			}
		}
		return cause
	}
	for i, step := range steps {
		if err := step(ctx, on); err != nil {
			return false, undo(err, i)
		}
	}
	if on {
		_, err = s.Ops.DB.ExecContext(ctx, `INSERT INTO w3panel_site_mcp_domain (site_id, created_by, created_at) VALUES (?, ?, ?)`, st.ID, by, store.FormatTime(s.Now()))
	} else {
		_, err = s.Ops.DB.ExecContext(ctx, `DELETE FROM w3panel_site_mcp_domain WHERE site_id = ?`, st.ID)
	}
	if err != nil {
		return false, undo(err, len(steps))
	}
	return true, nil
}

func (s *Service) vhost(ctx context.Context, st *site.Site, on bool) error {
	vs, err := s.Ops.VhostSite(ctx, st)
	if err != nil {
		return err
	}
	vs.MCPSite = 0
	if on {
		vs.MCPSite = st.ID
	}
	return s.Ops.ApplyVhost(ctx, st, vs)
}
