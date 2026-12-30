package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"w3panel/internal/site"
	"w3panel/internal/waf"
)

// Pare-feu applicatif (G-104, lot W5) : état du module et des sites, mode d'un site.

// wafCommands déclare les commandes du pare-feu applicatif.
func wafCommands() []*Command {
	return []*Command{
		{Name: "waf:status", Description: "wpanelctl waf:status", Profiles: rootAndWpanel, Run: wafStatus},
		{Name: "waf:mode", Description: "wpanelctl waf:mode --domainName=www.domain.com --mode=off|detection|blocking [--profile=none|wordpress|nextcloud|drupal]",
			Profiles: root, Options: []Option{{Name: "domainName", Required: true}, {Name: "mode", Required: true}, {Name: "profile"}}, Run: wafMode},
	}
}

func (e *Env) wafService() (*waf.Service, error) {
	if e.Ops == nil {
		return nil, errors.New("The application firewall is not available.")
	}
	return &waf.Service{DB: e.DB, Run: e.Ops.Run, Ops: e.Ops, Now: e.Now}, nil
}

// wafStatus : ligne d'état du module et des règles, puis les sites qui ont des réglages.
func wafStatus(ctx context.Context, e *Env, _ *Input) int {
	svc, err := e.wafService()
	if err != nil {
		return e.Error(err.Error())
	}
	st, err := svc.ServerStatus(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	e.Println(st.Line)
	rows, err := e.DB.QueryContext(ctx, `SELECT s.domain_name, w.mode, w.profile,
		(SELECT COUNT(*) FROM w3panel_site_waf_exclusion x WHERE x.site_id = s.id)
		FROM w3panel_site_waf w JOIN site s ON s.id = w.site_id ORDER BY s.domain_name ASC`)
	if err != nil {
		return e.Error(err.Error())
	}
	defer rows.Close()
	for rows.Next() {
		var domain, mode, profile string
		var n int
		if err := rows.Scan(&domain, &mode, &profile, &n); err != nil {
			return e.Error(err.Error())
		}
		e.Println(fmt.Sprintf("%s mode=%s profile=%s exclusions=%d", domain, mode, profile, n))
	}
	if err := rows.Err(); err != nil {
		return e.Error(err.Error())
	}
	return 0
}

// wafMode : mode (et profil) d'un site ; exclusions gardées, profil gardé s'il n'est pas donné.
func wafMode(ctx context.Context, e *Env, in *Input) int {
	svc, err := e.wafService()
	if err != nil {
		return e.Error(err.Error())
	}
	domain := strings.TrimSpace(in.Opt("domainName"))
	s, err := site.Repo{DB: e.DB}.ByName(ctx, domain)
	if err != nil {
		return e.Error(err.Error())
	}
	if s == nil {
		return e.Error(fmt.Sprintf("Site \"%s\" does not exist.", domain))
	}
	ctx, unlock, err := site.Repo{DB: e.DB}.Lock(ctx, s) // réglages relus et appliqués ensemble (ARC2-042)
	if err != nil {
		return e.Error(err.Error())
	}
	defer unlock()
	cur, err := svc.Get(ctx, s.ID)
	if err != nil {
		return e.Error(err.Error())
	}
	next := cur
	next.Mode = waf.Mode(strings.TrimSpace(in.Opt("mode")))
	if p := strings.TrimSpace(in.Opt("profile")); p != "" {
		next.Profile = waf.Profile(p)
	}
	if err := svc.Apply(ctx, s, next); err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>Application firewall of %s: mode %s, profile %s.</info>", domain, next.Mode, next.Profile))
	return 0
}
