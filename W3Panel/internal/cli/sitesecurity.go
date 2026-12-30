package cli

import (
	"context"
	"fmt"

	"w3panel/internal/site"
)

// Blocages des sites sous basic auth (G-109) : jusqu'à la 0.4.17, le vhost d'un site dont la
// basic auth était active n'écrivait ni ses IP ni ses robots bloqués (constat C93). La commande
// réécrit le vhost des seuls sites concernés ; w3panel-setup la lance à chaque mise à jour.

// siteSecurityCommands déclare la commande de réapplication des blocages.
func siteSecurityCommands() []*Command {
	return []*Command{
		{Name: "site:security:apply", Description: "wpanelctl site:security:apply", Profiles: root, Run: siteSecurityApply},
	}
}

// siteSecurityApply réécrit le vhost (contrôle nginx -t, retour arrière, rechargement) de chaque
// site à basic auth active qui a des IP ou des robots bloqués. Un refus n'arrête pas les autres
// sites ; code 1 s'il y en a eu un.
func siteSecurityApply(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	rows, err := e.DB.QueryContext(ctx, `SELECT s.domain_name FROM site s JOIN basic_auth b ON b.id = s.basic_auth_id
		WHERE b.is_active = 1 AND (EXISTS (SELECT 1 FROM blocked_ip i WHERE i.site_id = s.id) OR EXISTS (SELECT 1 FROM blocked_bot o WHERE o.site_id = s.id))
		ORDER BY s.domain_name`)
	if err != nil {
		return e.Error(err.Error())
	}
	var domains []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return e.Error(err.Error())
		}
		domains = append(domains, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return e.Error(err.Error())
	}
	code, done := 0, 0
	for _, d := range domains {
		if err := applySiteVhost(ctx, e, d); err != nil {
			e.Println(fmt.Sprintf("<error>%s: %s</error>", d, err))
			code = 1
			continue
		}
		done++
	}
	e.Println(fmt.Sprintf("<info>%d site(s) updated.</info>", done))
	return code
}

// applySiteVhost réécrit le vhost d'un site à partir de la base (ApplyVhost : nginx -t, retour
// arrière, rechargement).
func applySiteVhost(ctx context.Context, e *Env, domain string) error {
	s, err := site.Repo{DB: e.DB}.ByName(ctx, domain)
	if err != nil {
		return err
	}
	if s == nil {
		return fmt.Errorf("site %s not found", domain)
	}
	ctx, unlock, err := site.Repo{DB: e.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return err
	}
	defer unlock()
	vs, err := e.Ops.VhostSite(ctx, s)
	if err != nil {
		return err
	}
	return e.Ops.ApplyVhost(ctx, s, vs)
}
