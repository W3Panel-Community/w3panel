package module

// Modules permis site par site (todo_console.md, lot M1, G-350 ; décisions 2, 10 et 11 de
// l'utilisateur) : un module à onglet de site n'est utilisable sur un site que s'il est activé
// et coché pour ce site dans Paramètres > Modules. La case vaut pour tout le monde, administrateur
// compris ; sans case, le module répond comme désactivé (404) sur ce site : pages, onglets, API,
// commandes. Ses données sur le site sont gardées. Aucun site n'est coché par défaut.

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"w3panel/internal/store"
)

// SiteAccessTable : modules permis par site (migration 38 du cœur).
const SiteAccessTable = "w3panel_module_site"

// SiteDataModule : module qui sait quels sites ont déjà de ses données (Paramètres > Modules les
// signale, pour savoir quoi cocher).
type SiteDataModule interface {
	Module
	SitesWithData(ctx context.Context, db *store.DB) (map[int64]bool, error)
}

// PerSite : le module est permis site par site (il a un onglet de site). Les autres modules ne
// passent que par leur activation.
func PerSite(m Module) bool {
	_, ok := m.(SiteTabsModule)
	return ok
}

// SiteAllowed : le module est permis pour le site (sans tenir compte de son activation).
func SiteAllowed(ctx context.Context, db *store.DB, name string, siteID int64) (bool, error) {
	var one int
	err := db.QueryRowContext(ctx, `SELECT 1 FROM `+SiteAccessTable+` WHERE module = ? AND site_id = ?`, name, siteID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// SiteUsable : le module est activé et permis pour le site.
func SiteUsable(ctx context.Context, db *store.DB, name string, siteID int64) (bool, error) {
	on, err := Enabled(ctx, db, name)
	if err != nil || !on {
		return false, err
	}
	return SiteAllowed(ctx, db, name, siteID)
}

// SiteUsableByDomain : SiteUsable pour un site désigné par son domaine ; found est faux si aucun
// site ne porte ce domaine (l'appelant répond alors comme pour un site inconnu).
func SiteUsableByDomain(ctx context.Context, db *store.DB, name, domain string) (usable, found bool, err error) {
	var id int64
	err = db.QueryRowContext(ctx, `SELECT id FROM site WHERE domain_name = ?`, domain).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	ok, err := SiteUsable(ctx, db, name, id)
	return ok, true, err
}

// SitesAllowed : sites où le module est permis.
func SitesAllowed(ctx context.Context, db *store.DB, name string) (map[int64]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT site_id FROM `+SiteAccessTable+` WHERE module = ?`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// SetSiteAllowed permet ou retire le module pour un site.
func SetSiteAllowed(ctx context.Context, db *store.DB, name string, siteID int64, allowed bool, now time.Time) error {
	if allowed {
		_, err := db.ExecContext(ctx, `INSERT INTO `+SiteAccessTable+` (module, site_id, created_at) VALUES (?, ?, ?) ON CONFLICT (module, site_id) DO NOTHING`,
			name, siteID, store.FormatTime(now))
		return err
	}
	_, err := db.ExecContext(ctx, `DELETE FROM `+SiteAccessTable+` WHERE module = ? AND site_id = ?`, name, siteID)
	return err
}

// ReplaceSiteAccess : pour chaque module de want, les sites permis deviennent exactement ceux
// donnés (une transaction). Rend, par module, les sites ajoutés et retirés.
func ReplaceSiteAccess(ctx context.Context, db *store.DB, want map[string]map[int64]bool, now time.Time) (added, removed map[string][]int64, err error) {
	added, removed = map[string][]int64{}, map[string][]int64{}
	err = db.InTx(ctx, func(tx *sql.Tx) error {
		for name, sites := range want {
			rows, err := tx.QueryContext(ctx, `SELECT site_id FROM `+SiteAccessTable+` WHERE module = ?`, name)
			if err != nil {
				return err
			}
			have := map[int64]bool{}
			for rows.Next() {
				var id int64
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return err
				}
				have[id] = true
			}
			rows.Close()
			for id := range have {
				if !sites[id] {
					if _, err := tx.ExecContext(ctx, `DELETE FROM `+SiteAccessTable+` WHERE module = ? AND site_id = ?`, name, id); err != nil {
						return err
					}
					removed[name] = append(removed[name], id)
				}
			}
			for id, on := range sites {
				if on && !have[id] {
					if _, err := tx.ExecContext(ctx, `INSERT INTO `+SiteAccessTable+` (module, site_id, created_at) VALUES (?, ?, ?)`, name, id, store.FormatTime(now)); err != nil {
						return err
					}
					added[name] = append(added[name], id)
				}
			}
		}
		return nil
	})
	return added, removed, err
}
