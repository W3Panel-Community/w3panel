package git

import (
	"context"
	"strings"

	"w3panel/internal/store"
)

// SitesWithData : sites qui ont un dépôt relié ou des clés SSH du module (Paramètres > Modules
// les signale, G-350 : Git retiré des sites existants jusqu'à ce que l'administrateur coche leur
// case). Tables absentes (module jamais activé) : aucun.
func (m *Module) SitesWithData(ctx context.Context, db *store.DB) (map[int64]bool, error) {
	out := map[int64]bool{}
	rows, err := db.QueryContext(ctx, `SELECT site_id FROM w3panel_site_git UNION SELECT site_id FROM w3panel_git_key`)
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return out, nil
		}
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
