package mcp

import (
	"context"
	"strings"

	"w3panel/internal/store"
)

// SitesWithData : sites qui ont des jetons non révoqués (Paramètres > Modules les signale, pour
// savoir quoi cocher). Table absente (module jamais activé) : aucun.
func (m *Module) SitesWithData(ctx context.Context, db *store.DB) (map[int64]bool, error) {
	out := map[int64]bool{}
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT site_id FROM `+tokenTable+` WHERE revoked_at IS NULL`)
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
