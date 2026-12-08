// Package uiskin : thème de l'interface choisi par chaque compte (décision G-112, style refait par
// G-297). Liste fermée de 8 thèmes, définis dans web/src/app.css ([data-skin="…"] : couleurs, puis
// fond, menu, cartes, boutons, champs, tableaux) ; choix gardé dans la table
// w3panel_user_skin (migration 0013), thème par défaut sans ligne.
package uiskin

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"w3panel/internal/store"
)

// Default : thème par défaut (Nordique, G-051).
const Default = "nordique"

// Skin : thème proposé (identifiant, nom affiché, description courte).
type Skin struct {
	ID, Label, Description string
}

// Skins : thèmes proposés, dans l'ordre de la page.
var Skins = []Skin{
	{"nordique", "Nordic", "Red and black, square corners, flat (default)"},
	{"ocean", "Ocean", "Soft blue, floating borderless cards, gentle shadows"},
	{"forest", "Forest", "Paper and deep green, dark menu, tinted card headers"},
	{"amethyst", "Amethyst", "Frosted glass on a violet gradient, gradient buttons"},
	{"graphite", "Graphite", "Raw and technical: thick borders, offset shadows, monospace"},
	{"ruby", "Ruby", "Editorial: serif titles, ivory background, red accent"},
	{"lagoon", "Lagoon", "All curves: floating gradient menu, pill buttons"},
	{"midnight", "Midnight", "Night console: glowing midnight-blue menu, dark table headers"},
}

// ErrUnknown : thème hors de la liste.
var ErrUnknown = errors.New("thème inconnu")

// Valid : le thème fait partie de la liste.
func Valid(id string) bool {
	for _, s := range Skins {
		if s.ID == id {
			return true
		}
	}
	return false
}

// Get : thème du compte (Default sans choix, ou si la valeur enregistrée n'est plus proposée).
func Get(ctx context.Context, db *store.DB, userID int64) string {
	var v string
	err := db.QueryRowContext(ctx, `SELECT skin FROM w3panel_user_skin WHERE user_id = ?`, userID).Scan(&v)
	if err != nil || !Valid(v) {
		return Default
	}
	return v
}

// Set enregistre le thème du compte (ErrUnknown hors de la liste) ; le thème par défaut retire
// la ligne.
func Set(ctx context.Context, db *store.DB, userID int64, id string, now time.Time) error {
	if !Valid(id) {
		return ErrUnknown
	}
	var err error
	if id == Default {
		_, err = db.ExecContext(ctx, `DELETE FROM w3panel_user_skin WHERE user_id = ?`, userID)
	} else {
		_, err = db.ExecContext(ctx, `INSERT INTO w3panel_user_skin (user_id, updated_at, skin) VALUES (?, ?, ?)
			ON CONFLICT(user_id) DO UPDATE SET updated_at = excluded.updated_at, skin = excluded.skin`, userID, store.FormatTime(now), id)
	}
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return err
}
