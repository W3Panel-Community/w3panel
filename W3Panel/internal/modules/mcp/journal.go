package mcp

// Journal des appels d'outils (lot M2, §5 du plan) : date, jeton (identifiant public), nom du
// jeton, propriétaire, outil, chemin relatif, résultat, adresse. Jamais le jeton, jamais le
// contenu des fichiers. Gardé 90 jours (D7).

import (
	"context"
	"time"

	"w3panel/internal/store"
)

const (
	logTable = "w3panel_mcp_log"
	// logShown : lignes montrées dans l'onglet.
	logShown = 100
	// maxLoggedPath : longueur gardée d'un chemin (octets).
	maxLoggedPath = 1024
)

// Entry : ligne du journal.
type Entry struct {
	Time      time.Time
	TokenID   string // identifiant public
	TokenName string
	UserName  string
	Tool      string
	Path      string
	Result    string // ok, ou code d'erreur
	IP        string
}

// Journal : journal en base.
type Journal struct {
	DB  *store.DB
	Now func() time.Time
}

func (j *Journal) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

// Add écrit une ligne ; les lignes de plus de 90 jours sont effacées en même temps.
func (j *Journal) Add(ctx context.Context, siteID int64, e Entry) error {
	e.Path, e.Tool = truncate(e.Path, maxLoggedPath), truncate(e.Tool, 64)
	now := j.now()
	if _, err := j.DB.ExecContext(ctx, `INSERT INTO `+logTable+` (site_id, token_public_id, token_name, user_name, tool, path, result, ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		siteID, e.TokenID, e.TokenName, e.UserName, e.Tool, e.Path, e.Result, e.IP, store.FormatTime(now)); err != nil {
		return err
	}
	_, err := j.DB.ExecContext(ctx, `DELETE FROM `+logTable+` WHERE created_at < ?`, store.FormatTime(now.Add(-retention)))
	return err
}

// Recent : dernières lignes du site, les plus récentes d'abord.
func (j *Journal) Recent(ctx context.Context, siteID int64, limit int) ([]Entry, error) {
	rows, err := j.DB.QueryContext(ctx, `SELECT created_at, token_public_id, token_name, user_name, tool, path, result, ip FROM `+logTable+`
		WHERE site_id = ? AND created_at >= ? ORDER BY id DESC LIMIT ?`, siteID, store.FormatTime(j.now().Add(-retention)), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.Time, &e.TokenID, &e.TokenName, &e.UserName, &e.Tool, &e.Path, &e.Result, &e.IP); err != nil {
			return nil, err
		}
		e.Time = e.Time.UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}
