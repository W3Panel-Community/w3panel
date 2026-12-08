package certs

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/store"
)

// Limite des commandes de certificats d'un site (AG-07, G-199 ; choix de l'utilisateur : « 5
// commandes par site et par 3 heures »). Toutes les commandes passent par le même compte ACME :
// sans limite, un compte du panneau qui bouclait sur « Request » (DNS-01 manuel) ou « Issue »
// (ACME-DNS), avec des noms quelconques, épuisait les quotas de Let's Encrypt pour tout le
// serveur. Comptées : les commandes demandées par une personne (panneau, API, CLI), réussies
// ou non ; les renouvellements de la tâche quotidienne ne le sont pas.
const (
	OrderLimit  = 5
	OrderWindow = 3 * time.Hour
)

// OrderLimitError : limite des commandes du site atteinte ; Retry : heure à laquelle la plus
// ancienne commande comptée sort de la fenêtre.
type OrderLimitError struct {
	Site  string
	Retry time.Time
}

// Error : message affiché dans le panneau et rendu par l'API.
func (e *OrderLimitError) Error() string {
	return fmt.Sprintf("too many certificate requests for %s: %d in %s at most; try again after %s UTC",
		e.Site, OrderLimit, "3 hours", e.Retry.UTC().Format("2006-01-02 15:04"))
}

// reserveOrder compte une commande pour le site s, ou la refuse si OrderLimit commandes ont déjà
// été demandées dans les OrderWindow dernières heures. Les lignes de plus d'un jour sont
// retirées au passage. Transaction immédiate (G-005) : panneau et API ne peuvent pas compter en
// même temps.
func (m *Manager) reserveOrder(ctx context.Context, s *site.Site) error {
	now := m.now().UTC()
	var oldest string
	var n int
	err := m.DB.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM w3panel_certificate_order WHERE created_at < ?`, store.FormatTime(now.Add(-24*time.Hour))); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MIN(created_at), '') FROM w3panel_certificate_order WHERE site_id = ? AND created_at > ?`,
			s.ID, store.FormatTime(now.Add(-OrderWindow))).Scan(&n, &oldest); err != nil {
			return err
		}
		if n >= OrderLimit {
			return nil
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO w3panel_certificate_order (site_id, created_at) VALUES (?, ?)`, s.ID, store.FormatTime(now))
		return err
	})
	if err != nil {
		return err
	}
	if n >= OrderLimit {
		first, perr := store.ParseTime(oldest)
		if perr != nil {
			first = now
		}
		return &OrderLimitError{Site: s.DomainName, Retry: first.Add(OrderWindow)}
	}
	return nil
}
