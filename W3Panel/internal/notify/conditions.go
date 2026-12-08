package notify

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"w3panel/internal/store"
)

// Condition : problème vu par un contrôle qui relit tout l'état à chaque passage (services
// arrêtés, disque, mémoire, charge, tâches en retard).
type Condition struct {
	// Key : identité du problème (Subject si vide). Un même problème dont le sujet change
	// (disque « low » puis « critical ») garde sa clé : il est notifié de nouveau sans être
	// fermé.
	Key      string
	Severity int
	Subject  string
	Message  string
}

func (c Condition) key() string {
	if c.Key != "" {
		return c.Key
	}
	return c.Subject
}

// SyncReport : sujets notifiés par un passage de Sync.
type SyncReport struct {
	Opened, Reminded, Resolved []string
}

// ResolvedPrefix : début du sujet d'un message de retour.
const ResolvedPrefix = "Resolved: "

// Sync rapproche les problèmes vus par un passage du contrôle source de ceux qu'il avait
// ouverts (G-411, ARC-30) :
//   - problème nouveau, ou dont le sujet a changé : notification tout de suite ;
//   - problème toujours là : rappel si la dernière notification date de plus que
//     l'intervalle de rappel (RepeatHours), rien sinon, lu ou non ;
//   - problème absent closeAfter passages de suite : fermé, message « Resolved: <sujet> »
//     (envoyé là où l'alerte est partie, D2) ; closeAfter > 1 évite un message à chaque
//     redémarrage d'un service qui tombe en boucle ;
//   - problème revenu après sa fermeture : nouvelle alerte tout de suite.
//
// Un passage ne ferme que les problèmes de sa source.
func Sync(ctx context.Context, db *store.DB, source string, found []Condition, closeAfter int, now time.Time) (SyncReport, error) {
	var rep SyncReport
	if closeAfter < 1 {
		closeAfter = 1
	}
	added := false
	err := db.InTx(ctx, func(tx *sql.Tx) error {
		repeat := time.Duration(RepeatHours(ctx, tx)) * time.Hour
		ts := store.FormatTime(now)
		seen := map[string]bool{}
		for _, c := range found {
			h := Hash(c.key())
			if seen[h] {
				continue
			}
			seen[h] = true
			var id int64
			var subject string
			var last time.Time
			err := tx.QueryRowContext(ctx, `SELECT id, subject, notified_at FROM alert_condition WHERE source = ? AND hash = ?`, source, h).Scan(&id, &subject, &last)
			switch {
			case err == sql.ErrNoRows:
				if _, err := insert(ctx, tx, c.Severity, c.Subject, c.Message, now, false, sql.NullInt64{}, ""); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO alert_condition (source, hash, subject, opened_at, last_seen, notified_at, clean_passes) VALUES (?, ?, ?, ?, ?, ?, 0)`,
					source, h, c.Subject, ts, ts, ts); err != nil {
					return err
				}
				rep.Opened = append(rep.Opened, c.Subject)
				added = true
			case err != nil:
				return err
			default:
				notified := store.FormatTime(last)
				due := subject != c.Subject || now.Sub(last) >= repeat
				if due {
					if _, err := insert(ctx, tx, c.Severity, c.Subject, c.Message, now, false, sql.NullInt64{}, ""); err != nil {
						return err
					}
					if subject != c.Subject {
						rep.Opened = append(rep.Opened, c.Subject)
					} else {
						rep.Reminded = append(rep.Reminded, c.Subject)
					}
					added = true
					notified = ts
				}
				if _, err := tx.ExecContext(ctx, `UPDATE alert_condition SET subject = ?, last_seen = ?, notified_at = ?, clean_passes = 0 WHERE id = ?`,
					c.Subject, ts, notified, id); err != nil {
					return err
				}
			}
		}
		// Problèmes de la source absents de ce passage.
		rows, err := tx.QueryContext(ctx, `SELECT id, hash, subject, opened_at, clean_passes FROM alert_condition WHERE source = ?`, source)
		if err != nil {
			return err
		}
		type open struct {
			id          int64
			hash        string
			subject     string
			opened      time.Time
			cleanPasses int
		}
		var absent []open
		for rows.Next() {
			var o open
			if err := rows.Scan(&o.id, &o.hash, &o.subject, &o.opened, &o.cleanPasses); err != nil {
				rows.Close()
				return err
			}
			if !seen[o.hash] {
				absent = append(absent, o)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, o := range absent {
			if o.cleanPasses+1 < closeAfter {
				if _, err := tx.ExecContext(ctx, `UPDATE alert_condition SET clean_passes = clean_passes + 1 WHERE id = ?`, o.id); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM alert_condition WHERE id = ?`, o.id); err != nil {
				return err
			}
			opened := o.opened
			msg := fmt.Sprintf("%s is no longer reported. It started %s UTC and lasted about %s.",
				o.subject, opened.Format("2006-01-02 15:04"), roundDuration(now.Sub(opened)))
			if _, err := addResolved(ctx, tx, ResolvedPrefix+o.subject, msg, o.subject, now); err != nil {
				return err
			}
			rep.Resolved = append(rep.Resolved, o.subject)
			added = true
		}
		return nil
	})
	if err != nil {
		return SyncReport{}, err
	}
	if added {
		signalAdded()
	}
	return rep, nil
}

// roundDuration : durée lisible (minutes sous 2 h, heures sous 2 jours, jours au-delà).
func roundDuration(d time.Duration) string {
	switch {
	case d < 2*time.Hour:
		return fmt.Sprintf("%d min", max(1, int(d.Minutes())))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}
