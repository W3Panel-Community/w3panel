// Package notify enregistre les notifications de l'administration (table notification).
// Trois façons de créer une notification (ARC-30, G-411) : un événement (Add, fenêtre de
// rappel), une transition gardée par l'appelant (AddTransition, AddResolved), ou un état relu
// à chaque passage d'un contrôle (Sync, conditions.go).
package notify

import (
	"context"
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/store"
)

// Gravités (Notification::SEVERITY_*).
const (
	SeverityInfo     = 1
	SeverityWarning  = 2
	SeverityCritical = 3
)

// Hash : md5 du sujet (Notification::hash), clé de dédoublonnage.
func Hash(subject string) string {
	sum := md5.Sum([]byte(subject))
	return hex.EncodeToString(sum[:])
}

// wakeup réveille l'envoi des alertes externes du processus (G-068) ; une place suffit :
// l'envoi relit toutes les notifications nouvelles à chaque réveil.
var wakeup = make(chan struct{}, 1)

// Wakeup renvoie le canal signalé à chaque notification ajoutée par ce processus. Lu par
// l'envoi des alertes du panneau (internal/alerts) ; les autres processus (wpanelctl, API)
// ne le lisent pas : leurs notifications sont prises au passage périodique suivant.
func Wakeup() <-chan struct{} { return wakeup }

// signalAdded prévient l'envoi des alertes sans jamais bloquer l'appelant.
func signalAdded() {
	select {
	case wakeup <- struct{}{}:
	default:
	}
}

// Intervalle de rappel et fenêtre des événements (ARC-30, G-411, décision D1) : un problème
// qui dure est rappelé au plus une fois par intervalle ; un même événement n'est pas notifié
// deux fois dans cet intervalle. Réglé dans Paramètres > Alerts, en heures.
const (
	RepeatKey      = "w3panel_alerts_repeat_hours"
	DefaultRepeat  = 6
	MinRepeatHours = 1
	MaxRepeatHours = 168
)

// querier : base ou transaction.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// RepeatHours lit l'intervalle de rappel en heures (DefaultRepeat s'il est absent ou hors bornes).
func RepeatHours(ctx context.Context, q querier) int {
	var raw string
	if err := q.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, RepeatKey).Scan(&raw); err != nil {
		return DefaultRepeat
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < MinRepeatHours || n > MaxRepeatHours {
		return DefaultRepeat
	}
	return n
}

// SetRepeatHours enregistre l'intervalle de rappel (refusé hors bornes).
func SetRepeatHours(ctx context.Context, db *store.DB, hours int) error {
	if hours < MinRepeatHours || hours > MaxRepeatHours {
		return fmt.Errorf("intervalle de rappel hors bornes : %d h", hours)
	}
	_, err := db.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`,
		RepeatKey, strconv.Itoa(hours))
	return err
}

// insert ajoute une ligne et renvoie son identifiant. cond : condition SQL supplémentaire
// (dédoublonnage), avec ses arguments ; vide : toujours ajoutée (0 si non ajoutée).
func insert(ctx context.Context, q querier, severity int, subject, message string, now time.Time, local bool, resolves sql.NullInt64, cond string, condArgs ...any) (int64, error) {
	ts := store.FormatTime(now)
	query := `INSERT INTO notification (created_at, updated_at, hash, severity, subject, message, url, is_read, local_only, resolves)
		SELECT ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?`
	if cond != "" {
		query += ` WHERE ` + cond
	}
	args := append([]any{ts, ts, Hash(subject), severity, subject, message, local, resolves}, condArgs...)
	res, err := q.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, nil
	}
	return res.LastInsertId()
}

// Add enregistre un événement (sauvegarde ratée, certificat non renouvelé…), sauf si une
// notification de même sujet a été créée dans l'intervalle de rappel, lue ou non (G-411 :
// avant, une notification non lue étouffait toutes les suivantes, ARC-30). Renvoie true si une
// ligne a été ajoutée. Une ligne ajoutée est envoyée par les alertes externes (e-mail,
// webhook) si elles sont réglées, de façon asynchrone par le panneau : Add n'attend aucun
// envoi et n'échoue jamais à cause d'eux.
func Add(ctx context.Context, db *store.DB, severity int, subject, message string, now time.Time) (bool, error) {
	return addEvent(ctx, db, severity, subject, message, "", now, false)
}

// AddLinked : comme Add, avec une page du panneau à ouvrir depuis la notification (adresse
// interne ; seule la page Logs est affichée par la page des notifications).
func AddLinked(ctx context.Context, db *store.DB, severity int, subject, message, link string, now time.Time) (bool, error) {
	return addEvent(ctx, db, severity, subject, message, link, now, false)
}

// AddLocal : comme Add, mais la notification reste dans le panneau et n'est jamais envoyée
// (abandon d'un envoi d'alerte : l'envoyer pourrait échouer de nouveau, en boucle).
func AddLocal(ctx context.Context, db *store.DB, severity int, subject, message string, now time.Time) (bool, error) {
	return addEvent(ctx, db, severity, subject, message, "", now, true)
}

func addEvent(ctx context.Context, db *store.DB, severity int, subject, message, link string, now time.Time, local bool) (bool, error) {
	since := store.FormatTime(now.Add(-time.Duration(RepeatHours(ctx, db)) * time.Hour))
	id, err := insert(ctx, db, severity, subject, message, now, local, sql.NullInt64{},
		`NOT EXISTS (SELECT 1 FROM notification WHERE hash = ? AND created_at > ?)`, Hash(subject), since)
	if err != nil || id == 0 {
		return false, err
	}
	if link != "" {
		if _, err := db.ExecContext(ctx, `UPDATE notification SET url = ? WHERE id = ?`, link, id); err != nil {
			return true, err
		}
	}
	signalAdded()
	return true, nil
}

// AddTransition enregistre une notification sans dédoublonnage : l'appelant garde lui-même
// l'état et n'appelle qu'au changement (sonde des sites, niveaux des quotas).
func AddTransition(ctx context.Context, db *store.DB, severity int, subject, message string, now time.Time) (bool, error) {
	id, err := insert(ctx, db, severity, subject, message, now, false, sql.NullInt64{}, "")
	if err != nil || id == 0 {
		return false, err
	}
	signalAdded()
	return true, nil
}

// AddResolved enregistre un message de retour (gravité Info) lié à la dernière notification
// de sujet original : il part sur les canaux où elle est partie, même sous le seuil de
// gravité (D2). Sans notification d'origine (purgée), il reste un simple Info.
func AddResolved(ctx context.Context, db *store.DB, subject, message, original string, now time.Time) (bool, error) {
	ok, err := addResolved(ctx, db, subject, message, original, now)
	if ok {
		signalAdded()
	}
	return ok, err
}

func addResolved(ctx context.Context, q querier, subject, message, original string, now time.Time) (bool, error) {
	var orig sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT id FROM notification WHERE hash = ? AND local_only = 0 ORDER BY id DESC LIMIT 1`, Hash(original)).Scan(&orig)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	id, err := insert(ctx, q, SeverityInfo, subject, message, now, false, orig, "")
	return id != 0, err
}

// Notification : alerte du panneau.
type Notification struct {
	ID       int64
	Time     time.Time
	Severity int
	Subject  string
	Message  string
	URL      string
	Read     bool
}

// MaxListed : alertes rendues par List au plus (les plus récentes) ; la table n'a pas de
// rétention, une liste entière à chaque appel coûterait de plus en plus (AX-32, audit de l'API
// du 22 nov. 2026).
const MaxListed = 1000

// List : alertes du panneau, de la plus récente à la plus ancienne, MaxListed au plus.
func List(ctx context.Context, db *store.DB) ([]Notification, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, created_at || '', severity, subject, message, COALESCE(url, ''), is_read FROM notification ORDER BY created_at DESC, id DESC LIMIT ?`, MaxListed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Notification{}
	for rows.Next() {
		var n Notification
		var created string
		if err := rows.Scan(&n.ID, &created, &n.Severity, &n.Subject, &n.Message, &n.URL, &n.Read); err != nil {
			return nil, err
		}
		n.Time, _ = store.ParseTime(created)
		out = append(out, n)
	}
	return out, rows.Err()
}

// SetRead marque une alerte lue ou non lue ; rend l'alerte, ou nil si elle n'existe pas.
func SetRead(ctx context.Context, db *store.DB, id int64, read bool, now time.Time) (*Notification, error) {
	res, err := db.ExecContext(ctx, `UPDATE notification SET is_read = ?, updated_at = ? WHERE id = ?`, read, store.FormatTime(now), id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, nil
	}
	list, err := List(ctx, db)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, nil
}
