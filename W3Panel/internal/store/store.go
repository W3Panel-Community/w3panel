// Package store ouvre la base SQLite du panneau (db.sq3, partagée par le panneau, l'API, la
// CLI et le démon de métriques w3paneld) et gère son schéma.
//
// Pilote : modernc.org/sqlite (SQLite compilé en Go pur, sans cgo : binaire statique,
// compilation croisée simple). Règles :
//   - à chaque connexion : foreign_keys=ON et busy_timeout (la base
//     est écrite par plusieurs processus) ;
//   - toute transaction commence par BEGIN IMMEDIATE (verrou d'écriture pris d'emblée :
//     pas d'échec SQLITE_BUSY au milieu d'une opération métier) ;
//   - le mode de journal n'est jamais modifié et les migrations n'emploient aucune fonction
//     SQLite postérieure à 3.38 (G-005 : contrainte héritée, à réexaminer, audit AI-8) ;
//   - une base absente n'est jamais créée implicitement (voir Open).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	_ "modernc.org/sqlite" // pilote "sqlite"
)

// DateFormat est le format des colonnes DATETIME (UTC) du schéma.
const DateFormat = "2006-01-02 15:04:05"

// FormatTime renvoie t au format des colonnes DATETIME (UTC).
//
// Règle : les dates sont toujours écrites sous forme de chaîne FormatTime(t), jamais en
// passant un time.Time au pilote (il ajouterait fractions de seconde et fuseau : C23).
// À la lecture, le pilote convertit les colonnes DATETIME en time.Time (UTC).
func FormatTime(t time.Time) string { return t.UTC().Format(DateFormat) }

// ParseTime lit une colonne DATETIME (UTC).
func ParseTime(s string) (time.Time, error) { return time.ParseInLocation(DateFormat, s, time.UTC) }

// Options d'ouverture.
type Options struct {
	Path        string
	BusyTimeout time.Duration
	// Create autorise la création d'un fichier absent (installation neuve, commande
	// explicite « db migrate --create » seulement).
	Create bool
	// ReadOnly ouvre en lecture seule (contrôles).
	ReadOnly bool
}

// ErrMissing indique que le fichier de base n'existe pas.
var ErrMissing = errors.New("base de données absente")

// DB enveloppe *sql.DB.
type DB struct {
	*sql.DB
	Path string
}

// Open ouvre la base et vérifie qu'elle répond. Un fichier absent n'est créé qu'avec
// Options.Create (sinon ErrMissing).
func Open(ctx context.Context, o Options) (*DB, error) {
	if o.Path == "" {
		return nil, errors.New("chemin de base vide")
	}
	if _, err := os.Stat(o.Path); err != nil {
		if errors.Is(err, os.ErrNotExist) && !o.Create {
			return nil, fmt.Errorf("%w : %s (pour une installation neuve : w3panel db migrate --create)", ErrMissing, o.Path)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("base %s : %w", o.Path, err)
		}
	}
	mode := "rw"
	switch {
	case o.ReadOnly:
		mode = "ro"
	case o.Create:
		mode = "rwc"
	}
	q := url.Values{}
	q.Set("mode", mode)
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", o.BusyTimeout.Milliseconds()))
	q.Set("_txlock", "immediate")
	dsn := (&url.URL{Scheme: "file", Path: o.Path, RawQuery: q.Encode()}).String()

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("base %s : %w", o.Path, err)
	}
	// Quelques connexions suffisent : SQLite sérialise les écritures, les lectures se
	// font en parallèle.
	db.SetMaxOpenConns(4)
	db.SetConnMaxIdleTime(5 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("base %s : %w", o.Path, err)
	}
	return &DB{DB: db, Path: o.Path}, nil
}

// InTx exécute fn dans une transaction (BEGIN IMMEDIATE) ; annulée si fn échoue.
func (db *DB) InTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("début de transaction : %w", err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("validation de transaction : %w", err)
	}
	return nil
}

// PurgeBatch : lignes effacées par lot dans DeleteInBatches (PERF-03).
const PurgeBatch = 5000

// PurgePause : pause entre deux lots, pour qu'un autre processus qui attend le verrou
// d'écriture le prenne (PERF-03).
var PurgePause = 10 * time.Millisecond

// DeleteInBatches efface les lignes de table qui vérifient where, par lots de PurgeBatch,
// chacun dans sa propre transaction (PERF-03) : le verrou d'écriture n'est tenu que le temps
// d'un lot (quelques dizaines de millisecondes), au lieu de tout l'effacement. table et where
// sont écrits par le code, jamais par l'utilisateur. Renvoie le nombre de lignes effacées.
func (db *DB) DeleteInBatches(ctx context.Context, table, where string, args ...any) (int64, error) {
	q := `DELETE FROM ` + table + ` WHERE id IN (SELECT id FROM ` + table + ` WHERE ` + where + fmt.Sprintf(` LIMIT %d)`, PurgeBatch)
	var total int64
	for {
		res, err := db.ExecContext(ctx, q, args...)
		if err != nil {
			return total, fmt.Errorf("purge de %s : %w", table, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < PurgeBatch {
			return total, nil
		}
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		case <-time.After(PurgePause):
		}
	}
}

// Probe est le contrôle de santé de la base.
type Probe struct{ DB *DB }

// Name renvoie le nom du contrôle de santé (« database »).
func (Probe) Name() string { return "database" }

// Check vérifie que la base répond (requête simple).
func (p Probe) Check(ctx context.Context) error {
	var one int
	return p.DB.QueryRowContext(ctx, "SELECT 1").Scan(&one)
}

// JournalMode renvoie le mode de journal courant (information pour « db check »).
func (db *DB) JournalMode(ctx context.Context) (string, error) {
	var mode string
	err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode)
	return mode, err
}

// SQLiteVersion renvoie la version de SQLite intégrée au binaire.
func (db *DB) SQLiteVersion(ctx context.Context) (string, error) {
	var v string
	err := db.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&v)
	return v, err
}

// ConfigValue lit une valeur de la table config du panneau (vide si la clé est absente).
func ConfigValue(ctx context.Context, db *DB, key string) (string, error) {
	var v sql.NullString
	err := db.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v.String, err
}
