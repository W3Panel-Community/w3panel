package git

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"w3panel/internal/store"
)

// Link : dépôt relié à un site (table w3panel_site_git).
type Link struct {
	SiteID         int64
	Provider       string
	Private        bool
	URL            string
	KeyID          sql.NullInt64
	Directory      string
	Branch         string
	LastPullAt     sql.NullTime
	LastPullCommit string
	State          string
	KnownHosts     string // serveur personnel : clé d'hôte acceptée
	Commands       string // commandes après la mise à jour (G-403) ; vide : aucune
	// Lot L3b. Owner : propriétaire du dépôt distant noté à la liaison (OwnerClient, OwnerHost ;
	// vide : dépôt relié avant L3, noté quand l'envoi est permis). Public : lisible sans
	// identifiant (D6, vu à la liaison). CanPush : la clé du dépôt relié est une clé en écriture
	// (interrupteur D12, lu de w3panel_git_key).
	Owner   string
	Public  bool
	CanPush bool
}

// Propriétaires d'un dépôt distant (D10).
const (
	OwnerClient = "client"
	OwnerHost   = "host"
)

// LinkOf : dépôt relié au site (nil : aucun).
func LinkOf(ctx context.Context, db *store.DB, siteID int64) (*Link, error) {
	l := &Link{SiteID: siteID}
	err := db.QueryRowContext(ctx, `SELECT provider, private, url, key_id, directory, branch, last_pull_at, last_pull_commit, state, known_hosts, commands, owner, public,
		COALESCE((SELECT k.write_access FROM w3panel_git_key k WHERE k.id = g.key_id), 0)
		FROM w3panel_site_git g WHERE site_id = ?`, siteID).
		Scan(&l.Provider, &l.Private, &l.URL, &l.KeyID, &l.Directory, &l.Branch, &l.LastPullAt, &l.LastPullCommit, &l.State, &l.KnownHosts, &l.Commands,
			&l.Owner, &l.Public, &l.CanPush)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return l, nil
}

// SaveLink relie le site au dépôt (un par site) ; ErrConnected si un dépôt l'est déjà.
func SaveLink(ctx context.Context, db *store.DB, l *Link, now time.Time) error {
	_, err := db.ExecContext(ctx, `INSERT INTO w3panel_site_git (site_id, provider, private, url, key_id, directory, branch, state, known_hosts, owner, public, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'connected', ?, ?, ?, ?, ?)`, l.SiteID, l.Provider, l.Private, l.URL, l.KeyID, l.Directory, l.Branch, l.KnownHosts,
		l.Owner, l.Public, store.FormatTime(now), store.FormatTime(now))
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrConnected
	}
	return err
}

// ErrConnected : le site est déjà relié à un dépôt.
var ErrConnected = errors.New("this site is already connected to a repository")

// KeyPrivate : clé du site (chiffrée par app_secret) et présence d'une passphrase.
func KeyPrivate(ctx context.Context, db *store.DB, siteID, id int64) (enc string, passphrase bool, err error) {
	err = db.QueryRowContext(ctx, `SELECT private_key, has_passphrase FROM w3panel_git_key WHERE site_id = ? AND id = ?`, siteID, id).Scan(&enc, &passphrase)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, ErrKeyNotFound
	}
	return enc, passphrase, err
}

// Résultats d'une opération.
const (
	ResultSuccess = "success"
	ResultFailure = "failure"
)

// Operation : ligne de l'historique des opérations Git d'un site.
type Operation struct {
	SiteID       int64
	UserName     string
	Provider     string
	URL          string // sans identifiants
	Branch       string
	Kind         string
	Result       string
	StartedAt    time.Time
	Duration     time.Duration
	CommitBefore string
	CommitAfter  string
	Message      string
}

// KeepOperations : opérations gardées par site.
const KeepOperations = 200

// MaxMessage : taille maximale d'un message d'erreur gardé ; MaxCommandsMessage : celle de la
// sortie des commandes après la mise à jour (sa fin, G-403).
const (
	MaxMessage         = 1000
	MaxCommandsMessage = 8<<10 + 200
)

// RecordOperation ajoute une opération à l'historique du site et retire les plus anciennes
// au-delà de KeepOperations. Le message est borné et débarrassé de ses caractères de contrôle.
func RecordOperation(ctx context.Context, db *store.DB, op Operation) error {
	msg := strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' || r == 0x7f {
			return -1
		}
		return r
	}, op.Message)
	switch {
	case op.Kind == OpCommands && len(msg) > MaxCommandsMessage:
		msg = strings.ToValidUTF8(msg[len(msg)-MaxCommandsMessage:], "")
	case op.Kind != OpCommands && len(msg) > MaxMessage:
		msg = strings.ToValidUTF8(msg[:MaxMessage], "")
	}
	return db.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO w3panel_git_operation (site_id, user_name, provider, url, branch, kind, result, started_at, duration_ms, commit_before, commit_after, message)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, op.SiteID, op.UserName, op.Provider, op.URL, op.Branch, op.Kind, op.Result,
			store.FormatTime(op.StartedAt), op.Duration.Milliseconds(), op.CommitBefore, op.CommitAfter, msg); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM w3panel_git_operation WHERE site_id = ? AND id NOT IN
			(SELECT id FROM w3panel_git_operation WHERE site_id = ? ORDER BY started_at DESC, id DESC LIMIT ?)`, op.SiteID, op.SiteID, KeepOperations)
		return err
	})
}

// Operations : historique du site, du plus récent au plus ancien (limit lignes au plus).
func Operations(ctx context.Context, db *store.DB, siteID int64, limit int) ([]Operation, error) {
	rows, err := db.QueryContext(ctx, `SELECT user_name, provider, url, branch, kind, result, started_at, duration_ms, commit_before, commit_after, message
		FROM w3panel_git_operation WHERE site_id = ? ORDER BY started_at DESC, id DESC LIMIT ?`, siteID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Operation
	for rows.Next() {
		op := Operation{SiteID: siteID}
		var ms int64
		if err := rows.Scan(&op.UserName, &op.Provider, &op.URL, &op.Branch, &op.Kind, &op.Result, &op.StartedAt, &ms, &op.CommitBefore, &op.CommitAfter, &op.Message); err != nil {
			return nil, err
		}
		op.Duration = time.Duration(ms) * time.Millisecond
		out = append(out, op)
	}
	return out, rows.Err()
}

// États d'un dépôt relié.
const (
	StateConnected  = "connected"
	StateCheck      = "check"      // accès en échec au dernier essai : à vérifier
	StateRolledBack = "rolledback" // retour arrière : le site est en retard sur sa branche
)

// SetPulled : mise à jour réussie (date, version), état connecté.
func SetPulled(ctx context.Context, db *store.DB, siteID int64, commit string, now time.Time) error {
	_, err := db.ExecContext(ctx, `UPDATE w3panel_site_git SET last_pull_at = ?, last_pull_commit = ?, state = ?, updated_at = ? WHERE site_id = ?`,
		store.FormatTime(now), commit, StateConnected, store.FormatTime(now), siteID)
	return err
}

// SetState : état du dépôt relié.
func SetState(ctx context.Context, db *store.DB, siteID int64, state string, now time.Time) error {
	_, err := db.ExecContext(ctx, `UPDATE w3panel_site_git SET state = ?, updated_at = ? WHERE site_id = ?`, state, store.FormatTime(now), siteID)
	return err
}

// SetBranch : branche suivie changée, état connecté.
func SetBranch(ctx context.Context, db *store.DB, siteID int64, branch string, now time.Time) error {
	_, err := db.ExecContext(ctx, `UPDATE w3panel_site_git SET branch = ?, state = ?, updated_at = ? WHERE site_id = ?`, branch, StateConnected, store.FormatTime(now), siteID)
	return err
}

// SetCommands : commandes après la mise à jour (G-403, déjà normalisées).
func SetCommands(ctx context.Context, db *store.DB, siteID int64, commands string, now time.Time) error {
	_, err := db.ExecContext(ctx, `UPDATE w3panel_site_git SET commands = ?, updated_at = ? WHERE site_id = ?`, commands, store.FormatTime(now), siteID)
	return err
}

// SetKey : clé du site utilisée par le dépôt relié (essai d'accès réussi).
func SetKey(ctx context.Context, db *store.DB, siteID, keyID int64, now time.Time) error {
	_, err := db.ExecContext(ctx, `UPDATE w3panel_site_git SET key_id = ?, updated_at = ? WHERE site_id = ?`, keyID, store.FormatTime(now), siteID)
	return err
}

// SetOwner : propriétaire du dépôt relié (noté quand l'envoi est permis à un dépôt relié avant
// L3 ; jamais changé ensuite, D11).
func SetOwner(ctx context.Context, db *store.DB, siteID int64, owner string, now time.Time) error {
	_, err := db.ExecContext(ctx, `UPDATE w3panel_site_git SET owner = ?, updated_at = ? WHERE site_id = ? AND owner = ''`, owner, store.FormatTime(now), siteID)
	return err
}

// DeleteLink : dépôt oublié par le panneau (dossier, .git et fichiers intacts) ; l'historique
// est gardé.
func DeleteLink(ctx context.Context, db *store.DB, siteID int64) error {
	_, err := db.ExecContext(ctx, `DELETE FROM w3panel_site_git WHERE site_id = ?`, siteID)
	return err
}

// PreviousVersion : version d'avant la dernière mise à jour réussie (cible par défaut de Roll
// back) ; vide : aucune.
func PreviousVersion(ctx context.Context, db *store.DB, siteID int64) (string, error) {
	var c string
	err := db.QueryRowContext(ctx, `SELECT commit_before FROM w3panel_git_operation WHERE site_id = ? AND kind = 'pull' AND result = 'success' AND commit_before != ''
		AND commit_before != commit_after ORDER BY started_at DESC, id DESC LIMIT 1`, siteID).Scan(&c)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return c, err
}
