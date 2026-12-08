package git

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"w3panel/internal/modules/git/keys"
	"w3panel/internal/store"
)

// MaxKeys : clés SSH par site.
const MaxKeys = 5

// Erreurs des clés.
var (
	ErrKeyExists   = errors.New("a key with this name already exists for this site")
	ErrTooManyKeys = errors.New("this site already has the maximum number of keys (5)")
	ErrKeyInUse    = errors.New("this key is used by the connected repository")
	ErrKeyNotFound = errors.New("key not found")
)

// StoredKey : clé SSH d'un site, sans sa partie privée.
type StoredKey struct {
	ID          int64
	Name        string
	Public      string
	Fingerprint string
	Passphrase  bool
	CreatedBy   string
	CreatedAt   time.Time
	InUse       bool
	Write       bool // clé créée pour envoyer les commits du site (D12)
}

// Keys : clés du site, par nom.
func Keys(ctx context.Context, db *store.DB, siteID int64) ([]StoredKey, error) {
	rows, err := db.QueryContext(ctx, `SELECT k.id, k.name, k.public_key, k.fingerprint, k.has_passphrase, k.created_by, k.created_at,
		EXISTS (SELECT 1 FROM w3panel_site_git g WHERE g.key_id = k.id), k.write_access
		FROM w3panel_git_key k WHERE k.site_id = ? ORDER BY k.name`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredKey
	for rows.Next() {
		var k StoredKey
		if err := rows.Scan(&k.ID, &k.Name, &k.Public, &k.Fingerprint, &k.Passphrase, &k.CreatedBy, &k.CreatedAt, &k.InUse, &k.Write); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// SaveKey enregistre une clé générée ; sa partie privée arrive déjà chiffrée par app_secret
// (encPrivate) ; write : clé en écriture (D12). Nom déjà pris : ErrKeyExists (jamais
// d'écrasement) ; MaxKeys atteint : ErrTooManyKeys.
func SaveKey(ctx context.Context, db *store.DB, siteID int64, k *keys.Key, encPrivate, user string, write bool, now time.Time) (int64, error) {
	var id int64
	err := db.InTx(ctx, func(tx *sql.Tx) error {
		var n int
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(name = ?), 0) > 0 FROM w3panel_git_key WHERE site_id = ?`, k.Name, siteID).Scan(&n, &exists); err != nil {
			return err
		}
		if exists {
			return ErrKeyExists
		}
		if n >= MaxKeys {
			return ErrTooManyKeys
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO w3panel_git_key (site_id, name, public_key, fingerprint, private_key, has_passphrase, created_by, created_at, write_access)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, siteID, k.Name, k.Public, k.Fingerprint, encPrivate, k.Passphrase, user, store.FormatTime(now), write)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

// ReleaseKey : le dépôt relié n'utilise plus de clé (clé en écriture retirée, D12) ; état « à
// vérifier » jusqu'à ce qu'une clé en lecture soit essayée (Test access).
func ReleaseKey(ctx context.Context, db *store.DB, siteID int64, now time.Time) error {
	_, err := db.ExecContext(ctx, `UPDATE w3panel_site_git SET key_id = NULL, state = ?, updated_at = ? WHERE site_id = ?`, StateCheck, store.FormatTime(now), siteID)
	return err
}

// DeleteKey supprime la clé id du site ; clé du dépôt relié : ErrKeyInUse. Rend la clé
// supprimée (pour le journal).
func DeleteKey(ctx context.Context, db *store.DB, siteID, id int64) (StoredKey, error) {
	var k StoredKey
	err := db.InTx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT id, name, fingerprint, EXISTS (SELECT 1 FROM w3panel_site_git g WHERE g.key_id = k.id)
			FROM w3panel_git_key k WHERE k.site_id = ? AND k.id = ?`, siteID, id).Scan(&k.ID, &k.Name, &k.Fingerprint, &k.InUse)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrKeyNotFound
		}
		if err != nil {
			return err
		}
		if k.InUse {
			return ErrKeyInUse
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM w3panel_git_key WHERE site_id = ? AND id = ?`, siteID, id)
		return err
	})
	return k, err
}
