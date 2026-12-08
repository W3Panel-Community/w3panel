// Package backupexcludes : exclusions de la sauvegarde distante (clé remote_backup_excludes de la
// table config), partagées par remotebackup, qui les règle, et siteops, qui retire celles d'un
// site supprimé (AG-23, G-197). Paquet à part : siteops ne peut pas importer remotebackup, qui
// dépend de lui par le pare-feu applicatif.
package backupexcludes

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"w3panel/internal/phpjson"
)

// Key : clé des exclusions dans la table config.
const Key = "remote_backup_excludes"

// Encode : exclusions comme le PHP les enregistrait (json_encode) ; aucune : vide.
func Encode(excludes []string) string {
	if len(excludes) == 0 {
		return ""
	}
	parts := make([]string, len(excludes))
	for i, e := range excludes {
		parts[i] = phpjson.String(e)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// ForgetSite retire les exclusions du dossier d'un site supprimé : /home/<compte> et ce qui est
// dessous. Laissées, elles faisaient refuser tout nouvel enregistrement des réglages de la
// sauvegarde (le compte n'est plus celui d'un site), et un site recréé plus tard sous le même
// compte n'était jamais sauvegardé, sans alerte. Appelée par siteops.DeleteSite dans la
// transaction qui retire la ligne du site. Exclusions illisibles : laissées telles quelles, comme
// à la lecture des réglages.
func ForgetSite(ctx context.Context, tx *sql.Tx, user string) error {
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, Key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && raw == "") {
		return nil
	}
	if err != nil {
		return err
	}
	var excludes []string
	if json.Unmarshal([]byte(raw), &excludes) != nil {
		return nil
	}
	home := "/home/" + user
	var kept []string
	for _, e := range excludes {
		if strings.TrimRight(e, "/") == home || strings.HasPrefix(e, home+"/") {
			continue
		}
		kept = append(kept, e)
	}
	if len(kept) == len(excludes) {
		return nil
	}
	_, err = tx.ExecContext(ctx, `UPDATE config SET value = ? WHERE "key" = ?`, Encode(kept), Key)
	return err
}
