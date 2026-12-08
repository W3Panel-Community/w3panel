package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// BackupPrefix et BackupSuffix encadrent le nom des copies : db-AAAAMMJJ-HHMMSS.sq3 (UTC).
const (
	BackupPrefix = "db-"
	BackupSuffix = ".sq3"
)

// Backup écrit dans dir une copie cohérente de la base (VACUUM INTO : instantané d'une
// transaction de lecture, sans arrêter le panneau ni w3paneld), en mode 0600, puis ne garde
// que les keep copies les plus récentes (keep ≥ 1). Renvoie le chemin de la copie ; une copie
// du même nom existante est une erreur.
func Backup(ctx context.Context, db *DB, dir string, keep int, now time.Time) (string, error) {
	if keep < 1 {
		return "", errors.New("au moins une copie doit être gardée")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("dossier de sauvegarde %s : %w", dir, err)
	}
	name := filepath.Join(dir, BackupPrefix+now.UTC().Format("20060102-150405")+BackupSuffix)
	if _, err := os.Stat(name); err == nil {
		return "", fmt.Errorf("%s existe déjà", name)
	}
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, name); err != nil {
		os.Remove(name)
		return "", fmt.Errorf("copie de la base vers %s : %w", name, err)
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return "", err
	}
	return name, pruneBackups(dir, keep)
}

// pruneBackups supprime les copies au-delà des keep plus récentes (ordre des noms, donc
// des dates). Les autres fichiers du dossier ne sont jamais touchés.
func pruneBackups(dir string, keep int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		n := e.Name()
		if e.Type().IsRegular() && strings.HasPrefix(n, BackupPrefix) && strings.HasSuffix(n, BackupSuffix) {
			names = append(names, n)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	var errs []error
	for _, n := range names[min(keep, len(names)):] {
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Snapshot écrit dans dest une copie cohérente de la base (VACUUM INTO : instantané d'une
// transaction de lecture), en mode 0600. dest ne doit pas exister. Sert à la mise à jour
// (AM-15) : la base est copiée sans arrêter les services, sans dépendre du mode de journal.
func Snapshot(ctx context.Context, db *DB, dest string) error {
	if _, err := os.Lstat(dest); err == nil {
		return fmt.Errorf("%s existe déjà", dest)
	}
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, dest); err != nil {
		os.Remove(dest)
		return fmt.Errorf("copie de la base vers %s : %w", dest, err)
	}
	return os.Chmod(dest, 0o600)
}
