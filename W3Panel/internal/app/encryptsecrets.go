package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	"w3panel/internal/certs"
	"w3panel/internal/cloud"
	"w3panel/internal/config"
	"w3panel/internal/remotebackup"
	"w3panel/internal/secret"
	"w3panel/internal/store"
)

// configSecretsCleaned : date du dernier nettoyage réussi du fichier de la base (VACUUM). Absent :
// nettoyage à faire, même si tout est déjà chiffré (conversion coupée avant la fin).
const configSecretsCleaned = "secrets_cleaned_at"

// secretColumn : valeurs d'une colonne à chiffrer ; id : clé de la ligne, where : lignes visées.
// Écrits par le code, jamais par l'utilisateur.
type secretColumn struct{ table, id, column, where string }

// clearValue : valeur encore en clair à convertir.
type clearValue struct {
	secretColumn
	key any
}

// secretColumns : toutes les valeurs que le panneau chiffre par secret.Seal. Un compte sans
// double authentification garde un secret jamais utilisé, remplacé à l'activation : laissé.
func secretColumns() []secretColumn {
	keys := append(cloud.SecretKeys(), certs.ConfigAccountKey)
	keys = append(keys, remotebackup.SecretKeys()...)
	out := []secretColumn{{"user", "id", "mfa_secret", "mfa = 1"}, {"certificate", "id", "private_key", "1 = 1"}}
	for _, k := range keys {
		out = append(out, secretColumn{"config", `"key"`, "value", `"key" = '` + k + `'`})
	}
	return out
}

// DBEncryptSecrets : commande « w3panel db encrypt-secrets », lancée par w3panel-setup après les
// migrations. Chiffre par le secret applicatif les secrets écrits en clair par une version
// antérieure, puis nettoie le fichier de la base, où SQLite laisse les anciennes valeurs dans ses
// pages libres. Rejouable : une valeur déjà chiffrée est passée, chaque valeur est écrite seule.
// Codes : 0 succès (ou rien à faire), 1 erreur ; les valeurs restées en clair restent lisibles.
func DBEncryptSecrets(ctx context.Context, cfg *config.Config, stdout, stderr io.Writer) int {
	if err := encryptSecrets(ctx, cfg, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func encryptSecrets(ctx context.Context, cfg *config.Config, stdout io.Writer) error {
	appSecret, err := cfg.LoadSecret()
	if err != nil {
		return err
	}
	cipher, err := secret.New(appSecret)
	if err != nil {
		return err
	}
	db, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout()})
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx) // une seule connexion : secure_delete ne vaut que pour elle
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `PRAGMA secure_delete = ON`); err != nil {
		return err
	}
	var todo []clearValue
	for _, c := range secretColumns() {
		found, err := clearValues(ctx, conn, c)
		if err != nil {
			return fmt.Errorf("%s.%s : %w", c.table, c.column, err)
		}
		todo = append(todo, found...)
	}
	if len(todo) > 0 {
		fmt.Fprintf(stdout, "secrets à chiffrer dans la base : %d\n", len(todo))
		// Avant la première écriture : une coupure à tout moment laisse le nettoyage à faire.
		if _, err := conn.ExecContext(ctx, `DELETE FROM config WHERE "key" = ?`, configSecretsCleaned); err != nil {
			return err
		}
	}
	for i, v := range todo {
		if err := encryptValue(ctx, conn, cipher, v); err != nil {
			return fmt.Errorf("%s.%s (%v) : %w ; %d valeur(s) chiffrée(s) sur %d", v.table, v.column, v.key, err, i, len(todo))
		}
		if n := i + 1; n%100 == 0 || n == len(todo) {
			fmt.Fprintf(stdout, "secrets chiffrés : %d/%d\n", n, len(todo))
		}
	}
	return cleanDatabase(ctx, conn, stdout)
}

// clearValues : lignes de la colonne c dont la valeur est encore en clair.
func clearValues(ctx context.Context, conn *sql.Conn, c secretColumn) ([]clearValue, error) {
	rows, err := conn.QueryContext(ctx, `SELECT `+c.id+` FROM `+c.table+` WHERE `+c.where+` AND COALESCE(`+c.column+`, '') <> '' AND substr(`+c.column+`, 1, ?) <> ?`, len(secret.Prefix), secret.Prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []clearValue
	for rows.Next() {
		v := clearValue{secretColumn: c}
		if err := rows.Scan(&v.key); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// encryptValue chiffre une valeur, la relit, puis la remplace si elle n'a pas changé entre-temps
// (réécrite par un autre programme : elle est alors déjà chiffrée).
func encryptValue(ctx context.Context, conn *sql.Conn, cipher *secret.Cipher, v clearValue) error {
	var plain string
	err := conn.QueryRowContext(ctx, `SELECT `+v.column+` FROM `+v.table+` WHERE `+v.id+` = ?`, v.key).Scan(&plain)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if secret.Sealed(plain) {
		return nil
	}
	sealed, err := secret.Seal(cipher, plain)
	if err != nil {
		return err
	}
	if back, err := secret.Open(cipher, sealed); err != nil || back != plain {
		return errors.New("valeur chiffrée impossible à relire, laissée en clair")
	}
	_, err = conn.ExecContext(ctx, `UPDATE `+v.table+` SET `+v.column+` = ? WHERE `+v.id+` = ? AND `+v.column+` = ?`, sealed, v.key, plain)
	return err
}

// cleanDatabase réécrit le fichier de la base sans ses pages libres, sauf si c'est déjà fait
// depuis la dernière conversion (configSecretsCleaned). Fait une première fois sur tout serveur :
// les anciennes clés des certificats renouvelés ou supprimés y sont encore.
func cleanDatabase(ctx context.Context, conn *sql.Conn, stdout io.Writer) error {
	var done bool
	if err := conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM config WHERE "key" = ?)`, configSecretsCleaned).Scan(&done); err != nil {
		return err
	}
	if done {
		fmt.Fprintln(stdout, "secrets de la base déjà chiffrés")
		return nil
	}
	if _, err := conn.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("secrets chiffrés, mais d'anciennes valeurs en clair peuvent rester dans le fichier de la base (VACUUM : %w)", err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, configSecretsCleaned, store.FormatTime(time.Now())); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "fichier de la base nettoyé")
	return nil
}
