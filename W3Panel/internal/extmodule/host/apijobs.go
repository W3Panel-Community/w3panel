package host

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"w3panel/internal/secret"
	"w3panel/internal/store"
)

// APIJobs : tâches de modules lancées par une clé d'API, lues par w3panel-api dans la base du
// panneau. Les tâches du panneau n'y sont pas, et réciproquement.
type APIJobs struct {
	DB     *store.DB
	Cipher *secret.Cipher // nil : secrets illisibles
	Now    func() time.Time
}

// APIJob : tâche lancée par une clé d'API.
type APIJob struct {
	ID, Module, Name, Label string
	State                   string
	Step, Steps             int
	Text                    string // étape en cours
	Code, ErrorText         string // échec
	UndoFailed              bool
	KeyID, KeyName          string
	CreatedAt               time.Time
	FinishedAt              *time.Time
	Result                  map[string]json.RawMessage
	SecretNames             []string
}

// ErrNoCipher : secret de l'application illisible ; le secret de la tâche reste en base.
var ErrNoCipher = errors.New("secret de l'application illisible")

const apiJobColumns = `SELECT id, module, name, label, state, step, steps, text, error_code, error_text, undo, api_key_id, api_key_name, created_at, finished_at, result, secret_names FROM w3panel_extmodule_job `

func scanAPIJob(row interface{ Scan(...any) error }) (*APIJob, error) {
	var j APIJob
	var undo, result, names string
	var finished sql.NullTime
	if err := row.Scan(&j.ID, &j.Module, &j.Name, &j.Label, &j.State, &j.Step, &j.Steps, &j.Text, &j.Code, &j.ErrorText, &undo, &j.KeyID, &j.KeyName,
		&j.CreatedAt, &finished, &result, &names); err != nil {
		return nil, err
	}
	j.UndoFailed = undo != ""
	if finished.Valid {
		j.FinishedAt = &finished.Time
	}
	if err := json.Unmarshal([]byte(result), &j.Result); err != nil {
		return nil, err
	}
	return &j, json.Unmarshal([]byte(names), &j.SecretNames)
}

// Get : tâche id lancée par l'API, ou nil.
func (a APIJobs) Get(ctx context.Context, id string) (*APIJob, error) {
	j, err := scanAPIJob(a.DB.QueryRowContext(ctx, apiJobColumns+`WHERE id = ? AND api_key_id <> ''`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return j, err
}

// List : tâches de la clé keyID ("" : de toutes les clés), les plus récentes d'abord.
func (a APIJobs) List(ctx context.Context, keyID string, limit int) ([]*APIJob, error) {
	rows, err := a.DB.QueryContext(ctx, apiJobColumns+`WHERE api_key_id <> '' AND (? = '' OR api_key_id = ?) ORDER BY created_at DESC, id LIMIT ?`, keyID, keyID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*APIJob
	for rows.Next() {
		j, err := scanAPIJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// TakeSecrets rend les secrets d'une tâche réussie à la clé qui l'a lancée et les efface dans la
// même transaction ; nil : déjà lus, expirés, absents, ou autre clé.
func (a APIJobs) TakeSecrets(ctx context.Context, id, keyID string) (map[string]string, error) {
	var out map[string]string
	err := a.DB.InTx(ctx, func(tx *sql.Tx) error {
		var sealed string
		err := tx.QueryRowContext(ctx, `SELECT secrets FROM w3panel_extmodule_job WHERE id = ? AND api_key_id = ? AND api_key_id <> '' AND state = ? AND secrets IS NOT NULL AND finished_at >= ?`,
			id, keyID, StateDone, store.FormatTime(a.Now().Add(-SecretTTL))).Scan(&sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if a.Cipher == nil {
			return ErrNoCipher
		}
		plain, err := a.Cipher.Decrypt(sealed)
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(plain), &out); err != nil {
			return errors.New("secrets d'une tâche illisibles")
		}
		_, err = tx.ExecContext(ctx, `UPDATE w3panel_extmodule_job SET secrets = NULL WHERE id = ?`, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
