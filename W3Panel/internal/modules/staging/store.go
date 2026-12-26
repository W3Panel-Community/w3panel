package staging

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/store"
)

// Opérations suivies.
const (
	opCreate  = "create"
	opRefresh = "refresh"
	opRecover = "recover" // opération coupée, défaite à la demande
)

// États d'une opération.
const (
	statusRunning = "running"
	statusDone    = "done"
	statusFailed  = "failed"
)

// Link : Staging d'un site de production.
type Link struct {
	ProductionID, StagingID int64
	Excludes                []string
	Result                  *module.StagingResult // nil : aucune copie finie
	CopiedAt                time.Time
}

// linkOf : lien dont la colonne column (production_id, staging_id) vaut id ; nil s'il n'y en a pas.
func linkOf(ctx context.Context, db *store.DB, column string, id int64) (*Link, error) {
	l := &Link{}
	var excludes, result string
	var copied sql.NullString
	err := db.QueryRowContext(ctx, `SELECT production_id, staging_id, excludes, result, copied_at FROM w3panel_staging WHERE `+column+` = ?`, id).
		Scan(&l.ProductionID, &l.StagingID, &excludes, &result, &copied)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(excludes), &l.Excludes); err != nil {
		return nil, err
	}
	if result != "" {
		l.Result = &module.StagingResult{}
		if err := json.Unmarshal([]byte(result), l.Result); err != nil {
			return nil, err
		}
		l.CopiedAt = l.Result.At
	}
	return l, nil
}

// addLink relie un Staging qui vient d'être créé à sa production.
func addLink(ctx context.Context, db *store.DB, productionID, stagingID int64, user string, now time.Time) error {
	_, err := db.ExecContext(ctx, `INSERT INTO w3panel_staging (production_id, staging_id, created_by, created_at) VALUES (?, ?, ?, ?)`,
		productionID, stagingID, user, store.FormatTime(now))
	return err
}

// copied enregistre une copie réussie et les dossiers qui en étaient exclus.
func copied(ctx context.Context, db *store.DB, productionID int64, excludes []string, r *module.StagingResult) error {
	if excludes == nil {
		excludes = []string{}
	}
	ex, err := json.Marshal(excludes)
	if err != nil {
		return err
	}
	res, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `UPDATE w3panel_staging SET excludes = ?, result = ?, copied_at = ? WHERE production_id = ?`, string(ex), string(res), store.FormatTime(r.At), productionID)
	return err
}

// Operation : dernière opération d'une production.
type Operation struct{ Kind, Status, Error, Detail string }

func startOperation(ctx context.Context, db *store.DB, productionID int64, kind, user string, now time.Time) error {
	_, err := db.ExecContext(ctx, `INSERT INTO w3panel_staging_operation (production_id, kind, status, user_name, started_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (production_id) DO UPDATE SET kind = excluded.kind, status = excluded.status, error = '', detail = '', user_name = excluded.user_name,
		started_at = excluded.started_at, finished_at = NULL`, productionID, kind, statusRunning, user, store.FormatTime(now))
	return err
}

func endOperation(ctx context.Context, db *store.DB, productionID int64, status, msg, detail string, now time.Time) error {
	_, err := db.ExecContext(ctx, `UPDATE w3panel_staging_operation SET status = ?, error = ?, detail = ?, finished_at = ? WHERE production_id = ?`,
		status, msg, detail, store.FormatTime(now), productionID)
	return err
}

func operationOf(ctx context.Context, db *store.DB, productionID int64) (*Operation, error) {
	o := &Operation{}
	err := db.QueryRowContext(ctx, `SELECT kind, status, error, detail FROM w3panel_staging_operation WHERE production_id = ?`, productionID).
		Scan(&o.Kind, &o.Status, &o.Error, &o.Detail)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return o, err
}

// SitesWithData : productions qui ont un Staging (page Modules, pour savoir quoi cocher). Table
// absente (module jamais activé) : aucune.
func (m *Module) SitesWithData(ctx context.Context, db *store.DB) (map[int64]bool, error) {
	out := map[int64]bool{}
	rows, err := db.QueryContext(ctx, `SELECT production_id FROM w3panel_staging`)
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return out, nil
		}
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// running : opérations en cours dans ce processus (le panneau, seul à en lancer), par production.
type running struct {
	mu   sync.Mutex
	list map[int64]progress
}

type progress struct{ kind, step string }

// begin marque une opération en cours ; faux s'il y en a déjà une pour cette production.
func (r *running) begin(id int64, kind string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.list[id]; ok {
		return false
	}
	if r.list == nil {
		r.list = map[int64]progress{}
	}
	r.list[id] = progress{kind: kind}
	return true
}

func (r *running) step(id int64, step string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p, ok := r.list[id]; ok {
		p.step = step
		r.list[id] = p
	}
}

func (r *running) end(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.list, id)
}

func (r *running) get(id int64) (progress, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.list[id]
	return p, ok
}
