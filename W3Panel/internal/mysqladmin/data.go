package mysqladmin

// Connexion à la base d'un site sous un compte temporaire du module MCP (G-425) : lecture
// (compte en SELECT seul), modification des données (compte en SELECT, INSERT, UPDATE et
// DELETE, sqlserver.PermData) ou des tables (sqlserver.PermTables, G-462). Les droits sont tenus
// par le serveur, jamais par une analyse du SQL.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"time"

	"github.com/go-sql-driver/mysql"

	"w3panel/internal/sqlserver"
)

// DataTimeout : durée maximale d'une lecture ou d'une modification.
const DataTimeout = 30 * time.Second

// DataConn : connexion à une base.
type DataConn struct {
	db     *sql.DB
	closer func() error
}

// OpenData se connecte à la base database avec le compte de s ; multi : plusieurs
// instructions par requête (Execute seulement ; une lecture n'en passe qu'une).
func OpenData(ctx context.Context, s Server, database string, multi bool) (*DataConn, error) {
	if err := checkName(database); err != nil {
		return nil, err
	}
	db, closer, err := openDB(ctx, s, database, multi, DataTimeout)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return &DataConn{db: db, closer: closer}, nil
}

// Close ferme la connexion.
func (c *DataConn) Close() error { return c.closer() }

// Query lit le résultat d'une seule instruction (maxRows lignes, maxBytes octets au plus).
func (c *DataConn) Query(ctx context.Context, q string, maxRows, maxBytes int) (sqlserver.QueryResult, error) {
	ctx, cancel := context.WithTimeout(ctx, DataTimeout)
	defer cancel()
	conn, err := c.db.Conn(ctx)
	if err != nil {
		return sqlserver.QueryResult{}, err
	}
	defer conn.Close()
	var res sqlserver.QueryResult
	err = conn.Raw(func(dc any) error {
		qc, ok := dc.(driver.QueryerContext)
		if !ok {
			return errors.New("pilote MySQL sans requête directe")
		}
		rows, err := qc.QueryContext(ctx, q, nil)
		if err != nil {
			return err
		}
		defer rows.Close()
		// Une seule instruction : la suivante n'est jamais lue.
		res.Columns = rows.Columns()
		values := make([]driver.Value, len(res.Columns))
		used := 0
		for {
			if err := rows.Next(values); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			row := make([]any, len(values))
			for i, v := range values {
				row[i] = v
			}
			if !res.AddRow(row, maxRows, maxBytes, &used) {
				return nil
			}
		}
	})
	return res, timeoutErr(ctx, err)
}

// timeoutErr : délai dépassé rendu tel quel (le pilote ne rend alors qu'une connexion
// coupée, « invalid connection »).
func timeoutErr(ctx context.Context, err error) error {
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// lockWait : attente maximale d'une table occupée (secondes). Sans borne, une instruction sur une
// table qu'une transaction du site tient ouverte attendrait des heures sur le serveur, et toute
// autre requête sur cette table derrière elle.
const lockWait = "10"

// Execute lance les instructions dans une transaction : tout ou rien, sauf pour les tables
// (PermTables) : chaque CREATE, ALTER ou DROP valide aussitôt ce qui précède. Renvoie les lignes
// touchées par toutes les instructions.
func (c *DataConn) Execute(ctx context.Context, statements string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, DataTimeout)
	defer cancel()
	conn, err := c.db.Conn(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	var total int64
	err = conn.Raw(func(dc any) error {
		ec, ok := dc.(driver.ExecerContext)
		if !ok {
			return errors.New("pilote MySQL sans exécution directe")
		}
		for _, q := range []string{"SET SESSION lock_wait_timeout = " + lockWait, "START TRANSACTION"} {
			if _, err := ec.ExecContext(ctx, q, nil); err != nil {
				return err
			}
		}
		res, err := ec.ExecContext(ctx, statements, nil)
		if err != nil {
			_, _ = ec.ExecContext(context.WithoutCancel(ctx), "ROLLBACK", nil)
			return err
		}
		if r, ok := res.(mysql.Result); ok {
			for _, n := range r.AllRowsAffected() {
				total += n
			}
		} else if n, err := res.RowsAffected(); err == nil {
			total = n
		}
		_, err = ec.ExecContext(ctx, "COMMIT", nil)
		return err
	})
	return total, timeoutErr(ctx, err)
}
