package pgadmin

// Connexion à la base d'un site sous un compte temporaire du module MCP (G-425), comme
// mysqladmin.DataConn : lecture (SELECT seul), données (sqlserver.PermData) ou tables
// (sqlserver.PermTables, G-462). Les droits sont tenus par le serveur.

import (
	"context"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"w3panel/internal/sqlserver"
)

// DataTimeout : durée maximale d'une lecture ou d'une modification (aussi statement_timeout).
const DataTimeout = 30 * time.Second

// DataConn : connexion à une base.
type DataConn struct{ conn *pgx.Conn }

// OpenData se connecte à la base database avec le compte de s.
func OpenData(ctx context.Context, s sqlserver.Server, database string) (*DataConn, error) {
	if err := checkName(database); err != nil {
		return nil, err
	}
	cfg, err := config(s, database)
	if err != nil {
		return nil, err
	}
	cfg.RuntimeParams["statement_timeout"] = strconv.Itoa(int(DataTimeout / time.Millisecond))
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &DataConn{conn: conn}, nil
}

// Close ferme la connexion.
func (c *DataConn) Close() error { return c.conn.Close(context.Background()) }

// Query lit le résultat d'une seule instruction (protocole étendu : une instruction de plus est
// refusée par le serveur).
func (c *DataConn) Query(ctx context.Context, q string, maxRows, maxBytes int) (sqlserver.QueryResult, error) {
	ctx, cancel := context.WithTimeout(ctx, DataTimeout)
	defer cancel()
	var res sqlserver.QueryResult
	rows, err := c.conn.Query(ctx, q, pgx.QueryExecModeDescribeExec)
	if err != nil {
		return res, err
	}
	defer rows.Close()
	for _, f := range rows.FieldDescriptions() {
		res.Columns = append(res.Columns, f.Name)
	}
	used := 0
	for rows.Next() {
		values, err := rows.Values()
		if err != nil {
			return res, err
		}
		if !res.AddRow(values, maxRows, maxBytes, &used) {
			break
		}
	}
	rows.Close()
	if res.Truncated {
		return res, nil
	}
	return res, rows.Err()
}

// Execute lance les instructions en une requête simple : PostgreSQL les passe dans une seule
// transaction implicite (tout ou rien, tables comprises). Renvoie les lignes touchées par toutes les instructions.
func (c *DataConn) Execute(ctx context.Context, statements string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, DataTimeout)
	defer cancel()
	results, err := c.conn.PgConn().Exec(ctx, statements).ReadAll()
	if err != nil {
		return 0, err
	}
	var total int64
	for _, r := range results {
		if r.Err != nil {
			return 0, r.Err
		}
		total += r.CommandTag.RowsAffected()
	}
	return total, nil
}
