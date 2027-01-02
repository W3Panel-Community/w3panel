package mcp

// Outils des bases, des journaux et du vhost (G-425), prêtés par le cœur avec les droits du
// propriétaire du jeton (EndpointHost.Databases, Logs, Vhost). Le cœur fait la sauvegarde de la
// base avant execute_sql, change_tables et delete_database ; il refuse l'opération si la copie
// échoue. Le vhost se lit et se modifie avec tout jeton du site (G-506) ; update_vhost passe par
// le contrôle fermé du cœur (internal/vhostguard), qui remplace celui de G-425, contournable
// (SEC2-01), et par une copie de l'ancien vhost.
// execute_sql ne modifie que les données : son compte SQL temporaire n'a que SELECT, INSERT,
// UPDATE et DELETE. Les tables passent par change_tables (G-462),
// outil séparé : un client MCP peut ainsi demander un accord pour lui seul. Le journal MCP ne garde
// que le nom de la base ou du journal, jamais un mot de passe ni le SQL.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"w3panel/internal/module"
)

const (
	// maxQueryRows, maxQueryBytes : plafonds d'une lecture SQL.
	maxQueryRows  = 500
	maxQueryBytes = 1 << 20
	// defaultLogLines : lignes lues par read_logs sans « lines ».
	defaultLogLines = 100
	// auditedSQL : début du SQL gardé dans le journal d'audit du panneau.
	auditedSQL = 4096
	// maxName : longueur gardée d'un nom (base, utilisateur, journal).
	maxName = 64
)

// siteArgs : arguments des outils de ce fichier (champs inconnus ignorés).
type siteArgs struct {
	Database  *string `json:"database"`
	Name      *string `json:"name"`
	User      *string `json:"user"`
	Password  *string `json:"password"`
	Engine    string  `json:"engine"`
	Collation string  `json:"collation"`
	ReadOnly  bool    `json:"read_only"`
	SQL       *string `json:"sql"`
	Service   *string `json:"service"`
	File      string  `json:"file"`
	Lines     int     `json:"lines"`
	Template  *string `json:"template"`
}

func siteArgsOf(raw json.RawMessage, need ...string) (*siteArgs, error) {
	var a siteArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, errArgs
	}
	for _, n := range need {
		var v *string
		switch n {
		case "database":
			v = a.Database
		case "name":
			v = a.Name
		case "user":
			v = a.User
		case "password":
			v = a.Password
		case "sql":
			v = a.SQL
		case "service":
			v = a.Service
		case "template":
			v = a.Template
		}
		if v == nil {
			return nil, &ToolError{Code: "invalid_arguments", Message: "Missing argument: " + n + "."}
		}
	}
	return &a, nil
}

// actionErr : erreur du cœur en refus d'outil (path : nom journalisé).
func actionErr(err error, path string) error {
	var ae *module.ActionError
	if errors.As(err, &ae) {
		return &ToolError{Code: ae.Code, Message: ae.Message, Path: path}
	}
	return &ToolError{Code: module.ActionFailed, Message: "The operation failed.", Path: path}
}

// permissionName : droits d'un utilisateur SQL, comme dans l'API.
func permissionName(u module.DatabaseUser) string {
	if u.ReadOnly {
		return "read-only"
	}
	return "read-write"
}

// value : argument facultatif, vide s'il est absent.
func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

func withDatabases(fn func(ctx context.Context, c *Client, d module.SiteDatabases, raw json.RawMessage) (string, string, error)) func(context.Context, *Client, json.RawMessage) (string, string, error) {
	return func(ctx context.Context, c *Client, raw json.RawMessage) (string, string, error) {
		if c.Databases == nil {
			return "", "", errors.New("mcp : bases du site indisponibles")
		}
		d, err := c.Databases()
		if err != nil {
			return "", "", actionErr(err, "")
		}
		return fn(ctx, c, d, raw)
	}
}

func withVhost(fn func(ctx context.Context, c *Client, v module.SiteVhost, raw json.RawMessage) (string, string, error)) func(context.Context, *Client, json.RawMessage) (string, string, error) {
	return func(ctx context.Context, c *Client, raw json.RawMessage) (string, string, error) {
		if c.Vhost == nil {
			return "", "", errors.New("mcp : vhost du site indisponible")
		}
		v, err := c.Vhost()
		if err != nil {
			return "", "vhost", actionErr(err, "vhost")
		}
		return fn(ctx, c, v, raw)
	}
}

func (c *Client) audit(name string, data map[string]any) {
	if c.Audit != nil {
		c.Audit(name, data)
	}
}

// siteTools : outils des bases, des journaux et du vhost.
func siteTools() []Tool {
	db := str("Name of a database of the site (see list_databases).")
	return []Tool{
		{Name: "list_databases", ReadOnly: true, Description: "List the databases of the site with their engine (mysql or postgresql) and their users (never their passwords), and the users without a database: they are kept when their database is deleted, and blocked until they have a database again.",
			InputSchema: schema(nil, map[string]any{}),
			Handle: withDatabases(func(ctx context.Context, c *Client, d module.SiteDatabases, raw json.RawMessage) (string, string, error) {
				list, err := d.List(ctx)
				if err != nil {
					return "", "", actionErr(err, "")
				}
				out := []any{}
				for _, i := range list {
					users := []any{}
					for _, u := range i.Users {
						users = append(users, map[string]any{"name": u.Name, "permissions": permissionName(u)})
					}
					out = append(out, map[string]any{"name": i.Name, "engine": i.Engine, "users": users})
				}
				free, err := d.FreeUsers(ctx)
				if err != nil {
					return "", "", actionErr(err, "")
				}
				without := []any{}
				for _, u := range free {
					without = append(without, map[string]any{"name": u.Name, "permissions": permissionName(u.DatabaseUser), "engine": u.Engine, "deleted_database": u.LastDatabase})
				}
				return asJSON(map[string]any{"databases": out, "users_without_database": without}), "", nil
			})},
		{Name: "create_database", Description: "Create a database for the site with its first user, who gets read and write access. Names follow the rules of the panel (6 to 12 characters: letters, digits, \"-\"). PostgreSQL is available only when the server has an active PostgreSQL server. A database created under the name of a deleted database of the site gets its kept users back, with their passwords and permissions: user and password can then be omitted.",
			InputSchema: schema([]string{"name"}, map[string]any{
				"name":      str("Name of the new database."),
				"user":      str("Name of the new database user, or of a user without a database (see list_databases), who keeps its permissions."),
				"password":  str("Password of the database user (rules of the panel); a user without a database keeps its password when it is omitted."),
				"engine":    map[string]any{"type": "string", "enum": []string{"mysql", "postgresql"}, "description": "Engine; default: mysql (MySQL or MariaDB)."},
				"collation": str("Collation, MySQL and MariaDB only, for example utf8mb4_unicode_ci; default: the collation of the server."),
			}),
			Handle: withDatabases(func(ctx context.Context, c *Client, d module.SiteDatabases, raw json.RawMessage) (string, string, error) {
				a, err := siteArgsOf(raw, "name")
				if err != nil {
					return "", "", err
				}
				name := truncate(*a.Name, maxName)
				if err := d.Create(ctx, module.NewDatabase{Name: *a.Name, Engine: a.Engine, Collation: a.Collation, User: value(a.User), Password: value(a.Password)}); err != nil {
					return "", name, actionErr(err, name)
				}
				engine := a.Engine
				if engine == "" {
					engine = "mysql"
				}
				c.audit("SITE_DATABASE_ADD", map[string]any{"database": *a.Name, "databaseUserName": value(a.User), "engine": engine, "collation": a.Collation})
				if value(a.User) == "" {
					return fmt.Sprintf("Database %s created; it has its kept users back.", *a.Name), name, nil
				}
				return fmt.Sprintf("Database %s created with the user %s.", *a.Name, *a.User), name, nil
			})},
		{Name: "create_database_user", Description: "Create a user for a database of the site, with read and write access or read-only access, or attach a user without a database (see list_databases) to it. A user has one database at most; a database can have several users. Names and passwords follow the rules of the panel.",
			InputSchema: schema([]string{"database", "user"}, map[string]any{
				"database":  db,
				"user":      str("Name of the new database user, or of a user without a database."),
				"password":  str("Password of the database user (rules of the panel); a user without a database keeps its password when it is omitted."),
				"read_only": map[string]any{"type": "boolean", "description": "Read-only access; default: read and write."},
			}),
			Handle: withDatabases(func(ctx context.Context, c *Client, d module.SiteDatabases, raw json.RawMessage) (string, string, error) {
				a, err := siteArgsOf(raw, "database", "user")
				if err != nil {
					return "", "", err
				}
				logged := truncate(*a.Database, maxName) + " / " + truncate(*a.User, maxName)
				if err := d.CreateUser(ctx, *a.Database, *a.User, value(a.Password), a.ReadOnly); err != nil {
					return "", logged, actionErr(err, logged)
				}
				perm := "rw"
				if a.ReadOnly {
					perm = "ro"
				}
				c.audit("SITE_DATABASE_USER_ADD", map[string]any{"database": *a.Database, "databaseUserName": *a.User, "permissions": perm})
				return fmt.Sprintf("User %s now has access to the database %s.", *a.User, *a.Database), logged, nil
			})},
		{Name: "query_database", ReadOnly: true, Description: fmt.Sprintf("Run one read statement (SELECT, SHOW, EXPLAIN…) on a database of the site and return the rows as JSON (at most %d rows and 1 MiB). It runs with a temporary account that can only read this database.", maxQueryRows),
			InputSchema: schema([]string{"database", "sql"}, map[string]any{"database": db, "sql": str("One SQL statement.")}),
			Handle: withDatabases(func(ctx context.Context, c *Client, d module.SiteDatabases, raw json.RawMessage) (string, string, error) {
				a, err := siteArgsOf(raw, "database", "sql")
				if err != nil {
					return "", "", err
				}
				name := truncate(*a.Database, maxName)
				res, err := d.Query(ctx, *a.Database, *a.SQL, maxQueryRows, maxQueryBytes)
				if err != nil {
					return "", name, actionErr(err, name)
				}
				rows := res.Rows
				if rows == nil {
					rows = [][]any{}
				}
				return asJSON(map[string]any{"columns": res.Columns, "rows": rows, "truncated": res.Truncated}), name, nil
			})},
		{Name: "execute_sql", Write: true, Description: "Change the data of a database of the site: INSERT, UPDATE, DELETE (several statements allowed, run in one transaction: all or nothing). The database is backed up first; if the backup fails, nothing runs. The statements run with a temporary account that can only read and change the rows of this database: tables, procedures, users and other databases cannot be created, altered or dropped (tables: change_tables, with a full access token).",
			InputSchema: schema([]string{"database", "sql"}, map[string]any{"database": db, "sql": str("SQL statements (1 MiB at most).")}),
			Handle: withDatabases(func(ctx context.Context, c *Client, d module.SiteDatabases, raw json.RawMessage) (string, string, error) {
				a, err := siteArgsOf(raw, "database", "sql")
				if err != nil {
					return "", "", err
				}
				name := truncate(*a.Database, maxName)
				n, backup, err := d.Execute(ctx, *a.Database, *a.SQL)
				data := map[string]any{"database": *a.Database, "backup": backup, "sql": truncate(*a.SQL, auditedSQL)}
				if err != nil {
					if backup != "" {
						data["error"] = err.Error()
						c.audit("SITE_DATABASE_SQL", data)
						return "", name, actionErr(withBackup(err, backup), name)
					}
					return "", name, actionErr(err, name)
				}
				data["rows"] = n
				c.audit("SITE_DATABASE_SQL", data)
				return fmt.Sprintf("Done: %d row(s) changed. Backup made before the change: %s", n, backup), name, nil
			})},
		{Name: "change_tables", Description: "Create, alter, rename, empty or drop tables and indexes of a database of the site (CREATE TABLE, ALTER TABLE, TRUNCATE, DROP TABLE, CREATE INDEX…; several statements allowed, with INSERT, UPDATE and DELETE between them). The database is backed up first; if the backup fails, nothing runs. PostgreSQL runs everything in one transaction. MySQL and MariaDB cannot undo a table change: when a statement fails, those before it stay applied. Statements longer than 30 seconds are stopped. To change rows only, use execute_sql, which is all or nothing; to delete the database, use delete_database.",
			InputSchema: schema([]string{"database", "sql"}, map[string]any{"database": db, "sql": str("SQL statements (1 MiB at most).")}),
			Handle: withDatabases(func(ctx context.Context, c *Client, d module.SiteDatabases, raw json.RawMessage) (string, string, error) {
				a, err := siteArgsOf(raw, "database", "sql")
				if err != nil {
					return "", "", err
				}
				name := truncate(*a.Database, maxName)
				backup, err := d.ChangeTables(ctx, *a.Database, *a.SQL)
				if backup == "" && err != nil { // rien n'a été exécuté
					return "", name, actionErr(err, name)
				}
				data := map[string]any{"database": *a.Database, "backup": backup, "sql": truncate(*a.SQL, auditedSQL), "tables": true}
				if err != nil {
					data["error"] = err.Error()
				}
				c.audit("SITE_DATABASE_SQL", data)
				if err != nil {
					return "", name, actionErr(withBackup(err, backup), name)
				}
				return "Done. Backup made before the change: " + backup, name, nil
			})},
		{Name: "delete_database", Description: "Delete a database of the site. Its users are kept, without any right and blocked until they have a database again. The database is backed up first; if the backup fails, nothing is deleted.",
			InputSchema: schema([]string{"database"}, map[string]any{"database": db}),
			Handle: withDatabases(func(ctx context.Context, c *Client, d module.SiteDatabases, raw json.RawMessage) (string, string, error) {
				a, err := siteArgsOf(raw, "database")
				if err != nil {
					return "", "", err
				}
				name := truncate(*a.Database, maxName)
				backup, err := d.Delete(ctx, *a.Database)
				if err != nil {
					return "", name, actionErr(err, name)
				}
				c.audit("SITE_DATABASE_DELETE", map[string]any{"database": *a.Database, "backup": backup})
				return "Database " + *a.Database + " deleted. Backup made before the deletion: " + backup, name, nil
			})},
		{Name: "read_logs", ReadOnly: true, Description: "Read the last lines of a log of the site (nginx: access and error logs; php: PHP-FPM logs). Without file, list the log files of the service.",
			InputSchema: schema([]string{"service"}, map[string]any{
				"service": map[string]any{"type": "string", "enum": []string{"nginx", "php"}, "description": "Service whose logs are read."},
				"file":    str("Log file, as listed (for example access.log, error.log); omit it to list the files."),
				"lines":   map[string]any{"type": "integer", "enum": module.LogLines, "description": fmt.Sprintf("Number of last lines; default: %d.", defaultLogLines)},
			}),
			Handle: func(ctx context.Context, c *Client, raw json.RawMessage) (string, string, error) {
				a, err := siteArgsOf(raw, "service")
				if err != nil {
					return "", "", err
				}
				if c.Logs == nil {
					return "", "", errors.New("mcp : journaux du site indisponibles")
				}
				l, err := c.Logs()
				if err != nil {
					return "", "", actionErr(err, "")
				}
				logged := truncate(*a.Service, maxName)
				if a.File == "" {
					files, err := l.Files(ctx, *a.Service)
					if err != nil {
						return "", logged, actionErr(err, logged)
					}
					return asJSON(map[string]any{"service": *a.Service, "files": files}), logged, nil
				}
				logged += "/" + truncate(a.File, maxName)
				lines := a.Lines
				if lines == 0 {
					lines = defaultLogLines
				}
				if !slices.Contains(module.LogLines, lines) {
					return "", logged, &ToolError{Code: module.ActionInvalid, Message: fmt.Sprintf("lines must be one of %v.", module.LogLines), Path: logged}
				}
				out, err := l.Read(ctx, *a.Service, a.File, lines)
				if err != nil {
					return "", logged, actionErr(err, logged)
				}
				return out, logged, nil
			}},
		{Name: "read_vhost", ReadOnly: true, Description: "Read the nginx vhost template of the site. Its {{…}} placeholders are filled in by the panel.",
			InputSchema: schema(nil, map[string]any{}),
			Handle: withVhost(func(ctx context.Context, c *Client, v module.SiteVhost, raw json.RawMessage) (string, string, error) {
				t, err := v.Read(ctx)
				if err != nil {
					return "", "vhost", actionErr(err, "vhost")
				}
				return t, "vhost", nil
			})},
		{Name: "update_vhost", Description: "Replace the nginx vhost template of the site (read it first with read_vhost). What can be added or changed: location blocks; inside a location, if, rewrite, return, set and try_files; headers (add_header, expires), gzip, error_page, index, autoindex, timeouts and sizes; root and alias inside the htdocs directory of the site. What cannot change: the {{…}} placeholders (same ones, same order, same place), listen and server_name, and where the requests are sent (fastcgi_pass, proxy_pass: only the targets the vhost already has). Nothing can be added outside the server blocks, nor if, rewrite, return or set directly in a server block. The server block without {{settings}} (port 80) stays as it is. Paths of try_files and of an internal rewrite only use $uri: captures ($1) go after \"?\" or in a redirect. Any other directive is refused with its reason. The previous vhost is copied first; nginx checks the new one, and the previous one is kept if it is refused.",
			InputSchema: schema([]string{"template"}, map[string]any{"template": str("Full new vhost template.")}),
			Handle: withVhost(func(ctx context.Context, c *Client, v module.SiteVhost, raw json.RawMessage) (string, string, error) {
				a, err := siteArgsOf(raw, "template")
				if err != nil {
					return "", "", err
				}
				old, _ := v.Read(ctx)
				backup, err := v.Update(ctx, *a.Template)
				if err != nil {
					return "", "vhost", actionErr(err, "vhost")
				}
				c.audit("SITE_VHOST_UPDATE", map[string]any{"vhost": *a.Template, "oldVhost": old, "backup": backup})
				return "Vhost saved and reloaded. Copy of the previous vhost: " + backup, "vhost", nil
			})},
	}
}

// withBackup : refus du SQL, avec le fichier de la sauvegarde faite avant.
func withBackup(err error, backup string) error {
	var ae *module.ActionError
	if errors.As(err, &ae) {
		return &module.ActionError{Code: ae.Code, Message: ae.Message + " Backup made before: " + backup + "."}
	}
	return err
}
