# Site databases

**English** · [Français](../../fr/modules/doc_bases-sql.md)

This document describes the databases **of the sites**: MySQL, MariaDB and PostgreSQL servers registered in the panel, SQL databases and users of each site, the Adminer relay, PostgreSQL installation and linked SQLite3 databases. The panel's internal SQLite database (`db.sq3`) is described in [data-model.md](../data/data-model.md). Dumps, exports, imports and backups of the databases are in [backups.md](backups.md).

Packages covered: `internal/sqlserver`, `internal/mysqladmin`, `internal/pgadmin`, `internal/databases`, `internal/pginstall`, `internal/adminer`, `internal/fastcgi`, `internal/sitesqlite`.

## Contents

1. [Overview](#1-overview)
2. [Stored data](#2-stored-data)
3. [internal/sqlserver](#3-internalsqlserver)
4. [internal/mysqladmin](#4-internalmysqladmin)
5. [internal/pgadmin](#5-internalpgadmin)
6. [internal/databases](#6-internaldatabases)
7. [internal/pginstall and w3panel-postgresql](#7-internalpginstall-and-w3panel-postgresql)
8. [Adminer: internal/adminer and internal/fastcgi](#8-adminer-internaladminer-and-internalfastcgi)
9. [internal/sitesqlite](#9-internalsitesqlite)
10. [Entry points](#10-entry-points)
11. [Settings](#11-settings)
12. [Audit events](#12-audit-events)
13. [Tests](#13-tests)
14. [Known limitations](#14-known-limitations)

## 1. Overview

Two engine families are managed (G-052): MySQL/MariaDB and PostgreSQL. Each family has its own Go driver and **a single active server**: the one on which new databases of that family are created. A database stays attached to the server on which it was created, even if another server becomes active later.

```text
 panel (internal/panel)     API (internal/api/routes)   wpanelctl (internal/cli)   MCP module
            \                       |                          /                    /
             +-------------- internal/databases.Service ------+--------------------+
                              |                 |
                 internal/mysqladmin     internal/pgadmin        (drivers go-sql-driver/mysql, pgx v5)
                              \                 /
                            internal/sqlserver (engines, families, permissions, Server)

 /adminer/  : internal/panel/adminer.go -> internal/adminer.Gateway -> internal/fastcgi.Client
              -> PHP-FPM w3panel-adminer (MySQL, MariaDB, PostgreSQL)
              -> PHP-FPM w3panel-adminer-sqlite@<account> (linked SQLite databases, internal/sitesqlite)
```

The `databases.Service` service is built once by `services.Build` (`internal/services/services.go`), shared by the panel, the API and `wpanelctl`. It only exists if the application secret (`/etc/w3panel/app_secret`) is readable: the passwords of the servers and of the SQL users are encrypted with it (`internal/secret`).

Cross-cutting rules:

- Database and user names are checked against an allow list before anything is sent to the server (`checkName` in `mysqladmin` and `pgadmin`, `nameRe` in `databases`).
- SQL credentials never go through command arguments: standard input of the scripts (`databases.ConnInput`) or FastCGI parameters for Adminer.
- Every operation that creates something on the SQL server and then records it in the panel undoes the creation if the recording fails (compensation through `context.WithoutCancel`).
- A database can have several SQL users; a user belongs to a single database. Deleting the database keeps its users (see [Users without a database](#users-without-a-database-freeusersgo)). A site has only one customer ("one customer per site" rule); access to the databases follows access to the site (`site.Repo.CanAccess`).

## 2. Stored data

Tables of the panel database (`internal/store/sql/0001_base_schema.sql`, `0005_database_server_port_unique.sql`, `0042_site_sqlite.sql`, `0048_database_free_user.sql`):

| Table | Useful columns | Constraints |
|---|---|---|
| `database_server` | `engine` (`MySQL`, `MariaDB`, `PostgreSQL`), `version`, `host`, `port`, `user_name`, `password` (encrypted), `certificate` (optional PEM), `is_active`, `is_default` | unique index `host_port_user_name_idx (host, port, user_name)` |
| `"database"` | `site_id`, `database_server_id`, `name` | `name` unique across the whole panel; `site_id` and `database_server_id` with `ON DELETE CASCADE` |
| `database_user` | `database_id`, `user_name`, `password` (encrypted), `permissions` (`rw`, `ro`) | `user_name` unique across the whole panel; `database_id` with `ON DELETE CASCADE` |
| `w3panel_database_free_user` | `site_id`, `database_server_id`, `database_name` (deleted database), `user_name`, `password` (encrypted), `permissions` | users without a database; `user_name` unique, never also present in `database_user` (checked by `userNameFree`); `site_id` with `ON DELETE CASCADE` |
| `w3panel_site_sqlite` | `site_id`, `path` (real path relative to the site directory), `created_at`, `created_by` | unique index `(site_id, path)`; `site_id` with `ON DELETE CASCADE` |
| `config` | key `database_max_user_connections` | see [Settings](#11-settings) |

The family of a server is derived from `engine` (`sqlserver.Family`): `PostgreSQL` gives the `postgresql` family, any other value (including empty) the `mysql` family. In SQL, the condition is built by `databases.familyCondition` (`engine = 'PostgreSQL'` or `engine <> 'PostgreSQL'`).

Deleting a server from `database_server` would cascade-delete the records of its databases: `Service.DeleteServer` therefore refuses it as long as a database or a user without a database is attached to it (`ErrServerInUse`).

## 3. internal/sqlserver

Single file `internal/sqlserver/sqlserver.go`, with no dependency on the rest of the project. It holds the vocabulary shared by both engines.

| Element | Role |
|---|---|
| `EngineMySQL`, `EngineMariaDB`, `EnginePostgreSQL` | values of `database_server.engine` |
| `FamilyMySQL` (`mysql`), `FamilyPostgreSQL` (`postgresql`) | families; values accepted by the forms, the API (`engine`) and `wpanelctl db:add --engine` |
| `Family`, `ValidFamily`, `DefaultPort` (3306 or 5432), `Label` | conversions |
| `PermReadWrite` (`rw`), `PermReadOnly` (`ro`), `PermData` (`data`), `PermTables` (`tables`) | permissions of a user; `data` and `tables` are reserved for the temporary accounts of the MCP module, never offered to sites |
| `Server` | connection parameters: `Engine`, `Host`, `Port`, `User`, `Password` (decrypted), `CA` (PEM) |
| `QueryResult`, `AddRow`, `TextValue` | result of an SQL read as text, bounded in rows and bytes (`Truncated`); non-UTF-8 bytes rendered as `\x…`, dates in RFC 3339 |

## 4. internal/mysqladmin

Administration of a MySQL or MariaDB server with `github.com/go-sql-driver/mysql`.

### Connection

`mysqladmin.Open(ctx, Server)` opens the administration connection (`openDB`):

- server of the machine (see "Server of the machine"): Unix socket; the others: TCP to `host:port`; connection timeout 10 s, read and write 60 s, at most two connections (`SetMaxOpenConns(2)`);
- `InterpolateParams = true`: parameters are escaped by the driver, because `CREATE USER` and `GRANT` cannot be prepared everywhere;
- with `Server.CA`: TLS 1.2 minimum, server certificate verified against this PEM and against the `Host` name. The TLS configuration is registered globally by the driver under a name `w3panel-<n>` and removed on close (`Admin.Close`);
- detection: `SHOW VARIABLES LIKE 'version'` (presence of "maria" → `MariaDB`) and `innodb_version`, reduced to "major.minor" (`Admin.Version`).

### Server of the machine

`sqlserver.Server.Local()` (`internal/sqlserver/local.go`, G-508) recognises the SQL server of the machine: loopback address (`127.0.0.1`, `::1`, `localhost`), default port of the engine, no CA certificate, and server installed (`/usr/sbin/mariadbd` or `mysqld`, `/usr/lib/postgresql/*/bin/postgres`). It is only reached through its Unix socket:

| Engine | Socket | Paths concerned |
|---|---|---|
| MariaDB, MySQL | `/run/mysqld/mysqld.sock` | `mysqladmin.openDB`, `ClientOptions` (`socket=` instead of `port=`), Adminer (`W3PANEL_ADMINER_CONNECT`) |
| PostgreSQL | `/run/postgresql` | `pgadmin.config`, `PGConnInput`, Adminer |

Reason: during a restart, a site account can open port 3306 or 5432 in place of the server; it received the administration password, hence the databases of every site. The socket folders belong to `mysql` and `postgres`. **Socket missing: error, never a fallback to the port.** MariaDB therefore sees the panel as `w3panel@localhost`, an account created by the installation. The address that is stored, displayed and given to the sites does not change. Limits: L421.

### Operations (`*Admin`)

| Method | SQL sent |
|---|---|
| `Databases`, `HasDatabase` | `SHOW DATABASES` |
| `CreateDatabase` | `CREATE DATABASE IF NOT EXISTS \`name\`` |
| `CreateDatabaseCollate` | same with `CHARACTER SET <charset> COLLATE <collation>`; collation taken from the closed list `mysqladmin.Collations` (charset = part before the first `_`) |
| `DropDatabase` | `DROP DATABASE IF EXISTS` |
| `CreateUser` | see below |
| `DropUser` | `DROP USER IF EXISTS ?@'%'` then `FLUSH PRIVILEGES` (the database passed is ignored) |
| `ReplaceUser` | `DropUser` then `CreateUser` (password or permission change) |
| `SuspendUser` | if the account exists: `REVOKE ALL PRIVILEGES, GRANT OPTION`, then `ALTER USER … ACCOUNT LOCK` (MariaDB 10.4.2, MySQL 5.7.6; ignored on an older server), then `KILL CONNECTION` of its connections, best effort |
| `LimitUserConnections` | `ALTER USER ?@'%' WITH MAX_USER_CONNECTIONS n` if the account exists in `mysql.user` |

`CreateUser(user, password, perm, database)` always creates the account as `'<user>'@'%'`:

1. `CREATE USER ?@'%' IDENTIFIED BY ?`; on MySQL older than 8.4 only, `IDENTIFIED WITH mysql_native_password BY ?` (`nativePassword`);
2. `GRANT USAGE ON *.*`;
3. permissions on the database, whose name is passed through `grantDB` ("_", "%" and "\" escaped, because they are wildcards in a `GRANT`):
   - `rw`: `SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER, CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, CREATE VIEW, SHOW VIEW, CREATE ROUTINE, ALTER ROUTINE, EVENT, TRIGGER` (`readWritePrivileges`), then `MAX_USER_CONNECTIONS` set;
   - `ro`: `SELECT`, then `MAX_USER_CONNECTIONS` set;
   - `data`: `SELECT, INSERT, UPDATE, DELETE`, then `MAX_USER_CONNECTIONS 1`;
4. `FLUSH PRIVILEGES`.

If a step after the creation fails, the account is deleted (`DROP USER IF EXISTS`) before the error is returned.

The connection cap comes from `Admin.MaxUserConnections`, set by `databases.Service` (`SetMaxUserConnections`). Constants: `DefaultMaxUserConnections = 30`, `MaxUserConnectionsLimit = 10000`; 0 means no cap.

Names: `^[a-z][-a-z0-9]+$` (case-insensitive), at most 64 characters. A rejected name gives `ErrInvalidName` and is never sent.

### Data access (`data.go`)

`OpenData(ctx, Server, database, multi)` opens a connection (a single one, timeout `DataTimeout` = 30 s) in the database, with the temporary account supplied by `databases`:

- `DataConn.Query` reads the result of a single statement through the driver's raw interface, bounded by `maxRows` and `maxBytes`;
- `DataConn.Execute` sends `START TRANSACTION`, the statements (`multi = true`: `MultiStatements`), then `COMMIT`; `ROLLBACK` on error. The total number of affected rows comes from `mysql.Result.AllRowsAffected`.

An exceeded timeout is returned as `context.DeadlineExceeded` (`timeoutErr`) and not as the broken connection the driver returns.

## 5. internal/pgadmin

Administration of a PostgreSQL 16 or later server (`MinMajor`) with `github.com/jackc/pgx/v5`, same methods as `mysqladmin.Admin`.

### Connection

`pgadmin.Open` connects to the `postgres` database (`config`): no `PG*` variable nor `.pgpass` is read, `sslmode=disable` without a CA certificate, verified TLS 1.2 (chain and name) with `Server.CA`. `application_name` is `w3panel`. The version comes from `SHOW server_version_num`; a server older than 16 gives `ErrTooOld`.

### Permission model

For a database `b`:

- an owner role `b_owner` without login (`OwnerRole`), owner of the database. The panel account becomes a member of it (`GRANT … TO CURRENT_USER WITH INHERIT TRUE, SET TRUE`, `selfGrant`), because PostgreSQL 16 only gives the creator of a role its administration;
- `REVOKE ALL ON DATABASE b FROM PUBLIC`: only the users of the database can connect to it;
- `rw` user: `LOGIN` role, `GRANT CONNECT`, member of `b_owner`, and `ALTER ROLE … IN DATABASE b SET role TO 'b_owner'`. Its objects thus belong to `b_owner` and remain accessible to the other users of the database;
- `ro` user: `GRANT CONNECT`, then in the database (under `SET ROLE b_owner`) `USAGE` on the `public` schema, `SELECT` on existing tables and sequences, and `ALTER DEFAULT PRIVILEGES` for those `b_owner` will create;
- `data` account (MCP module): `USAGE` on `public`, `SELECT, INSERT, UPDATE, DELETE` on existing tables, `USAGE, SELECT, UPDATE` on sequences, without membership of `b_owner` nor default privileges.
- `tables` account (MCP module): same permissions as `rw` (member of `b_owner`, role taken by default), because PostgreSQL reserves `ALTER TABLE` and `DROP TABLE` for the owner. Views, functions and trusted extensions are therefore allowed too, as for the user of the site. MySQL and MariaDB: `SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER` on the database, one connection at most; no views, procedures or triggers, which would keep a deleted account as their author.

Names follow the same pattern as MySQL, without `_`: the `_owner` suffix therefore cannot be taken by a user. Length: name + `_owner` ≤ 63 bytes.

### Operations

- `CreateDatabase`: refuses if `b_owner` already exists (`ErrRoleExists`), creates the role, then the database, then removes `PUBLIC` access. A failure only removes what the call created: a database of the same name that already existed is never deleted.
- `DropDatabase`: `DROP DATABASE IF EXISTS … WITH (FORCE)` (connections cut), then `DROP ROLE IF EXISTS b_owner`.
- `CreateUser`: refuses an existing role (`ErrRoleExists`), which protects the server accounts, including the panel's. The password is sent already hashed in SCRAM-SHA-256 (`scramVerifier`: PBKDF2-SHA-256, 4096 iterations, random 16-byte salt): it never appears in clear in a query nor in the server logs. On failure, `DropUser` is called.
- `DropUser(user, database)`: in the database, `REASSIGN OWNED BY user TO b_owner` then `DROP OWNED BY user`; then `DROP OWNED BY` (shared privileges) and `DROP ROLE`. Missing role: nothing.
- `ReplaceUser`: `DropUser` then `CreateUser`; the user's objects stay with the database.
- `SuspendUser`: `ALTER ROLE user NOLOGIN`; the permissions and the membership of `b_owner` went away with the database.

### Data access (`data.go`)

`pgadmin.OpenData` opens the database with `statement_timeout` = 30 s (`DataTimeout`). `Query` uses the extended protocol (`QueryExecModeDescribeExec`): a second statement is refused by the server. `Execute` sends all the statements in one simple query: PostgreSQL runs them in a single implicit transaction.

## 6. internal/databases

Use cases shared by the panel, the API, `wpanelctl` and the MCP module.

### `Service` type

```go
type Service struct {
	DB       *store.DB
	Cipher   *secret.Cipher
	Open     func(ctx context.Context, s mysqladmin.Server) (Admin, error)            // nil: OpenReal
	Probe    Probe                                                                    // nil: ProbeReal
	OpenData func(ctx context.Context, s sqlserver.Server, database string, multi bool) (DataConn, error) // nil: OpenDataReal
	Now      func() time.Time
}
```

`Admin` is the common interface (`HasDatabase`, `CreateDatabase`, `DropDatabase`, `CreateUser`, `DropUser`, `ReplaceUser`, `SuspendUser`, `Close`), implemented by `mysqladmin.Admin` and `pgadmin.Admin`. `OpenReal` picks the driver according to `Server.Family()`. The `Open`, `Probe` and `OpenData` fields are replaced by fakes in the tests.

On every opening (`Service.admin`), a server that can cap connections (`connectionLimiter` interface, MySQL/MariaDB only) receives the configured cap.

### Input rules

| Rule | Where |
|---|---|
| Database and user name: 6 to 12 characters (`MinNameLength`, `MaxNameLength`), `^[a-z][-a-z0-9]+$` case-insensitive | `ValidateDatabaseName`, `ValidateUserName` |
| Database name unique in the panel and absent from the active server | `ValidateDatabaseName` |
| User name unique across all sites, different from the Linux account of a site (`site.user`, case-insensitive), not reserved | `ValidateUserName`, `ReservedUserName` |
| Reserved names: `root`, `mysql`, `mariadb`, `debian-sys-maint`, `postgres`, `public`, `w3panel`, prefix `lpimport-`, and any `user_name` of a registered server | `reservedUserNames`, `ReservedUserName` |
| User name different from the database name when creating a database (`ErrSameName`) | `AddDatabaseCollate` |
| Password: 12 to 40 characters, no ASCII control character | `ValidatePassword` |
| Permissions: `rw` or `ro` only from the forms and the API | `AddUser`, `EditUser` |

Input errors are returned in `Violations` (`map[string][]string`, key = form field: `name`, `userName`, `userPassword`, `password`, `permissions`, `database`, `engine`, `collation`, `host`, `port`, `certificate`). Messages are in English and translated by the catalog: `MsgExists`, `MsgReservedUser`, `MsgCredentials`, `ErrSameName`, `validate.MsgChoice`…

### Databases

`AddDatabaseCollate(ctx, family, siteID, name, user, password, collation)` (and its shortcuts `AddDatabase`, `AddDatabaseOn`):

1. family and collation checked (collation: MySQL family and `mysqladmin.Collations` list only);
2. site lock (`lockSite` → `site.Repo.Lock`, file `/var/lib/w3panel/site-locks/<account>.lock`), site read again under the lock (`sitelock.ErrGone` if it has disappeared);
3. active server of the family (`ActiveServerFor`, `ErrNoServer` otherwise), administration connection;
4. validations above;
5. creation of the database, then of the `rw` user, then return of the users without a database (see below); if one fails, everything is undone;
6. in an SQLite transaction: insertion into `"database"` then into `database_user` (encrypted password); if it fails, the user and the database are deleted from the server, and the returned users are blocked again.

`DeleteDatabase(siteID, name)` takes the site lock, deletes the database on **its** server, runs `SuspendUser` on each of its users, then moves them to `w3panel_database_free_user`. A failure leaves the database registered; the call can be run again. Exception: the users of a Staging database (reserved prefix) are deleted, because the copy creates them again. `DeleteSiteDatabases` deletes all the databases of a site and all its users, with or without a database; it is passed as a callback to `siteops.Ops.DeleteSite` by the panel, the API, `wpanelctl` and the cancellation of a WordPress creation (`internal/sitecreate/wordpress.go`).

`UniqueNames` gives the first free names `wpdb01`… and `wpus01`… for the creation of a WordPress site.

`RecreateSiteDatabases(siteID)` recreates on their servers the missing databases (empty) and each user with its stored password (`ReplaceUser`). A failing database does not stop the others. Called by the rebuild of a server (`internal/hostrebuild`); the data then comes back through the restoration of the site archive.

### Users without a database (`freeusers.go`)

Deleting a database keeps its users, with their stored password and permissions (G-465). On the server, they no longer have any permission and can no longer log in:

- after `DROP DATABASE`, MySQL and MariaDB leave the permissions attached to the **name** of the database. Without `REVOKE`, the former user would read the database that another site would later create under this name;
- a connection already open on the database keeps its permissions after `REVOKE` and `ACCOUNT LOCK`: it is cut.

A user without a database gets one again in three ways, always on the same site and the same SQL server:

| Case | Function | Password and permissions |
|---|---|---|
| a database is created under the name of the deleted database | `AddDatabaseCollate`, automatically for all its former users; `user` and `password` can stay empty | kept |
| a database is created with the name of the user in `user` | `AddDatabaseCollate` | permissions kept; password kept if `password` is empty, otherwise replaced |
| the user is attached to an existing database | `AddUser` | permissions as requested; password kept if `password` is empty, otherwise replaced |

`ReplaceUser` then deletes the blocked account and creates it again: it is unblocked and only has permissions on this database. `FreeUsers(ctx, db, siteID)` and `FreeUser(siteID, userName)` read these users. Their name stays taken for all the sites, and for the Linux accounts of new sites (`internal/sitecreate`).

### SQL users

| Method | Behavior |
|---|---|
| `AddUser(siteID, databaseID, user, password, perm)` | site lock, validations, database of the site checked, creation on the database's server (or return of a user of the site without a database) then insertion; insertion failure: creation undone |
| `EditUser(siteID, userName, password, perm)` | site lock, then `ReplaceUser` on the database's server (deletion then re-creation), then row update |
| `DeleteUser(siteID, userName)` | site lock, `DropUser` on the server, then row deletion; with or without a database |
| `SiteUser`, `SiteDatabase`, `SiteDatabases` | reads limited to the site: an object of another site gives `ErrNotFound` |
| `UserCredentials(userID)` | name, decrypted password, database, site domain and server **of the database**; used for Adminer's automatic login; access control to the site is left to the caller |
| `PasswordHint(table, id)` | `secret.Hint` reminder (dots and last three characters) for `database_user` or `database_server` |

Creating, changing and deleting a database or a user all take the site lock; site busy for more than 5 s: `sitelock.ErrBusy`, nothing is changed.

### SQL servers (`servers.go`)

| Method | Behavior |
|---|---|
| `ListServers`, `GetServer` | `ServerRow` rows, without password |
| `ServerByID`, `ActiveServer` (MySQL family), `ActiveServerFor` | `Server` with decrypted password; `ErrNoServer` if missing |
| `SaveServer(id, ServerInput)` | `id = 0`: addition, otherwise modification. Host: IP address (without `%` zone) or DNS name; port 1 to 65535; password always re-entered; readable PEM certificate. Triplet (host, port, user) unique. Test connection (`Probe`) that gives engine and version; refusal: `MsgCredentials` violation on `host`. Password encrypted. A modification keeps `is_active` and `is_default`. |
| `SetActiveServer(id)` | test connection (`ErrCredentials` if refused), then, in a transaction, `is_active` set on server `id` and removed from the only active server of the same family. Returns the old and the new one. |
| `DeleteServer(id)` | removes the row only (nothing on the remote server). Active or default server: ignored (`nil` result). Server holding databases: `ErrServerInUse`. |

Standard input of the export and import scripts (used by `internal/backup`):

- `ClientOptions`: `[client]` options file (`host`, `port`, `user`, `password` in quotes, `\` and `"` escaped), followed by the re-encoded CA certificate (`normalizeCA` only keeps readable `CERTIFICATE` blocks);
- `PGConnInput`: host, port, user, password, one line each, then the certificate;
- `ConnInput` chooses according to the family. A value containing a control character is refused.

### Temporary accounts

A few uses create an SQL account for a single operation, on the targeted database only, then delete it (`tempAccount`, deletion bounded to one minute and performed even after the context is cancelled):

| Use | Prefix | Permissions | Function |
|---|---|---|---|
| Import of a dump (`wpanelctl db:import`, API, restoration) | `lpimport-` + 16 hexadecimal digits | `rw` | `ImportAccount(serverID, database)` returns the connection input and the deletion function |
| Import of a dump from the databases page (G-464): reading the content, and removing what a failed import created | `lpimport-` + 16 hexadecimal digits | `rw` | `Contents(siteID, name)`, `DropAdded(siteID, name, before)` (`objects.go`) |
| SQL read of the MCP module | `lpmcp-` + 16 hexadecimal digits | `ro` | `QueryData(siteID, name, q, maxRows, maxBytes)` |
| SQL modification of the MCP module | `lpmcp-` + 16 hexadecimal digits | `data` | `ExecuteData(siteID, name, statements)`: one transaction; the copy of the database before the call is made by the caller (`internal/panel/modulesite.go`, `backup.Databases.BackupDatabase`) |
| Change of the tables by the MCP module | `lpmcp-` + 16 hexadecimal digits | `tables` | `ExecuteTables(siteID, name, statements)`: same prior copy; PostgreSQL: one transaction; MySQL and MariaDB: what precedes a failed statement stays applied. If the SQL drops the database itself (`DROP DATABASE`, allowed by the `DROP` permission), it is created again empty and the call returns `ErrDatabaseDropped` |

The password is drawn at random (24 bytes in hexadecimal). The SQL of the MCP module is limited to 1 MiB (`MaxStatements`, otherwise `ErrTooLarge`). Permissions are enforced by the SQL server, without analysis of the SQL. The behavior as seen by the assistant is described in [docs/en/modules/optional-modules.md](optional-modules.md), § 4.2.

### Content of a database (`objects.go`)

`Contents` reads the list of the objects of a database (tables, views, sequences, procedures, functions, triggers, events), 200,000 at most. `DropAdded` reads this list again after a failed import and drops what was not there before: the views first, then the tables and the rest, in batches of 500 statements. MySQL and MariaDB: `foreign_key_checks = 0`; PostgreSQL: `CASCADE`. Triggers go away with their table.

### Analysis of a dump (`internal/sqldump`)

`sqldump.Scan(r, Options{PostgreSQL, Database})` reads a dump as a stream, without executing anything, and returns the objects it creates, fills, alters or drops (`Summary.Created`, `Summary.Objects`). `Summary.Existing(present, pg)` gives the ones already in the database. The analysis follows strings, the conditional comments of MySQL (`/*!40101 … */`), `DELIMITER`, `$tag$` strings and the data of `COPY … FROM stdin`.

Refused statements (`ForbiddenError`): `USE`, `CREATE DATABASE` or a qualified name targeting another database (MySQL, MariaDB), `DROP DATABASE`, `DROP SCHEMA`, `DROP OWNED`, `DROP … CASCADE` of anything other than a table or a view (PostgreSQL), and the `\` commands of `psql` except `\restrict` and `\unrestrict`, written by `pg_dump`.

It is a safeguard against overwriting data, not a security boundary: SQL built at run time is not seen. The boundary remains the SQL account, limited to the database. The import itself is described in [backups.md](backups.md).

### Connection cap (`connlimit.go`)

Sites share the `max_connections` of the MySQL/MariaDB server. Each `rw` or `ro` user is created with `MAX_USER_CONNECTIONS` set:

- `MaxUserConnections(ctx)` reads the `database_max_user_connections` key from the `config` table; missing or out of bounds: 30;
- `SetMaxUserConnections(ctx, n)` stores `n` (0 to 10,000, 0 = no cap) then calls `ApplyMaxUserConnections`;
- `ApplyMaxUserConnections(ctx)` sets the cap on each user of the servers of the MySQL family, server by server; an unreachable server does not stop the others, the first error is returned at the end.

PostgreSQL is not concerned.

### Reads without the application secret

`SiteDatabaseNames(ctx, db, siteID)` and `Entries(ctx, db, name)` are package functions, not service methods: they read the panel database without decrypting. `Entries` is used by the API (`Entry`, `EntryUser`: never a password).

### Errors

| Error | Meaning |
|---|---|
| `ErrNoServer` | no active server for the family, or server not found |
| `ErrNotFound` | unknown database or user, or one belonging to another site |
| `ErrCredentials` | test connection refused on activation |
| `ErrServerInUse` | server holding databases |
| `ErrTooLarge` | MCP module SQL too large |
| `ErrDatabaseDropped` | database dropped by the SQL of `ExecuteTables`, created again empty |
| `sitelock.ErrGone` | site deleted while waiting for the lock |
| `mysqladmin.ErrInvalidName`, `pgadmin.ErrInvalidName`, `pgadmin.ErrRoleExists`, `pgadmin.ErrTooOld` | refusal from the driver |

Without the application secret, `ImportAccount` and `withData` return `APP_SECRET unreadable: database passwords cannot be decrypted.`

## 7. internal/pginstall and w3panel-postgresql

Installation of PostgreSQL from Settings, database servers page (G-064, G-065). The work is done by the root script `packaging/libexec/w3panel-postgresql` (installed in `/usr/lib/w3panel/libexec/`), launched through sudo in a transient systemd unit `w3panel-postgresql`: the operation survives a restart of the panel.

`pginstall.Service` type (`Run system.Runner`, `DB`, `PHPDir`, `BinDir`):

| Method | Role |
|---|---|
| `Registered` | is a `PostgreSQL` server registered? |
| `ClientMissing` | missing tools: `psql`, `pg_dump` in `/usr/bin`, and `php<v>-pgsql` for each PHP version that has PHP-FPM |
| `Start` | `install` action (local server); refused if a server is already registered (`ErrInstalled`) |
| `StartClient` | `client` action (tools only, for a remote server); requires a registered server (`ErrNoServer`) and missing tools (`ErrClientInstalled`) |
| `Status` | last operation, in `phpversions.Job` format (`system.PostgreSQLInstallStatus`) |
| `Refusal(err)` | true for expected refusals (409 on the page side), false for a failure |

Script codes: 3 → `ErrBusy` (operation in progress), 4 → already installed. No removal is offered: it would delete the sites' databases.

Steps of the `install` action (script header): PGDG repository, packages `postgresql-18`, `postgresql-client-18` and `php<v>-pgsql`, service started, `peer` authentication on the local socket kept for `postgres` only (SCRAM for the others), `w3panel` role (`CREATEDB CREATEROLE NOSUPERUSER`, random password), `CONNECT` revoked from `PUBLIC` on `postgres` and `template1`, registration through `w3panel db register-server --engine postgresql`, reload of the PHP-FPMs. State and log: `/var/lib/w3panel/postgresql/`. The `hba` action is run again by `w3panel-setup` on every update. The same script is used by `w3panel-install --with-postgresql` ([installation.md](../installation/installation.md)).

## 8. Adminer: internal/adminer and internal/fastcgi

Adminer 6.3.0 is shipped pinned in the package (`packaging/adminer/adminer.php`, checksum checked by `TestAdminerPinned` in `packaging/packaging_test.go`) and installed in `/usr/share/w3panel/adminer/`. It is served **by the panel**, on its port, behind its login, over FastCGI to a dedicated PHP-FPM. No nginx is involved.

### PHP-FPM services

| Unit | Account | Pool | Socket | Specifics |
|---|---|---|---|---|
| `w3panel-adminer.service` | `w3panel-adminer` | `/etc/w3panel/adminer-fpm.conf` (`packaging/adminer/php-fpm.conf`) | `/run/w3panel-adminer/php-fpm.sock` (0660) | no access to `/home` (`ProtectHome=yes`), IP network allowed (SQL servers), `open_basedir` limited to Adminer and `/var/lib/w3panel-adminer`, 64 MB upload, 1 h per request |
| `w3panel-adminer-sqlite@<account>.service` | site account | `/etc/w3panel/adminer-sqlite-fpm.conf` (`packaging/adminer/sqlite-fpm.conf`) | `/run/w3panel-adminer-sqlite/<account>/php-fpm.sock` (0600, ACL for `wpanel`) | `/home` hidden except `/home/<account>`, no network (`AF_UNIX`, `IPAddressDeny=any`), `MemoryMax=256M`, `CPUQuota=50%`, 10 min per request, `env[W3PANEL_ADMINER_SQLITE] = 1` |

Both run `/usr/lib/w3panel/php-fpm`, a link set by `w3panel-setup` to the chosen PHP-FPM. `wpanel` is a member of the `w3panel-adminer` group to reach the socket of the SQL servers' Adminer. The socket of a site's SQLite Adminer is open only to the site account, which creates it, and to `wpanel` through an ACL (`listen.acl_users` in the pool): no group is shared between sites, otherwise the SQLite Adminer of one site could reach those of the others.

### Relay (`adminer.Gateway`)

The `serve` function of `internal/app/app.go` creates the gateway if `app.adminer_socket` is not empty: `fastcgi.Client{Network: "unix", Addr: <socket>, DialTimeout: 5 s}`, `Script` = `app.adminer_script`. Without a gateway, the Adminer routes redirect to the home page or answer 404.

`Gateway.Serve(w, r, Request)`:

- only accepts the exact path `/adminer/` (`Prefix`); Adminer's resources go through `?file=`;
- refuses a body of more than 64 MiB (413) and a body of unknown length (411); timeout of a request: 1 h (`Timeout`, `MaxBody`);
- builds the CGI parameters (`Params`): HTTP headers as `HTTP_*`, except those in `dropped` (proxy headers, `X-Forwarded-*`, `Authorization`, `Cookie`…); only `adminer_*` cookies are passed on, never the panel session cookie;
- always adds `W3PANEL_ADMINER_SERVER` (allowed host:port) and `W3PANEL_ADMINER_DRIVER` (`server` for MySQL/MariaDB, `pgsql` for PostgreSQL, `sqlite` for a site's Adminer: `DriverFor`);
- with automatic login (`Request.Target`), adds `W3PANEL_ADMINER_USER`, `W3PANEL_ADMINER_PASSWORD` and `W3PANEL_ADMINER_DB`: the password goes neither through the browser nor through the PHP session;
- non-empty `Request.Connect`: adds `W3PANEL_ADMINER_CONNECT`, the socket of the server of the machine, which Adminer reaches instead of the displayed address (G-508);
- non-empty `Request.Socket`: the request goes to that socket (a site's SQLite Adminer) instead of the default client;
- relays the response as a stream, without `Connection`, `Transfer-Encoding`, `Keep-Alive` or `X-Powered-By`; unreachable PHP-FPM: 502 and a plain-text message; PHP's error output written to the log (at most 2,000 bytes).

The PHP entry point `packaging/adminer/index.php` reads and clears these parameters, answers 403 to a call without an allowed server (direct call to PHP-FPM) or with another driver key in the URL, rewrites the driver of a submitted form, disables permanent login, the version check and the donation link. In the SQLite Adminer, it only accepts the linked database passed on (`db`) and refuses the creation, renaming and deletion of files (`database`).

`internal/panel` excludes `/adminer/` from the early reading of the body (`limitBody`, `formLocaleAllowed`): the body is relayed as is.

### Panel routes (`internal/panel/adminer.go`)

| Route | Role |
|---|---|
| `GET /pma` | Adminer login form on the active MySQL/MariaDB server; administrators only |
| `GET /pma/{domainName}/{databaseUserName}` | **Manage** button: access control to the site (`loadSite`), SQL user of the site, identifier remembered in the session (`adminer_user`, never the password), redirect to `AutoLoginURL` |
| `GET /pma/logout` | forgets the remembered user, `adminer_*` cookies cleared (`Cookies`) |
| `GET /adminer` | 301 redirect to `/adminer/` |
| `/adminer/` | relay (`adminerProxy`) |

On **every** relayed request, `adminerProxy` reads the remembered user again: `UserCredentials` then `site.Repo.CanAccess`. A deleted SQL user or a site that has become inaccessible makes the automatic login be forgotten; only an administrator then keeps the free form. An SQLite database remembered in the session (`valAdminerSQLite`) takes priority: nothing else is served meanwhile (see § 9).

### internal/fastcgi

Minimal FastCGI client ("responder" role), because the standard library only has the server side (`net/http/fcgi`, used by the tests). `Client{Network, Addr, DialTimeout}`, one connection per request. `Client.Do(ctx, params, body)` sends `BEGIN_REQUEST`, the parameters, the body as `STDIN` records of at most 65,535 bytes, then reads the response headers. Status: `Status` header, otherwise 302 if `Location`, otherwise 200; an unreadable status is an error. The body (`Response.Body`) is read as a stream and closes the connection; `Response.Stderr()` returns the error output (at most 64 KiB). Cancelling the context closes the connection. Only `internal/adminer` uses it.

## 9. internal/sitesqlite

**Existing** SQLite3 databases linked to a site (G-407, G-408). The panel never creates, copies, moves or deletes the file.

| Element | Role |
|---|---|
| `MaxPerSite = 20`, `Extensions` (`.sqlite`, `.sqlite3`, `.db`) | bounds |
| `Store{DB}`: `List`, `Get`, `Count`, `Create`, `Delete` | `w3panel_site_sqlite` table. `Create` counts and inserts in the same query (`INSERT … SELECT … WHERE count < 20`): two simultaneous links do not exceed the bound; `ErrDuplicate`, `ErrTooMany` |
| `Inspect(ctx, run, user, rels)` | check of several files in **one** `bash` command under the site account (`inspectScript`, `system.Cmd{As: account}`): `realpath -e`, real path under `/home/<account>`, regular file, readable, `SQLite format 3` header (first 15 bytes), writable. Response: `state\tsize\treal path`, terminated by NUL |
| States `StateOK`, `StateReadOnly`, `StateMissing`, `StateOutside`, `StateNotFile`, `StateUnreadable`, `StateNotSQLite` | `Status.Usable()`: `ok` or `readonly`; `Status.Message()`: reason for refusing the link (a `readonly` file cannot be linked, but a linked database that has become `readonly` still opens) |
| `RelFromID`, `AllowedName` | file manager identifier (`filemanager.ParseTarget`) to relative path, extension checked |
| `Start`, `Stop`, `Running`, `Unit` | `w3panel-adminer-sqlite@<account>` unit: `enable-now` and `disable-now` through `w3panel-root service`, which for these units only accepts `enable-now`, `restart` and `disable-now`, and only for the account of a site (`internal/rootop/service.go`); `Running` reads `systemctl is-active` |
| `MissingExtension()` | `php<v>-sqlite3` package missing for Adminer's PHP (link `/usr/lib/w3panel/php-fpm`, file `/etc/php/<v>/mods-available/sqlite3.ini`) |

Routes (`internal/panel/sitesqlite.go`):

- `POST /site/{domainName}/databases/sqlite` with `action=link` (field `file`) or `action=unlink` (field `id`); its own CSRF token. Linking records the **real path** returned by `Inspect` (a symbolic link to a database of the site links the database itself), then starts the SQLite Adminer if the extension is present. The last unlink stops it.
- `GET /site/{domainName}/databases/sqlite/{id}/adminer`: extension present, file checked again, service started, `site:database` pair remembered in the session, Adminer cookies cleared, redirect with automatic login (driver `sqlite`, empty server, user = site account, database = absolute path). Reserved for the **client of the site** (`canOpenSiteSQLite`): an account that sees every site (administrator, site manager) is sent back to the tab with a message, and the role is checked again on every relayed request (`adminerSQLiteRequest`). Reason: this Adminer runs under the site's Linux account, in a directory that account owns, and its response is served on the panel's origin, in the session of whoever opens it; it is worth what the site is worth, so it is not served to a session that has more rights than the site (L395).

The Databases tab (`renderSiteDatabases`, `internal/panel/sitepages.go`) recomputes the state of all linked databases on every display; it shows the link that opens a database to the client of the site only (`sqliteAdminer`), and a note to the other roles, which can still link and unlink. Deleting a site stops the SQLite Adminer before deleting the account (`internal/siteops/delete.go`); the links go by cascade. There is neither an API nor a `wpanelctl` command for these databases.

## 10. Entry points

### Panel

| Route | Handler | Call |
|---|---|---|
| `GET /site/{domainName}/databases` | `siteDatabases` (`sitepages.go`) | `site.Repo.Databases`, `databases.FreeUsers`, linked SQLite databases |
| `GET`, `POST /site/{domainName}/database/new` | `databaseNew` (`databasepages.go`) | `AddDatabaseCollate`; engine choice shown only if a PostgreSQL server is active; choice of a user without a database (`existingUser`) only if the site has one; collation list for MySQL/MariaDB |
| `POST /site/{domainName}/database/delete/{databaseName}` | `databaseDelete` | `DeleteDatabase` (token `database-delete`) |
| `POST /site/{domainName}/database/dump/{databaseName}/download` | `databaseDumpDownload` (`databasedump.go`) | `backup.Dumps.Download` (token `database-dump`); file `<database>_<YYYY-MM-DD>.sql.gz` |
| `POST /site/{domainName}/database/dump/{databaseName}/import` | `databaseDumpImport` (`databasedump.go`) | `backup.Dumps.Upload`; multipart form read as a stream: the token `database-dump` first, then the field `dump` (`.sql`, `.gz`, `.zip`) |
| `GET`, `POST /site/{domainName}/database/user/new` | `databaseUserNew` | `AddUser` |
| `GET`, `POST /site/{domainName}/database/user/edit/{databaseUserName}` | `databaseUserEdit` | `EditUser`; user without a database: `databaseUserAttach`, `AddUser` |
| `POST /site/{domainName}/database/user/delete/{databaseUserName}` | `databaseUserDelete` | `DeleteUser` |
| `GET /admin/database-servers` | `adminDatabaseServers` (`adminsecurity.go`) | `ListServers`, PostgreSQL state |
| `GET`, `POST /admin/database-server/add`, `…/edit/{id}` | `adminDatabaseServer` | `SaveServer` |
| `POST /admin/database-server/delete/{id}` | `adminDatabaseServerDelete` | `DeleteServer` |
| `POST /admin/database-server/set-active/{id}` | `adminDatabaseServerSetActive` | `SetActiveServer` |
| `GET /admin/postgresql/status` | `adminPostgreSQLStatus` (`postgresql.go`) | `pginstall.Service.Status`, as JSON |
| `POST /admin/postgresql/install`, `/admin/postgresql/client` | `adminPostgreSQLInstall` | `Start`, `StartClient` (token `postgresql-install`); JSON if `X-Requested-With`, otherwise message and back to the page |
| `POST /admin/settings/resources/database-connections` | `adminResourcesDatabaseConnections` (`adminresources.go`) | `SetMaxUserConnections` |

The `/admin/*` routes are reserved for administrators (`panel.firewall`); the `/site/*` routes go through `loadSite`.

### wpanelctl

| Command | Profile | Role |
|---|---|---|
| `db:add --domainName= --databaseName= [--databaseUserName=] [--databaseUserPassword=] [--engine=mysql\|postgresql]` | root | `AddDatabaseOn`; the user is optional only if the database takes the name of a deleted database of the site |
| `db:delete --databaseName= [--force]` | root | `DeleteDatabase`; confirmation asked without `--force`, refused without a terminal |
| `db:show:master-credentials` | root | host, user, password and port of the first active server (lowest identifier, no family filter), and a `mysql` command ready to copy |
| `database:users:connections [--set=N]` | root and `wpanel` | without option: `ApplyMaxUserConnections`; with `--set`: `SetMaxUserConnections`; run by `w3panel-setup` on every update |
| `db:export`, `db:import --databaseName= --file=` | root and site account | export and import through `backup.Dumps` (see [backups.md](backups.md)); the import goes through `ImportAccount` |

Definitions: `internal/cli/commands.go`, `internal/cli/maintenance.go`. Full reference: [cli.md](../api/cli.md).

### w3panel db register-server

`w3panel db register-server [--engine mysql|postgresql] [--host H] [--port P] --user U [--check|--update] < password` (`internal/app/dbserver.go`, `DBRegisterServer`) registers a server with `SaveServer` (same validation, same test connection). The password is read from the first line of standard input. The server becomes active if there is no active server in its family, and "default" if there is none at all. `--check`: code 0 if the triplet is registered, 1 otherwise, without writing anything. `--update`: replaces the password of an already registered server (rebuild). Code 2: incorrect usage. `w3panel-install` calls it after creating the MariaDB account `w3panel` (all privileges with `GRANT OPTION`, for `localhost`, `127.0.0.1` and `::1`), and `w3panel-postgresql` for the PostgreSQL role.

### REST API

Resources `/databases` and `/sites/{site}/database-users` (users without a database) (`internal/api/routes/databases.go`, scopes `databases:read` and `databases:write`) and `/host/database-servers` (`internal/api/routes/hostsettings.go`, scope `databases:credentials` for the master credentials). Contract in [docs/en/api/rest-api.md](../api/rest-api.md) and [rest-api.md](../api/rest-api.md). The API allows neither adding, nor modifying, nor activating a server.

### MCP module

Database tools of the MCP module (`internal/modules/mcp/sitetools.go`, served by the `siteDatabases` type of `internal/panel/modulesite.go`): creation of a database and a user, read (`QueryData`), modification (`ExecuteData`, after a copy of the database), change of the tables (`ExecuteTables`, after a copy) and deletion (after a copy). Token access required by each tool: [optional-modules.md](optional-modules.md), §7.

## 11. Settings

| Setting | Location | Default | Effect |
|---|---|---|---|
| `app.adminer_socket` | `config.toml` | `/run/w3panel-adminer/php-fpm.sock` | socket of Adminer's PHP-FPM; empty: Adminer disabled |
| `app.adminer_script` | `config.toml` | `/usr/share/w3panel/adminer/index.php` | PHP entry point (absolute path required if the socket is set) |
| `database_max_user_connections` | `config` table; Settings > Resources; `wpanelctl database:users:connections --set` | 30 | `MAX_USER_CONNECTIONS` of the sites' SQL users (MySQL/MariaDB), 0 to 10,000 |
| SQL servers | `database_server` table; `/admin/database-servers` page; `w3panel db register-server` | local MariaDB `127.0.0.1:3306`, account `w3panel` | active server per family, optional CA certificate |
| `/etc/w3panel/app_secret` | file | created by `w3panel-setup` | encrypts the passwords of `database_server` and `database_user` |

Values fixed in the code: `mysqladmin` timeouts (10 s connection, 60 s queries), `DataTimeout` 30 s, `MaxStatements` 1 MiB, `Gateway` 1 h and 64 MiB, `sitesqlite.MaxPerSite` 20, name lengths 6 to 12, password 12 to 40; dumps of the databases page (`databasedump.go`, `backup/page.go`): 1 GiB uploaded, 20 GiB of decompressed SQL, 1 h of work, one transfer per panel account and 4 on the server.

## 12. Audit events

| Event | Emitter |
|---|---|
| `SITE_DATABASE_ADD`, `SITE_DATABASE_DELETE` | panel, API, `wpanelctl`, MCP module |
| `SITE_DATABASE_USER_ADD` | panel, API, MCP module |
| `SITE_DATABASE_USER_EDIT`, `SITE_DATABASE_USER_DELETE` | panel, API |
| `SITE_DATABASE_IMPORT` | API, `wpanelctl db:import` |
| `SITE_DATABASE_DUMP_DOWNLOAD`, `SITE_DATABASE_DUMP_IMPORT` | panel, databases page (`internal/panel/databasedump.go`) |
| `SITE_DATABASE_SQL` | MCP module (`internal/modules/mcp/sitetools.go`) |
| `DATABASE_SERVER_ADD`, `DATABASE_SERVER_EDIT`, `DATABASE_SERVER_DELETE`, `DATABASE_SERVER_CHANGE` | panel (`databases.EventServer*`) |
| `DATABASE_MAX_USER_CONNECTIONS` | panel, `wpanelctl database:users:connections --set` |
| `POSTGRESQL_INSTALL`, `POSTGRESQL_CLIENT_INSTALL` | panel (`pginstall.EventInstall`, `EventClientInstall`) |
| `SITE_SQLITE_LINK`, `SITE_SQLITE_UNLINK` | panel (`internal/panel/sitesqlite.go`) |
| `API_DATABASE_CREDENTIALS_READ`, `API_WRITE` | API (see [docs/en/api/rest-api.md](../api/rest-api.md)) |

Passwords never appear in the data of an event.

## 13. Tests

- Drivers: `internal/mysqladmin/mysqladmin_test.go` and `internal/pgadmin/*_test.go` check the SQL produced with fakes. Tests against real servers, on request only: `W3PANEL_TEST_MYSQL` and `W3PANEL_TEST_PG` in the format `host:port:user:password` (throwaway server; for PostgreSQL, a non-superuser `CREATEDB CREATEROLE` account), `W3PANEL_TEST_PG_BIN` (directory of `pg_dump` and `psql`). The CI provides MariaDB 11.8 and PostgreSQL 18.
- `internal/databases/*_test.go`: fake `Admin`, `Probe` and `OpenData`; naming rules, compensations, connection cap, script inputs; `TestRealFreeUsers`, on request against real servers: a kept user does not read the database of the same name of another site.
- `internal/sqldump/sqldump_test.go`: dumps from `mysqldump` and `pg_dump`, refused statements, truncated dumps; `internal/panel/databasedump_test.go`: the two routes and their messages; `internal/backup/page_test.go`: simulated reception and import, and `TestRealDumps` against real servers, on request (`W3PANEL_TEST_MYSQL`, `W3PANEL_TEST_PG`, `W3PANEL_TEST_PG_BIN`, and `W3PANEL_TEST_BSDTAR` for a `bsdtar` outside the usual path).
- `internal/adminer/integration_test.go`: `TestAdminerWithRealPHPFPM` and `TestAdminerSQLiteWithRealPHPFPM`, run if a `/usr/sbin/php-fpm<v>` is present, with the package's pools.
- `internal/fastcgi/client_test.go`: against `net/http/fcgi`.
- `internal/sitesqlite/sitesqlite_test.go`, `internal/panel/sitesqlite_test.go`, `internal/panel/databasepages_test.go`, `internal/panel/postgresql_test.go`, `packaging/pgscript_test.go` (simulated `w3panel-postgresql` script).

Run one package: `go test ./internal/databases/`.

## 14. Known limitations

Details and status in [limits-and-findings.md](../development/limits-and-findings.md):

- L93: CA certificate passed to the SQL clients through a pipe;
- L132: as long as the session keeps the chosen SQL user, a logout from Adminer is followed by a new automatic login;
- L153: MariaDB account `w3panel` with all privileges, displayed by `db:show:master-credentials`;
- L173, L174, L175, L176: PostgreSQL (read-only limited to the `public` schema, Adminer's free form and master credentials limited to the MySQL/MariaDB server, version 16 or later, `RESET ROLE`);
- L355: names of 6 to 12 characters in a namespace shared across the server;
- L375: each request relayed with automatic login decrypts the SQL password again;
- L378: real `pg_dump` then `psql` test on request only;
- L386: linked SQLite databases (header on 15 bytes, size without `-wal` or `-journal`);
- L395: a site's SQLite Adminer opens for the client of the site only;
- L401: dumps imported from the databases page (what the analysis does not see, dumps of other tools refused by the SQL server);
- L402: users kept after the deletion of their database (open connections, remote SQL server).

**Not verified**: the real behavior of CA certificates (TLS to a remote SQL server) and of installing the PostgreSQL client alone against a remote server; they are only covered by fakes or simulated scripts in the tests read.
