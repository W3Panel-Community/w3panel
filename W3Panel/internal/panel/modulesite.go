package panel

// Bases SQL, journaux et vhost d'un site prêtés au point d'entrée d'un module (module MCP,
// G-425) : mêmes services que les pages du site, avec les droits du propriétaire du jeton,
// jamais plus. Exécuter du SQL et supprimer une base passent toujours par une sauvegarde faite
// ici, avant ; une sauvegarde impossible arrête l'opération. Le vhost se modifie pour les trois
// rôles, après le contrôle fermé de internal/vhostguard (G-506, SEC2-01) et une copie.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"

	"w3panel/internal/backup"
	"w3panel/internal/databases"
	"w3panel/internal/module"
	"w3panel/internal/site"
	"w3panel/internal/sitelogs"
	"w3panel/internal/siteops"
	"w3panel/internal/sqlserver"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
	"w3panel/internal/vhostguard"
	"w3panel/internal/web"
)

func actionErr(code, msg string) error { return &module.ActionError{Code: code, Message: msg} }

// moduleSite relit le site de s (supprimé entre-temps : introuvable).
func (h *endpointHost) moduleSite(ctx context.Context, s module.SiteRef) (*site.Site, error) {
	st, err := site.Repo{DB: h.p.DB}.ByID(ctx, s.ID)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, actionErr(module.ActionNotFound, "The site no longer exists.")
	}
	return st, nil
}

// ---- Bases SQL ----

type siteDatabases struct {
	h *endpointHost
	s module.SiteRef
}

func (h *endpointHost) Databases(s module.SiteRef, _ module.UserRef) (module.SiteDatabases, error) {
	if h.p.Databases == nil {
		return nil, actionErr(module.ActionFailed, "Databases are not available.")
	}
	// Bases : toute personne qui a accès au site les gère dans le panneau (Access l'a vérifié).
	return &siteDatabases{h: h, s: s}, nil
}

func (d *siteDatabases) List(ctx context.Context) ([]module.DatabaseInfo, error) {
	entries, err := databases.Entries(ctx, d.h.p.DB, "")
	if err != nil {
		return nil, err
	}
	out := []module.DatabaseInfo{}
	for _, e := range entries {
		if e.SiteID != d.s.ID {
			continue
		}
		info := module.DatabaseInfo{Name: e.Name, Engine: sqlserver.Family(e.Engine), Users: []module.DatabaseUser{}}
		for _, u := range e.Users {
			info.Users = append(info.Users, module.DatabaseUser{Name: u.UserName, ReadOnly: u.Permissions == sqlserver.PermReadOnly})
		}
		out = append(out, info)
	}
	return out, nil
}

func (d *siteDatabases) FreeUsers(ctx context.Context) ([]module.FreeDatabaseUser, error) {
	list, err := databases.FreeUsers(ctx, d.h.p.DB, d.s.ID)
	if err != nil {
		return nil, err
	}
	out := []module.FreeDatabaseUser{}
	for _, u := range list {
		out = append(out, module.FreeDatabaseUser{DatabaseUser: module.DatabaseUser{Name: u.UserName, ReadOnly: u.Permissions == sqlserver.PermReadOnly},
			Engine: sqlserver.Family(u.Engine), LastDatabase: u.LastDatabase})
	}
	return out, nil
}

// violations : messages de validation du panneau, en une phrase par champ.
func violations(v databases.Violations) error {
	fields := make([]string, 0, len(v))
	for f := range v {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	var parts []string
	for _, f := range fields {
		parts = append(parts, f+": "+strings.Join(v[f], " "))
	}
	return actionErr(module.ActionInvalid, strings.Join(parts, "; "))
}

// dbErr : erreur du service des bases en refus d'outil (message du serveur SQL gardé : il ne
// cite que la base et le compte temporaire).
func dbErr(err error) error {
	var ae *module.ActionError
	var me *mysql.MySQLError
	var pe *pgconn.PgError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ae):
		return ae
	case errors.Is(err, databases.ErrNotFound):
		return actionErr(module.ActionNotFound, "This database does not belong to the site.")
	case errors.Is(err, databases.ErrNoServer):
		return actionErr(module.ActionFailed, "No database server is available for this engine.")
	case errors.Is(err, databases.ErrDatabaseDropped):
		return actionErr(module.ActionSQL, "The SQL dropped the database itself. It was created again, empty: its tables are only in the backup. Use delete_database to delete a database.")
	case errors.Is(err, databases.ErrTooLarge):
		return actionErr(module.ActionTooLarge, fmt.Sprintf("The SQL is too large: %d bytes at most.", databases.MaxStatements))
	case errors.As(err, &me):
		return actionErr(module.ActionSQL, fmt.Sprintf("SQL error %d: %s", me.Number, me.Message))
	case errors.As(err, &pe):
		return actionErr(module.ActionSQL, "SQL error "+pe.Code+": "+pe.Message)
	case errors.Is(err, context.DeadlineExceeded):
		return actionErr(module.ActionSQL, "The SQL took too long and was stopped.")
	}
	return err
}

func (d *siteDatabases) Create(ctx context.Context, in module.NewDatabase) error {
	family := in.Engine
	if family == "" {
		family = sqlserver.FamilyMySQL
	}
	if !sqlserver.ValidFamily(family) {
		return actionErr(module.ActionInvalid, "engine: mysql or postgresql.")
	}
	if family != sqlserver.FamilyMySQL && in.Collation != "" {
		return actionErr(module.ActionInvalid, "collation: MySQL and MariaDB only.")
	}
	v, err := d.h.p.Databases.AddDatabaseCollate(ctx, family, d.s.ID, in.Name, in.User, in.Password, in.Collation)
	if err != nil {
		return dbErr(err)
	}
	if len(v) > 0 {
		return violations(v)
	}
	return nil
}

func (d *siteDatabases) CreateUser(ctx context.Context, database, user, password string, readOnly bool) error {
	db, err := d.h.p.Databases.SiteDatabase(ctx, d.s.ID, "name = ?", database)
	if err != nil {
		return dbErr(err)
	}
	perm := sqlserver.PermReadWrite
	if readOnly {
		perm = sqlserver.PermReadOnly
	}
	v, err := d.h.p.Databases.AddUser(ctx, d.s.ID, db.ID, user, password, perm)
	if err != nil {
		return dbErr(err)
	}
	if len(v) > 0 {
		return violations(v)
	}
	return nil
}

func (d *siteDatabases) Query(ctx context.Context, database, query string, maxRows, maxBytes int) (module.QueryResult, error) {
	res, err := d.h.p.Databases.QueryData(ctx, d.s.ID, database, query, maxRows, maxBytes)
	if err != nil {
		return module.QueryResult{}, dbErr(err)
	}
	return module.QueryResult{Columns: res.Columns, Rows: res.Rows, Truncated: res.Truncated}, nil
}

// backupDatabase : copie de la base avant une modification ou une suppression.
func (d *siteDatabases) backupDatabase(ctx context.Context, database string) (*databases.Database, string, error) {
	db, err := d.h.p.Databases.SiteDatabase(ctx, d.s.ID, "name = ?", database)
	if err != nil {
		return nil, "", dbErr(err)
	}
	st, err := d.h.moduleSite(ctx, d.s)
	if err != nil {
		return nil, "", err
	}
	b := &backup.Databases{DB: d.h.p.DB, Databases: d.h.p.Databases, Run: d.h.p.System, Now: d.h.p.Now}
	file, err := b.BackupDatabase(ctx, backup.SiteDatabase{Name: db.Name, SiteUser: st.User, ServerID: db.ServerID})
	if err != nil {
		web.LoggerFrom(ctx).Error("module : sauvegarde de la base impossible", "base", db.Name, "erreur", err)
		return nil, "", actionErr(module.ActionBackupFailed, "The backup of the database failed: nothing was changed.")
	}
	return db, file, nil
}

// beforeSQL contrôle le SQL reçu, puis sauvegarde la base.
func (d *siteDatabases) beforeSQL(ctx context.Context, database, statements string) (*databases.Database, string, error) {
	if len(statements) > databases.MaxStatements {
		return nil, "", dbErr(databases.ErrTooLarge)
	}
	if strings.TrimSpace(statements) == "" {
		return nil, "", actionErr(module.ActionInvalid, "The SQL is empty.")
	}
	return d.backupDatabase(ctx, database)
}

func (d *siteDatabases) Execute(ctx context.Context, database, statements string) (int64, string, error) {
	db, file, err := d.beforeSQL(ctx, database, statements)
	if err != nil {
		return 0, "", err
	}
	n, err := d.h.p.Databases.ExecuteData(ctx, d.s.ID, db.Name, statements)
	if err != nil {
		return 0, file, dbErr(err)
	}
	return n, file, nil
}

func (d *siteDatabases) ChangeTables(ctx context.Context, database, statements string) (string, error) {
	db, file, err := d.beforeSQL(ctx, database, statements)
	if err != nil {
		return "", err
	}
	return file, dbErr(d.h.p.Databases.ExecuteTables(ctx, d.s.ID, db.Name, statements))
}

func (d *siteDatabases) Delete(ctx context.Context, database string) (string, error) {
	db, file, err := d.backupDatabase(ctx, database)
	if err != nil {
		return "", err
	}
	if err := d.h.p.Databases.DeleteDatabase(ctx, d.s.ID, db.Name); err != nil {
		return file, dbErr(err)
	}
	return file, nil
}

// ---- Journaux ----

type siteLogs struct {
	h *endpointHost
	s module.SiteRef
}

func (h *endpointHost) Logs(s module.SiteRef) (module.SiteLogs, error) {
	return &siteLogs{h: h, s: s}, nil
}

func logErr(err error) error {
	if errors.Is(err, sitelogs.ErrInvalid) {
		return actionErr(module.ActionInvalid, "Unknown service, log file or number of lines.")
	}
	return err
}

func (l *siteLogs) Files(ctx context.Context, service string) ([]string, error) {
	files, err := sitelogs.Files(ctx, l.h.p.System, l.s.User, service)
	if files == nil && err == nil {
		files = []string{}
	}
	return files, logErr(err)
}

func (l *siteLogs) Read(ctx context.Context, service, file string, lines int) (string, error) {
	if !slices.Contains(module.LogLines, lines) {
		return "", logErr(sitelogs.ErrInvalid)
	}
	out, err := sitelogs.Read(ctx, l.h.p.System, l.s.User, service, file, lines)
	return out, logErr(err)
}

// ---- Vhost ----

type siteVhost struct {
	h *endpointHost
	s module.SiteRef
}

// Vhost : modèle du site, pour les trois rôles (décision de l'utilisateur, 2 janv. 2027, G-506).
// Le client le lit déjà dans la page Vhost du panneau ; ce qu'un module y écrit passe par le
// contrôle fermé de internal/vhostguard, le même pour tous les rôles. L'édition libre reste
// celle de la page Vhost, pour l'administrateur et le gestionnaire de sites.
func (h *endpointHost) Vhost(s module.SiteRef, u module.UserRef) (module.SiteVhost, error) {
	return &siteVhost{h: h, s: s}, nil
}

func (v *siteVhost) Read(ctx context.Context) (string, error) {
	st, err := v.h.moduleSite(ctx, v.s)
	if err != nil {
		return "", err
	}
	return st.VhostTemplate, nil
}

// vhostBackupDays : durée de garde des copies du vhost (comme les sauvegardes des bases).
const vhostBackupDays = backup.DefaultRetentionDays

func (v *siteVhost) Update(ctx context.Context, template string) (string, error) {
	st, err := v.h.moduleSite(ctx, v.s)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(template) == "" {
		return "", actionErr(module.ActionInvalid, "The vhost is empty.")
	}
	if len(template) > siteops.MaxVhostTemplate {
		return "", actionErr(module.ActionTooLarge, fmt.Sprintf("The vhost is too large: %d bytes at most.", siteops.MaxVhostTemplate))
	}
	// Contrôle fermé, sur le vhost tel que le panneau le rendra pour ce site (SEC2-01).
	ops := v.h.p.siteOperations()
	vs, err := ops.VhostSite(ctx, st)
	if err != nil {
		return "", err
	}
	// Site suspendu : rien ne change tant que l'hébergeur ne l'a pas réactivé. Le vhost rendu porte
	// alors les lignes de la suspension, que le contrôle ne doit pas prendre pour celles du site.
	if vs.Suspended {
		return "", actionErr(module.ActionInvalidVhost, "The site is suspended: its vhost cannot be changed until it is reactivated.")
	}
	if err := vhostguard.Check(st.VhostTemplate, template, st.User, func(t string) string { return vhost.Render(t, vs) }); err != nil {
		var ref *vhostguard.Refusal
		if errors.As(err, &ref) {
			code := module.ActionInvalidVhost
			if ref.Code == vhostguard.CodePlaceholders {
				code = module.ActionPlaceholders
			}
			return "", actionErr(code, ref.Message)
		}
		return "", err
	}
	// Copie de l'ancien modèle, sous le compte du site, avant tout changement.
	now := time.Now
	if v.h.p.Now != nil {
		now = v.h.p.Now
	}
	dir := "/home/" + st.User + "/backups/vhost"
	file := fmt.Sprintf("%s/vhost_%d.conf", dir, now().UTC().UnixMilli())
	run := func(c system.Cmd, err error) error {
		if err != nil {
			return err
		}
		_, err = v.h.p.System.Run(ctx, c)
		return err
	}
	err = run(system.Mkdir(dir, "750", "", "", st.User))
	if err == nil {
		err = system.WriteFile(ctx, v.h.p.System, system.File{Path: file, Content: []byte(st.VhostTemplate), Mode: "640", As: st.User})
	}
	if err == nil {
		err = run(system.PruneOlderThan(dir, vhostBackupDays, st.User))
	}
	if err != nil {
		web.LoggerFrom(ctx).Error("module : copie du vhost impossible", "site", st.DomainName, "erreur", err)
		return "", actionErr(module.ActionBackupFailed, "The copy of the current vhost failed: nothing was changed.")
	}
	_, err = ops.UpdateVhostTemplate(ctx, st, template)
	var rej siteops.ErrVhostRejected
	switch {
	case errors.As(err, &rej):
		return file, actionErr(module.ActionInvalidVhost, "The vhost is not valid: "+rej.Reason)
	case errors.Is(err, siteops.ErrInvalidVhost):
		return file, actionErr(module.ActionInvalidVhost, "The vhost is not valid, the previous one is kept: "+err.Error())
	case err != nil:
		return file, err
	}
	return file, nil
}
