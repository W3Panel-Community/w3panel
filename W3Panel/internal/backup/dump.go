package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"w3panel/internal/databases"
	"w3panel/internal/sqlserver"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Dumps : export et import d'une base à la demande (DatabaseExportCommand,
// DatabaseImportCommand).
type Dumps struct {
	DB        *store.DB
	Databases *databases.Service
	Run       system.Runner
}

// ErrDatabaseNotFound : base inconnue (message du PHP).
type ErrDatabaseNotFound struct{ Name string }

// Error signale la base inconnue.
func (e ErrDatabaseNotFound) Error() string {
	return fmt.Sprintf("Database \"%s\" does not exist.", e.Name)
}

// ErrDenied : l'appelant n'est ni root, ni l'utilisateur du site de la base, ni un
// utilisateur SSH de ce site (le PHP sortait alors en code 1 sans message).
var ErrDenied = errors.New("access denied")

// ErrFileNotFound : dump absent ou illisible par l'utilisateur du site.
type ErrFileNotFound struct{ File string }

// Error signale le fichier absent.
func (e ErrFileNotFound) Error() string { return fmt.Sprintf("File \"%s\" does not exist.", e.File) }

// Target : base visée et identité sous laquelle le fichier est lu ou écrit.
type Target struct {
	Database string
	ServerID int64
	SiteUser string
}

// Resolve trouve la base et contrôle l'appelant (SUDO_USER) : root, l'utilisateur du site
// propriétaire de la base ou un utilisateur SSH de ce site. Le fichier est toujours lu ou
// écrit sous l'identité de l'utilisateur du site, y compris pour root (le PHP exportait
// alors en root et importait toujours en root).
func (d *Dumps) Resolve(ctx context.Context, caller, name string) (*Target, error) {
	var t Target
	err := d.DB.QueryRowContext(ctx, `SELECT d.name, d.database_server_id, s.user FROM "database" d JOIN site s ON s.id = d.site_id WHERE d.name = ?`, name).
		Scan(&t.Database, &t.ServerID, &t.SiteUser)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDatabaseNotFound{name}
	}
	if err != nil {
		return nil, err
	}
	if caller == "root" || caller == t.SiteUser {
		return &t, nil
	}
	if caller == "" {
		return nil, ErrDenied
	}
	var owner string
	err = d.DB.QueryRowContext(ctx, `SELECT s.user FROM ssh_user u JOIN site s ON s.id = u.site_id WHERE u.user_name = ?`, caller).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && owner != t.SiteUser) {
		return nil, ErrDenied
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// AbsFile : chemin du dump. Un chemin relatif part du dossier courant (le PHP ne le faisait
// que pour un nom sans « / »), puis le chemin est nettoyé.
func AbsFile(file, cwd string) string {
	if !filepath.IsAbs(file) {
		file = filepath.Join(cwd, file)
	}
	return filepath.Clean(file)
}

// server renvoie le serveur de la base (moteur compris).
func (d *Dumps) server(ctx context.Context, t *Target) (*databases.Server, error) {
	if d.Databases == nil {
		return nil, errors.New("APP_SECRET unreadable: database passwords cannot be decrypted.")
	}
	if t.ServerID == 0 {
		return nil, errors.New("Database server not found.")
	}
	return d.Databases.ServerByID(ctx, t.ServerID)
}

// runUnlessFailed lance la commande, sauf si sa construction a échoué (err non nulle).
func (d *Dumps) runUnlessFailed(ctx context.Context, c system.Cmd, err error) error {
	if err != nil {
		return err
	}
	_, err = d.Run.Run(ctx, c)
	return err
}

// Export écrit le dump (compressé si le nom finit par « gz ») sous l'identité de
// l'utilisateur du site, dans son dossier personnel (/home/<utilisateur>/…).
func (d *Dumps) Export(ctx context.Context, t *Target, file string) error {
	if !strings.HasPrefix(file, "/home/"+t.SiteUser+"/") {
		return fmt.Errorf("The file must be located in /home/%s/.", t.SiteUser)
	}
	sv, err := d.server(ctx, t)
	if err != nil {
		return err
	}
	opts, err := databases.ConnInput(sv.Server)
	if err != nil {
		return err
	}
	export := system.DBExport
	if sv.Family() == sqlserver.FamilyPostgreSQL {
		export = system.PGExport
	}
	c, err := export(t.Database, file, t.SiteUser, opts)
	return d.runUnlessFailed(ctx, c, err)
}

// Import lit le dump sous l'identité de l'utilisateur du site (contrôle de lecture d'abord)
// et l'envoie au client SQL, lancé lui aussi sous cette identité, en mode « --sandbox » et
// avec un compte temporaire limité à la base (audit AC-2), supprimé à la fin. Fichier
// illisible : ErrFileNotFound ; instructions en échec : ErrPartialImport.
func (d *Dumps) Import(ctx context.Context, t *Target, file string) (err error) {
	return d.importWith(ctx, t, file, false, func() ([]byte, func(context.Context) error, error) {
		return d.Databases.ImportAccount(ctx, t.ServerID, t.Database)
	})
}

// ImportAsOwner : Import avec l'utilisateur SQL de la base, qui appartient au site siteID
// (databases.OwnerAccount) : copie vers un Staging (G-451).
func (d *Dumps) ImportAsOwner(ctx context.Context, siteID int64, t *Target, file string) error {
	return d.importWith(ctx, t, file, false, func() ([]byte, func(context.Context) error, error) {
		return d.Databases.OwnerAccount(ctx, siteID, t.Database)
	})
}

// importWith : Import avec le compte SQL rendu par account (connexion et fonction de fin) ;
// strict : arrêt à la première instruction en erreur (system.StrictImport).
func (d *Dumps) importWith(ctx context.Context, t *Target, file string, strict bool, account func() ([]byte, func(context.Context) error, error)) (err error) {
	c, err := system.Readable(file, t.SiteUser)
	if err != nil {
		return err
	}
	if _, err := d.Run.Run(ctx, c); err != nil {
		var se *system.Error
		if errors.As(err, &se) && se.Code != 0 {
			return ErrFileNotFound{file}
		}
		return err
	}
	sv, err := d.server(ctx, t)
	if err != nil {
		return err
	}
	opts, drop, err := account()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, drop(ctx)) }()
	importCmd := system.DBImport
	if sv.Family() == sqlserver.FamilyPostgreSQL {
		importCmd = system.PGImport
	}
	c, err = importCmd(t.Database, file, t.SiteUser, opts)
	if strict {
		c = system.StrictImport(c)
	}
	err = d.runUnlessFailed(ctx, c, err)
	var se *system.Error
	if errors.As(err, &se) && se.Code == partialImportCode {
		return ErrPartialImport{Database: t.Database, Messages: strings.TrimSpace(se.Stderr)}
	}
	return err
}

// partialImportCode : code de sortie des scripts d'import quand le client SQL a sauté des
// instructions en erreur (packaging/libexec/w3panel-db-import et w3panel-pg-import).
const partialImportCode = 3

// ErrPartialImport : import fait en partie, des instructions ont échoué (client en --force
// ou ON_ERROR_STOP=0) ; avant G-063, l'import passait pour réussi.
type ErrPartialImport struct {
	Database string
	Messages string // messages du client SQL (début seulement)
}

// Error cite la base et, s'il y en a, les messages du client SQL.
func (e ErrPartialImport) Error() string {
	if e.Messages == "" {
		return fmt.Sprintf("Import into database %s was incomplete: some statements failed.", e.Database)
	}
	return fmt.Sprintf("Import into database %s was incomplete: some statements failed: %s", e.Database, e.Messages)
}
