// Package sitesqlite : bases SQLite3 existantes liées à un site (onglet Databases). Une
// liaison ne fait que signaler au panneau un fichier du site : le panneau ne crée, ne copie,
// ne déplace ni ne supprime jamais le fichier ; délier retire seulement la ligne. Les
// contrôles (chemin réel dans le site, fichier régulier, droits, en-tête « SQLite format 3 »)
// tournent sous le compte du site, à la liaison et à chaque affichage. Les bases s'ouvrent dans
// l'Adminer SQLite du site (w3panel-adminer-sqlite@<compte>, sous le compte du site), lancé
// tant que le site a au moins une base liée.
package sitesqlite

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/adminer"
	"w3panel/internal/filemanager"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// MaxPerSite : bases liées au plus par site.
const MaxPerSite = 20

// Extensions acceptées (l'en-tête du fichier est contrôlé en plus).
var Extensions = []string{".sqlite", ".sqlite3", ".db"}

// États d'un fichier, recalculés à chaque affichage.
const (
	StateOK         = "ok"         // base SQLite lisible et modifiable par le compte du site
	StateReadOnly   = "readonly"   // base SQLite que le compte du site ne peut pas modifier
	StateMissing    = "missing"    // fichier absent (lien cassé compris)
	StateOutside    = "outside"    // chemin réel hors du dossier du site (lien vers ailleurs)
	StateNotFile    = "notfile"    // dossier ou fichier spécial
	StateUnreadable = "unreadable" // illisible par le compte du site
	StateNotSQLite  = "notsqlite"  // en-tête autre que « SQLite format 3 »
)

// Messages (anglais, traduits par le panneau).
const (
	MsgChoose     = "Choose a .sqlite, .sqlite3 or .db file of the site."
	MsgMissing    = "The file was not found."
	MsgOutside    = "This file is not inside the site."
	MsgNotFile    = "This is not a regular file."
	MsgUnreadable = "The site account cannot read this file."
	MsgReadOnly   = "The site account cannot modify this file."
	MsgNotSQLite  = "This file is not a SQLite 3 database."
	MsgDuplicate  = "This database is already linked."
	MsgTooMany    = "A site has 20 linked SQLite databases at most."
	MsgCheck      = "The file could not be checked."
)

// Erreurs du stockage.
var (
	ErrTooMany   = errors.New(MsgTooMany)
	ErrDuplicate = errors.New(MsgDuplicate)
	ErrNotFound  = errors.New("base SQLite liée introuvable")
)

// Base : une base liée.
type Base struct {
	ID        int64
	SiteID    int64
	Path      string // chemin réel relatif au dossier du site
	Created   time.Time
	CreatedBy string
}

// Name : nom du fichier.
func (b Base) Name() string { return path.Base(b.Path) }

// Abs : chemin absolu du fichier pour le compte user.
func (b Base) Abs(user string) string { return filemanager.HomeRoot + "/" + user + "/" + b.Path }

// Unit : unité de l'Adminer SQLite du compte d'un site.
func Unit(user string) string { return adminer.SQLiteUnitPrefix + user }

// Store : bases liées (table w3panel_site_sqlite).
type Store struct{ DB *store.DB }

const columns = `id, site_id, path, created_at, created_by`

func scan(sc interface{ Scan(...any) error }) (Base, error) {
	var b Base
	var created sql.NullTime
	if err := sc.Scan(&b.ID, &b.SiteID, &b.Path, &created, &b.CreatedBy); err != nil {
		return b, err
	}
	if created.Valid {
		b.Created = created.Time.UTC()
	}
	return b, nil
}

// List : bases liées du site, dans l'ordre de liaison.
func (s Store) List(ctx context.Context, siteID int64) ([]Base, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+columns+` FROM w3panel_site_sqlite WHERE site_id = ? ORDER BY id`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Base{}
	for rows.Next() {
		b, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// Get : base id du site siteID (ErrNotFound si elle n'est pas à ce site).
func (s Store) Get(ctx context.Context, siteID, id int64) (Base, error) {
	b, err := scan(s.DB.QueryRowContext(ctx, `SELECT `+columns+` FROM w3panel_site_sqlite WHERE id = ? AND site_id = ?`, id, siteID))
	if errors.Is(err, sql.ErrNoRows) {
		return b, ErrNotFound
	}
	return b, err
}

// Count : nombre de bases liées du site.
func (s Store) Count(ctx context.Context, siteID int64) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM w3panel_site_sqlite WHERE site_id = ?`, siteID).Scan(&n)
	return n, err
}

// Create lie le fichier rel (chemin réel relatif) au site ; ErrDuplicate s'il l'est déjà,
// ErrTooMany au-delà de MaxPerSite.
func (s Store) Create(ctx context.Context, siteID int64, rel, by string, now time.Time) (int64, error) {
	var exists int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM w3panel_site_sqlite WHERE site_id = ? AND path = ?`, siteID, rel).Scan(&exists); err != nil {
		return 0, err
	}
	if exists > 0 {
		return 0, ErrDuplicate
	}
	// Compte et ajout dans la même requête : deux liaisons simultanées ne dépassent pas la borne.
	res, err := s.DB.ExecContext(ctx, `INSERT INTO w3panel_site_sqlite (site_id, path, created_at, created_by)
		SELECT ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM w3panel_site_sqlite WHERE site_id = ?) < ?`,
		siteID, rel, store.FormatTime(now), by, siteID, MaxPerSite)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return 0, ErrDuplicate
		}
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrTooMany
	}
	return res.LastInsertId()
}

// Delete retire la liaison (le fichier n'est pas touché).
func (s Store) Delete(ctx context.Context, siteID, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM w3panel_site_sqlite WHERE id = ? AND site_id = ?`, id, siteID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Status : état d'un fichier.
type Status struct {
	State string
	Size  int64
	Rel   string // chemin réel relatif au dossier du site (StateOK, StateReadOnly)
}

// Usable : base SQLite lisible (Adminer l'ouvre, en lecture seule pour StateReadOnly).
func (st Status) Usable() bool { return st.State == StateOK || st.State == StateReadOnly }

// Message : refus de la liaison pour cet état ("" : liaison permise).
func (st Status) Message() string {
	switch st.State {
	case StateOK:
		return ""
	case StateReadOnly:
		return MsgReadOnly
	case StateMissing:
		return MsgMissing
	case StateOutside:
		return MsgOutside
	case StateNotFile:
		return MsgNotFile
	case StateUnreadable:
		return MsgUnreadable
	case StateNotSQLite:
		return MsgNotSQLite
	}
	return MsgCheck
}

// InspectCommand : nom de la commande d'Inspect (lecture seule).
const InspectCommand = "bases SQLite liées : contrôle"

// inspectScript : $1 dossier du site, puis les chemins relatifs. Pour chacun, « état, taille,
// chemin réel relatif », séparés par des tabulations et terminés par NUL. Rien n'est écrit ;
// les 15 premiers octets suffisent à reconnaître l'en-tête.
const inspectScript = `export LC_ALL=C
home=$(realpath -e -- "$1") || exit 3
shift
for f; do
  if ! r=$(realpath -e -- "$home/$f" 2>/dev/null); then printf 'missing\t0\t\0'; continue; fi
  case $r in "$home"/*) ;; *) printf 'outside\t0\t\0'; continue ;; esac
  if [[ ! -f $r ]]; then printf 'notfile\t0\t\0'; continue; fi
  if [[ ! -r $r ]]; then printf 'unreadable\t0\t\0'; continue; fi
  size=$(stat -c %s -- "$r" 2>/dev/null) || size=0
  h=
  IFS= read -r -N 15 h <"$r" 2>/dev/null || true
  if [[ $h != 'SQLite format 3' ]]; then printf 'notsqlite\t%s\t\0' "$size"; continue; fi
  st=ok
  [[ -w $r ]] || st=readonly
  printf '%s\t%s\t%s\0' "$st" "$size" "${r#"$home"/}"
done
`

// Inspect contrôle les fichiers rels (relatifs au dossier du site) sous le compte user, en
// une seule commande ; un état par chemin, dans l'ordre.
func Inspect(ctx context.Context, run system.Runner, user string, rels []string) ([]Status, error) {
	if len(rels) == 0 {
		return nil, nil
	}
	j, err := filemanager.NewJail(user)
	if err != nil {
		return nil, err
	}
	args := append([]string{"-c", inspectScript, "w3panel-sqlite", j.Home}, rels...)
	res, err := run.Run(ctx, system.Cmd{Name: InspectCommand, Program: system.ProgBash, Args: args, As: j.User, Timeout: system.DefaultTimeout})
	if err != nil {
		return nil, err
	}
	return parse(res.Stdout, len(rels))
}

// parse lit la réponse du script : n états attendus.
func parse(stdout []byte, n int) ([]Status, error) {
	var out []Status
	for _, rec := range strings.Split(string(stdout), "\x00") {
		if rec == "" {
			continue
		}
		f := strings.SplitN(rec, "\t", 3)
		if len(f) != 3 {
			return nil, errors.New("contrôle des bases SQLite : réponse illisible")
		}
		size, _ := strconv.ParseInt(f[1], 10, 64)
		out = append(out, Status{State: f[0], Size: size, Rel: f[2]})
	}
	if len(out) != n {
		return nil, errors.New("contrôle des bases SQLite : réponse incomplète")
	}
	return out, nil
}

// RelFromID : chemin relatif d'un identifiant du gestionnaire de fichiers (« /htdocs/a.db »),
// refusé s'il ne désigne pas un fichier d'extension acceptée.
func RelFromID(id string) (string, bool) {
	t, err := filemanager.ParseTarget(id) // entités HTML décodées par ParseTarget
	if err != nil || t.IsRoot() || !AllowedName(t.Name()) {
		return "", false
	}
	return strings.TrimPrefix(t.ID, "/"), true
}

// AllowedName : extension acceptée (casse ignorée).
func AllowedName(name string) bool {
	lower := strings.ToLower(name)
	for _, e := range Extensions {
		if strings.HasSuffix(lower, e) && len(lower) > len(e) {
			return true
		}
	}
	return false
}

// Start lance l'Adminer SQLite du compte (activé au démarrage du serveur) s'il ne tourne pas.
func Start(ctx context.Context, run system.Runner, user string) error {
	if Running(ctx, run, user) {
		return nil
	}
	c, err := system.ServiceEnableNow(Unit(user))
	if err != nil {
		return err
	}
	_, err = run.Run(ctx, c)
	return err
}

// Stop arrête l'Adminer SQLite du compte et le retire du démarrage (sans erreur s'il n'a
// jamais été lancé).
func Stop(ctx context.Context, run system.Runner, user string) error {
	c, err := system.ServiceDisableNow(Unit(user))
	if err != nil {
		return err
	}
	_, err = run.Run(ctx, c)
	return err
}

// Running : l'Adminer SQLite du compte tourne.
func Running(ctx context.Context, run system.Runner, user string) bool {
	c, err := system.ServiceIsActive(Unit(user))
	if err != nil || run == nil {
		return false
	}
	res, err := run.Run(ctx, c)
	return err == nil && strings.TrimSpace(string(res.Stdout)) == "active"
}

// Emplacements lus par MissingExtension (remplacés par les essais).
var (
	FPMLink    = "/usr/lib/w3panel/php-fpm" // lien de w3panel-setup vers le PHP-FPM d'Adminer
	PHPConfDir = "/etc/php"
)

// MissingExtension : paquet de l'extension SQLite3 qui manque au PHP d'Adminer
// (« php8.5-sqlite3 ») ; "" si elle est là, ou si le PHP d'Adminer est inconnu.
func MissingExtension() string {
	target, err := os.Readlink(FPMLink)
	if err != nil {
		return ""
	}
	v := strings.TrimPrefix(path.Base(target), "php-fpm")
	if v == "" || strings.ContainsAny(v, "/ ") {
		return ""
	}
	if _, err := os.Stat(PHPConfDir + "/" + v + "/mods-available/sqlite3.ini"); err == nil {
		return ""
	}
	return "php" + v + "-sqlite3"
}
