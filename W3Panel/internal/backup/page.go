package backup

// Dump téléchargé et dump envoyé depuis la page des bases d'un site (G-464). Règles acceptées par
// l'utilisateur : un dump qui nomme un objet déjà présent dans la base est refusé en entier ; la
// base est sauvegardée avant ; un import en échec est défait. Tout passe par un dossier de travail
// du compte du site, retiré à la fin, et en flux : rien n'est gardé en mémoire.

import (
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/sqldump"
	"w3panel/internal/sqlserver"
	"w3panel/internal/stagingfiles"
	"w3panel/internal/system"
)

// Formats d'un dump envoyé.
const (
	FormatSQL  = "sql"
	FormatGzip = "gz"
	FormatZip  = "zip"
)

// DumpFormat : format d'un dump d'après son nom, "" s'il n'est pas accepté.
func DumpFormat(name string) string {
	name = strings.ToLower(name)
	for _, f := range []string{FormatSQL, FormatGzip, FormatZip} {
		if strings.HasSuffix(name, "."+f) {
			return f
		}
	}
	return ""
}

// MaxDumpSQL : taille du SQL une fois décompressé. Une archive de quelques Mio peut en donner des
// centaines de Gio.
const MaxDumpSQL = 20 << 30

// maxDumpSQL : MaxDumpSQL, abaissé dans les tests.
var maxDumpSQL int64 = MaxDumpSQL

var (
	// ErrDumpTooLarge : plus de MaxDumpSQL octets de SQL.
	ErrDumpTooLarge = errors.New("the SQL of the dump is too large")
	// ErrDumpUnreadable : fichier abîmé, ou d'un autre format que celui de son nom.
	ErrDumpUnreadable = errors.New("the dump could not be read")
	// ErrDumpArchive : archive zip qui ne contient pas exactement un fichier .sql.
	ErrDumpArchive = errors.New("the archive must contain exactly one .sql file")
	// ErrDumpEmpty : aucune table ni vue créée par le dump.
	ErrDumpEmpty = errors.New("the dump creates no table")
	// ErrDumpBackup : sauvegarde préalable impossible, rien n'a été importé.
	ErrDumpBackup = errors.New("backup before the import failed")
)

// ErrDumpExists : objets du dump déjà présents dans la base ; rien n'a été importé.
type ErrDumpExists struct{ Names []string }

func (e ErrDumpExists) Error() string {
	return "already in the database: " + strings.Join(e.Names, ", ")
}

// ErrDumpFailed : import arrêté par une instruction en erreur.
type ErrDumpFailed struct {
	Err    error
	Undo   error  // nil : ce que l'import avait créé a été retiré
	Backup string // copie faite avant l'import ; "" : la base était vide
}

// Error : l'erreur du serveur SQL seule ; « import incomplet » (ErrPartialImport) serait faux, tout
// est retiré.
func (e ErrDumpFailed) Error() string {
	msg := e.Err.Error()
	var partial ErrPartialImport
	if errors.As(e.Err, &partial) && partial.Messages != "" {
		msg = partial.Messages
	}
	if e.Undo != nil {
		return fmt.Sprintf("%s; undoing the import failed: %v", msg, e.Undo)
	}
	return msg
}

func (e ErrDumpFailed) Unwrap() error { return e.Err }

// workDir crée le dossier de travail et rend la fonction qui le retire.
func (d *Dumps) workDir(ctx context.Context, user string) (string, func(), error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	dir := "/home/" + user + "/tmp/w3panel-dump-" + hex.EncodeToString(b)
	c, err := system.Mkdir(dir, "700", "", "", user)
	if err := d.runUnlessFailed(ctx, c, err); err != nil {
		return "", nil, err
	}
	return dir, func() {
		c, err := system.Remove(dir, true, user)
		if err := d.runUnlessFailed(context.WithoutCancel(ctx), c, err); err != nil {
			slog.Error("dump : dossier de travail non retiré", "dossier", dir, "erreur", err)
		}
	}, nil
}

// Download envoie un dump compressé de la base t : start reçoit sa taille et rend la sortie.
func (d *Dumps) Download(ctx context.Context, t *Target, start func(size int64) io.Writer) error {
	dir, remove, err := d.workDir(ctx, t.SiteUser)
	if err != nil {
		return err
	}
	defer remove()
	file := dir + "/dump.sql.gz"
	if err := d.Export(ctx, t, file); err != nil {
		return err
	}
	c, err := system.FileSize(file, t.SiteUser)
	if err != nil {
		return err
	}
	res, err := d.Run.Run(ctx, c)
	if err != nil {
		return err
	}
	size, err := strconv.ParseInt(strings.TrimSpace(string(res.Stdout)), 10, 64)
	if err != nil {
		return fmt.Errorf("size of the dump: %w", err)
	}
	c, err = system.SendFile(file, t.SiteUser, start(size))
	return d.runUnlessFailed(ctx, c, err)
}

// Upload importe dans la base t du site siteID le dump lu dans body. received est appelée une fois
// le fichier reçu et contrôlé, avant tout changement.
func (d *Dumps) Upload(ctx context.Context, siteID int64, t *Target, format string, body io.Reader, received func()) error {
	sv, err := d.server(ctx, t)
	if err != nil {
		return err
	}
	pg := sv.Family() == sqlserver.FamilyPostgreSQL
	dir, remove, err := d.workDir(ctx, t.SiteUser)
	if err != nil {
		return err
	}
	defer remove()
	file := dir + "/dump.sql.gz"
	sum, err := d.receive(ctx, t, format, body, dir, file, pg)
	if err != nil {
		return err
	}
	if sum.Created == 0 {
		return ErrDumpEmpty
	}
	received()

	repo := site.Repo{DB: d.DB}
	st, err := repo.ByID(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return ErrDatabaseNotFound{t.Database}
	}
	ctx, unlock, err := repo.Lock(ctx, st)
	if err != nil {
		return err
	}
	defer unlock()
	before, err := d.Databases.Contents(ctx, siteID, t.Database)
	if err != nil {
		return err
	}
	if existing := sum.Existing(before.Objects(), pg); len(existing) > 0 {
		e := ErrDumpExists{}
		for _, o := range existing {
			name := o.Name
			if o.Schema != "" && o.Schema != "public" {
				name = o.Schema + "." + name
			}
			e.Names = append(e.Names, name)
		}
		return e
	}
	saved := ""
	if len(before.Objects()) > 0 {
		b := &Databases{DB: d.DB, Databases: d.Databases, Run: d.Run}
		if saved, err = b.backupBefore(ctx, SiteDatabase{Name: t.Database, SiteUser: t.SiteUser, ServerID: t.ServerID}, "_import"); err != nil {
			return errors.Join(ErrDumpBackup, err)
		}
	}
	// Utilisateur SQL de la base : MariaDB rattache les vues et les déclencheurs au compte qui les
	// crée, et ils cessent de marcher s'il est supprimé.
	err = d.importWith(ctx, t, file, true, func() ([]byte, func(context.Context) error, error) {
		return d.Databases.OwnerAccount(ctx, siteID, t.Database)
	})
	if err == nil {
		return nil
	}
	undo, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Minute)
	defer cancel()
	_, uerr := d.Databases.DropAdded(undo, siteID, t.Database, before)
	return ErrDumpFailed{Err: err, Undo: uerr, Backup: saved}
}

// receive écrit le dump reçu dans file, compressé, et rend ce qu'il contient.
func (d *Dumps) receive(ctx context.Context, t *Target, format string, body io.Reader, dir, file string, pg bool) (*sqldump.Summary, error) {
	switch format {
	case FormatSQL:
		return d.convert(ctx, t, body, file, pg)
	case FormatGzip:
		zr, err := gzip.NewReader(body)
		if err != nil {
			return nil, unreadable(err)
		}
		return d.convert(ctx, t, zr, file, pg)
	case FormatZip:
	default:
		return nil, ErrDumpUnreadable
	}
	// Zip : l'index est à la fin, le fichier est d'abord reçu en entier.
	zip := dir + "/dump.zip"
	c, err := system.StreamFile(zip, t.SiteUser, body)
	if err := d.runUnlessFailed(ctx, c, err); err != nil {
		return nil, err
	}
	if c, err = system.ZipList(zip, t.SiteUser); err != nil {
		return nil, err
	}
	res, err := d.Run.Run(ctx, c)
	var se *system.Error
	if errors.As(err, &se) && se.Code > 0 && !se.TimedOut {
		return nil, ErrDumpArchive
	}
	if err != nil {
		return nil, err
	}
	if n := strings.Count(strings.TrimSpace(string(res.Stdout)), "\n") + 1; n != 1 || res.Truncated {
		return nil, ErrDumpArchive
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pr, pw := io.Pipe()
	c, err = system.ZipSQL(zip, t.SiteUser, pw)
	if err != nil {
		return nil, err
	}
	extracted := make(chan struct{})
	go func() {
		defer close(extracted)
		_, err := d.Run.Run(ctx, c)
		if errors.As(err, &se) && se.Code > 0 && !se.TimedOut {
			err = ErrDumpUnreadable // archive abîmée ou protégée par un mot de passe
		}
		pw.CloseWithError(err)
	}()
	sum, err := d.convert(ctx, t, pr, file, pg)
	pr.Close()
	cancel()
	<-extracted
	return sum, err
}

// unreadable remplace une erreur de décompression par ErrDumpUnreadable.
func unreadable(err error) error {
	var corrupt flate.CorruptInputError
	if errors.Is(err, gzip.ErrHeader) || errors.Is(err, gzip.ErrChecksum) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &corrupt) {
		return ErrDumpUnreadable
	}
	return err
}

// limited rend ErrDumpTooLarge au-delà de left octets.
type limited struct {
	r    io.Reader
	left int64
}

func (l *limited) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if l.left -= int64(n); l.left < 0 {
		return 0, ErrDumpTooLarge
	}
	return n, err
}

// convert copie le SQL de src dans file, compressé et sans clause DEFINER (MySQL, MariaDB), et le
// lit au passage. Ne rend la main qu'une fois src abandonné par tous.
func (d *Dumps) convert(ctx context.Context, t *Target, src io.Reader, file string, pg bool) (*sqldump.Summary, error) {
	src = &limited{r: src, left: maxDumpSQL}
	if !pg {
		pr, pw := io.Pipe()
		done := make(chan struct{})
		from := src
		go func() {
			defer close(done)
			pw.CloseWithError(stagingfiles.StripDefinersStream(from, pw))
		}()
		defer func() { pr.Close(); <-done }()
		src = pr
	}
	or, ow := io.Pipe()
	c, err := system.StreamFile(file, t.SiteUser, or)
	if err != nil {
		return nil, err
	}
	written := make(chan error, 1)
	go func() {
		_, err := d.Run.Run(ctx, c)
		if err != nil {
			or.CloseWithError(err) // écriture impossible (quota, disque plein) : la lecture s'arrête
		} else {
			_, _ = io.Copy(io.Discard, or)
		}
		written <- err
	}()
	zw, _ := gzip.NewWriterLevel(ow, gzip.BestSpeed)
	sum, err := sqldump.Scan(io.TeeReader(src, zw), sqldump.Options{PostgreSQL: pg, Database: t.Database})
	if err == nil {
		err = zw.Close()
	}
	ow.CloseWithError(err)
	werr := <-written
	if err != nil {
		return nil, unreadable(err)
	}
	return sum, werr
}
