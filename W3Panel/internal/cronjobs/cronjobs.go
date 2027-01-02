// Package cronjobs : tâches cron d'un site. Le fichier /etc/cron.d/<utilisateur du site> est réécrit
// dans la transaction qui modifie la base : un échec d'écriture annule la modification.
package cronjobs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/validate"
)

// CronDir : dossier des fichiers cron des sites (un fichier par utilisateur de site).
const CronDir = "/etc/cron.d"

// Templates : modèles de planification du formulaire (libellé, expression).
var Templates = [][2]string{
	{"Every minute", "* * * * *"}, {"Every 5 minutes", "*/5 * * * *"}, {"Once an hour", "0 * * * *"}, {"Every 3 hours", "0 */3 * * *"},
	{"Once a day (At 00:00)", "0 0 * * *"}, {"Every day at 4 a.m.", "0 4 * * *"}, {"Once a week (At 00:00 on Sunday)", "0 0 * * 0"},
	{"Once a month (At 00:00 on day-of-month 1)", "0 0 1 * *"},
}

// Expressions des champs de planification.
var fieldRes = map[string]*regexp.Regexp{
	"minute":  regexp.MustCompile(`^(\*|([0-5]?\d)(-(\d+))?)(\/\d+)?(,([0-5]?\d)(-(\d+))?)*(\/\d+)?$`),
	"hour":    regexp.MustCompile(`^(?:\*|[01]?\d|2[0-3])(?:,(?:[01]?\d|2[0-3]))*(?:-(?:[01]?\d|2[0-3]))?(?:\/(?:[01]?\d|2[0-3]))?$`),
	"day":     regexp.MustCompile(`^(\*|([1-9]|[12][0-9]|3[01])(,([1-9]|[12][0-9]|3[01]))*|(([1-9]|[12][0-9]|3[01])\-([1-9]|[12][0-9]|3[01]))|(\*\/[1-9][0-9]?)|([1-9]|[12][0-9]|3[01])\/[1-9][0-9]?)$`),
	"month":   regexp.MustCompile(`^(?:\*|(?:[1-9]|1[0-2])(?:-(?:[1-9]|1[0-2]))?(?:,(?:[1-9]|1[0-2])(?:-(?:[1-9]|1[0-2]))?)*)$`),
	"weekday": regexp.MustCompile(`^(?:\*|([0-7](?:-[0-7])?(?:,[0-7](?:-[0-7])?)*)|\*\/[1-7])$`),
}

// Fields : champs de planification dans l'ordre de la ligne cron.
var Fields = []string{"minute", "hour", "day", "month", "weekday"}

// forbiddenRe : partie « (?!.*\b(admin |wpanel|root|ubuntu|www-data)\b) » de l'expression
// de la commande (RE2 n'a pas d'assertion négative : le test est inversé).
var forbiddenRe = regexp.MustCompile(`\b(admin |wpanel|root|ubuntu|www-data)\b`)

// Job : tâche cron.
type Job struct {
	ID                                int64
	Minute, Hour, Day, Month, Weekday string
	Command                           string
}

// field renvoie la valeur d'un champ de la tâche cron par son nom.
func (j Job) field(name string) string {
	return map[string]string{"minute": j.Minute, "hour": j.Hour, "day": j.Day, "month": j.Month, "weekday": j.Weekday}[name]
}

// Line : ligne du fichier cron (6e champ : utilisateur du site).
func (j Job) Line(user string) string {
	return fmt.Sprintf("%s %s %s %s %s %s %s", j.Minute, j.Hour, j.Day, j.Month, j.Weekday, user, j.Command)
}

// Expression : planification et commande (donnée d'audit « crontabExpression »).
func (j Job) Expression(user string) string { return j.Line(user) }

// CleanCommand nettoie la commande saisie : séquences littérales
// « \r » et « \n » et tout antislash retirés, puis espaces de bord.
func CleanCommand(raw string) string {
	return strings.TrimSpace(strings.NewReplacer(`\r`, "", `\n`, "", `\`, "").Replace(raw))
}

// Violations : champ → messages.
type Violations map[string][]string

// Validate : contraintes du formulaire et de l'entité (NotBlank, expressions, longueur des
// colonnes). La commande ne doit nommer aucun utilisateur réservé (forbiddenRe) ni contenir
// de caractère de contrôle (le PHP n'excluait que le saut de ligne : un retour chariot
// passait).
func Validate(j Job) Violations {
	v := Violations{}
	for _, f := range Fields {
		val := strings.TrimSpace(j.field(f))
		msgs := validate.Check(validate.Of(val), validate.NotBlank, validate.Matches(fieldRes[f]), validate.MaxLength(16))
		if len(msgs) > 0 {
			v[f] = msgs
		}
	}
	msgs := validate.Check(validate.Of(j.Command), validate.NotBlank, validate.MaxLength(255))
	if j.Command != "" && (forbiddenRe.MatchString(j.Command) || strings.ContainsFunc(j.Command, func(r rune) bool { return r < 0x20 || r == 0x7f })) {
		msgs = append(msgs, validate.MsgNotValid)
	}
	if len(msgs) > 0 {
		v["command"] = msgs
	}
	return v
}

// DefaultCommand : commande proposée (script.php avec le PHP du site, sinon script.sh lancé par
// bash). script.sh n'est pas lancé directement (G-262, LP-AUDIT-178) : sur un site converti, la
// pose des droits retire le bit d'exécution hors des zones d'exécution (G-250, G-251), et la
// tâche cessait de marcher la nuit suivante.
func DefaultCommand(s *site.Site, phpVersion string) string {
	root := strings.TrimRight(s.RootDirectory, "/")
	if s.Type == site.TypePHP && phpVersion != "" {
		return fmt.Sprintf("/usr/bin/php%s /home/%s/htdocs/%s/script.php", phpVersion, s.User, root)
	}
	return fmt.Sprintf("/bin/bash /home/%s/htdocs/%s/script.sh", s.User, root)
}

// Service : tâches cron des sites (Now : horloge, time.Now si nil).
type Service struct {
	DB  *store.DB
	Run system.Runner
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ErrNotFound : tâche absente ou d'un autre site.
var ErrNotFound = errors.New("tâche cron inconnue pour ce site")

// querier est le sous-ensemble de *sql.DB et *sql.Tx utilisé pour lire les tâches.
type querier interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}

// listJobs lit les tâches cron du site.
func listJobs(ctx context.Context, q querier, siteID int64) ([]Job, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, minute, hour, day, month, weekday, command FROM cron_job WHERE site_id = ? ORDER BY created_at DESC, id DESC`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		var j Job
		if err := rows.Scan(&j.ID, &j.Minute, &j.Hour, &j.Day, &j.Month, &j.Weekday, &j.Command); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// List : tâches cron du site, les plus récentes d'abord (ordre du fichier cron).
func (s *Service) List(ctx context.Context, st *site.Site) ([]Job, error) {
	return listJobs(ctx, s.DB, st.ID)
}

// Get : tâche id du site ; ErrNotFound si elle est absente ou d'un autre site.
func (s *Service) Get(ctx context.Context, st *site.Site, id int64) (*Job, error) {
	jobs, err := listJobs(ctx, s.DB, st.ID)
	if err != nil {
		return nil, err
	}
	for _, j := range jobs {
		if j.ID == id {
			return &j, nil
		}
	}
	return nil, ErrNotFound
}

// Content : contenu du fichier cron (MAILTO="" puis une ligne par tâche, dans l'ordre reçu ;
// listJobs donne les plus récentes d'abord), fin de ligne finale comprise (exigée par cron).
func Content(user string, jobs []Job) string {
	lines := []string{`MAILTO=""`}
	for _, j := range jobs {
		lines = append(lines, j.Line(user))
	}
	return strings.Join(lines, "\n") + "\n"
}

// change applique f dans une transaction, puis réécrit le fichier du site depuis la base, une
// fois la transaction validée (ARCH-3) : l'écriture en root (jusqu'à 30 s) ne tient plus le
// verrou d'écriture de la base partagée. Le tout se fait sous le verrou du site (OPS-07,
// G-376) : une tâche ajoutée pendant la suppression du site laissait un /etc/cron.d/<compte>
// orphelin, qui réservait le nom du compte pour toujours. Fichier non écrit : la tâche reste
// enregistrée, l'erreur le dit, et la passe de nuit cron:files:sync le réécrit.
func (s *Service) change(ctx context.Context, st *site.Site, f func(tx *sql.Tx, ts string) error) error {
	ctx, unlock, err := site.Repo{DB: s.DB}.Lock(ctx, st)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.DB.InTx(ctx, func(tx *sql.Tx) error { return f(tx, store.FormatTime(s.now())) }); err != nil {
		return err
	}
	jobs, err := listJobs(ctx, s.DB, st.ID)
	if err == nil {
		err = s.writeFile(ctx, st.User, jobs)
	}
	if err != nil {
		return fmt.Errorf("%w : %v", ErrFileNotWritten, err)
	}
	return nil
}

// ErrFileNotWritten : la base est à jour, mais le fichier cron du site n'a pas été réécrit
// (la passe de nuit cron:files:sync le fera).
var ErrFileNotWritten = errors.New("cron job saved, but the cron file of the site could not be written; it will be rewritten tonight")

// writeFile écrit /etc/cron.d/<compte> depuis la liste des tâches, en 0640 root:wpanel : les
// commandes portent souvent une clé (adresse de tâche), que tout compte du serveur lisait en
// 0644 (SEC2-06). cron lit le fichier en root.
func (s *Service) writeFile(ctx context.Context, user string, jobs []Job) error {
	return system.WriteFile(ctx, s.Run, system.File{Path: CronDir + "/" + user, Content: []byte(Content(user, jobs)), Mode: "640", Owner: "root", Group: "wpanel", As: system.AsRoot})
}

// ReadFile lit un fichier cron (os.ReadFile ; remplacé par les essais).
var ReadFile = os.ReadFile

// SyncReport : bilan de Sync.
type SyncReport struct {
	Written []string          // comptes dont le fichier a été réécrit
	Failed  map[string]string // compte → erreur
}

// Sync remet chaque fichier cron d'accord avec la base (passe de nuit cron:files:sync, ARCH-3) :
// un fichier n'est réécrit que s'il diffère, sous le verrou du site ; un site sans tâche et sans
// fichier est laissé tel quel. Un site en échec n'arrête pas les autres.
func (s *Service) Sync(ctx context.Context) (SyncReport, error) {
	rep := SyncReport{Failed: map[string]string{}}
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM site ORDER BY id`)
	if err != nil {
		return rep, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return rep, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return rep, err
	}
	for _, id := range ids {
		st, err := site.Repo{DB: s.DB}.ByID(ctx, id)
		if err != nil {
			continue // supprimé entre-temps
		}
		written, err := s.syncSite(ctx, st)
		switch {
		case errors.Is(err, sitelock.ErrGone):
		case err != nil:
			rep.Failed[st.User] = err.Error()
		case written:
			rep.Written = append(rep.Written, st.User)
		}
	}
	return rep, nil
}

func (s *Service) syncSite(ctx context.Context, st *site.Site) (bool, error) {
	ctx, unlock, err := site.Repo{DB: s.DB}.Lock(ctx, st)
	if err != nil {
		return false, err
	}
	defer unlock()
	jobs, err := listJobs(ctx, s.DB, st.ID)
	if err != nil {
		return false, err
	}
	current, err := ReadFile(CronDir + "/" + st.User)
	switch {
	case errors.Is(err, fs.ErrNotExist) && len(jobs) == 0:
		return false, nil
	case err == nil && string(current) == Content(st.User, jobs):
		return false, nil
	}
	return true, s.writeFile(ctx, st.User, jobs)
}

// trimmed retire les espaces autour des champs de la tâche.
func trimmed(j Job) Job {
	j.Minute, j.Hour, j.Day, j.Month, j.Weekday = strings.TrimSpace(j.Minute), strings.TrimSpace(j.Hour), strings.TrimSpace(j.Day), strings.TrimSpace(j.Month), strings.TrimSpace(j.Weekday)
	j.Command = CleanCommand(j.Command)
	return j
}

// Add nettoie et valide la tâche, l'enregistre et réécrit le fichier cron ; les violations
// sont rendues sans erreur ni écriture.
func (s *Service) Add(ctx context.Context, st *site.Site, j Job) (Job, Violations, error) {
	j = trimmed(j)
	if v := Validate(j); len(v) > 0 {
		return j, v, nil
	}
	err := s.change(ctx, st, func(tx *sql.Tx, ts string) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO cron_job (site_id, created_at, updated_at, minute, hour, day, month, weekday, command) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			st.ID, ts, ts, j.Minute, j.Hour, j.Day, j.Month, j.Weekday, j.Command)
		if err == nil {
			j.ID, _ = res.LastInsertId()
		}
		return err
	})
	return j, nil, err
}

// Update : comme Add pour une tâche existante du site (ErrNotFound sinon).
func (s *Service) Update(ctx context.Context, st *site.Site, j Job) (Job, Violations, error) {
	if _, err := s.Get(ctx, st, j.ID); err != nil {
		return j, nil, err
	}
	j = trimmed(j)
	if v := Validate(j); len(v) > 0 {
		return j, v, nil
	}
	err := s.change(ctx, st, func(tx *sql.Tx, ts string) error {
		_, err := tx.ExecContext(ctx, `UPDATE cron_job SET updated_at = ?, minute = ?, hour = ?, day = ?, month = ?, weekday = ?, command = ? WHERE id = ? AND site_id = ?`,
			ts, j.Minute, j.Hour, j.Day, j.Month, j.Weekday, j.Command, j.ID, st.ID)
		return err
	})
	return j, nil, err
}

// Delete supprime la tâche du site, réécrit le fichier cron et renvoie la tâche supprimée.
func (s *Service) Delete(ctx context.Context, st *site.Site, id int64) (*Job, error) {
	j, err := s.Get(ctx, st, id)
	if err != nil {
		return nil, err
	}
	err = s.change(ctx, st, func(tx *sql.Tx, _ string) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM cron_job WHERE id = ? AND site_id = ?`, id, st.ID)
		return err
	})
	return j, err
}

// Rewrite réécrit le fichier cron du site depuis la base (reconstruction après la perte du
// serveur, LP-AUDIT-181) ; site sans tâche : rien.
func (s *Service) Rewrite(ctx context.Context, st *site.Site) error {
	jobs, err := listJobs(ctx, s.DB, st.ID)
	if err != nil || len(jobs) == 0 {
		return err
	}
	return s.writeFile(ctx, st.User, jobs)
}
