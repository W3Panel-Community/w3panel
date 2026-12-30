// Package jobs : tâches asynchrones de l'API REST (création et suppression de sites,
// certificats, exports et imports de bases, sauvegardes, remise des permissions). Chaque tâche a un identifiant unique, un état
// (pending, running, completed, failed, cancelled), un journal de progression et un
// résultat ; une même opération sur une même cible ne s'exécute qu'une fois à la fois.
// Persistées dans la base de l'API ; une tâche interrompue par un arrêt du service est
// marquée comme telle au démarrage suivant.
package jobs

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"w3panel/internal/sitelock"
	"w3panel/internal/store"
)

// États.
const (
	Pending   = "pending"
	Running   = "running"
	Completed = "completed"
	Failed    = "failed"
	Cancelled = "cancelled"
)

// Schema : tables des tâches (base de l'API).
const Schema = `
CREATE TABLE IF NOT EXISTS api_job (
	id TEXT PRIMARY KEY NOT NULL,
	kind TEXT NOT NULL,
	target TEXT NOT NULL,
	status TEXT NOT NULL,
	key_id TEXT NOT NULL,
	key_name TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	started_at DATETIME DEFAULT NULL,
	finished_at DATETIME DEFAULT NULL,
	result TEXT DEFAULT NULL,
	error_code TEXT DEFAULT NULL,
	error_message TEXT DEFAULT NULL,
	step TEXT DEFAULT NULL,
	progress INTEGER DEFAULT NULL
);
CREATE INDEX IF NOT EXISTS api_job_created_at ON api_job (created_at);
CREATE TABLE IF NOT EXISTS api_job_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
	job_id TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	line TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS api_job_log_job ON api_job_log (job_id, id);
`

// Job : état d'une tâche.
type Job struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind" doc:"opération, par exemple site.create"`
	Target     string     `json:"target" doc:"cible, par exemple le domaine"`
	Status     string     `json:"status" enum:"pending,running,completed,failed,cancelled"`
	KeyName    string     `json:"keyName" doc:"clé d'API qui a lancé la tâche"`
	CreatedAt  time.Time  `json:"createdAt"`
	StartedAt  *time.Time `json:"startedAt,omitempty"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
	// Step, Progress : étape en cours et avancement (0 à 100) annoncés par la tâche (Report) ;
	// absents tant qu'elle n'en annonce pas. Une tâche terminée avec succès est à 100.
	Step     string          `json:"step,omitempty" doc:"étape en cours, propre à l'opération"`
	Progress *int            `json:"progress,omitempty" doc:"avancement de 0 à 100, quand il est connu"`
	Result   json.RawMessage `json:"result,omitempty"`
	Error    *ErrorInfo      `json:"error,omitempty"`
	keyID    string
}

// KeyID : identifiant de la clé qui a lancé la tâche.
func (j *Job) KeyID() string { return j.keyID }

// ErrorInfo : erreur d'une tâche échouée.
type ErrorInfo struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// LogLine : ligne du journal de progression.
type LogLine struct {
	Time time.Time `json:"time"`
	Line string    `json:"line"`
}

// Error : erreur métier d'une tâche (code stable).
type Error struct{ Code, Message string }

// Error renvoie « CODE: message » (interface error).
func (e *Error) Error() string { return e.Code + ": " + e.Message }

var (
	// ErrNotFound : aucune tâche de cet identifiant (Get, Cancel).
	ErrNotFound = errors.New("tâche introuvable")
	// ErrFinished : tâche déjà terminée, plus rien à annuler (Cancel).
	ErrFinished = errors.New("tâche déjà terminée")
)

// DuplicateError : même opération déjà en cours sur la même cible.
type DuplicateError struct {
	ID string
	// Resource : ressource tenue par cette tâche (AX-6) ; vide : même opération sur la même cible.
	Resource string
}

// Error signale la tâche déjà en cours sur la même cible.
func (e *DuplicateError) Error() string { return "tâche déjà en cours : " + e.ID }

// Func : travail d'une tâche ; logf alimente le journal de progression.
type Func func(ctx context.Context, logf func(format string, a ...any)) (any, error)

// Manager exécute et suit les tâches.
type Manager struct {
	DB  *store.DB
	Log *slog.Logger
	Now func() time.Time
	// Max : tâches exécutées en même temps (défaut 4) ; les autres attendent (pending).
	Max int
	// PerKey : tâches d'une même clé exécutées en même temps (défaut 2) : une clé ne peut pas
	// occuper toutes les places (AX-9, audit du 22 nov. 2026).
	PerKey int
	// MaxQueued : tâches en attente ou en cours au plus, toutes clés confondues (défaut 200) ;
	// au-delà, Submit rend ErrTooManyJobs (AX-9).
	MaxQueued int

	mu       sync.Mutex
	base     context.Context
	stop     context.CancelCauseFunc
	cancel   map[string]context.CancelFunc
	active   map[string]string // kind|target → id
	locks    map[string]*lockState
	keySlots map[string]chan struct{}
	queued   int
	slots    chan struct{}
	wg       sync.WaitGroup
	started  bool
	stopping bool
}

// Lock : ressource tenue par une tâche (AX-6) : partagée (plusieurs tâches à la fois) ou
// exclusive (seule, et pas pendant une tâche qui la partage). Par exemple « site:<domaine> »,
// exclusif pour la suppression ou la restauration d'un site, partagé pour ses autres tâches.
type Lock struct {
	Name      string
	Exclusive bool
}

// Shared et Exclusive construisent un Lock.
func Shared(name string) Lock    { return Lock{Name: name} }
func Exclusive(name string) Lock { return Lock{Name: name, Exclusive: true} }

// lockState : tâches qui tiennent une ressource.
type lockState struct {
	exclusive string
	shared    map[string]bool
}

// ErrShutdown : cause de l'annulation des tâches à l'arrêt du service (état final
// failed/INTERRUPTED, pas cancelled).
var ErrShutdown = errors.New("service arrêté")

// ErrStopping : le service s'arrête, aucune tâche n'est plus acceptée.
var ErrStopping = errors.New("service en cours d'arrêt : aucune tâche acceptée")

// ErrTooManyJobs : trop de tâches en attente ou en cours.
var ErrTooManyJobs = errors.New("trop de tâches en attente")

func (m *Manager) now() time.Time {
	if m.Now == nil {
		return time.Now()
	}
	return m.Now()
}

// logger renvoie le journal du gestionnaire (journal par défaut sinon).
func (m *Manager) logger() *slog.Logger {
	if m.Log == nil {
		return slog.Default()
	}
	return m.Log
}

// Migrate crée les tables.
func Migrate(ctx context.Context, db *store.DB) error {
	if _, err := db.ExecContext(ctx, Schema); err != nil {
		return err
	}
	// Base créée avant l'étape et la progression des tâches : colonnes ajoutées.
	for _, col := range []string{"step TEXT DEFAULT NULL", "progress INTEGER DEFAULT NULL"} {
		name, _, _ := strings.Cut(col, " ")
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('api_job') WHERE name = ?`, name).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := db.ExecContext(ctx, `ALTER TABLE api_job ADD COLUMN `+col); err != nil {
				return err
			}
		}
	}
	return nil
}

// progressKey : clé de contexte de la fonction d'annonce d'une tâche.
type progressKey struct{}

// Report annonce l'étape en cours de la tâche de ctx et son avancement (0 à 100 ; négatif :
// inconnu, l'avancement précédent est gardé). Sans effet hors d'une tâche.
func Report(ctx context.Context, step string, percent int) {
	if f, ok := ctx.Value(progressKey{}).(func(string, int)); ok {
		f(step, percent)
	}
}

// Start prépare le gestionnaire : les tâches restées pending ou running (service arrêté
// pendant leur exécution) passent en failed/INTERRUPTED. ctx borne la vie des tâches ; à
// l'arrêt du service, préférer Shutdown, qui leur laisse un délai.
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.base, m.stop = context.WithCancelCause(ctx)
	m.cancel = map[string]context.CancelFunc{}
	m.active = map[string]string{}
	m.locks = map[string]*lockState{}
	m.keySlots = map[string]chan struct{}{}
	max := m.Max
	if max < 1 {
		max = 4
	}
	m.slots = make(chan struct{}, max)
	m.started = true
	_, err := m.DB.ExecContext(ctx, `UPDATE api_job SET status = ?, finished_at = ?, error_code = 'INTERRUPTED',
		error_message = 'service arrêté pendant la tâche' WHERE status IN (?, ?)`, Failed, store.FormatTime(m.now()), Pending, Running)
	return err
}

// Shutdown arrête le gestionnaire (AX-10) : plus aucune tâche acceptée (ErrStopping), les
// tâches en cours ont grace pour finir ; ensuite elles sont annulées avec la cause ErrShutdown
// (état final failed/INTERRUPTED) et Shutdown attend leur fin, retours arrière compris.
func (m *Manager) Shutdown(grace time.Duration) {
	m.mu.Lock()
	m.stopping = true
	stop := m.stop
	m.mu.Unlock()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return
	case <-time.After(grace):
	}
	if stop != nil {
		m.logger().Warn("tâches : arrêt du service, tâches en cours interrompues")
		stop(ErrShutdown)
	}
	<-done
}

// newID tire un identifiant de tâche aléatoire.
func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Submit enregistre et lance une tâche (erreur si Start n'a pas été appelé). Même kind et
// même target déjà en cours : *DuplicateError (avec l'identifiant de la tâche existante).
func (m *Manager) Submit(kind, target, keyID, keyName string, fn Func) (*Job, error) {
	return m.SubmitLocked(kind, target, keyID, keyName, nil, fn)
}

// SubmitLocked : Submit avec des ressources tenues pendant la tâche (AX-6) ; une ressource
// tenue de façon incompatible par une autre tâche : *DuplicateError (identifiant de cette
// tâche, Resource renseigné). Service qui s'arrête : ErrStopping ; trop de tâches :
// ErrTooManyJobs.
func (m *Manager) SubmitLocked(kind, target, keyID, keyName string, locks []Lock, fn Func) (*Job, error) {
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return nil, errors.New("gestionnaire de tâches non démarré")
	}
	if m.stopping {
		m.mu.Unlock()
		return nil, ErrStopping
	}
	slot := kind + "|" + target
	if id, ok := m.active[slot]; ok {
		m.mu.Unlock()
		return nil, &DuplicateError{ID: id}
	}
	for _, l := range locks {
		if id := m.lockConflict(l); id != "" {
			m.mu.Unlock()
			return nil, &DuplicateError{ID: id, Resource: l.Name}
		}
	}
	maxQueued := m.MaxQueued
	if maxQueued < 1 {
		maxQueued = 200
	}
	if m.queued >= maxQueued {
		m.mu.Unlock()
		return nil, ErrTooManyJobs
	}
	j := &Job{ID: newID(), Kind: kind, Target: target, Status: Pending, KeyName: keyName, CreatedAt: m.now().UTC().Truncate(time.Second), keyID: keyID}
	// Place réservée sous le verrou, écriture en base hors du verrou (AX-28) : une base occupée
	// ne bloque ni Cancel ni la fin des autres tâches.
	ctx, cancel := context.WithCancel(m.base)
	m.active[slot] = j.ID
	m.cancel[j.ID] = cancel
	m.takeLocks(j.ID, locks)
	m.queued++
	m.wg.Add(1)
	m.mu.Unlock()

	if _, err := m.DB.Exec(`INSERT INTO api_job (id, kind, target, status, key_id, key_name, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		j.ID, kind, target, Pending, keyID, keyName, store.FormatTime(j.CreatedAt)); err != nil {
		m.release(j.ID, slot, locks)
		m.wg.Done()
		return nil, err
	}
	go m.run(ctx, j, slot, locks, fn)
	return j, nil
}

// Holder : identifiant d'une tâche qui tient la ressource name, en partage ou en exclusivité ;
// "" sinon (G-207 : chemins immédiats refusés pendant une tâche qui la tient).
func (m *Manager) Holder(name string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lockConflict(Exclusive(name))
}

// lockConflict : identifiant d'une tâche qui tient l (verrou m.mu tenu), "" sinon.
func (m *Manager) lockConflict(l Lock) string {
	st := m.locks[l.Name]
	if st == nil {
		return ""
	}
	if st.exclusive != "" {
		return st.exclusive
	}
	if l.Exclusive {
		for id := range st.shared {
			return id
		}
	}
	return ""
}

// takeLocks : ressources prises par la tâche id (verrou m.mu tenu).
func (m *Manager) takeLocks(id string, locks []Lock) {
	for _, l := range locks {
		st := m.locks[l.Name]
		if st == nil {
			st = &lockState{shared: map[string]bool{}}
			m.locks[l.Name] = st
		}
		if l.Exclusive {
			st.exclusive = id
		} else {
			st.shared[id] = true
		}
	}
}

// release libère la cible, les ressources et la place en file de la tâche id.
func (m *Manager) release(id, slot string, locks []Lock) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.active, slot)
	if c := m.cancel[id]; c != nil {
		c()
	}
	delete(m.cancel, id)
	for _, l := range locks {
		if st := m.locks[l.Name]; st != nil {
			if st.exclusive == id {
				st.exclusive = ""
			}
			delete(st.shared, id)
			if st.exclusive == "" && len(st.shared) == 0 {
				delete(m.locks, l.Name)
			}
		}
	}
	m.queued--
}

// keySlot : places d'exécution d'une clé (PerKey, défaut 2).
func (m *Manager) keySlot(keyID string) chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.keySlots[keyID]
	if ch == nil {
		n := m.PerKey
		if n < 1 {
			n = 2
		}
		ch = make(chan struct{}, n)
		m.keySlots[keyID] = ch
	}
	return ch
}

// stopped : état final d'une tâche arrêtée par l'annulation de son contexte : demandée par le
// client (cancelled), ou par l'arrêt du service (failed/INTERRUPTED, AX-10).
func (m *Manager) stopped(ctx context.Context, id string, beforeStart bool) {
	if errors.Is(context.Cause(ctx), ErrShutdown) {
		msg := "service arrêté pendant la tâche"
		if beforeStart {
			msg = "service arrêté avant le démarrage de la tâche"
		}
		m.finish(id, Failed, nil, &ErrorInfo{Code: "INTERRUPTED", Message: msg})
		return
	}
	msg := "tâche annulée"
	if beforeStart {
		msg = "tâche annulée avant son démarrage"
	}
	m.finish(id, Cancelled, nil, &ErrorInfo{Code: "CANCELLED", Message: msg})
}

// FailedMessage : message rendu au client pour une tâche arrêtée par une erreur interne ; le
// détail est dans le journal du serveur, sous l'identifiant de la tâche.
func FailedMessage(id string) string {
	return "erreur interne pendant l'opération (tâche " + id + ") : le détail est dans le journal du serveur"
}

// run attend une place libre, exécute la tâche (panique comprise), enregistre son état final
// (une *Error donne son code et son message ; toute autre erreur JOB_FAILED et un message
// générique) et libère sa cible.
func (m *Manager) run(ctx context.Context, j *Job, slot string, locks []Lock, fn Func) {
	defer m.wg.Done()
	defer m.release(j.ID, slot, locks)
	// Place de la clé, puis place commune ; annulée en attente : rien n'est lancé.
	ks := m.keySlot(j.keyID)
	select {
	case ks <- struct{}{}:
	case <-ctx.Done():
		m.stopped(ctx, j.ID, true)
		return
	}
	defer func() { <-ks }()
	select {
	case m.slots <- struct{}{}:
	case <-ctx.Done():
		m.stopped(ctx, j.ID, true)
		return
	}
	defer func() { <-m.slots }()
	// Les deux cas d'un select prêts en même temps sont tirés au hasard : une place obtenue
	// après l'annulation ne lance pas la tâche.
	if ctx.Err() != nil {
		m.stopped(ctx, j.ID, true)
		return
	}
	if _, err := m.DB.Exec(`UPDATE api_job SET status = ?, started_at = ? WHERE id = ? AND status = ?`, Running, store.FormatTime(m.now()), j.ID, Pending); err != nil {
		m.logger().Error("tâche : démarrage", "tâche", j.ID, "erreur", err)
	}
	logf := func(format string, a ...any) {
		if _, err := m.DB.Exec(`INSERT INTO api_job_log (job_id, created_at, line) VALUES (?, ?, ?)`, j.ID, store.FormatTime(m.now()), fmt.Sprintf(format, a...)); err != nil {
			m.logger().Warn("tâche : journal", "tâche", j.ID, "erreur", err)
		}
	}
	ctx = context.WithValue(ctx, progressKey{}, func(step string, percent int) {
		var p any
		if percent >= 0 {
			p = min(percent, 100)
		}
		if _, err := m.DB.Exec(`UPDATE api_job SET step = ?, progress = COALESCE(?, progress) WHERE id = ? AND status = ?`, step, p, j.ID, Running); err != nil {
			m.logger().Warn("tâche : progression", "tâche", j.ID, "erreur", err)
		}
	})
	var (
		res any
		err error
	)
	func() {
		defer func() {
			if v := recover(); v != nil {
				err = fmt.Errorf("panique : %v", v)
			}
		}()
		res, err = fn(ctx, logf)
	}()
	switch {
	case err == nil:
		var raw []byte
		if res != nil {
			raw, _ = json.Marshal(res)
		}
		m.finish(j.ID, Completed, raw, nil)
	case ctx.Err() != nil:
		m.stopped(ctx, j.ID, false)
	default:
		var je *Error
		if errors.As(err, &je) {
			m.finish(j.ID, Failed, nil, &ErrorInfo{Code: je.Code, Message: je.Message})
			return
		}
		// Site tenu par une autre opération au-delà de l'attente : le client peut relancer, comme
		// après un 409 SITE_BUSY d'une route immédiate (ARC2-043).
		if errors.Is(err, sitelock.ErrBusy) {
			m.finish(j.ID, Failed, nil, &ErrorInfo{Code: "SITE_BUSY", Message: err.Error()})
			return
		}
		// Erreur interne (commande système, base, panique) : son texte peut nommer une commande ou
		// un chemin du serveur. Il va au journal du serveur, avec l'identifiant de la tâche ; le
		// client reçoit un message générique, comme pour une erreur 500 synchrone (audit de l'API,
		// API-6, décision de l'utilisateur du 22 nov. 2026).
		m.logger().Error("tâche en échec", "tâche", j.ID, "type", j.Kind, "cible", j.Target, "erreur", err)
		m.finish(j.ID, Failed, nil, &ErrorInfo{Code: "JOB_FAILED", Message: FailedMessage(j.ID)})
	}
}

// finish enregistre l'état final d'une tâche (résultat ou erreur, date de fin).
func (m *Manager) finish(id, status string, result []byte, e *ErrorInfo) {
	var res, code, msg any
	if result != nil {
		res = string(result)
	}
	if e != nil {
		code, msg = e.Code, e.Message
	}
	// Succès : avancement à 100 ; échec ou annulation : l'étape et l'avancement atteints restent.
	var done any
	if status == Completed {
		done = 100
	}
	// Réessayée (AX-28) : un état final perdu laisserait la tâche « running » en base jusqu'au
	// redémarrage, comptée par « jobs active » (attente de la mise à jour).
	var err error
	for attempt, wait := 0, 250*time.Millisecond; attempt < 4; attempt, wait = attempt+1, wait*2 {
		if _, err = m.DB.Exec(`UPDATE api_job SET status = ?, finished_at = ?, result = ?, error_code = ?, error_message = ?, progress = COALESCE(?, progress) WHERE id = ?`,
			status, store.FormatTime(m.now()), res, code, msg, done, id); err == nil {
			return
		}
		if attempt < 3 {
			time.Sleep(wait)
		}
	}
	m.logger().Error("tâche : fin", "tâche", id, "erreur", err)
}

// Cancel annule une tâche en attente ou en cours ; ErrNotFound si elle est inconnue,
// ErrFinished si elle est déjà terminée.
func (m *Manager) Cancel(id string) error {
	m.mu.Lock()
	c, ok := m.cancel[id]
	m.mu.Unlock()
	if !ok {
		if _, err := m.Get(context.Background(), id); err != nil {
			return err
		}
		return ErrFinished
	}
	c()
	return nil
}

// Wait attend la fin des tâches lancées (arrêt du service, tests).
func (m *Manager) Wait() { m.wg.Wait() }

const jobColumns = `id, kind, target, status, key_id, key_name, created_at || '', COALESCE(started_at || '', ''), COALESCE(finished_at || '', ''),
	COALESCE(result, ''), COALESCE(error_code, ''), COALESCE(error_message, ''), COALESCE(step, ''), progress`

// scanJob lit une tâche depuis une ligne de résultat SQL.
func scanJob(sc interface{ Scan(...any) error }) (*Job, error) {
	var j Job
	var created, started, finished, result, code, msg string
	var progress sql.NullInt64
	if err := sc.Scan(&j.ID, &j.Kind, &j.Target, &j.Status, &j.keyID, &j.KeyName, &created, &started, &finished, &result, &code, &msg, &j.Step, &progress); err != nil {
		return nil, err
	}
	if progress.Valid {
		p := int(progress.Int64)
		j.Progress = &p
	}
	j.CreatedAt, _ = store.ParseTime(created)
	if t, err := store.ParseTime(started); err == nil {
		j.StartedAt = &t
	}
	if t, err := store.ParseTime(finished); err == nil {
		j.FinishedAt = &t
	}
	if result != "" {
		j.Result = json.RawMessage(result)
	}
	if code != "" {
		j.Error = &ErrorInfo{Code: code, Message: msg}
	}
	return &j, nil
}

// Get renvoie une tâche (ErrNotFound si elle est inconnue).
func (m *Manager) Get(ctx context.Context, id string) (*Job, error) {
	j, err := scanJob(m.DB.QueryRowContext(ctx, `SELECT `+jobColumns+` FROM api_job WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return j, err
}

// List renvoie au plus limit tâches, les plus récentes d'abord (keyID vide : toutes les
// clés).
func (m *Manager) List(ctx context.Context, keyID string, limit int) ([]*Job, error) {
	q, args := `SELECT `+jobColumns+` FROM api_job`, []any{}
	if keyID != "" {
		q += ` WHERE key_id = ?`
		args = append(args, keyID)
	}
	q += ` ORDER BY created_at DESC, rowid DESC LIMIT ?`
	args = append(args, limit)
	rows, err := m.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Job{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// Logs renvoie le journal de progression d'une tâche.
func (m *Manager) Logs(ctx context.Context, id string) ([]LogLine, error) {
	rows, err := m.DB.QueryContext(ctx, `SELECT created_at || '', line FROM api_job_log WHERE job_id = ? ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogLine{}
	for rows.Next() {
		var t, line string
		if err := rows.Scan(&t, &line); err != nil {
			return nil, err
		}
		ts, _ := store.ParseTime(t)
		out = append(out, LogLine{Time: ts, Line: line})
	}
	return out, rows.Err()
}

// PurgeFinished supprime les tâches terminées avant before et leurs journaux (audit AM-8 :
// les tables des tâches grossissaient sans fin). Les tâches en cours ne sont jamais touchées.
func PurgeFinished(db *store.DB, before time.Time) (int64, error) {
	cutoff := store.FormatTime(before)
	var n int64
	err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM api_job_log WHERE job_id IN (SELECT id FROM api_job WHERE finished_at IS NOT NULL AND finished_at < ?)`, cutoff); err != nil {
			return err
		}
		res, err := tx.Exec(`DELETE FROM api_job WHERE finished_at IS NOT NULL AND finished_at < ?`, cutoff)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

// Active compte les tâches en attente ou en cours (G-122 : la mise à jour attend qu'il n'y en
// ait plus avant d'arrêter les services). Table absente (base de l'API jamais servie) : 0.
func Active(ctx context.Context, db *store.DB) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_job WHERE status IN (?, ?)`, Pending, Running).Scan(&n)
	if err != nil && strings.Contains(err.Error(), "no such table") {
		return 0, nil
	}
	return n, err
}
