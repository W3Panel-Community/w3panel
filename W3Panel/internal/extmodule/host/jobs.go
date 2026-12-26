package host

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"w3panel/internal/account"
	"w3panel/internal/notify"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
)

// États d'une tâche en base.
const (
	StateRunning = "running"
	StateUndoing = "undoing" // échec, retrait des sites en cours
	StateDone    = "done"
	StateFailed  = "failed"
)

// Causes d'échec données par le panneau (JobView.Code) ; le module peut donner les siennes.
const (
	FailExpired   = "JOB_EXPIRED"
	FailStopped   = "MODULE_STOPPED"
	FailRestarted = "PANEL_RESTARTED"
)

// Résultat d'un retrait en échec (colonne undo).
const (
	undoFailed    = "failed"
	undoAbandoned = "abandoned"
)

// UndoFailedSubject : notification d'un site que le panneau n'a pas pu retirer.
const UndoFailedSubject = "External module: a site could not be removed"

var (
	jobNameRe    = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,39}$`)
	errorCodeRe  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,39}$`)
	secretNameRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`)
)

// liveJob : tâche en cours dans ce processus. Une tâche ne survit pas au panneau (décision B).
type liveJob struct {
	id, module string
	pid        int
	userID     int64
	locale     string
	ip, agent  string
	deadline   time.Time
	ctx        context.Context // annulé à la fin de la tâche, ou à l'arrêt du panneau
	cancel     context.CancelFunc
	op         sync.Mutex // une opération à la fois ; le retrait l'attend
	userName   string     // au journal d'audit
	userRole   string
	key        APIKey             // tâche lancée par l'API ; vide : par le panneau
	sites      map[int64]*jobSite // sites créés, verrouillés jusqu'à la fin (op)
	mails      int                // e-mails envoyés (op)
}

// ownLive : tâche en cours id de ce module, ouverte par ce même processus.
func (h *Host) ownLive(peer Peer, id string) (*liveJob, error) {
	h.mu.Lock()
	j := h.live[id]
	h.mu.Unlock()
	if j == nil || j.module != peer.Module || j.pid != peer.PID || j.ctx.Err() != nil || !h.Now().Before(j.deadline) {
		return nil, refuse(http.StatusConflict, codeJobRequired, "no running job under this W3P-Job-Id")
	}
	return j, nil
}

// running : ownLive, si l'utilisateur de la tâche a toujours le droit de créer des sites et si sa
// clé d'API est toujours valable ; rend aussi son rôle actuel.
func (h *Host) running(ctx context.Context, peer Peer, id string) (*liveJob, string, error) {
	j, err := h.ownLive(peer, id)
	if err != nil {
		return nil, "", err
	}
	if j.key.ID != "" {
		ok, err := h.KeyActive(ctx, j.key.ID)
		if err != nil {
			return nil, "", err
		}
		if !ok {
			return nil, "", refuse(http.StatusForbidden, codeDenied, "the API key of this job is no longer valid")
		}
		if j.userID == 0 { // clé sans utilisateur : droits d'administrateur
			return j, account.RoleAdmin, nil
		}
	}
	var role string
	var active bool
	err = h.DB.QueryRowContext(ctx, `SELECT role, status FROM user WHERE id = ?`, j.userID).Scan(&role, &active)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, "", err
	}
	if !active || (role != account.RoleAdmin && role != account.RoleSiteManager) {
		return nil, "", refuse(http.StatusForbidden, codeDenied, "the user of this job no longer has the right to do this")
	}
	return j, role, nil
}

// action : requête en cours d'un compte qui peut créer des sites ; une action, pas l'affichage
// d'une page.
func (c *call) action() (Request, error) {
	req, err := c.request()
	if err != nil {
		return Request{}, err
	}
	if !req.Action {
		return Request{}, refuse(http.StatusForbidden, codeDenied, "allowed while handling an action, not a page view")
	}
	if req.User.Role != account.RoleAdmin && req.User.Role != account.RoleSiteManager {
		return Request{}, refuse(http.StatusForbidden, codeDenied, "insufficient role")
	}
	return req, nil
}

// openJob : POST /v1/jobs.
func (c *call) openJob() (any, error) {
	h := c.h
	req, err := c.action()
	if err != nil {
		return nil, err
	}
	var in struct{ Name, Label string }
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if !jobNameRe.MatchString(in.Name) || !plainText(in.Label, 128) {
		return nil, refuse(http.StatusBadRequest, codeInvalid, "invalid name or label")
	}
	raw, err := randomID()
	if err != nil {
		return nil, err
	}
	now := h.Now()
	ctx, cancel := context.WithCancel(h.Tasks.Context())
	j := &liveJob{id: "j_" + raw, module: c.peer.Module, pid: c.peer.PID, userID: req.User.ID, locale: req.Locale,
		ip: req.IP, agent: req.UserAgent, deadline: now.Add(JobTimeout), ctx: ctx, cancel: cancel, userName: req.User.UserName, userRole: req.User.Role, key: req.Key}
	h.mu.Lock()
	n := 0
	for _, o := range h.live {
		if o.module == j.module {
			n++
		}
	}
	if n < maxModuleJobs {
		if h.live == nil {
			h.live = map[string]*liveJob{}
		}
		h.live[j.id] = j
	}
	h.mu.Unlock()
	if n >= maxModuleJobs {
		cancel()
		return nil, refuse(http.StatusTooManyRequests, codeRate, "%d jobs already running", n)
	}
	if _, err := h.DB.ExecContext(context.WithoutCancel(c.r.Context()), `INSERT INTO w3panel_extmodule_job (id, module, name, label, user_id, user_name, user_role, state, created_at, api_key_id, api_key_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		j.id, j.module, in.Name, in.Label, j.userID, j.userName, j.userRole, StateRunning, store.FormatTime(now), j.key.ID, j.key.Name); err != nil {
		h.forget(j)
		return nil, err
	}
	h.record(j, "EXTMODULE_JOB_START", map[string]any{"module": j.module, "job": j.id, "name": in.Name, "label": in.Label})
	return map[string]string{"id": j.id}, nil
}

// forget retire une tâche finie de la mémoire et annule son contexte.
func (h *Host) forget(j *liveJob) {
	h.mu.Lock()
	delete(h.live, j.id)
	h.mu.Unlock()
	j.cancel()
}

// record : journal d'audit, au nom de l'utilisateur qui a lancé la tâche.
func (h *Host) record(j *liveJob, name string, data map[string]any) {
	if err := account.RecordEvent(context.Background(), h.DB, account.Event{Name: name, UserName: j.userName, UserRole: j.userRole, Data: data,
		IP: j.ip, UserAgent: j.agent, Time: h.Now()}); err != nil {
		h.Log.Error("journal d'audit", "erreur", err)
	}
}

// pathJob : tâche nommée par l'adresse.
func (c *call) pathJob() (*liveJob, error) {
	j, _, err := c.h.running(c.r.Context(), c.peer, c.r.PathValue("id"))
	return j, err
}

// progress : POST /v1/jobs/{id}/progress.
func (c *call) progress() (any, error) {
	j, err := c.pathJob()
	if err != nil {
		return nil, err
	}
	var in struct {
		Step, Steps int
		Text        string
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if in.Step < 0 || in.Steps < 0 || in.Step > in.Steps || in.Steps > 1000 || !plainText(in.Text, 200) {
		return nil, refuse(http.StatusBadRequest, codeInvalid, "invalid step or text")
	}
	_, err = c.h.DB.ExecContext(c.r.Context(), `UPDATE w3panel_extmodule_job SET step = ?, steps = ?, text = ? WHERE id = ? AND state = ?`, in.Step, in.Steps, in.Text, j.id, StateRunning)
	return struct{}{}, err
}

// finish : POST /v1/jobs/{id}/finish, avec un résultat ou une erreur.
func (c *call) finish() (any, error) {
	h := c.h
	j, err := h.ownLive(c.peer, c.r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	var in struct {
		Result  json.RawMessage
		Secrets map[string]string
		Error   *struct{ Code, Text string }
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if in.Error != nil {
		if !errorCodeRe.MatchString(in.Error.Code) || !plainText(in.Error.Text, 500) {
			return nil, refuse(http.StatusBadRequest, codeInvalid, "invalid error code or text")
		}
		// Sans contrôle des droits : un compte ou une clé retirés pendant la tâche n'empêchent pas de
		// la déclarer en échec, donc de retirer ses sites aussitôt.
		return struct{}{}, h.fail(j, in.Error.Code, in.Error.Text)
	}
	if _, _, err := h.running(c.r.Context(), c.peer, j.id); err != nil {
		return nil, err
	}
	result, secrets, names := "{}", any(nil), []string{}
	if len(in.Result) > 0 && string(in.Result) != "null" {
		if in.Result[0] != '{' || len(in.Result) > 64<<10 {
			return nil, refuse(http.StatusBadRequest, codeInvalid, "result: object of 64 KiB at most expected")
		}
		result = string(in.Result)
	}
	if len(in.Secrets) > 0 {
		if len(in.Secrets) > 10 {
			return nil, refuse(http.StatusBadRequest, codeInvalid, "more than 10 secrets")
		}
		for name, v := range in.Secrets {
			if !secretNameRe.MatchString(name) || v == "" || !plainText(v, 1024) {
				return nil, refuse(http.StatusBadRequest, codeInvalid, "invalid secret %q", name)
			}
			names = append(names, name)
		}
		if secrets, err = h.seal(in.Secrets); err != nil {
			return nil, err
		}
	}
	slices.Sort(names)
	secretNames, err := json.Marshal(names)
	if err != nil {
		return nil, err
	}
	// Réussir pendant qu'un site se crée encore n'a pas de sens : refusé plutôt qu'attendu.
	if !j.op.TryLock() {
		return nil, refuse(http.StatusConflict, codeInvalid, "another call of this job is in progress")
	}
	defer j.op.Unlock()
	if err := h.webAccess(j); err != nil {
		return nil, err
	}
	res, err := h.DB.ExecContext(context.WithoutCancel(c.r.Context()), `UPDATE w3panel_extmodule_job SET state = ?, step = steps, text = '', result = ?, secrets = ?, secret_names = ?, finished_at = ? WHERE id = ? AND state = ?`,
		StateDone, result, secrets, string(secretNames), store.FormatTime(h.Now()), j.id, StateRunning)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, refuse(http.StatusConflict, codeJobRequired, "the job is no longer running")
	}
	h.forget(j)
	j.release()
	h.record(j, "EXTMODULE_JOB_DONE", map[string]any{"module": j.module, "job": j.id})
	return struct{}{}, nil
}

// fail met une tâche en échec, puis retire ses sites en arrière-plan. L'état passe de « running »
// à « undoing » une seule fois : une réussite et un échec simultanés ne s'appliquent pas tous
// les deux.
func (h *Host) fail(j *liveJob, code, text string) error {
	res, err := h.DB.ExecContext(context.Background(), `UPDATE w3panel_extmodule_job SET state = ?, error_code = ?, error_text = ? WHERE id = ? AND state = ?`, StateUndoing, code, text, j.id, StateRunning)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return refuse(http.StatusConflict, codeJobRequired, "the job is no longer running")
	}
	h.forget(j) // l'opération en cours reçoit l'annulation et se défait
	h.record(j, "EXTMODULE_JOB_FAILED", map[string]any{"module": j.module, "job": j.id, "code": code})
	h.Tasks.Go(func(ctx context.Context) {
		j.op.Lock()
		defer j.op.Unlock()
		defer j.release()
		h.undo(j.held(ctx), j, undoFailed)
	})
	return nil
}

// undo retire les sites d'une tâche, puis la marque en échec. onError : valeur de la colonne
// undo si un site n'a pas pu être retiré.
func (h *Host) undo(ctx context.Context, j *liveJob, onError string) {
	err := h.removeSites(ctx, j)
	if ctx.Err() != nil {
		return // panneau en cours d'arrêt : repris au prochain démarrage (état « undoing »)
	}
	undo := ""
	if err != nil {
		undo = onError
		h.Log.Error("module externe : retrait des sites d'une tâche en échec", "module", j.module, "tâche", j.id, "erreur", err)
		if _, nerr := notify.Add(ctx, h.DB, notify.SeverityCritical, UndoFailedSubject,
			fmt.Sprintf("Module %s, job %s: %v", j.module, j.id, err), h.Now()); nerr != nil {
			h.Log.Error("notification", "erreur", nerr)
		}
	}
	if _, err := h.DB.ExecContext(ctx, `UPDATE w3panel_extmodule_job SET state = ?, undo = ?, finished_at = ? WHERE id = ?`, StateFailed, undo, store.FormatTime(h.Now()), j.id); err != nil {
		h.Log.Error("module externe : fin d'une tâche en échec", "tâche", j.id, "erreur", err)
	}
}

func (h *Host) removeSites(ctx context.Context, j *liveJob) error {
	type row struct {
		id           int64
		siteID       sql.NullInt64
		domain, user string
		created      string
	}
	rows, err := h.DB.QueryContext(ctx, `SELECT id, site_id, domain_name, site_user, strftime('%Y-%m-%d %H:%M:%S', created_at) FROM w3panel_extmodule_site WHERE job_id = ? ORDER BY id DESC`, j.id)
	if err != nil {
		return err
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.siteID, &r.domain, &r.user, &r.created); err != nil {
			rows.Close()
			return err
		}
		list = append(list, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, r := range list {
		id := r.siteID.Int64
		if !r.siteID.Valid {
			// Arrêt brutal pendant la création : site retrouvé par son domaine, son compte et sa
			// date ; un site plus ancien du même nom n'est pas celui de la tâche.
			err := h.DB.QueryRowContext(ctx, `SELECT id FROM site WHERE domain_name = ? AND user = ? AND created_at >= ?`, r.domain, r.user, r.created).Scan(&id)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				errs = append(errs, err)
				continue
			}
		}
		s, err := site.Repo{DB: h.DB}.ByID(ctx, id)
		if err == nil && s != nil {
			err = h.DeleteSite(ctx, s)
			var cleanup *siteops.CleanupError
			if errors.As(err, &cleanup) { // site supprimé, nettoyage annexe incomplet
				h.Log.Warn("module externe : nettoyage après le retrait d'un site", "site", s.DomainName, "erreur", err)
				err = nil
			}
			if err == nil {
				h.record(j, "EXTMODULE_SITE_REMOVE", map[string]any{"module": j.module, "job": j.id, "site": s.DomainName})
			}
		}
		if err == nil {
			_, err = h.DB.ExecContext(ctx, `DELETE FROM w3panel_extmodule_site WHERE id = ?`, r.id)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.domain, err))
		}
	}
	return errors.Join(errs...)
}

// recover reprend, au démarrage du panneau, les tâches qu'il n'a pas vu finir : mises en échec
// (décision B), sites retirés ; un retrait en échec est essayé une seconde et dernière fois
// (décision C).
func (h *Host) recover(ctx context.Context) error {
	rows, err := h.DB.QueryContext(ctx, `SELECT id, module, user_name, user_role, undo, state FROM w3panel_extmodule_job WHERE state IN (?, ?) OR undo = ? ORDER BY created_at, id`, StateRunning, StateUndoing, undoFailed)
	if err != nil {
		return err
	}
	defer rows.Close()
	type item struct {
		j       *liveJob
		onError string
		lost    bool // en cours à l'arrêt du panneau
	}
	var list []item
	for rows.Next() {
		it := item{j: &liveJob{}, onError: undoFailed}
		var undo, state string
		if err := rows.Scan(&it.j.id, &it.j.module, &it.j.userName, &it.j.userRole, &undo, &state); err != nil {
			return err
		}
		it.lost = state == StateRunning
		if undo == undoFailed {
			it.onError = undoAbandoned
		}
		list = append(list, it)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	if _, err := h.DB.ExecContext(ctx, `UPDATE w3panel_extmodule_job SET state = ?, error_code = ? WHERE state = ?`, StateUndoing, FailRestarted, StateRunning); err != nil {
		return err
	}
	for _, it := range list {
		if it.lost {
			h.record(it.j, "EXTMODULE_JOB_FAILED", map[string]any{"module": it.j.module, "job": it.j.id, "code": FailRestarted})
		}
	}
	if len(list) > 0 {
		h.Tasks.Go(func(ctx context.Context) {
			for _, it := range list {
				h.undo(ctx, it.j, it.onError)
			}
		})
	}
	return nil
}

// sweep : tâches trop longues ou au module arrêté mises en échec ; secrets jamais lus et vieilles
// tâches effacés.
func (h *Host) sweep(ctx context.Context) {
	h.mu.Lock()
	var list []*liveJob
	for _, j := range h.live {
		list = append(list, j)
	}
	h.mu.Unlock()
	now := h.Now()
	for _, j := range list {
		code := ""
		switch {
		case !now.Before(j.deadline):
			code = FailExpired
		case !h.alive(j.pid):
			code = FailStopped
		default:
			continue
		}
		var refused *callError
		if err := h.fail(j, code, ""); err != nil && !errors.As(err, &refused) {
			h.Log.Error("module externe : tâche à arrêter", "tâche", j.id, "erreur", err)
		}
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE w3panel_extmodule_job SET secrets = NULL WHERE secrets IS NOT NULL AND finished_at < ?`, []any{store.FormatTime(now.Add(-SecretTTL))}},
		{`DELETE FROM w3panel_extmodule_job WHERE state IN (?, ?) AND undo <> ? AND finished_at < ?`, []any{StateDone, StateFailed, undoFailed, store.FormatTime(now.Add(-jobRetention))}},
	} {
		if _, err := h.DB.ExecContext(ctx, q.sql, q.args...); err != nil && ctx.Err() == nil {
			h.Log.Error("module externe : ménage des tâches", "erreur", err)
		}
	}
}

// JobView : tâche vue par l'utilisateur qui l'a lancée.
type JobView struct {
	State       string // StateRunning, StateUndoing, StateDone ou StateFailed
	Step, Steps int
	Text        string // étape, ou cause de l'échec, écrite par le module
	Code        string // cause de l'échec
	UndoFailed  bool   // un site n'a pas pu être retiré
}

// Job rend une tâche du module à celui qui l'a lancée ; nil : inconnue, ou à un autre.
func (h *Host) Job(ctx context.Context, module, id string, userID int64) (*JobView, error) {
	var v JobView
	var errText, undo string
	err := h.DB.QueryRowContext(ctx, `SELECT state, step, steps, text, error_code, error_text, undo FROM w3panel_extmodule_job WHERE id = ? AND module = ? AND user_id = ? AND api_key_id = ''`, id, module, userID).
		Scan(&v.State, &v.Step, &v.Steps, &v.Text, &v.Code, &errText, &undo)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if v.State == StateUndoing || v.State == StateFailed {
		v.Text = errText
	}
	v.UndoFailed = undo != ""
	return &v, nil
}

func (h *Host) seal(secrets map[string]string) (string, error) {
	b, err := json.Marshal(secrets)
	if err != nil {
		return "", err
	}
	return h.Cipher.Encrypt(string(b))
}

// TakeSecret rend un secret d'une tâche réussie et l'efface dans la même transaction : deux
// lectures simultanées n'en rendent qu'une. false : déjà lu, expiré ou absent.
func (h *Host) TakeSecret(ctx context.Context, module, id, name string, userID int64) (string, bool, error) {
	var value string
	var found bool
	err := h.DB.InTx(ctx, func(tx *sql.Tx) error {
		var sealed string
		err := tx.QueryRowContext(ctx, `SELECT secrets FROM w3panel_extmodule_job WHERE id = ? AND module = ? AND user_id = ? AND api_key_id = '' AND state = ? AND secrets IS NOT NULL AND finished_at >= ?`,
			id, module, userID, StateDone, store.FormatTime(h.Now().Add(-SecretTTL))).Scan(&sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		plain, err := h.Cipher.Decrypt(sealed)
		if err != nil {
			return err
		}
		var all map[string]string
		if err := json.Unmarshal([]byte(plain), &all); err != nil {
			return errors.New("secrets d'une tâche illisibles")
		}
		if value, found = all[name]; !found {
			return nil
		}
		delete(all, name)
		var left any
		if len(all) > 0 {
			if left, err = h.seal(all); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE w3panel_extmodule_job SET secrets = ? WHERE id = ?`, left, id)
		return err
	})
	if err != nil {
		return "", false, err
	}
	return value, found, nil
}

// plainText : texte d'une ligne, sans caractère de contrôle, de max caractères au plus.
func plainText(s string, max int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= max && strings.IndexFunc(s, unicode.IsControl) < 0
}
