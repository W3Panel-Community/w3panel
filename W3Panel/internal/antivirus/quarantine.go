package antivirus

// Quarantaine (lot A3 de docs/todo_antivirus.md, décision G-222). Actions manuelles sur une
// détection, depuis Site > Protection > Antivirus :
//   - quarantine : le fichier quitte le site et part dans la quarantaine de root
//     (« w3panel-root antivirus quarantine ») ; les autres détections ouvertes du même
//     fichier suivent ;
//   - restore : le fichier revient à sa place, sans rien écraser ; il n'est plus signalé pour
//     cette signature ;
//   - delete : la copie gardée en quarantaine est supprimée (définitif) ;
//   - ignore : fausse détection ; le fichier n'est plus signalé pour cette signature.
// Les copies de plus de 30 jours sont supprimées par Purge (wpanelctl
// antivirus:quarantine:purge, cron quotidien).
//
// Les droits (qui peut faire quoi) sont contrôlés par l'appelant ; ici, seulement les états :
// une détection n'est traitée qu'une fois.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Actions sur une détection.
const (
	ActionQuarantine = "quarantine"
	ActionRestore    = "restore"
	ActionDelete     = "delete"
	ActionIgnore     = "ignore"
)

// Événements du journal d'audit, un par action.
var ActionEvents = map[string]string{
	ActionQuarantine: "ANTIVIRUS_QUARANTINE",
	ActionRestore:    "ANTIVIRUS_RESTORE",
	ActionDelete:     "ANTIVIRUS_QUARANTINE_DELETE",
	ActionIgnore:     "ANTIVIRUS_IGNORE",
}

// Erreurs rendues à l'utilisateur.
var (
	ErrFindingNotFound = errors.New("Detection not found.")
	ErrFindingHandled  = errors.New("This detection has already been handled.")
	ErrFileMissing     = errors.New("The file no longer exists: nothing was moved.")
	ErrFileChanged     = errors.New("The file changed during the operation: nothing was moved. Try again.")
	ErrRestoreMissing  = errors.New("The file could not be restored: its original folder or its copy in quarantine no longer exists.")
	ErrRestoreExists   = errors.New("A file already exists at the original location: nothing was overwritten, the file stays in quarantine.")
)

// Quarantine : actions sur les détections d'un site.
type Quarantine struct {
	DB  *store.DB
	Run system.Runner
	Now func() time.Time
}

func (q *Quarantine) now() string {
	if q.Now != nil {
		return store.FormatTime(q.Now().UTC())
	}
	return store.FormatTime(time.Now().UTC())
}

// rootCode : code de sortie de w3panel-root (0 : pas une erreur de commande).
func rootCode(err error) int {
	var se *system.Error
	if errors.As(err, &se) && !se.TimedOut && se.Err == nil {
		return se.Code
	}
	return 0
}

// Handle applique l'action à la détection findingID du site et rend la détection avant
// l'action (chemin, signature) pour le journal d'audit.
func (q *Quarantine) Handle(ctx context.Context, st *site.Site, findingID int64, action string) (Finding, error) {
	var f Finding
	var qid sql.NullString
	err := q.DB.QueryRowContext(ctx, `SELECT id, path, signature, status, quarantine_id FROM antivirus_finding WHERE id = ? AND site_id = ?`, findingID, st.ID).
		Scan(&f.ID, &f.Path, &f.Signature, &f.Status, &qid)
	if errors.Is(err, sql.ErrNoRows) {
		return f, ErrFindingNotFound
	}
	if err != nil {
		return f, err
	}
	f.QuarantineID = qid.String
	switch action {
	case ActionQuarantine:
		return f, q.quarantine(ctx, st, f)
	case ActionIgnore:
		if f.Status != FindingDetected {
			return f, ErrFindingHandled
		}
		return f, q.setStatus(ctx, `id = ? AND status = ?`, FindingIgnored, false, f.ID, FindingDetected)
	case ActionRestore, ActionDelete:
		if f.Status != FindingQuarantined || f.QuarantineID == "" {
			return f, ErrFindingHandled
		}
		return f, q.release(ctx, st, f, action)
	}
	return f, ErrFindingNotFound
}

// setStatus change l'état des détections choisies par where ; clear efface l'entrée de la
// quarantaine. Aucune ligne changée : la détection a été traitée entre-temps.
func (q *Quarantine) setStatus(ctx context.Context, where, status string, clear bool, args ...any) error {
	set := `status = ?, updated_at = ?`
	if clear {
		set += `, quarantine_id = NULL`
	}
	res, err := q.DB.ExecContext(ctx, `UPDATE antivirus_finding SET `+set+` WHERE `+where, append([]any{status, q.now()}, args...)...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrFindingHandled
	}
	return nil
}

func (q *Quarantine) quarantine(ctx context.Context, st *site.Site, f Finding) error {
	if f.Status != FindingDetected {
		return ErrFindingHandled
	}
	c, err := system.AntivirusQuarantine(st.User, f.Path)
	if err != nil {
		return err
	}
	out, err := q.Run.Run(ctx, c)
	switch rootCode(err) {
	case 0:
	case rootop.CodeAVMissing:
		return ErrFileMissing
	case rootop.CodeAVChanged:
		return ErrFileChanged
	}
	if err != nil {
		return err
	}
	var res rootop.QuarantineResult
	if err := json.Unmarshal(out.Stdout, &res); err != nil || res.ID == "" {
		return errors.New("w3panel-root antivirus quarantine : réponse illisible")
	}
	// Toutes les détections ouvertes de ce fichier suivent : il n'est plus dans le site.
	_, err = q.DB.ExecContext(ctx, `UPDATE antivirus_finding SET status = ?, quarantine_id = ?, sha256 = ?, updated_at = ? WHERE site_id = ? AND path = ? AND status = ?`,
		FindingQuarantined, res.ID, res.SHA256, q.now(), st.ID, f.Path, FindingDetected)
	return err
}

// release restaure ou supprime la copie en quarantaine ; toutes les détections de cette copie
// changent d'état.
func (q *Quarantine) release(ctx context.Context, st *site.Site, f Finding, action string) error {
	build, status := system.AntivirusRestore, FindingRestored
	if action == ActionDelete {
		build, status = system.AntivirusDelete, FindingDeleted
	}
	c, err := build(st.User, f.QuarantineID)
	if err != nil {
		return err
	}
	_, err = q.Run.Run(ctx, c)
	switch code := rootCode(err); {
	case code == rootop.CodeAVMissing && action == ActionRestore:
		return ErrRestoreMissing
	case code == rootop.CodeAVExists:
		return ErrRestoreExists
	case code == rootop.CodeAVMissing:
		// Copie déjà supprimée (vidage) : la détection le dit.
	case err != nil:
		return err
	}
	return q.setStatus(ctx, `site_id = ? AND quarantine_id = ? AND status = ?`, status, true, st.ID, f.QuarantineID, FindingQuarantined)
}

// Purge supprime les copies de plus de 30 jours (rootop.QuarantineRetention), y compris celles
// des sites supprimés, et passe leurs détections à « deleted ». Rend le nombre de copies
// supprimées.
func (q *Quarantine) Purge(ctx context.Context) (int, error) {
	out, err := q.Run.Run(ctx, system.AntivirusPurge())
	if err != nil {
		return 0, err
	}
	n := 0
	for _, line := range strings.Split(string(out.Stdout), "\n") {
		account, id, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		n++
		if _, err := q.DB.ExecContext(ctx, `UPDATE antivirus_finding SET status = ?, quarantine_id = NULL, updated_at = ?
			WHERE quarantine_id = ? AND status = ? AND site_id IN (SELECT id FROM site WHERE user = ?)`,
			FindingDeleted, q.now(), id, FindingQuarantined, account); err != nil {
			return n, err
		}
	}
	return n, nil
}
