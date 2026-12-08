package panel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/appupgrade"
	"w3panel/internal/appversions"
	"w3panel/internal/notify"
	"w3panel/internal/session"
	"w3panel/internal/store"
	"w3panel/internal/web"
)

// Mise à jour d'une application depuis l'onglet Applications (lot M3 de
// docs/todo_mise-a-jour-applications.md) : bouton « Mettre à jour » dans la ligne d'une
// application qui a une mise à jour (rclone, UFW, PHP, Redis, ProFTPD). Le formulaire
// ne porte que le paquet de référence ; le panneau simule la mise à jour sans l'afficher (G-152)
// et transmet l'empreinte de ce plan. w3panel-root refait tous les contrôles et fait la mise
// à jour en tâche de fond. L'onglet suit l'opération et montre, dans
// le tableau, le résultat de la dernière de chaque application. La fin d'une opération est relevée une seule fois (table
// w3panel_app_operation) : événement d'audit et alerte.

// appUpgradeToken : jeton du formulaire « Mettre à jour ».
const appUpgradeToken = "app-upgrade"

// Événements d'audit.
const (
	EventAppUpgradeStart = "ADMIN_APP_UPGRADE_START"
	EventAppUpgradeEnd   = "ADMIN_APP_UPGRADE_END"
)

// appOperationsPoll : relevé des opérations en cours par le panneau, même sans page ouverte.
const appOperationsPoll = 30 * time.Second

// adminApplicationUpgrade lance la mise à jour d'une application (champ « package »), puis
// revient à l'onglet, qui suit l'opération.
func (p *Panel) adminApplicationUpgrade(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if u := CurrentUser(ctx); u == nil || !u.IsAdmin() {
		p.denied(w, r)
		return
	}
	s := session.From(ctx)
	if !s.ValidCSRF(appUpgradeToken, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	tr := p.translator(r)
	reference := r.PostFormValue("package")
	// Requête détachée du navigateur : simulation, puis root la refait (plusieurs secondes). Si le
	// navigateur coupe la requête entre-temps (second clic, onglet fermé), l'opération lancée doit
	// quand même être enregistrée, sinon ni audit ni alerte (vu sur VM : « context canceled »).
	// La commande garde sa propre limite de temps (deux minutes).
	ctx = context.WithoutCancel(ctx)
	r = r.WithContext(ctx)
	svc := p.appService()
	id, sim, err := svc.Upgrade(ctx, reference)
	switch {
	case err == nil:
		name := sim.Application
		u := CurrentUser(ctx)
		now := store.FormatTime(p.Now())
		if _, err := p.DB.ExecContext(ctx, `INSERT INTO w3panel_app_operation (id, created_at, updated_at, application, reference, user_name, user_role, status)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, id, now, now, name, reference, u.UserName, u.Role, appupgrade.StatusRunning); err != nil {
			web.LoggerFrom(ctx).Error("mise à jour d'une application : enregistrement", "opération", id, "erreur", err)
		}
		versions := map[string]string{}
		for _, c := range sim.Upgraded {
			versions[c.Name] = c.Current + " → " + c.New
		}
		p.audit(r, EventAppUpgradeStart, map[string]any{"operation": id, "application": name, "package": reference, "fingerprint": sim.Fingerprint,
			"packages": versions, "rollback": sim.Rollback})
		s.AddFlash("success", strings.ReplaceAll(tr("Update of %application% started. Follow it below."), "%application%", name))
	case errors.Is(err, appversions.ErrUpgradeBusy):
		s.AddFlash("danger", tr(appversions.ErrUpgradeBusy.Error()))
	case errors.Is(err, appversions.ErrUpgradeRefused):
		web.LoggerFrom(ctx).Warn("mise à jour d'une application refusée", "paquet", reference, "erreur", err)
		s.AddFlash("danger", tr(appversions.ErrUpgradeRefused.Error()))
	case errors.Is(err, appversions.ErrUpgradeChangesPackages):
		s.AddFlash("danger", tr(appversions.ErrUpgradeChangesPackages.Error())+" "+tr("Run the command of the CLI button as root on the server once you have checked the packages."))
	case errors.Is(err, appversions.ErrNothingToUpgrade):
		s.AddFlash("info", tr(appversions.ErrNothingToUpgrade.Error()))
	default:
		web.LoggerFrom(ctx).Error("mise à jour d'une application", "paquet", reference, "erreur", err)
		p.actionFailed(r, err)
	}
	http.Redirect(w, r, "/admin/settings/applications#applications", http.StatusFound)
}

// adminApplicationStatus : une mise à jour est-elle en cours ? (JSON, suivi par l'onglet).
func (p *Panel) adminApplicationStatus(w http.ResponseWriter, r *http.Request) {
	ops, err := p.syncAppOperations(r.Context())
	if err != nil {
		web.LoggerFrom(r.Context()).Error("état des mises à jour", "erreur", err)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false})
		return
	}
	running := false
	for _, op := range ops {
		running = running || op.Running()
	}
	writeJSON(w, map[string]any{"ok": true, "running": running})
}

// adminApplicationLog : journal d'une opération lancée depuis le panneau (texte brut).
func (p *Panel) adminApplicationLog(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	var n int
	if !appupgrade.OperationIDRe.MatchString(id) || p.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM w3panel_app_operation WHERE id = ?`, id).Scan(&n) != nil || n == 0 {
		http.NotFound(w, r)
		return
	}
	svc := p.appService()
	log, err := svc.OperationLog(ctx, id)
	if err != nil {
		web.LoggerFrom(ctx).Error("journal d'une mise à jour", "opération", id, "erreur", err)
		http.Error(w, "The journal of this update could not be read.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(log))
}

// syncAppOperations relit les opérations chez root et relève une seule fois la fin de celles
// lancées depuis le panneau : état enregistré, événement d'audit (auteur : l'administrateur qui
// l'a lancée), alerte pour un retour arrière (avertissement) ou un échec (critique).
func (p *Panel) syncAppOperations(ctx context.Context) ([]appversions.Operation, error) {
	svc := p.appService()
	ops, err := svc.Operations(ctx)
	if err != nil {
		return nil, err
	}
	for _, op := range ops {
		if !appupgrade.Finished(op.Status) {
			continue
		}
		var userName, userRole string
		err := p.DB.QueryRowContext(ctx, `SELECT user_name, user_role FROM w3panel_app_operation WHERE id = ? AND status = ?`, op.ID, appupgrade.StatusRunning).Scan(&userName, &userRole)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return ops, err
		}
		now := p.Now()
		res, err := p.DB.ExecContext(ctx, `UPDATE w3panel_app_operation SET status = ?, message = ?, finished_at = ?, updated_at = ? WHERE id = ? AND status = ?`,
			op.Status, op.Message, store.FormatTime(op.Finished), store.FormatTime(now), op.ID, appupgrade.StatusRunning)
		if err != nil {
			return ops, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue // relevée entre-temps par un autre passage
		}
		versions := map[string]string{}
		for _, c := range op.Packages {
			versions[c.Name] = c.Current + " → " + c.New
		}
		if err := account.RecordEvent(ctx, p.DB, account.Event{Name: EventAppUpgradeEnd, UserName: userName, UserRole: userRole, Time: now,
			Data: map[string]any{"operation": op.ID, "application": op.Application, "status": op.Status, "message": op.Message, "packages": versions}}); err != nil {
			p.Log.Error("journal d'audit", "erreur", err)
		}
		if severity, subject := appOperationAlert(op); severity > 0 {
			msg := op.Message
			if msg == "" {
				msg = subject
			}
			if _, err := notify.Add(ctx, p.DB, severity, subject, msg+" (Admin > Settings > Applications, operation "+op.ID+")", now); err != nil {
				p.Log.Error("notification", "erreur", err)
			}
		}
	}
	return ops, nil
}

// appOperationAlert : gravité et sujet de l'alerte d'une opération terminée (0 : pas d'alerte).
func appOperationAlert(op appversions.Operation) (int, string) {
	switch op.Status {
	case appupgrade.StatusRolledBack:
		return notify.SeverityWarning, fmt.Sprintf("Update of %s failed: the previous version was put back.", op.Application)
	case appupgrade.StatusFailed:
		return notify.SeverityCritical, fmt.Sprintf("Update of %s failed, and the previous version could not be put back.", op.Application)
	case appupgrade.StatusRollbackFailed:
		return notify.SeverityCritical, fmt.Sprintf("Update of %s failed, and putting back the previous version failed too.", op.Application)
	}
	return 0, ""
}

// WatchAppOperations relève la fin des mises à jour en cours toutes les 30 s, même sans page
// ouverte : l'alerte d'un échec part sans attendre la visite d'un administrateur. Rien n'est
// lancé tant qu'aucune opération n'est en cours dans la base. Ne rend la main qu'à l'arrêt.
func (p *Panel) WatchAppOperations(ctx context.Context) {
	t := time.NewTicker(appOperationsPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var n int
		if err := p.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM w3panel_app_operation WHERE status = ?`, appupgrade.StatusRunning).Scan(&n); err != nil || n == 0 {
			continue
		}
		if _, err := p.syncAppOperations(ctx); err != nil && ctx.Err() == nil {
			p.Log.Warn("état des mises à jour des applications", "erreur", err)
		}
	}
}

// appStepLabels : étapes d'une opération (libellés traduits par l'onglet).
var appStepLabels = map[string]string{"queued": "starting", "simulate": "simulation checked again", "backup": "configuration saved",
	"set-aside": "previous packages kept", "download": "download", "install": "installation", "check": "checks",
	"rollback": "putting back the previous version"}

// appStatusLabel : résultat d'une opération (libellé traduit par l'onglet, colonne « Result »).
func appStatusLabel(status string) string {
	switch status {
	case appupgrade.StatusSucceeded:
		return "Updated"
	case appupgrade.StatusRunning:
		return "In progress"
	case appupgrade.StatusAborted:
		return "Stopped, nothing changed"
	case appupgrade.StatusRolledBack:
		return "Failed, previous version put back"
	}
	return "Failed"
}

// appOperationsView : opérations pour le gabarit, de la plus récente à la plus ancienne, et
// opération en cours (bandeau).
func appOperationsView(ops []appversions.Operation) (list []map[string]any, running map[string]any) {
	list = []map[string]any{}
	for _, op := range ops {
		packages := make([]map[string]any, 0, len(op.Packages))
		for _, c := range op.Packages {
			packages = append(packages, map[string]any{"name": c.Name, "current": c.Current, "new": c.New})
		}
		v := map[string]any{"id": op.ID, "application": op.Application, "reference": op.Reference, "status": op.Status,
			"statusLabel": appStatusLabel(op.Status), "stepLabel": appStepLabels[op.Step], "message": op.Message, "packages": packages}
		list = append(list, v)
		if op.Running() && running == nil {
			running = v
		}
	}
	return list, running
}

// attachAppOperations : colonne « Result » du tableau, dernière opération de chaque application
// (même paquet de référence).
func attachAppOperations(rows, operations []map[string]any) {
	for _, row := range rows {
		for _, op := range operations {
			if op["reference"] == row["package"] {
				row["operation"] = op
				break
			}
		}
	}
}
