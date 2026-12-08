package panel

import (
	"errors"
	"fmt"
	"net/http"

	"w3panel/internal/antivirus"
	"w3panel/internal/session"
	"w3panel/internal/web"
)

// Antivirus ClamAV (G-220) : onglet Sécurité > ClamAV, administrateur seulement (préfixe
// /admin). Désactivé par défaut : rien n'est installé tant que l'administrateur ne l'active pas.
// L'installation et le retrait tournent en tâche de fond (w3panel-clamav, unité
// w3panel-clamav) ; la page suit leur état (GET /admin/security/clamav/status, par
// postgresql.js, commun aux installations en tâche de fond) et se recharge à la fin. Le mode
// d'un ClamAV déjà installé est appliqué aussitôt.
const clamAVPage = "/admin/security/clamav"

// clamAVToken : jeton CSRF des formulaires de la page.
const clamAVToken = "clamav"

func (p *Panel) registerAdminAntivirusPages(mux *http.ServeMux) {
	mux.HandleFunc("GET "+clamAVPage, p.adminClamAV)
	mux.HandleFunc("GET "+clamAVPage+"/status", p.adminClamAVStatus)
	mux.HandleFunc("POST "+clamAVPage+"/enable", p.adminClamAVAction)
	mux.HandleFunc("POST "+clamAVPage+"/disable", p.adminClamAVAction)
	mux.HandleFunc("POST "+clamAVPage+"/remove", p.adminClamAVAction)
	mux.HandleFunc("POST "+clamAVPage+"/lmd", p.adminClamAVAction)
}

// antivirusService : service de l'antivirus (Antivirus, ou créé à la demande avec l'exécuteur
// courant : p.System peut être posé après l'enregistrement des routes).
func (p *Panel) antivirusService() *antivirus.Service {
	if p.Antivirus != nil {
		return p.Antivirus
	}
	return &antivirus.Service{Run: p.System}
}

// adminClamAV : page Sécurité > ClamAV. Une erreur de lecture de l'état n'empêche pas la page.
func (p *Panel) adminClamAV(w http.ResponseWriter, r *http.Request) {
	svc := p.antivirusService()
	log := web.LoggerFrom(r.Context())
	info, err := svc.Info(r.Context())
	if err != nil {
		log.Error("état de l'antivirus", "erreur", err)
	}
	job, err := svc.Status(r.Context())
	if err != nil {
		log.Error("opération de l'antivirus", "erreur", err)
	}
	mem, err := svc.Memory()
	memory := map[string]any{"known": err == nil, "total": gigabytes(mem.Total), "available": gigabytes(mem.Available + mem.SwapFree),
		"low":   err != nil || mem.Total < antivirus.PermanentMinMemory,
		"tight": err == nil && mem.Available+mem.SwapFree < antivirus.DaemonMemory}
	updated := ""
	if !info.SignaturesUpdated.IsZero() {
		updated = info.SignaturesUpdated.Format("2006-01-02 15:04 UTC")
	}
	lmdDate, lmdAge := "", -1
	if d := info.LMDDate(); !d.IsZero() {
		lmdDate, lmdAge = d.Format("2006-01-02"), int(p.Now().Sub(d).Hours()/24)
	}
	mode := info.Mode
	if !info.Enabled() {
		mode = antivirus.ModeOnDemand // mode proposé à l'activation
	}
	p.render(w, r, "Admin/Security/ClamAV/index.html.twig", map[string]any{
		"clamav": map[string]any{
			"installed": info.Installed, "enabled": info.Enabled(), "mode": mode, "daemon": info.Daemon,
			"freshclam": info.Freshclam, "engine": info.Engine, "signatures": info.Signatures, "signaturesUpdated": updated,
			"lmd": info.LMD, "lmdVersion": info.LMDVersion, "lmdDate": lmdDate, "lmdAge": lmdAge, "lmdOld": lmdAge > lmdOldDays,
		},
		"memory":       memory,
		"daemonMemory": gigabytes(antivirus.DaemonMemory),
		"job":          jobMap(job),
	})
}

// adminClamAVStatus : état de la dernière installation ou du dernier retrait, en JSON.
func (p *Panel) adminClamAVStatus(w http.ResponseWriter, r *http.Request) {
	job, err := p.antivirusService().Status(r.Context())
	if err != nil {
		web.LoggerFrom(r.Context()).Error("opération de l'antivirus", "erreur", err)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "job": jobMap(job)})
}

// adminClamAVAction : activation ou changement de mode (enable : mode, confirm_memory),
// désactivation (disable), retrait des paquets (remove) ; jeton « clamav » dans le corps.
// Appel par la page (X-Requested-With) : JSON (started : opération en tâche de fond à suivre) ;
// sinon message et retour à la page.
func (p *Panel) adminClamAVAction(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	if !s.ValidCSRF(clamAVToken, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	svc := p.antivirusService()
	var (
		err, event = error(nil), ""
		started    bool
		data       = map[string]any{}
		done       string
	)
	switch r.URL.Path {
	case clamAVPage + "/enable":
		mode := r.PostFormValue("mode")
		wasEnabled := false
		if info, ierr := svc.Info(r.Context()); ierr == nil {
			wasEnabled = info.Enabled()
		}
		started, err = svc.Enable(r.Context(), mode, r.PostFormValue("confirm_memory") == "1")
		event, data["mode"] = antivirus.EventEnable, mode
		done = "ClamAV is enabled."
		if wasEnabled {
			event, done = antivirus.EventMode, "The antivirus mode has been saved."
		}
	case clamAVPage + "/lmd":
		// Signatures web de Linux Malware Detect (G-224) : activées (téléchargées aussitôt) ou
		// retirées.
		on := r.PostFormValue("lmd") == "on"
		err, event, data["enabled"] = svc.SetLMD(r.Context(), on), antivirus.EventLMD, on
		done = "The web signatures have been removed."
		if on {
			done = "The web signatures are enabled and up to date."
		}
	case clamAVPage + "/disable":
		err, event, done = svc.Disable(r.Context()), antivirus.EventDisable, "ClamAV is disabled."
	default:
		err, event, started = svc.Remove(r.Context()), antivirus.EventRemove, true
	}
	if err == nil {
		p.audit(r, event, data)
	}
	tr := p.translator(r)
	if r.Header.Get("X-Requested-With") == "XMLHttpRequest" {
		switch {
		case err == nil:
			writeJSON(w, map[string]any{"ok": true, "started": started})
		case antivirus.Refusal(err):
			writeJSONStatus(w, http.StatusConflict, map[string]any{"ok": false, "message": tr(err.Error())})
		default:
			web.LoggerFrom(r.Context()).Error("antivirus", "erreur", err)
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "message": err.Error()})
		}
		return
	}
	switch {
	case err == nil && !started && done != "":
		s.AddFlash("success", tr(done))
	case err == nil:
	case antivirus.Refusal(err):
		if errors.Is(err, antivirus.ErrLMDFailed) {
			web.LoggerFrom(r.Context()).Warn("signatures web de l'antivirus", "erreur", err)
			err = antivirus.ErrLMDFailed
		}
		s.AddFlash("danger", tr(err.Error()))
	default:
		p.actionFailed(r, err)
	}
	http.Redirect(w, r, clamAVPage, http.StatusFound)
}

// lmdOldDays : âge (jours) au-delà duquel les signatures web sont signalées anciennes (elles
// ne sont plus publiées que rarement : la dernière date du 24 mai 2026).
const lmdOldDays = 180

// gigabytes : taille en Go, une décimale (1.9 GB).
func gigabytes(n uint64) string { return fmt.Sprintf("%.1f GB", float64(n)/(1<<30)) }
