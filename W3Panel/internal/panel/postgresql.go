package panel

import (
	"net/http"
	"strings"

	"w3panel/internal/pginstall"
	"w3panel/internal/session"
	"w3panel/internal/web"
)

// Installation de PostgreSQL (G-064) : encadré de la page Admin > Serveurs de bases de données,
// affiché tant qu'aucun serveur PostgreSQL n'est enregistré. L'installation est lancée en tâche
// de fond par w3panel-postgresql ; la page suit son état (GET /admin/postgresql/status) et se
// recharge à la fin.
func (p *Panel) registerAdminPostgreSQLPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/postgresql/status", p.adminPostgreSQLStatus)
	mux.HandleFunc("POST /admin/postgresql/install", p.adminPostgreSQLInstall)
	mux.HandleFunc("POST /admin/postgresql/client", p.adminPostgreSQLInstall)
}

// pgInstall : service d'installation (PGInstall, ou créé à la demande avec l'exécuteur courant :
// p.System peut être posé après l'enregistrement des routes).
func (p *Panel) pgInstall() *pginstall.Service {
	if p.PGInstall != nil {
		return p.PGInstall
	}
	return &pginstall.Service{Run: p.System, DB: p.DB, PHPDir: p.PHPDir}
}

// postgreSQLView : données des encadrés (installable : aucun serveur PostgreSQL enregistré ;
// clientMissing : serveur enregistré, mais outils absents de la machine, G-065 ; job :
// dernière opération). Une erreur de lecture de l'état n'empêche pas la page.
func (p *Panel) postgreSQLView(r *http.Request) map[string]any {
	svc := p.pgInstall()
	registered, err := svc.Registered(r.Context())
	known := err == nil
	if err != nil {
		web.LoggerFrom(r.Context()).Error("serveurs PostgreSQL", "erreur", err)
	}
	missing := []string{}
	if known && registered {
		missing = append(missing, svc.ClientMissing()...)
	}
	job, err := svc.Status(r.Context())
	if err != nil {
		web.LoggerFrom(r.Context()).Error("état de l'installation de PostgreSQL", "erreur", err)
	}
	return map[string]any{"installable": known && !registered, "clientMissing": missing, "job": jobMap(job)}
}

// adminPostgreSQLStatus : état de la dernière installation, en JSON (suivi par la page).
func (p *Panel) adminPostgreSQLStatus(w http.ResponseWriter, r *http.Request) {
	job, err := p.pgInstall().Status(r.Context())
	if err != nil {
		web.LoggerFrom(r.Context()).Error("état de l'installation de PostgreSQL", "erreur", err)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "job": jobMap(job)})
}

// adminPostgreSQLInstall : lance l'installation du serveur (/admin/postgresql/install) ou des
// outils seuls (/admin/postgresql/client, G-065) ; jeton « postgresql-install » dans le corps.
// Appel par la page (X-Requested-With) : JSON ; sinon message et retour à la page.
func (p *Panel) adminPostgreSQLInstall(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	if !s.ValidCSRF("postgresql-install", r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	svc, event := p.pgInstall(), pginstall.EventInstall
	var err error
	if strings.HasSuffix(r.URL.Path, "/client") {
		event = pginstall.EventClientInstall
		err = svc.StartClient(r.Context())
	} else {
		err = svc.Start(r.Context())
	}
	if err == nil {
		p.audit(r, event, map[string]any{})
	}
	tr := p.translator(r)
	if r.Header.Get("X-Requested-With") == "XMLHttpRequest" {
		switch {
		case err == nil:
			writeJSON(w, map[string]any{"ok": true})
		case pginstall.Refusal(err):
			writeJSONStatus(w, http.StatusConflict, map[string]any{"ok": false, "message": tr(err.Error())})
		default:
			web.LoggerFrom(r.Context()).Error("installation de PostgreSQL", "erreur", err)
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "message": err.Error()})
		}
		return
	}
	switch {
	case err == nil:
	case pginstall.Refusal(err):
		s.AddFlash("danger", tr(err.Error()))
	default:
		p.actionFailed(r, err)
	}
	http.Redirect(w, r, "/admin/database-servers", http.StatusFound)
}
