package panel

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/antivirus"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/web"
)

// Rubrique Protection > Antivirus d'un site (G-221, lot A2) : dernières analyses, détections,
// « analyser maintenant » (demande lancée par wpanelctl antivirus:scan --queued, cron toutes les
// cinq minutes), exclusions. Droits :
//   - voir et demander une analyse : tout compte qui accède au site (administrateur,
//     gestionnaire de sites, Utilisateur sur ses sites ; §8, décision 6) ;
//   - modifier les exclusions, mettre un fichier en quarantaine, ignorer une détection,
//     supprimer une copie en quarantaine : administrateur et gestionnaire de sites (une
//     exclusion ou une détection ignorée cache un fichier à l'analyse) ;
//   - restaurer un fichier mis en quarantaine : administrateur seulement (§8, décision 6 ;
//     G-222).
// Antivirus désactivé (défaut) : la rubrique le dit, sans bouton ni commande lancée au-delà de
// la lecture de l'état.

// siteAntivirusToken : jeton CSRF des formulaires de la rubrique.
const siteAntivirusToken = "site-antivirus"

// siteAntivirusScans : analyses montrées.
const siteAntivirusScans = 10

func (p *Panel) registerSiteAntivirusPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/{domainName}/protection/antivirus", p.siteAntivirus)
	mux.HandleFunc("POST /site/{domainName}/protection/antivirus/scan", p.siteAntivirusScan)
	mux.HandleFunc("POST /site/{domainName}/protection/antivirus/exclusions", p.siteAntivirusExclusions)
	mux.HandleFunc("POST /site/{domainName}/protection/antivirus/findings/{id}/{action}", p.siteAntivirusFinding)
}

// canHandleAntivirusFinding : action permise sur une détection (restaurer : administrateur ;
// le reste : administrateur et gestionnaire de sites).
func canHandleAntivirusFinding(r *http.Request, action string) bool {
	if action == antivirus.ActionRestore {
		u := CurrentUser(r.Context())
		return u != nil && u.IsAdmin()
	}
	return canEditAntivirusExclusions(r)
}

// canEditAntivirusExclusions : administrateur ou gestionnaire de sites.
func canEditAntivirusExclusions(r *http.Request) bool {
	u := CurrentUser(r.Context())
	return u != nil && (u.IsAdmin() || u.Role == account.RoleSiteManager)
}

func (p *Panel) antivirusScanner() *antivirus.Scanner {
	return &antivirus.Scanner{DB: p.DB, Run: p.System, Now: p.Now}
}

func (p *Panel) siteAntivirus(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	p.renderSiteAntivirus(w, r, s, "")
}

// renderSiteAntivirus : page de la rubrique ; exclusionsText : saisie refusée à réafficher.
func (p *Panel) renderSiteAntivirus(w http.ResponseWriter, r *http.Request, s *site.Site, exclusionsText string) {
	ctx := r.Context()
	info, err := p.antivirusService().Info(ctx)
	if err != nil {
		web.LoggerFrom(ctx).Error("état de l'antivirus", "erreur", err)
	}
	scans, err := antivirus.SiteScans(ctx, p.DB, s.ID, siteAntivirusScans)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	findings, err := antivirus.SiteFindings(ctx, p.DB, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	excl, err := antivirus.Exclusions(ctx, p.DB, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if exclusionsText == "" {
		for i, e := range excl {
			if i > 0 {
				exclusionsText += "\n"
			}
			exclusionsText += e
		}
	}
	pending, open := false, 0
	scanList := make([]map[string]any, 0, len(scans))
	for _, sc := range scans {
		if sc.Status == antivirus.ScanQueued || sc.Status == antivirus.ScanRunning {
			pending = true
		}
		scanList = append(scanList, map[string]any{"kind": sc.Kind, "status": sc.Status, "created": fmtTime(sc.Created), "finished": fmtTime(sc.Finished),
			"files": sc.Files, "skipped": sc.Skipped, "found": sc.Found, "message": sc.Message, "signatures": sc.Signatures})
	}
	findingList := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		if f.Status == antivirus.FindingDetected {
			open++
		}
		findingList = append(findingList, map[string]any{"id": f.ID, "path": f.Path, "signature": f.Signature, "status": f.Status,
			"firstSeen": fmtTime(f.FirstSeen), "lastSeen": fmtTime(f.LastSeen), "sha256": f.SHA256})
	}
	u := CurrentUser(ctx)
	data := p.protectionData(r, s, p.canManageWAF(r), "antivirus")
	for k, v := range map[string]any{
		"antivirusEnabled": info.Enabled(), "isAdmin": u != nil && u.IsAdmin(), "scans": scanList, "findings": findingList,
		"openFindings": open, "scanPending": pending, "exclusions": exclusionsText, "canEditExclusions": canEditAntivirusExclusions(r),
		"maxExclusions": antivirus.MaxExclusions, "canHandleFindings": canHandleAntivirusFinding(r, antivirus.ActionQuarantine),
		"canRestore": canHandleAntivirusFinding(r, antivirus.ActionRestore),
	} {
		data[k] = v
	}
	p.render(w, r, "Frontend/Site/Protection/antivirus.html.twig", data)
}

// fmtTime : date affichée (UTC), vide si nulle.
func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// siteAntivirusScan : « analyser maintenant » (analyse complète mise en file).
func (p *Panel) siteAntivirusScan(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	sess := session.From(r.Context())
	if !sess.ValidCSRF(siteAntivirusToken, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	tr := p.translator(r)
	back := protectionURL(s, "antivirus")
	info, err := p.antivirusService().Info(r.Context())
	if err != nil {
		p.actionFailed(r, err)
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	if !info.Enabled() {
		sess.AddFlash("danger", tr(antivirus.ErrDisabled.Error()))
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	u := CurrentUser(r.Context())
	by := ""
	if u != nil {
		by = u.UserName
	}
	_, err = p.antivirusScanner().Queue(r.Context(), s.ID, by)
	switch {
	case errors.Is(err, antivirus.ErrScanPending):
		sess.AddFlash("danger", tr(err.Error()))
	case err != nil:
		p.actionFailed(r, err)
	default:
		p.audit(r, antivirus.EventScanRequest, map[string]any{"domainName": s.DomainName})
		sess.AddFlash("success", tr("The scan is queued: it starts within five minutes."))
	}
	http.Redirect(w, r, back, http.StatusFound)
}

// siteAntivirusExclusions : exclusions du site (administrateur et gestionnaire de sites).
func (p *Panel) siteAntivirusExclusions(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	if !canEditAntivirusExclusions(r) {
		p.denied(w, r)
		return
	}
	sess := session.From(r.Context())
	if !sess.ValidCSRF(siteAntivirusToken, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	text := r.PostFormValue("exclusions")
	excl, err := antivirus.ParseExclusions(text)
	if err != nil {
		sess.AddFlash("danger", p.translator(r)(err.Error()))
		p.renderSiteAntivirus(w, r, s, text)
		return
	}
	if err := antivirus.SetExclusions(r.Context(), p.DB, s.ID, excl, p.Now()); err != nil {
		p.actionFailed(r, err)
	} else {
		p.audit(r, antivirus.EventExclusions, map[string]any{"domainName": s.DomainName, "exclusions": excl})
		sess.AddFlash("success", p.translator(r)("Settings have been saved."))
	}
	http.Redirect(w, r, protectionURL(s, "antivirus"), http.StatusFound)
}

// siteAntivirusFinding : action sur une détection (quarantaine, restauration, suppression de la
// copie, fausse détection ; G-222). Permise antivirus désactivé : une copie en quarantaine se
// restaure ou se supprime toujours.
func (p *Panel) siteAntivirusFinding(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	action := r.PathValue("action")
	if _, known := antivirus.ActionEvents[action]; !known {
		http.NotFound(w, r)
		return
	}
	if !canHandleAntivirusFinding(r, action) {
		p.denied(w, r)
		return
	}
	sess := session.From(r.Context())
	if !sess.ValidCSRF(siteAntivirusToken, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	tr := p.translator(r)
	q := &antivirus.Quarantine{DB: p.DB, Run: p.System, Now: p.Now}
	f, err := q.Handle(r.Context(), s, id, action)
	switch {
	case errors.Is(err, antivirus.ErrFindingNotFound), errors.Is(err, antivirus.ErrFindingHandled), errors.Is(err, antivirus.ErrFileMissing),
		errors.Is(err, antivirus.ErrFileChanged), errors.Is(err, antivirus.ErrRestoreMissing), errors.Is(err, antivirus.ErrRestoreExists):
		sess.AddFlash("danger", tr(err.Error()))
	case err != nil:
		p.actionFailed(r, err)
	default:
		p.audit(r, antivirus.ActionEvents[action], map[string]any{"domainName": s.DomainName, "path": f.Path, "signature": f.Signature})
		sess.AddFlash("success", tr(antivirusActionDone[action]))
	}
	http.Redirect(w, r, protectionURL(s, "antivirus"), http.StatusFound)
}

// antivirusActionDone : message affiché après chaque action réussie.
var antivirusActionDone = map[string]string{
	antivirus.ActionQuarantine: "The file has been moved to quarantine.",
	antivirus.ActionRestore:    "The file has been restored. It is no longer reported for this signature.",
	antivirus.ActionDelete:     "The file in quarantine has been deleted.",
	antivirus.ActionIgnore:     "The detection is ignored. The file is no longer reported for this signature.",
}
