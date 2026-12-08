package routes

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/antivirus"
	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/site"
)

// Antivirus d'un site (docs/doc_api.md ; G-224, lot A5 de docs/todo_antivirus.md) : mêmes cas
// d'usage et mêmes droits que Site > Protection > Antivirus du panneau (§8, décision 6). Tout
// utilisateur du site lit les analyses et les détections et demande une analyse ; les
// exclusions, la quarantaine, « ignorer » et la suppression de la copie sont réservées aux
// gestionnaires de sites et aux administrateurs ; restaurer un fichier, aux administrateurs. Le
// réglage de l'antivirus du serveur (Sécurité > ClamAV) n'est pas dans l'API.

// AntivirusScan : une analyse d'un site.
type AntivirusScan struct {
	ID          int64      `json:"id"`
	Kind        string     `json:"kind" enum:"full,incremental"`
	Status      string     `json:"status" enum:"queued,running,clean,infected,error,postponed" doc:"postponed : démon non chargé (mémoire ou signatures manquantes)"`
	RequestedBy string     `json:"requestedBy,omitempty" doc:"utilisateur qui l'a demandée ; vide : analyse programmée"`
	Files       int        `json:"files" doc:"fichiers analysés"`
	Skipped     int        `json:"skipped" doc:"fichiers non analysés (trop gros)"`
	Found       int        `json:"found" doc:"fichiers signalés"`
	Signatures  string     `json:"signatures,omitempty" doc:"moteur et version des signatures"`
	Message     string     `json:"message,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	StartedAt   *time.Time `json:"startedAt,omitempty"`
	FinishedAt  *time.Time `json:"finishedAt,omitempty"`
}

// AntivirusFinding : un fichier signalé.
type AntivirusFinding struct {
	ID          int64     `json:"id"`
	Path        string    `json:"path" doc:"chemin relatif au dossier du compte du site (htdocs/… ou tmp/…)"`
	Signature   string    `json:"signature" doc:"signature de ClamAV ; WordPress.ModifiedCoreFile : fichier du cœur de WordPress modifié"`
	Status      string    `json:"status" enum:"detected,quarantined,restored,deleted,ignored" doc:"detected : à traiter"`
	SHA256      string    `json:"sha256,omitempty" doc:"empreinte du fichier mis en quarantaine"`
	FirstSeenAt time.Time `json:"firstSeenAt"`
	LastSeenAt  time.Time `json:"lastSeenAt"`
}

// SiteAntivirus : GET /sites/{site}/antivirus.
type SiteAntivirus struct {
	Enabled    bool               `json:"enabled" doc:"antivirus activé sur le serveur (Sécurité > ClamAV) ; sinon, aucune analyse n'a lieu"`
	Scans      []AntivirusScan    `json:"scans" doc:"dernières analyses, la plus récente d'abord"`
	Findings   []AntivirusFinding `json:"findings" doc:"détections, celles à traiter d'abord (200 au plus)"`
	Exclusions []string           `json:"exclusions" doc:"chemins écartés des analyses, relatifs au dossier du compte"`
}

// SiteAntivirusPatch : PATCH /sites/{site}/antivirus.
type SiteAntivirusPatch struct {
	Exclusions *[]string `json:"exclusions,omitempty" doc:"remplace toute la liste (20 au plus, sous htdocs ou tmp)"`
}

// siteAntivirusScans : analyses rendues par GET.
const siteAntivirusScans = 10

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

func scanView(r antivirus.ScanRow) AntivirusScan {
	return AntivirusScan{ID: r.ID, Kind: r.Kind, Status: r.Status, RequestedBy: r.RequestedBy, Files: r.Files, Skipped: r.Skipped, Found: r.Found,
		Signatures: r.Signatures, Message: r.Message, CreatedAt: r.Created.UTC(), StartedAt: optTime(r.Started), FinishedAt: optTime(r.Finished)}
}

func findingView(f antivirus.Finding) AntivirusFinding {
	return AntivirusFinding{ID: f.ID, Path: f.Path, Signature: f.Signature, Status: f.Status, SHA256: f.SHA256, FirstSeenAt: f.FirstSeen.UTC(), LastSeenAt: f.LastSeen.UTC()}
}

func (d *Deps) antivirusService() *antivirus.Service { return &antivirus.Service{Run: d.Services.Run} }

// siteAntivirus lit l'antivirus d'un site ; l'état du serveur illisible compte pour désactivé.
func (d *Deps) siteAntivirus(ctx context.Context, st *site.Site) (*SiteAntivirus, error) {
	out := &SiteAntivirus{Scans: []AntivirusScan{}, Findings: []AntivirusFinding{}, Exclusions: []string{}}
	if info, err := d.antivirusService().Info(ctx); err == nil {
		out.Enabled = info.Enabled()
	}
	scans, err := antivirus.SiteScans(ctx, d.PanelDB, st.ID, siteAntivirusScans)
	if err != nil {
		return nil, err
	}
	for _, r := range scans {
		out.Scans = append(out.Scans, scanView(r))
	}
	findings, err := antivirus.SiteFindings(ctx, d.PanelDB, st.ID)
	if err != nil {
		return nil, err
	}
	for _, f := range findings {
		out.Findings = append(out.Findings, findingView(f))
	}
	excl, err := antivirus.Exclusions(ctx, d.PanelDB, st.ID)
	if err != nil {
		return nil, err
	}
	out.Exclusions = append(out.Exclusions, excl...)
	return out, nil
}

// antivirusError : refus de l'antivirus traduits en erreurs de l'API ; les autres erreurs sont
// rendues telles quelles (500).
func antivirusError(err error) error {
	switch {
	case errors.Is(err, antivirus.ErrDisabled):
		return api.Conflict("ANTIVIRUS_DISABLED", "l'antivirus est désactivé sur ce serveur (Sécurité > ClamAV)")
	case errors.Is(err, antivirus.ErrScanPending):
		return api.Conflict("ANTIVIRUS_SCAN_PENDING", "une analyse de ce site est déjà demandée ou en cours")
	case errors.Is(err, antivirus.ErrFindingNotFound):
		return api.NotFound("FINDING_NOT_FOUND", "détection inconnue pour ce site")
	case errors.Is(err, antivirus.ErrFindingHandled):
		return api.Conflict("FINDING_ALREADY_HANDLED", "cette détection a déjà été traitée, ou son état ne permet pas cette action")
	case errors.Is(err, antivirus.ErrFileMissing):
		return api.Conflict("ANTIVIRUS_FILE_MISSING", "le fichier n'existe plus : rien n'a été déplacé")
	case errors.Is(err, antivirus.ErrFileChanged):
		return api.Conflict("ANTIVIRUS_FILE_CHANGED", "le fichier a changé pendant l'opération : rien n'a été déplacé, réessayer")
	case errors.Is(err, antivirus.ErrRestoreMissing):
		return api.Conflict("ANTIVIRUS_RESTORE_IMPOSSIBLE", "le dossier d'origine ou la copie en quarantaine n'existe plus")
	case errors.Is(err, antivirus.ErrRestoreExists):
		return api.Conflict("ANTIVIRUS_RESTORE_TARGET_EXISTS", "un fichier occupe déjà la place d'origine : rien n'a été écrasé, le fichier reste en quarantaine")
	}
	return err
}

// findingAction : action sur une détection ; rend la détection après l'action. Événement
// d'audit du panneau (domaine, chemin, signature), à la place de API_WRITE.
func (d *Deps) findingAction(c *api.Ctx, action string) (any, error) {
	ctx := c.R.Context()
	st, err := d.loadSite(ctx, c.Param("site"))
	if err != nil {
		return nil, err
	}
	id, err := strconv.ParseInt(c.Param("finding"), 10, 64)
	if err != nil || id <= 0 {
		return nil, antivirusError(antivirus.ErrFindingNotFound)
	}
	q := &antivirus.Quarantine{DB: d.PanelDB, Run: d.Services.Run, Now: d.Now}
	f, err := q.Handle(ctx, st, id, action)
	if err != nil {
		return nil, antivirusError(err)
	}
	d.audit(context.WithoutCancel(ctx), c, antivirus.ActionEvents[action], map[string]any{"domainName": st.DomainName, "path": f.Path, "signature": f.Signature})
	after, err := antivirus.SiteFinding(ctx, d.PanelDB, st.ID, id)
	if err != nil {
		return nil, antivirusError(err)
	}
	return findingView(after), nil
}

// registerAntivirus déclare les routes de l'antivirus d'un site.
func registerAntivirus(s *api.Server, d *Deps) {
	const tag = "Antivirus d'un site"
	findingErrors := []string{"SITE_NOT_FOUND", "FINDING_NOT_FOUND", "FINDING_ALREADY_HANDLED"}
	s.Add(
		api.Route{Method: "GET", Path: "/sites/{site}/antivirus", Access: api.AccessUser, Tag: tag, Summary: "Antivirus d'un site", Scope: apikey.ScopeSitesRead,
			Description: "Dernières analyses, détections (fichiers signalés par ClamAV, fichiers du cœur de WordPress modifiés) et exclusions. " +
				"Une analyse sans détection ne prouve pas qu'un site est sain.",
			Response: SiteAntivirus{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				return d.siteAntivirus(c.R.Context(), st)
			}},
		api.Route{Method: "PATCH", Path: "/sites/{site}/antivirus", Access: api.AccessManager, Tag: tag, Summary: "Modifier les exclusions de l'antivirus d'un site", Scope: apikey.ScopeSitesWrite,
			Description: "`exclusions` remplace toute la liste : chemins relatifs au dossier du compte, sous `htdocs` ou `tmp`, sans `..`, 20 au plus (par exemple `htdocs/example.com/node_modules`). Rend l'objet de GET.",
			Request:     SiteAntivirusPatch{}, Response: SiteAntivirus{}, Errors: []string{"SITE_NOT_FOUND", "VALIDATION_FAILED"},
			Handle: func(c *api.Ctx) (any, error) {
				var in SiteAntivirusPatch
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				if in.Exclusions == nil {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"exclusions": {"rien à modifier : exclusions attendu"}})
				}
				// Un chemin par élément, puis la même lecture que le formulaire du panneau.
				if len(*in.Exclusions) > antivirus.MaxExclusions {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"exclusions": {antivirus.ErrExclusion.Error()}})
				}
				for _, e := range *in.Exclusions {
					if e == "" || len(e) > 512 || strings.ContainsAny(e, "\r\n") {
						return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"exclusions": {"un chemin non vide par élément"}})
					}
				}
				excl, err := antivirus.ParseExclusions(strings.Join(*in.Exclusions, "\n"))
				if err != nil {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"exclusions": {antivirus.ErrExclusion.Error()}})
				}
				if err := antivirus.SetExclusions(ctx, d.PanelDB, st.ID, excl, d.Now()); err != nil {
					return nil, err
				}
				d.audit(context.WithoutCancel(ctx), c, antivirus.EventExclusions, map[string]any{"domainName": st.DomainName, "exclusions": excl})
				return d.siteAntivirus(ctx, st)
			}},
		api.Route{Method: "POST", Path: "/sites/{site}/antivirus/scans", Access: api.AccessUser, Tag: tag, Summary: "Demander une analyse complète d'un site", Scope: apikey.ScopeSitesWrite, Status: 201,
			Description: "L'analyse est mise en file (`queued`) et lancée par la passe suivante, toutes les cinq minutes au plus ; suivre son état par GET /sites/{site}/antivirus. " +
				"Refusée si l'antivirus est désactivé sur le serveur, ou si une analyse du site est déjà demandée ou en cours.",
			Response: AntivirusScan{}, Errors: []string{"SITE_NOT_FOUND", "ANTIVIRUS_DISABLED", "ANTIVIRUS_SCAN_PENDING"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				info, err := d.antivirusService().Info(ctx)
				if err != nil {
					return nil, err
				}
				if !info.Enabled() {
					return nil, antivirusError(antivirus.ErrDisabled)
				}
				sc := &antivirus.Scanner{DB: d.PanelDB, Run: d.Services.Run, Now: d.Now}
				id, err := sc.Queue(ctx, st.ID, c.Actor)
				if err != nil {
					return nil, antivirusError(err)
				}
				d.audit(context.WithoutCancel(ctx), c, antivirus.EventScanRequest, map[string]any{"domainName": st.DomainName})
				scans, err := antivirus.SiteScans(ctx, d.PanelDB, st.ID, 1)
				if err != nil || len(scans) == 0 || scans[0].ID != id {
					return nil, errors.Join(err, errors.New("analyse demandée introuvable"))
				}
				return scanView(scans[0]), nil
			}},
		api.Route{Method: "POST", Path: "/sites/{site}/antivirus/findings/{finding}/quarantine", Access: api.AccessManager, Tag: tag, Summary: "Mettre en quarantaine un fichier détecté", Scope: apikey.ScopeSitesWrite,
			Description: "Le fichier quitte le site et part dans la quarantaine du serveur (root seul), avec son empreinte ; les autres détections ouvertes du même fichier suivent. " +
				"Rien n'est fait si le fichier a disparu ou change pendant l'opération. Une fausse détection sur un fichier PHP utilisé peut casser le site jusqu'à sa restauration. Rend la détection.",
			Response: AntivirusFinding{}, Errors: append(findingErrors, "ANTIVIRUS_FILE_MISSING", "ANTIVIRUS_FILE_CHANGED"),
			Handle: func(c *api.Ctx) (any, error) { return d.findingAction(c, antivirus.ActionQuarantine) }},
		api.Route{Method: "POST", Path: "/sites/{site}/antivirus/findings/{finding}/ignore", Access: api.AccessManager, Tag: tag, Summary: "Ignorer une fausse détection", Scope: apikey.ScopeSitesWrite,
			Description: "Le fichier n'est plus signalé pour cette signature, même si son contenu change ensuite. Rend la détection.",
			Response:    AntivirusFinding{}, Errors: findingErrors,
			Handle: func(c *api.Ctx) (any, error) { return d.findingAction(c, antivirus.ActionIgnore) }},
		api.Route{Method: "POST", Path: "/sites/{site}/antivirus/findings/{finding}/restore", Tag: tag, Summary: "Restaurer un fichier mis en quarantaine", Scope: apikey.ScopeSitesWrite,
			Description: "Administrateurs seulement. Le fichier revient à sa place avec son propriétaire, son mode et sa date, sans rien écraser ; le dossier d'origine doit exister. " +
				"Il n'est plus signalé pour cette signature. Rend la détection.",
			Response: AntivirusFinding{}, Errors: append(findingErrors, "ANTIVIRUS_RESTORE_IMPOSSIBLE", "ANTIVIRUS_RESTORE_TARGET_EXISTS"),
			Handle: func(c *api.Ctx) (any, error) { return d.findingAction(c, antivirus.ActionRestore) }},
		api.Route{Method: "DELETE", Path: "/sites/{site}/antivirus/findings/{finding}/quarantine", Access: api.AccessManager, Tag: tag, Summary: "Supprimer la copie en quarantaine", Scope: apikey.ScopeSitesWrite,
			Confirm:     "finding",
			Description: "Suppression définitive de la copie gardée en quarantaine (`?confirm=<identifiant de la détection>`). Les copies sont aussi supprimées d'office après 30 jours. Rend la détection.",
			Response:    AntivirusFinding{}, Errors: findingErrors,
			Handle: func(c *api.Ctx) (any, error) { return d.findingAction(c, antivirus.ActionDelete) }},
	)
}
