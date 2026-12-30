package routes

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
)

// PHPVersions : versions installées et valeurs permises des réglages.
type PHPVersions struct {
	Versions          []string `json:"versions" doc:"versions de PHP installées (/etc/php), de la plus récente à la plus ancienne"`
	MemoryLimit       []string `json:"memoryLimit"`
	MaxExecutionTime  []int    `json:"maxExecutionTime" doc:"secondes"`
	MaxInputTime      []int    `json:"maxInputTime" doc:"secondes"`
	MaxInputVars      []int    `json:"maxInputVars"`
	PostMaxSize       []string `json:"postMaxSize"`
	UploadMaxFilesize []string `json:"uploadMaxFilesize"`
}

// SitePHP : version et réglages PHP-FPM d'un site (formulaire « PHP Settings » du panneau).
// Objet propre à l'API : durées et nombres en entiers, tailles sous la forme de php.ini.
type SitePHP struct {
	PHPVersion              string `json:"phpVersion"`
	MemoryLimit             string `json:"memoryLimit"`
	MaxExecutionTime        int    `json:"maxExecutionTime" doc:"secondes"`
	MaxInputTime            int    `json:"maxInputTime" doc:"secondes"`
	MaxInputVars            int    `json:"maxInputVars"`
	PostMaxSize             string `json:"postMaxSize"`
	UploadMaxFilesize       string `json:"uploadMaxFilesize"`
	AdditionalConfiguration string `json:"additionalConfiguration" doc:"directives supplémentaires, une par ligne"`
}

// SitePHPPatch : PATCH /sites/{site}/php ; champs absents inchangés.
type SitePHPPatch struct {
	PHPVersion              *string `json:"phpVersion,omitempty"`
	MemoryLimit             *string `json:"memoryLimit,omitempty"`
	MaxExecutionTime        *int    `json:"maxExecutionTime,omitempty"`
	MaxInputTime            *int    `json:"maxInputTime,omitempty"`
	MaxInputVars            *int    `json:"maxInputVars,omitempty"`
	PostMaxSize             *string `json:"postMaxSize,omitempty"`
	UploadMaxFilesize       *string `json:"uploadMaxFilesize,omitempty"`
	AdditionalConfiguration *string `json:"additionalConfiguration,omitempty"`
}

// phpInt : valeur numérique d'un réglage de la base (0 si elle n'est pas un entier).
func phpInt(v string) int {
	n, _ := strconv.Atoi(v)
	return n
}

// phpInts : liste de valeurs permises numériques.
func phpInts(values []string) []int {
	out := make([]int, len(values))
	for i, v := range values {
		out[i] = phpInt(v)
	}
	return out
}

// phpView convertit les réglages PHP d'un site en réponse de l'API.
func phpView(p *site.PHPSettings) SitePHP {
	return SitePHP{PHPVersion: p.PHPVersion, MemoryLimit: p.MemoryLimit, MaxExecutionTime: phpInt(p.MaxExecutionTime), MaxInputTime: phpInt(p.MaxInputTime),
		MaxInputVars: phpInt(p.MaxInputVars), PostMaxSize: p.PostMaxSize, UploadMaxFilesize: p.UploadMaxFileSize, AdditionalConfiguration: p.AdditionalConfiguration}
}

// phpSite : site PHP et ses réglages (422 pour un autre type de site).
func (d *Deps) phpSite(ctx context.Context, domain string) (*site.Site, *site.PHPSettings, error) {
	st, err := d.loadSite(ctx, domain)
	if err != nil {
		return nil, nil, err
	}
	p, err := site.Repo{DB: d.PanelDB}.PHPSettingsOf(ctx, st.ID)
	if err != nil {
		return nil, nil, err
	}
	if st.Type != site.TypePHP || p == nil {
		return nil, nil, api.Unprocessable("NOT_A_PHP_SITE", "site sans réglages PHP (type "+st.Type+")", nil)
	}
	return st, p, nil
}

// applyPHP : contrôle des valeurs (mêmes listes que le formulaire du panneau), puis
// enregistrement par siteops.UpdatePHPSettings (nouveau pool avant bascule en cas de
// changement de version, vhost vérifié par nginx -t).
func (d *Deps) applyPHP(ctx context.Context, c *api.Ctx, st *site.Site, cur *site.PHPSettings, in SitePHPPatch) (*site.PHPSettings, error) {
	next := *cur
	viol := map[string][]string{}
	set := func(field string, v *string, allowed []string, dst *string) {
		if v == nil {
			return
		}
		if !slices.Contains(allowed, *v) {
			viol[field] = append(viol[field], "une valeur parmi : "+strings.Join(allowed, ", "))
			return
		}
		*dst = *v
	}
	// Réglage numérique : comparé aux mêmes listes, sous sa forme de la base.
	setInt := func(field string, v *int, allowed []string, dst *string) {
		if v != nil {
			text := strconv.Itoa(*v)
			set(field, &text, allowed, dst)
		}
	}
	set("phpVersion", in.PHPVersion, site.PHPVersions(d.Services.Ops.PHPRoot), &next.PHPVersion)
	set("memoryLimit", in.MemoryLimit, siteops.ChoiceValues(siteops.MemoryLimitChoices), &next.MemoryLimit)
	setInt("maxExecutionTime", in.MaxExecutionTime, siteops.ChoiceValues(siteops.DurationChoices), &next.MaxExecutionTime)
	setInt("maxInputTime", in.MaxInputTime, siteops.ChoiceValues(siteops.DurationChoices), &next.MaxInputTime)
	setInt("maxInputVars", in.MaxInputVars, siteops.ChoiceValues(siteops.InputVarsChoices), &next.MaxInputVars)
	set("postMaxSize", in.PostMaxSize, siteops.ChoiceValues(siteops.SizeChoices), &next.PostMaxSize)
	set("uploadMaxFilesize", in.UploadMaxFilesize, siteops.ChoiceValues(siteops.SizeChoices), &next.UploadMaxFileSize)
	if in.AdditionalConfiguration != nil {
		next.AdditionalConfiguration = siteops.NormalizeAdditionalConfiguration(*in.AdditionalConfiguration)
		if !siteops.ValidAdditionalConfiguration(next.AdditionalConfiguration) { // AE-8
			viol["additionalConfiguration"] = []string{"une directive par ligne, de la forme clé=valeur; sans antislash, accolade, point-virgule ni $ dans la valeur"}
		}
	}
	if len(viol) > 0 {
		return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées par W3Panel", viol)
	}
	if err := d.Services.Ops.UpdatePHPSettings(ctx, st, next); err != nil {
		if !siteops.OnlyOldPoolLeft(err) {
			return nil, err
		}
		// Enregistré, site en service ; l'ancien pool reste à retirer (L27, decisions.md).
		d.Log.Warn("api : ancien pool PHP-FPM non supprimé", "site", st.DomainName, "erreur", err)
		c.Message = "réglages enregistrés ; l'ancien pool PHP-FPM n'a pas pu être supprimé (à retirer à la main)"
	}
	d.audit(ctx, c, "SITE_PHP_SETTINGS_UPDATE", map[string]any{"site": st.DomainName, "phpVersion": next.PHPVersion, "memory_limit": next.MemoryLimit,
		"max_execution_time": next.MaxExecutionTime, "max_input_time": next.MaxInputTime, "max_input_vars": next.MaxInputVars,
		"post_max_size": next.PostMaxSize, "upload_max_filesize": next.UploadMaxFileSize})
	return &next, nil
}

// registerPHP déclare les routes des versions de PHP et des réglages PHP d'un site.
func registerPHP(s *api.Server, d *Deps) {
	errs := []string{"SITE_NOT_FOUND", "NOT_A_PHP_SITE", "VALIDATION_FAILED"}
	s.Add(
		api.Route{Method: "GET", Path: "/host/php", Access: api.AccessUser, Tag: "PHP", Summary: "Versions de PHP installées et valeurs permises des réglages", Scope: apikey.ScopeHostRead, Response: PHPVersions{},
			Description: "Ce que PATCH /sites/{site}/php accepte sur ce serveur. Ouvert à tout utilisateur.",
			Handle: func(c *api.Ctx) (any, error) {
				v := site.PHPVersions(d.Services.Ops.PHPRoot)
				if v == nil {
					v = []string{}
				}
				durations := phpInts(siteops.ChoiceValues(siteops.DurationChoices))
				return PHPVersions{Versions: v, MemoryLimit: siteops.ChoiceValues(siteops.MemoryLimitChoices), MaxExecutionTime: durations,
					MaxInputTime: durations, MaxInputVars: phpInts(siteops.ChoiceValues(siteops.InputVarsChoices)),
					PostMaxSize: siteops.ChoiceValues(siteops.SizeChoices), UploadMaxFilesize: siteops.ChoiceValues(siteops.SizeChoices)}, nil
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/php", Access: api.AccessUser, Tag: "PHP", Summary: "Version et réglages PHP d'un site", Scope: apikey.ScopeSitesRead, Response: SitePHP{}, Errors: errs,
			Handle: func(c *api.Ctx) (any, error) {
				_, p, err := d.phpSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				return phpView(p), nil
			}},
		api.Route{Method: "PATCH", Path: "/sites/{site}/php", Access: api.AccessUser, Tag: "PHP", Summary: "Changer la version ou les réglages PHP d'un site", Scope: apikey.ScopeSitesWrite,
			Description: "Champs absents inchangés ; valeurs limitées aux listes de GET /host/php. Changement de version : nouveau pool PHP-FPM créé avant " +
				"la bascule du vhost, ancien pool retiré ensuite (même chemin que le panneau).",
			Request: SitePHPPatch{}, Response: SitePHP{}, Errors: errs,
			Handle: func(c *api.Ctx) (any, error) {
				var in SitePHPPatch
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				st, _, err := d.phpSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				ctx, unlock, err := d.lockSite(c.R.Context(), st)
				if err != nil {
					return nil, err
				}
				defer unlock()
				st, cur, err := d.phpSite(ctx, st.DomainName)
				if err != nil {
					return nil, err
				}
				next, err := d.applyPHP(ctx, c, st, cur, in)
				if err != nil {
					return nil, err
				}
				return phpView(next), nil
			}},
	)
}
