package routes

import (
	"errors"
	"net/url"
	"regexp"
	"strings"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/siteops"
	"w3panel/internal/vhost"
	"w3panel/internal/vhosttpl"
)

// VhostTemplate : modèle de vhost (liste).
type VhostTemplate struct {
	Name          string `json:"name"`
	Type          string `json:"type" enum:"system,custom"`
	RootDirectory string `json:"rootDirectory,omitempty"`
	PHPVersion    string `json:"phpVersion,omitempty"`
}

// VhostTemplateDetail : modèle complet (wpanelctl vhost-template:view).
type VhostTemplateDetail struct {
	VhostTemplate
	Template        string `json:"template"`
	VarnishSettings string `json:"varnishSettings,omitempty" doc:"JSON"`
}

// NewVhostTemplate : POST /host/vhost-templates. Soit un modèle (name et content, même format
// que le fichier de `wpanelctl vhost-template:add`), soit source pour importer les modèles
// livrés avec W3Panel.
type NewVhostTemplate struct {
	Name    string `json:"name,omitempty"`
	Content string `json:"content,omitempty" doc:"contenu du fichier de modèle (format de vhost-template:add)"`
	Source  string `json:"source,omitempty" enum:"system" doc:"system : importer les modèles livrés avec W3Panel (name et content sans objet)"`
}

// templateNameRe : nom d'un modèle créé par l'API.
var templateNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ImportResult : modèles importés par POST /host/vhost-templates avec source.
type ImportResult struct {
	Imported int `json:"imported"`
}

// SiteVhost : vhost d'un site.
type SiteVhost struct {
	Template string `json:"template" doc:"modèle du site (variables {{…}} de W3Panel)"`
	Rendered string `json:"rendered" doc:"configuration nginx produite (lecture seule)"`
}

// SiteVhostInput : PUT /sites/{site}/vhost.
type SiteVhostInput struct {
	Template string `json:"template"`
}

// vhostTemplateView convertit un modèle de vhost en réponse de l'API.
func vhostTemplateView(t vhosttpl.Template) VhostTemplate {
	return VhostTemplate{Name: t.Name, Type: strings.ToLower(t.TypeLabel()), RootDirectory: t.RootDirectory, PHPVersion: t.PHPVersion}
}

// registerVhosts déclare les routes des modèles de vhost et du vhost des sites.
func registerVhosts(s *api.Server, d *Deps) {
	const tplTag = "Modèles de vhost"
	s.Add(
		api.Route{Method: "GET", Path: "/host/vhost-templates", Access: api.AccessManager, Paginated: true, Tag: tplTag, Summary: "Modèles de vhost", Scope: apikey.ScopeHostRead, Response: []VhostTemplate{},
			Description: "Équivalent de `wpanelctl vhost-templates:list`. Ouvert aux gestionnaires de sites.",
			Handle: func(c *api.Ctx) (any, error) {
				list, err := vhosttpl.List(c.R.Context(), d.PanelDB)
				if err != nil {
					return nil, err
				}
				out := []VhostTemplate{}
				for _, t := range list {
					out = append(out, vhostTemplateView(t))
				}
				return out, nil
			}},
		api.Route{Method: "POST", Path: "/host/vhost-templates", Tag: tplTag, Summary: "Ajouter un modèle, ou importer ceux de W3Panel", Scope: apikey.ScopeVhostsWrite, Request: NewVhostTemplate{},
			Response: VhostTemplateDetail{}, Status: 201, Alt: []api.Alt{{Status: 200, Response: ImportResult{}, Description: "import des modèles de W3Panel (`source`: `system`)"}},
			Description: "Avec `name` et `content` : équivalent de `wpanelctl vhost-template:add`, réponse 201 avec le modèle. " +
				"Avec `{\"source\": \"system\"}` : équivalent de `wpanelctl vhost-templates:import`, réponse 200 avec leur nombre : les modèles système sont " +
				"remplacés par ceux livrés avec W3Panel, les modèles personnalisés ne changent pas ; si l'un d'eux porte le nom d'un modèle livré, rien n'est importé (409).",
			Errors: []string{"VHOST_TEMPLATE_EXISTS", "VHOST_TEMPLATES_UNAVAILABLE", "VALIDATION_FAILED"},
			Handle: func(c *api.Ctx) (any, error) {
				var in NewVhostTemplate
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				name := strings.TrimSpace(in.Name)
				if in.Source != "" {
					bad := map[string][]string{}
					if in.Source != "system" {
						bad["source"] = []string{"une valeur parmi : system"}
					}
					if name != "" || in.Content != "" {
						bad["name"] = []string{"name et content sans objet avec source"}
					}
					if len(bad) > 0 {
						return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", bad)
					}
					n, err := vhosttpl.Import(c.R.Context(), d.PanelDB, d.Cfg.App.TemplatesDir(), d.Now())
					var custom vhosttpl.ErrCustomExists
					var noDir vhosttpl.ErrDirectory
					switch {
					case errors.As(err, &custom):
						// Rien n'est importé : la transaction est annulée.
						return nil, api.Conflict("VHOST_TEMPLATE_EXISTS", "un modèle personnalisé porte le nom d'un modèle de W3Panel : "+custom.Name)
					case errors.As(err, &noDir), errors.Is(err, vhosttpl.ErrNoTemplates):
						return nil, api.Conflict("VHOST_TEMPLATES_UNAVAILABLE", "aucun modèle livré avec W3Panel n'a été trouvé sur ce serveur")
					case err != nil:
						return nil, err
					}
					c.Status = 200
					return ImportResult{Imported: n}, nil
				}
				// Nom obligatoire et sûr dans une adresse (AX-14) : un nom vide créait un modèle
				// inaccessible par /host/vhost-templates/{name}.
				if !templateNameRe.MatchString(name) {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"name": {"1 à 64 caractères : lettres, chiffres, « . », « _ », « - », sans commencer par un signe"}})
				}
				err := vhosttpl.Add(c.R.Context(), d.PanelDB, name, in.Content, d.Now())
				var ex vhosttpl.ErrExists
				var inv vhosttpl.ErrInvalid
				switch {
				case errors.As(err, &ex):
					return nil, api.Conflict("VHOST_TEMPLATE_EXISTS", ex.Error())
				case errors.Is(err, vhosttpl.ErrEmpty), errors.As(err, &inv):
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"content": {err.Error()}})
				case err != nil:
					return nil, err // erreur de la base : 500, détail au journal
				}
				c.W.Header().Set("Location", api.Prefix+"/host/vhost-templates/"+url.PathEscape(name))
				return d.templateDetail(c, name)
			}},
		api.Route{Method: "GET", Path: "/host/vhost-templates/{name}", Access: api.AccessManager, Tag: tplTag, Summary: "Contenu d'un modèle", Scope: apikey.ScopeHostRead, Response: VhostTemplateDetail{},
			Description: "Équivalent de `wpanelctl vhost-template:view`. Ouvert aux gestionnaires de sites.", Errors: []string{"VHOST_TEMPLATE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) { return d.templateDetail(c, c.Param("name")) }},
		api.Route{Method: "DELETE", Path: "/host/vhost-templates/{name}", Tag: tplTag, Summary: "Supprimer un modèle", Scope: apikey.ScopeVhostsWrite, Confirm: "name",
			Description: "Équivalent de `wpanelctl vhost-template:delete`. Les sites créés avec ce modèle gardent leur vhost. Réponse 204, sans corps.",
			Status:      204, Errors: []string{"VHOST_TEMPLATE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				if err := vhosttpl.Delete(c.R.Context(), d.PanelDB, c.Param("name")); errors.Is(err, vhosttpl.ErrNotFound) {
					return nil, api.NotFound("VHOST_TEMPLATE_NOT_FOUND", "modèle inconnu : "+c.Param("name"))
				} else if err != nil {
					return nil, err
				}
				return nil, nil
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/vhost", Access: api.AccessUser, Tag: "nginx", Summary: "Vhost d'un site", Scope: apikey.ScopeSitesRead, Response: SiteVhost{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				vs, err := d.Services.Ops.VhostSite(c.R.Context(), st)
				if err != nil {
					return nil, err
				}
				return SiteVhost{Template: st.VhostTemplate, Rendered: vhost.Render(st.VhostTemplate, vs)}, nil
			}},
		api.Route{Method: "PUT", Path: "/sites/{site}/vhost", Access: api.AccessManager, Tag: "nginx", Summary: "Modifier le vhost d'un site", Scope: apikey.ScopeVhostsWrite,
			Description: "Éditeur de vhost du panneau : `disable_symlinks` refusé, configuration contrôlée par `nginx -t` (l'ancienne est remise si nginx la refuse), " +
				"puis rechargement de nginx et enregistrement. Directives libres : la portée `vhosts:write` donne de fait les droits de root sur le " +
				"serveur ; la clé est limitée à ses adresses IP autorisées.",
			Request: SiteVhostInput{}, Response: SiteVhost{}, Errors: []string{"SITE_NOT_FOUND", "INVALID_VHOST"},
			Handle: func(c *api.Ctx) (any, error) {
				var in SiteVhostInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				// Même règle que le panneau pour l'administrateur et le gestionnaire de sites (G-215 ;
				// décision de l'utilisateur du 14 nov. 2026 étendue au gestionnaire le 23 nov.).
				old, err := d.Services.Ops.UpdateVhostTemplate(ctx, st, in.Template)
				var rej siteops.ErrVhostRejected
				switch {
				case errors.As(err, &rej):
					return nil, api.Unprocessable("INVALID_VHOST", rej.Reason, nil)
				case errors.Is(err, siteops.ErrInvalidVhost):
					return nil, api.Unprocessable("INVALID_VHOST", err.Error(), nil)
				case err != nil:
					return nil, err
				}
				d.audit(ctx, c, "SITE_VHOST_UPDATE", map[string]any{"site": st.DomainName, "vhost": st.VhostTemplate, "oldVhost": old})
				vs, err := d.Services.Ops.VhostSite(ctx, st)
				if err != nil {
					return nil, err
				}
				c.Message = "vhost enregistré"
				return SiteVhost{Template: st.VhostTemplate, Rendered: vhost.Render(st.VhostTemplate, vs)}, nil
			}},
	)
}

// templateDetail renvoie le détail d'un modèle de vhost (erreur 404 s'il n'existe pas).
func (d *Deps) templateDetail(c *api.Ctx, name string) (any, error) {
	t, err := vhosttpl.Get(c.R.Context(), d.PanelDB, name)
	if errors.Is(err, vhosttpl.ErrNotFound) {
		return nil, api.NotFound("VHOST_TEMPLATE_NOT_FOUND", "modèle inconnu : "+name)
	}
	if err != nil {
		return nil, err
	}
	return VhostTemplateDetail{VhostTemplate: vhostTemplateView(*t), Template: t.Template, VarnishSettings: t.VarnishSettings}, nil
}
