package routes

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/system"
	"w3panel/internal/waf"
)

// Protection d'un site (docs/doc_api.md ; G-166) : /sites/{site}/security
// (authentification HTTP, limite des tentatives de connexion, accès réservé à Cloudflare) et
// /sites/{site}/security/firewall (pare-feu applicatif). Cas d'usage, règles et droits de
// l'onglet Protection du panneau : tout utilisateur, sur les sites auxquels il a accès.

// SiteBasicAuth : authentification HTTP posée devant le site (jamais le mot de passe).
type SiteBasicAuth struct {
	Enabled     bool     `json:"enabled"`
	UserName    string   `json:"userName"`
	PasswordSet bool     `json:"passwordSet"`
	AllowedIPs  []string `json:"allowedIps" doc:"adresses ou réseaux dispensés de l'authentification"`
}

// SiteLoginLimit : limite des tentatives de connexion (envois vers l'adresse de connexion).
type SiteLoginLimit struct {
	Enabled   bool   `json:"enabled"`
	Path      string `json:"path" doc:"adresse de connexion, par exemple /wp-login.php"`
	PerMinute int    `json:"perMinute" doc:"tentatives par minute et par visiteur"`
}

// SiteSecurity : GET /sites/{site}/security.
type SiteSecurity struct {
	BasicAuth      SiteBasicAuth  `json:"basicAuth"`
	LoginLimit     SiteLoginLimit `json:"loginLimit"`
	CloudflareOnly bool           `json:"cloudflareOnly" doc:"trafic accepté seulement depuis Cloudflare"`
}

// SiteBasicAuthPatch : champs absents inchangés ; password absent ou vide : mot de passe gardé.
type SiteBasicAuthPatch struct {
	Enabled    *bool     `json:"enabled,omitempty"`
	UserName   *string   `json:"userName,omitempty"`
	Password   *string   `json:"password,omitempty"`
	AllowedIPs *[]string `json:"allowedIps,omitempty"`
}

// SiteLoginLimitPatch : champs absents inchangés.
type SiteLoginLimitPatch struct {
	Enabled   *bool   `json:"enabled,omitempty"`
	Path      *string `json:"path,omitempty"`
	PerMinute *int    `json:"perMinute,omitempty"`
}

// SiteSecurityPatch : PATCH /sites/{site}/security ; rubriques absentes inchangées.
type SiteSecurityPatch struct {
	BasicAuth      *SiteBasicAuthPatch  `json:"basicAuth,omitempty"`
	LoginLimit     *SiteLoginLimitPatch `json:"loginLimit,omitempty"`
	CloudflareOnly *bool                `json:"cloudflareOnly,omitempty"`
}

// FirewallExclusion : règle retirée pour tout le site (path vide) ou pour les chemins qui
// commencent par path.
type FirewallExclusion struct {
	RuleID int    `json:"ruleId" doc:"règle de l'OWASP Core Rule Set (900000 à 999999) ou de la configuration de base (200000 à 200007)"`
	Path   string `json:"path" doc:"vide : tout le site"`
	Note   string `json:"note"`
}

// SiteFirewall : pare-feu applicatif (ModSecurity) d'un site.
type SiteFirewall struct {
	Mode       string              `json:"mode" enum:"off,detection,blocking" doc:"detection : événements au journal, rien n'est bloqué ; blocking : requêtes refusées (403)"`
	Profile    string              `json:"profile" enum:"none,wordpress,nextcloud,drupal" doc:"exclusions prévues pour une application connue"`
	Exclusions []FirewallExclusion `json:"exclusions"`
}

// SiteFirewallPatch : PATCH /sites/{site}/security/firewall ; champs absents inchangés.
type SiteFirewallPatch struct {
	Mode       *string              `json:"mode,omitempty"`
	Profile    *string              `json:"profile,omitempty"`
	Exclusions *[]FirewallExclusion `json:"exclusions,omitempty" doc:"remplace toute la liste"`
}

// splitList : liste « a,b » de la base en éléments, vides retirés.

// maxBasicAuthIPs : adresses exemptées de l'authentification HTTP d'un site, au plus.
const maxBasicAuthIPs = 200

func splitList(v string) []string {
	out := []string{}
	for _, item := range strings.Split(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// siteSecurity lit la protection d'un site.
func (d *Deps) siteSecurity(ctx context.Context, st *site.Site) (*SiteSecurity, error) {
	svc := d.Services.SiteSecurity
	ba, err := svc.GetBasicAuth(ctx, st.ID)
	if err != nil {
		return nil, err
	}
	ll, err := svc.GetLoginLimit(ctx, st.ID)
	if err != nil {
		return nil, err
	}
	return &SiteSecurity{
		BasicAuth:      SiteBasicAuth{Enabled: ba.Active, UserName: ba.UserName, PasswordSet: ba.HasPassword, AllowedIPs: splitList(ba.WhitelistedIPs)},
		LoginLimit:     SiteLoginLimit{Enabled: ll.Enabled, Path: ll.Path, PerMinute: ll.Attempts},
		CloudflareOnly: st.CloudflareOnly,
	}, nil
}

// firewallView : réglages du pare-feu en objet de l'API.
func firewallView(st waf.Settings) SiteFirewall {
	out := SiteFirewall{Mode: string(st.Mode), Profile: string(st.Profile), Exclusions: make([]FirewallExclusion, 0, len(st.Exclusions))}
	for _, e := range st.Exclusions {
		out.Exclusions = append(out.Exclusions, FirewallExclusion{RuleID: e.RuleID, Path: e.Path, Note: e.Note})
	}
	return out
}

// vhostApplyError : refus de la configuration du site traduit en erreur de l'API ; les autres
// erreurs sont rendues telles quelles (500).
func (d *Deps) vhostApplyError(st *site.Site, err error) error {
	var cmd *system.Error
	switch {
	case errors.Is(err, siteops.ErrWAFNeedsSettings), errors.Is(err, siteops.ErrLoginLimitNeedsSettings), errors.Is(err, siteops.ErrMCPNeedsSettings):
		return api.Conflict("VHOST_NEEDS_SETTINGS", "le vhost du site a été modifié et ne porte plus {{settings}} dans son bloc 443 : cette protection ne s'y appliquerait pas")
	case errors.Is(err, sitesecurity.ErrCloudflareIPsMissing):
		return api.Conflict("CLOUDFLARE_IPS_UNAVAILABLE", "la liste des adresses de Cloudflare est vide et n'a pas pu être téléchargée : le trafic ne serait pas restreint")
	case errors.Is(err, waf.ErrUnavailable):
		return api.Conflict("FIREWALL_UNAVAILABLE", "le pare-feu applicatif n'est pas disponible sur ce serveur (module ModSecurity ou règles non chargés)")
	case errors.Is(err, waf.ErrRefused):
		return api.Conflict("NGINX_REJECTED", "nginx a refusé la configuration du pare-feu du site ; la précédente est gardée")
	case errors.As(err, &cmd):
		d.Log.Warn("api : configuration du site refusée", "site", st.DomainName, "erreur", err)
		return api.Conflict("NGINX_REJECTED", "nginx a refusé la configuration du site ; la précédente est gardée")
	}
	return err
}

// firewallInputError : erreur de saisie du pare-feu rapportée au champ en cause ; nil si ce
// n'en est pas une.
func firewallInputError(err error) *api.Error {
	field := ""
	switch {
	case errors.Is(err, waf.ErrMode):
		field = "mode"
	case errors.Is(err, waf.ErrProfile):
		field = "profile"
	case errors.Is(err, waf.ErrRuleID), errors.Is(err, waf.ErrPath), errors.Is(err, waf.ErrNote), errors.Is(err, waf.ErrTooMany), errors.Is(err, waf.ErrDuplicate):
		field = "exclusions"
	default:
		return nil
	}
	return api.Unprocessable("VALIDATION_FAILED", "données refusées par W3Panel", map[string][]string{field: {err.Error()}})
}

// prefixed : violations d'une rubrique, champs préfixés et renommés comme dans le corps.
func prefixed(out map[string][]string, section string, v map[string][]string, rename map[string]string) {
	for field, msgs := range v {
		if n, ok := rename[field]; ok {
			field = n
		}
		out[section+"."+field] = append(out[section+"."+field], msgs...)
	}
}

// registerSiteProtection déclare les routes de la protection d'un site.
func registerSiteProtection(s *api.Server, d *Deps) {
	const tag = "Protection d'un site"
	s.Add(
		api.Route{Method: "GET", Path: "/sites/{site}/security", Access: api.AccessUser, Tag: tag, Summary: "Protection d'un site", Scope: apikey.ScopeSitesRead,
			Description: "Authentification HTTP, limite des tentatives de connexion et accès réservé à Cloudflare. Jamais de mot de passe.",
			Response:    SiteSecurity{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				return d.siteSecurity(c.R.Context(), st)
			}},
		api.Route{Method: "PATCH", Path: "/sites/{site}/security", Access: api.AccessUser, Tag: tag, Summary: "Modifier la protection d'un site", Scope: apikey.ScopeSitesWrite,
			Description: "Rubriques et champs absents inchangés. Toutes les rubriques données sont contrôlées avant que la première soit appliquée ; " +
				"chacune réécrit ensuite le vhost du site (contrôle par `nginx -t`, retour à la configuration précédente s'il la refuse), dans l'ordre " +
				"`basicAuth`, `loginLimit`, `cloudflareOnly`. `basicAuth.password` absent : mot de passe gardé. Rend l'objet de GET.",
			Request: SiteSecurityPatch{}, Response: SiteSecurity{},
			Errors: []string{"SITE_NOT_FOUND", "VALIDATION_FAILED", "VHOST_NEEDS_SETTINGS", "NGINX_REJECTED", "CLOUDFLARE_IPS_UNAVAILABLE"},
			Handle: func(c *api.Ctx) (any, error) {
				var in SiteSecurityPatch
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				if in.BasicAuth == nil && in.LoginLimit == nil && in.CloudflareOnly == nil {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"basicAuth": {"rien à modifier : basicAuth, loginLimit ou cloudflareOnly attendu"}})
				}
				ctx, unlock, err := d.lockSite(ctx, st)
				if err != nil {
					return nil, err
				}
				defer unlock()
				svc := d.Services.SiteSecurity
				// Saisies complétées par les valeurs actuelles, puis contrôlées toutes avant d'appliquer.
				bad := map[string][]string{}
				var ba sitesecurity.BasicAuthInput
				if p := in.BasicAuth; p != nil {
					cur, err := svc.GetBasicAuth(ctx, st.ID)
					if err != nil {
						return nil, err
					}
					ba = sitesecurity.BasicAuthInput{Active: cur.Active, UserName: cur.UserName, WhitelistedIPs: cur.WhitelistedIPs}
					if p.Enabled != nil {
						ba.Active = *p.Enabled
					}
					if p.UserName != nil {
						ba.UserName = *p.UserName
					}
					if p.Password != nil {
						ba.Password = *p.Password
					}
					if p.AllowedIPs != nil {
						ba.WhitelistedIPs = strings.Join(*p.AllowedIPs, ",")
						// Une ligne du vhost par élément : nombre borné (AX-21, audit du 22 nov. 2026).
						if len(*p.AllowedIPs) > maxBasicAuthIPs {
							bad["basicAuth.allowedIps"] = []string{fmt.Sprintf("%d adresses ou réseaux au plus", maxBasicAuthIPs)}
						}
						for _, item := range *p.AllowedIPs {
							if strings.Contains(item, ",") || len(item) > 64 {
								bad["basicAuth.allowedIps"] = []string{"une adresse ou un réseau par élément"}
							}
						}
					}
					v, err := svc.CheckBasicAuth(ctx, st, ba)
					if err != nil {
						return nil, err
					}
					prefixed(bad, "basicAuth", v, map[string]string{"whitelistedIps": "allowedIps"})
				}
				var ll sitesecurity.LoginLimit
				if p := in.LoginLimit; p != nil {
					if ll, err = svc.GetLoginLimit(ctx, st.ID); err != nil {
						return nil, err
					}
					if p.Enabled != nil {
						ll.Enabled = *p.Enabled
					}
					if p.Path != nil {
						ll.Path = *p.Path
					}
					if p.PerMinute != nil {
						ll.Attempts = *p.PerMinute
					}
					_, v := sitesecurity.CheckLoginLimit(ll)
					prefixed(bad, "loginLimit", v, map[string]string{"attempts": "perMinute"})
				}
				if len(bad) > 0 {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées par W3Panel", bad)
				}
				onOff := map[bool]string{true: "1", false: "0"}
				if in.BasicAuth != nil {
					v, err := svc.SaveBasicAuth(ctx, st, ba)
					if err != nil {
						return nil, d.vhostApplyError(st, err)
					}
					if len(v) > 0 { // contrôlé plus haut : ne devrait plus arriver
						return nil, violations("VALIDATION_FAILED", v, nil)
					}
					d.audit(ctx, c, "SITE_BASIC_AUTHENTIFICATION_SETTINGS", map[string]any{"site": st.DomainName, "active": onOff[ba.Active], "userName": strings.TrimSpace(ba.UserName), "whitelistedIps": ba.WhitelistedIPs})
				}
				if in.LoginLimit != nil {
					saved, v, err := svc.SaveLoginLimit(ctx, st, ll)
					if err != nil {
						return nil, d.vhostApplyError(st, err)
					}
					if len(v) > 0 {
						return nil, violations("VALIDATION_FAILED", v, nil)
					}
					d.audit(ctx, c, "SITE_LOGIN_LIMIT_UPDATE", map[string]any{"site": st.DomainName, "enabled": onOff[saved.Enabled], "path": saved.Path, "attempts": saved.Attempts})
				}
				if in.CloudflareOnly != nil && *in.CloudflareOnly != st.CloudflareOnly {
					if err := svc.SetCloudflareOnly(ctx, st, *in.CloudflareOnly); err != nil {
						return nil, d.vhostApplyError(st, err)
					}
					d.audit(ctx, c, "EVENT_SITE_CLOUDFLARE_SETTINGS", map[string]any{"site": st.DomainName, "allowTrafficFromCloudflareOnly": onOff[*in.CloudflareOnly]})
				}
				// Rien d'appliqué (cloudflareOnly déjà à cette valeur) : pas d'événement générique non plus.
				c.MarkAudited()
				if st, err = d.loadSite(ctx, st.DomainName); err != nil {
					return nil, err
				}
				return d.siteSecurity(ctx, st)
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/security/firewall", Access: api.AccessUser, Tag: tag, Summary: "Pare-feu applicatif d'un site", Scope: apikey.ScopeSitesRead,
			Description: "Mode, profil d'application et exclusions de règles (ModSecurity et OWASP Core Rule Set).",
			Response:    SiteFirewall{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				cur, err := d.Services.WAF.Get(ctx, st.ID)
				if err != nil {
					return nil, err
				}
				return firewallView(cur), nil
			}},
		api.Route{Method: "PATCH", Path: "/sites/{site}/security/firewall", Access: api.AccessUser, Tag: tag, Summary: "Modifier le pare-feu applicatif d'un site", Scope: apikey.ScopeSitesWrite,
			Description: "Champs absents inchangés ; `exclusions` remplace toute la liste. La configuration du site est écrite puis contrôlée par nginx ; " +
				"tout refus garde la précédente. 409 si le module ou les règles ne sont pas chargés sur le serveur. Rend l'objet de GET.",
			Request: SiteFirewallPatch{}, Response: SiteFirewall{},
			Errors: []string{"SITE_NOT_FOUND", "VALIDATION_FAILED", "FIREWALL_UNAVAILABLE", "NGINX_REJECTED", "VHOST_NEEDS_SETTINGS", "NGINX_REJECTED"},
			Handle: func(c *api.Ctx) (any, error) {
				var in SiteFirewallPatch
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				if in.Mode == nil && in.Profile == nil && in.Exclusions == nil {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"mode": {"rien à modifier : mode, profile ou exclusions attendu"}})
				}
				ctx, unlock, err := d.lockSite(ctx, st)
				if err != nil {
					return nil, err
				}
				defer unlock()
				svc := d.Services.WAF
				next, err := svc.Get(ctx, st.ID)
				if err != nil {
					return nil, err
				}
				data := map[string]any{"site": st.DomainName}
				if in.Mode != nil {
					next.Mode = waf.Mode(*in.Mode)
				}
				if in.Profile != nil {
					next.Profile = waf.Profile(*in.Profile)
				}
				if in.Exclusions != nil {
					next.Exclusions = make([]waf.Exclusion, 0, len(*in.Exclusions))
					for _, e := range *in.Exclusions {
						next.Exclusions = append(next.Exclusions, waf.Exclusion{RuleID: e.RuleID, Path: strings.TrimSpace(e.Path), Note: strings.TrimSpace(e.Note)})
					}
					data["exclusions"] = len(next.Exclusions)
				}
				data["mode"], data["profile"] = string(next.Mode), string(next.Profile)
				// Apply contrôle la saisie avant toute écriture : une erreur de saisie revient par champ.
				if err := svc.Apply(ctx, st, next); err != nil {
					if verr := firewallInputError(err); verr != nil {
						return nil, verr
					}
					return nil, d.vhostApplyError(st, err)
				}
				d.audit(ctx, c, "SITE_WAF_SETTINGS_UPDATE", data)
				cur, err := svc.Get(ctx, st.ID)
				if err != nil {
					return nil, err
				}
				return firewallView(cur), nil
			}},
	)
}
