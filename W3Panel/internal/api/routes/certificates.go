package routes

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/certs"
	"w3panel/internal/site"
)

// Certificats d'un site (docs/doc_api.md ; G-160) : une seule adresse,
// /sites/{site}/certificates, à la place de /ssl/… et de /sites/{site}/certificate. Un certificat
// désigné sous un site qui n'est pas le sien répond 404, comme un certificat inconnu.

// Types de certificat de l'API : ceux que POST accepte (letsencrypt, custom) et le certificat
// auto-signé posé à la création du site.
const (
	certTypeSelfSigned  = "self-signed"
	certTypeLetsEncrypt = "letsencrypt"
	certTypeCustom      = "custom"
)

// Certificate : certificat de l'historique d'un site.
type Certificate struct {
	UID          string    `json:"uid"`
	Type         string    `json:"type" enum:"self-signed,letsencrypt,custom"`
	Active       bool      `json:"active" doc:"certificat installé dans le vhost du site"`
	ExpiresAt    time.Time `json:"expiresAt"`
	DaysToExpire int       `json:"daysToExpire"`
	Domains      []string  `json:"domains"`
	// Validation (G-207, AG-38) : défi de l'émission Let's Encrypt ; vide pour un autre type.
	Validation string `json:"validation,omitempty" enum:"http-01,dns-01,dns-01-acmedns" doc:"letsencrypt : http-01, dns-01 (DNS-01 manuel) ou dns-01-acmedns (DNS-01 automatique, renouvelé sans intervention, jokers compris)"`
}

// NewCertificate : POST /sites/{site}/certificates. Contenu PEM et non chemins : le client de
// l'API n'a pas accès aux fichiers du serveur. Les champs d'un type sont refusés pour l'autre.
type NewCertificate struct {
	Type        string   `json:"type" enum:"letsencrypt,custom" doc:"letsencrypt : demande à Let's Encrypt (tâche) ; custom : certificat fourni"`
	Domains     []string `json:"domains,omitempty" doc:"letsencrypt : noms du certificat ; absent : domaines par défaut du site (domaine nu et www, sinon le domaine du site)"`
	Certificate string   `json:"certificate,omitempty" doc:"custom : certificat PEM"`
	PrivateKey  string   `json:"privateKey,omitempty" doc:"custom : clé privée PEM"`
	Chain       string   `json:"chain,omitempty" doc:"custom : chaîne PEM"`
}

// CertificatePatch : PATCH /sites/{site}/certificates/{cert}.
type CertificatePatch struct {
	Active *bool `json:"active,omitempty" doc:"true : installer ce certificat de l'historique à la place de l'actif"`
}

// CertificateIssued : résultat de la tâche certificate.issue.
type CertificateIssued struct {
	UID     string   `json:"uid"`
	Domains []string `json:"domains"`
}

// CertificateRenewed : résultat de la tâche certificate.renew (même uid : renouvelé en place).
type CertificateRenewed struct {
	UID string `json:"uid"`
}

// certificateType : type de certificat de la base (site.Cert*) → libellé de l'API.
func certificateType(t int) string {
	switch t {
	case site.CertSelfSigned:
		return certTypeSelfSigned
	case site.CertLetsEncrypt:
		return certTypeLetsEncrypt
	}
	return certTypeCustom
}

// certificateView : certificat de l'historique d'un site en objet de l'API.
func (d *Deps) certificateView(s *site.Site, c site.Certificate) Certificate {
	domains := c.Domains()
	if domains == nil {
		domains = []string{}
	}
	out := Certificate{UID: c.UID, Type: certificateType(c.Type), Active: s.CertificateID.Valid && s.CertificateID.Int64 == c.ID,
		ExpiresAt: c.ExpiresAt, DaysToExpire: certs.DaysToExpire(c.ExpiresAt, d.Now()), Domains: domains}
	if c.Type == site.CertLetsEncrypt {
		out.Validation = "http-01"
		if c.ChallengeType != "" {
			out.Validation = c.ChallengeType
		}
	}
	return out
}

// certificates liste les certificats du site, du plus ancien au plus récent.
func (d *Deps) certificates(ctx context.Context, s *site.Site) ([]Certificate, error) {
	list, err := site.Repo{DB: d.PanelDB}.Certificates(ctx, s.ID)
	if err != nil {
		return nil, err
	}
	out := []Certificate{}
	for _, c := range list {
		out = append(out, d.certificateView(s, c))
	}
	return out, nil
}

// siteCertificate : site {site} (relu : son certificat actif peut avoir changé) et son
// certificat uid ; 404 CERTIFICATE_NOT_FOUND s'il n'est pas dans l'historique de ce site.
func (d *Deps) siteCertificate(ctx context.Context, domain, uid string) (*site.Site, *site.Certificate, error) {
	st, err := d.loadSite(ctx, domain)
	if err != nil {
		return nil, nil, err
	}
	list, err := site.Repo{DB: d.PanelDB}.Certificates(ctx, st.ID)
	if err != nil {
		return nil, nil, err
	}
	for i := range list {
		if list[i].UID == uid {
			return st, &list[i], nil
		}
	}
	return nil, nil, api.NotFound("CERTIFICATE_NOT_FOUND", "certificat inconnu pour ce site")
}

// certificateError : erreurs du service traduites en erreurs de l'API.
func certificateError(err error) error {
	switch {
	case errors.Is(err, certs.ErrNotFound):
		return api.NotFound("CERTIFICATE_NOT_FOUND", "certificat inconnu pour ce site")
	case errors.Is(err, certs.ErrRefused):
		return api.Conflict("CERTIFICATE_ACTIVE", "certificat actif ou par défaut : action refusée")
	}
	return err
}

// certFieldRename : clés de validation de certs → champs JSON.
var certFieldRename = map[string]string{certs.FieldChain: "chain"}

// issueLetsEncrypt : contrôle des noms, puis émission en tâche (essai à blanc puis production,
// comme la CLI et le panneau).
func (d *Deps) issueLetsEncrypt(c *api.Ctx, st *site.Site, domains []string) (any, error) {
	if len(domains) == 0 {
		// Noms du site, domaines associés compris (G-346), sans les jokers (HTTP-01).
		var err error
		if domains, err = certs.SiteDomains(c.R.Context(), d.Services.DB, st, true); err != nil {
			return nil, err
		}
	}
	clean, err := certs.CleanDomains(domains)
	if err != nil {
		return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées par W3Panel", map[string][]string{"domains": {err.Error()}})
	}
	return d.submitLocked(c, "certificate.issue", st.DomainName, []jobs.Lock{siteLock(st.DomainName, false)}, func(ctx context.Context, logf func(string, ...any)) (any, error) {
		logf("demande Let's Encrypt pour %s", strings.Join(clean, ", "))
		uid, err := d.Services.Certs.IssueLetsEncrypt(ctx, st, clean)
		var ve certs.ValidationError
		var le *certs.OrderLimitError
		switch {
		case errors.As(err, &ve):
			return nil, &jobs.Error{Code: "LETSENCRYPT_VALIDATION_FAILED", Message: ve.Error()}
		case errors.As(err, &le):
			return nil, &jobs.Error{Code: "CERTIFICATE_RATE_LIMITED", Message: le.Error()}
		}
		if err != nil {
			return nil, err
		}
		d.audit(ctx, c, "SITE_CERTIFICATE_INSTALL", map[string]any{"site": st.DomainName, "type": "lets-encrypt"})
		logf("certificat installé (%s)", uid)
		return CertificateIssued{UID: uid, Domains: clean}, nil
	})
}

// importCertificate : certificat fourni, contrôlé puis installé (nginx -t, retour au certificat
// précédent sinon) et ajouté à l'historique comme certificat actif. L'historique est gardé,
// comme dans le panneau : créer un certificat ne supprime pas les autres.
func (d *Deps) importCertificate(c *api.Ctx, st *site.Site, in NewCertificate) (any, error) {
	ctx := c.R.Context()
	cert := certs.Cert{KeyPEM: strings.TrimSpace(in.PrivateKey), CertPEM: strings.TrimSpace(in.Certificate), ChainPEM: strings.TrimSpace(in.Chain)}
	if v := certs.Validate(cert); len(v) > 0 {
		return nil, violations("VALIDATION_FAILED", v, certFieldRename)
	}
	uid, err := d.Services.Certs.Import(ctx, st, cert, false)
	if err != nil {
		return nil, err
	}
	d.audit(ctx, c, "SITE_CERTIFICATE_INSTALL", map[string]any{"site": st.DomainName, "type": "imported", "uid": uid})
	st, ct, err := d.siteCertificate(ctx, st.DomainName, uid)
	if err != nil {
		return nil, err
	}
	c.W.Header().Set("Location", api.Prefix+"/sites/"+st.DomainName+"/certificates/"+uid)
	c.Message = "certificat installé"
	return d.certificateView(st, *ct), nil
}

// registerCertificates déclare les routes des certificats d'un site.
func registerCertificates(s *api.Server, d *Deps) {
	const tag = "Certificats"
	s.Add(
		api.Route{Method: "GET", Path: "/sites/{site}/certificates", Access: api.AccessUser, Paginated: true, Tag: tag, Summary: "Certificats d'un site", Scope: apikey.ScopeSitesRead,
			Description: "Historique des certificats du site, du plus ancien au plus récent ; `active` marque celui qui est installé.",
			Response:    []Certificate{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				return d.certificates(c.R.Context(), st)
			}},
		api.Route{Method: "POST", Path: "/sites/{site}/certificates", Access: api.AccessUser, Tag: tag, Summary: "Demander ou importer un certificat", Scope: apikey.ScopeSitesWrite,
			Description: "`letsencrypt` : équivalent de `wpanelctl lets-encrypt:install:certificate`, en tâche (202) ; défi HTTP-01 seulement, les noms doivent pointer vers le serveur ; " +
				"échec de validation : tâche `failed`, code `LETSENCRYPT_VALIDATION_FAILED` ; plus de 5 commandes pour le site en 3 heures (G-199) : code `CERTIFICATE_RATE_LIMITED`. " +
				"`custom` : certificat fourni, clé et chaîne contrôlées, installation vérifiée par `nginx -t` (retour au certificat précédent sinon) ; " +
				"réponse 201 avec le certificat, devenu actif. L'historique du site est gardé.",
			Request: NewCertificate{}, Response: Certificate{}, Status: 201, Alt: []api.Alt{{Status: 202, Response: Job{}, Description: "`letsencrypt` (tâche)"}}, Errors: []string{"SITE_NOT_FOUND", "VALIDATION_FAILED", "JOB_ALREADY_RUNNING"},
			Handle: func(c *api.Ctx) (any, error) {
				var in NewCertificate
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				bad := map[string][]string{}
				switch in.Type {
				case certTypeLetsEncrypt:
					for field, set := range map[string]bool{"certificate": in.Certificate != "", "privateKey": in.PrivateKey != "", "chain": in.Chain != ""} {
						if set {
							bad[field] = []string{"champ sans objet pour un certificat letsencrypt"}
						}
					}
				case certTypeCustom:
					if len(in.Domains) > 0 {
						bad["domains"] = []string{"champ sans objet pour un certificat custom : les noms sont ceux du certificat fourni"}
					}
				default:
					bad["type"] = []string{"une valeur parmi : letsencrypt, custom"}
				}
				if len(bad) > 0 {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", bad)
				}
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				if in.Type == certTypeCustom {
					return d.importCertificate(c, st, in)
				}
				return d.issueLetsEncrypt(c, st, in.Domains)
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/certificates/{cert}", Access: api.AccessUser, Tag: tag, Summary: "Fiche d'un certificat", Scope: apikey.ScopeSitesRead,
			Response: Certificate{}, Errors: []string{"SITE_NOT_FOUND", "CERTIFICATE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				st, ct, err := d.siteCertificate(c.R.Context(), c.Param("site"), c.Param("cert"))
				if err != nil {
					return nil, err
				}
				return d.certificateView(st, *ct), nil
			}},
		api.Route{Method: "PATCH", Path: "/sites/{site}/certificates/{cert}", Access: api.AccessUser, Tag: tag, Summary: "Rendre actif un certificat de l'historique", Scope: apikey.ScopeSitesWrite,
			Description: "`active: true` installe ce certificat à la place de l'actif (vérifié par `nginx -t`). Un certificat ne se désactive pas : " +
				"on en rend un autre actif. Le certificat déjà actif : 409.",
			Request: CertificatePatch{}, Response: Certificate{}, Errors: []string{"SITE_NOT_FOUND", "CERTIFICATE_NOT_FOUND", "CERTIFICATE_ACTIVE", "VALIDATION_FAILED"},
			Handle: func(c *api.Ctx) (any, error) {
				var in CertificatePatch
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				if in.Active == nil || !*in.Active {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"active": {"true attendu : un certificat ne se désactive qu'en en rendant un autre actif"}})
				}
				ctx := c.R.Context()
				st, ct, err := d.siteCertificate(ctx, c.Param("site"), c.Param("cert"))
				if err != nil {
					return nil, err
				}
				if err := d.Services.Certs.Reinstall(ctx, st, ct.UID); err != nil {
					return nil, certificateError(err)
				}
				d.audit(ctx, c, "SITE_CERTIFICATE_INSTALL", map[string]any{"site": st.DomainName, "uid": ct.UID})
				if st, ct, err = d.siteCertificate(ctx, st.DomainName, ct.UID); err != nil {
					return nil, err
				}
				return d.certificateView(st, *ct), nil
			}},
		api.Route{Method: "DELETE", Path: "/sites/{site}/certificates/{cert}", Access: api.AccessUser, Tag: tag, Summary: "Supprimer un certificat de l'historique", Scope: apikey.ScopeSitesWrite,
			Description: "Le certificat actif et le certificat par défaut ne se suppriment pas (409). Réponse 204, sans corps.",
			Status:      204, Errors: []string{"SITE_NOT_FOUND", "CERTIFICATE_NOT_FOUND", "CERTIFICATE_ACTIVE"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				st, ct, err := d.siteCertificate(ctx, c.Param("site"), c.Param("cert"))
				if err != nil {
					return nil, err
				}
				if err := d.Services.Certs.Delete(ctx, st, ct.UID); err != nil {
					return nil, certificateError(err)
				}
				d.audit(ctx, c, "SITE_CERTIFICATE_DELETE", map[string]any{"site": st.DomainName, "uid": ct.UID})
				return nil, nil
			}},
		api.Route{Method: "POST", Path: "/sites/{site}/certificates/{cert}/actions", Access: api.AccessUser, Tag: tag, Summary: "Agir sur un certificat (renouveler)", Scope: apikey.ScopeSitesWrite,
			Description: "`renew` : renouvellement immédiat, en place (même `uid`), du certificat Let's Encrypt actif, par le défi HTTP-01 ; en tâche (202). " +
				"Le renouvellement automatique quotidien reste assuré par le cron. Un certificat qui n'est pas l'actif : 409 ; " +
				"qui n'est pas de Let's Encrypt, ou qui porte un nom à joker validé par DNS-01 manuel (à renouveler dans le panneau) : 422 ; un joker émis par ACME-DNS (`validation` : `dns-01-acmedns`) se renouvelle par ACME-DNS. " +
				"Compté dans la limite de 5 commandes par site et par 3 heures (G-199) : au-delà, tâche `failed`, code `CERTIFICATE_RATE_LIMITED`.",
			Request: CertificateActionInput{}, Response: Job{}, Status: 202,
			Errors: []string{"SITE_NOT_FOUND", "CERTIFICATE_NOT_FOUND", "CERTIFICATE_NOT_ACTIVE", "NOT_LETS_ENCRYPT", "DNS_VALIDATION_REQUIRED", "UNKNOWN_ACTION", "JOB_ALREADY_RUNNING"},
			Handle: func(c *api.Ctx) (any, error) {
				var in CertificateActionInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				if in.Action != "renew" {
					return nil, api.UnknownAction(in.Action, "renew")
				}
				st, ct, err := d.siteCertificate(c.R.Context(), c.Param("site"), c.Param("cert"))
				if err != nil {
					return nil, err
				}
				switch {
				case ct.Type != site.CertLetsEncrypt:
					return nil, api.Unprocessable("NOT_LETS_ENCRYPT", "ce certificat n'est pas un certificat Let's Encrypt", nil)
				case !st.CertificateID.Valid || st.CertificateID.Int64 != ct.ID:
					return nil, api.Conflict("CERTIFICATE_NOT_ACTIVE", "seul le certificat actif se renouvelle")
				case slices.ContainsFunc(ct.Domains(), certs.IsWildcard) && ct.ChallengeType != certs.ChallengeACMEDNS:
					// HTTP-01 ne valide pas un joker : l'autorité refuserait la commande. Un joker
					// émis par ACME-DNS se renouvelle par le même chemin (G-207, AG-38).
					return nil, api.Unprocessable("DNS_VALIDATION_REQUIRED", "certificat à joker, validé par DNS-01 manuel : à renouveler dans le panneau", nil)
				}
				uid, viaDNS := ct.UID, ct.ChallengeType == certs.ChallengeDNS01
				return d.submitLocked(c, "certificate.renew", st.DomainName, []jobs.Lock{siteLock(st.DomainName, false)}, func(ctx context.Context, logf func(string, ...any)) (any, error) {
					logf("renouvellement du certificat de %s", st.DomainName)
					err := d.Services.Certs.RenewSite(ctx, st)
					var ve certs.ValidationError
					var le *certs.OrderLimitError
					switch {
					case errors.As(err, &ve):
						return nil, &jobs.Error{Code: "LETSENCRYPT_VALIDATION_FAILED", Message: ve.Error()}
					case errors.As(err, &le):
						return nil, &jobs.Error{Code: "CERTIFICATE_RATE_LIMITED", Message: le.Error()}
					case errors.Is(err, certs.ErrNotLetsEncrypt):
						return nil, &jobs.Error{Code: "NOT_LETS_ENCRYPT", Message: err.Error()}
					case err != nil:
						return nil, err
					}
					// Certificat validé par DNS-01 sans joker et renouvelé par HTTP-01 : la commande DNS-01
					// en attente du site n'a plus d'objet (comme le renouvellement du cron, renewDNS).
					if viaDNS {
						if err := d.Services.Certs.CancelDNSOrder(ctx, st); err != nil {
							return nil, err
						}
					}
					d.audit(ctx, c, "SITE_CERTIFICATE_INSTALL", map[string]any{"site": st.DomainName, "type": "lets-encrypt", "renew": true})
					return CertificateRenewed{UID: uid}, nil
				})
			}},
	)
}
