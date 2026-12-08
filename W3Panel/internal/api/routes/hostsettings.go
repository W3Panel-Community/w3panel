package routes

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/certs"
	"w3panel/internal/customdomain"
	"w3panel/internal/databases"
)

// Domaine du panneau et serveurs de bases (docs/doc_api.md ; G-169).

// --- Domaine du panneau --------------------------------------------------------------------

// HostDomainCertificate : certificat du domaine du panneau.
type HostDomainCertificate struct {
	Type string `json:"type" enum:"self-signed,letsencrypt,custom"`
	// Validation (G-207, AG-39) : défi d'un certificat letsencrypt.
	Validation string     `json:"validation,omitempty" enum:"http-01,dns-01-acmedns" doc:"letsencrypt : http-01, ou dns-01-acmedns (DNS-01 automatique, réglé dans le panneau, Paramètres > Général)"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	Domains    []string   `json:"domains" doc:"noms couverts par le certificat en place"`
}

// HostDomain : domaine sous lequel le panneau est publié (en plus de l'adresse IP du serveur).
type HostDomain struct {
	DomainName  string                 `json:"domainName" doc:"vide : aucun domaine, le panneau n'est joint que par l'adresse du serveur"`
	Certificate *HostDomainCertificate `json:"certificate" doc:"null sans domaine"`
}

// HostDomainCertInput : certificat demandé pour le domaine.
type HostDomainCertInput struct {
	Type string `json:"type,omitempty" enum:"letsencrypt,self-signed,custom" doc:"défaut : letsencrypt"`
	// Validation (G-207, AG-39) : letsencrypt seulement.
	Validation  string `json:"validation,omitempty" enum:"http-01,dns-01-acmedns" doc:"letsencrypt : http-01 (défaut, tâche) ; dns-01-acmedns : seulement pour garder le domaine déjà validé ainsi (rien n'est refait), il se règle dans le panneau ; absent : la méthode en place est gardée pour le même domaine"`
	Certificate string `json:"certificate,omitempty" doc:"custom : certificat PEM, qui doit couvrir le domaine"`
	PrivateKey  string `json:"privateKey,omitempty" doc:"custom : clé privée PEM"`
	Chain       string `json:"chain,omitempty" doc:"custom : chaîne PEM"`
}

// HostDomainInput : PUT /host/domain.
type HostDomainInput struct {
	DomainName  string               `json:"domainName" doc:"vide : retirer le domaine"`
	Certificate *HostDomainCertInput `json:"certificate,omitempty"`
}

// HostDomainDone : résultat de la tâche host.domain.
type HostDomainDone struct {
	DomainName string `json:"domainName"`
	Note       string `json:"note,omitempty" doc:"certificat installé mais pas encore servi par le panneau (rechargé dans la minute)"`
}

// hostDomainLock : ressource tenue par l'émission du certificat du domaine du panneau (G-207).
const hostDomainLock = "host:domain"

// domainSources : source du certificat enregistrée → type de l'API.
var domainSources = map[string]string{customdomain.SourceSelfSigned: certTypeSelfSigned, customdomain.SourceLetsEncrypt: certTypeLetsEncrypt,
	customdomain.SourceLetsEncryptDNS: certTypeLetsEncrypt, customdomain.SourceImported: certTypeCustom}

// hostDomain lit le domaine du panneau et son certificat.
func hostDomain(ctx context.Context, cd *customdomain.Service) (*HostDomain, error) {
	st, err := cd.Status(ctx)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return &HostDomain{}, nil
	}
	out := &HostDomain{DomainName: st.Domain, Certificate: &HostDomainCertificate{Type: domainSources[st.Source], Domains: append([]string{}, st.Names...)}}
	switch st.Source {
	case customdomain.SourceLetsEncrypt:
		out.Certificate.Validation = "http-01"
	case customdomain.SourceLetsEncryptDNS:
		out.Certificate.Validation = "dns-01-acmedns"
	}
	if !st.ExpiresAt.IsZero() {
		t := st.ExpiresAt.UTC()
		out.Certificate.ExpiresAt = &t
	}
	return out, nil
}

// errHTTPSRequired : le panneau ne sert pas HTTPS lui-même (derrière un proxy) : pas de domaine.
var errHTTPSRequired = api.Conflict("HTTPS_REQUIRED", "le domaine du panneau demande que le panneau serve HTTPS lui-même")

// domainJobError : échec de la publication du domaine en erreur de tâche à code stable.
func domainJobError(err error) error {
	var ve certs.ValidationError
	switch {
	case errors.Is(err, customdomain.ErrDNS):
		return &jobs.Error{Code: "DOMAIN_DNS_FAILED", Message: err.Error()}
	case errors.Is(err, customdomain.ErrNotThisServer):
		return &jobs.Error{Code: "DOMAIN_NOT_THIS_SERVER", Message: err.Error()}
	case errors.Is(err, customdomain.ErrNginx), errors.Is(err, customdomain.ErrNginxNotServing):
		return &jobs.Error{Code: "NGINX_REJECTED", Message: err.Error()}
	case errors.Is(err, customdomain.ErrNoACME):
		return &jobs.Error{Code: "LETSENCRYPT_UNAVAILABLE", Message: err.Error()}
	case errors.As(err, &ve):
		return &jobs.Error{Code: "LETSENCRYPT_VALIDATION_FAILED", Message: ve.Error()}
	}
	return err
}

// --- Serveurs de bases ---------------------------------------------------------------------

// DatabaseServer : serveur SQL enregistré dans le panneau (jamais son mot de passe).
type DatabaseServer struct {
	ID       int64  `json:"id"`
	Engine   string `json:"engine" doc:"MariaDB, MySQL ou PostgreSQL"`
	Version  string `json:"version"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	UserName string `json:"userName" doc:"compte maître utilisé par le panneau"`
	Active   bool   `json:"active" doc:"reçoit les nouvelles bases de son moteur"`
	Default  bool   `json:"default"`
}

// MasterCredentials : identifiants maîtres d'un serveur SQL (wpanelctl db:show:master-credentials).
type MasterCredentials struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	UserName string `json:"userName"`
	Password string `json:"password"`
}

// registerHostSettings déclare les routes du domaine du panneau et des serveurs de bases.
func registerHostSettings(s *api.Server, d *Deps) {
	const tag = "Serveur"
	s.Add(
		api.Route{Method: "GET", Path: "/host/domain", Tag: tag, Summary: "Domaine du panneau", Scope: apikey.ScopeHostRead, Response: HostDomain{},
			Description: "Domaine sous lequel le panneau est publié et certificat en place. Sans domaine : `domainName` vide.", Errors: []string{"HTTPS_REQUIRED"},
			Handle: func(c *api.Ctx) (any, error) {
				if d.Services.CustomDomain == nil {
					return nil, errHTTPSRequired
				}
				return hostDomain(c.R.Context(), d.Services.CustomDomain)
			}},
		api.Route{Method: "PUT", Path: "/host/domain", Tag: tag, Summary: "Publier le panneau sous un domaine, ou le retirer", Scope: apikey.ScopeHostWrite,
			Description: "`certificate.type` : `letsencrypt` (défaut ; en tâche, 202 : le domaine doit pointer vers ce serveur, port 80 joignable), " +
				"`self-signed` ou `custom` (certificat fourni, qui doit couvrir le domaine), immédiats (200). `domainName` vide : le domaine est retiré. " +
				"L'adresse IP du serveur et son certificat ne changent jamais : le panneau y reste joignable. Le domaine ne doit être celui d'aucun site.",
			Request: HostDomainInput{}, Response: HostDomain{}, Alt: []api.Alt{{Status: 202, Response: Job{}, Description: "certificat Let's Encrypt (tâche)"}}, Errors: []string{"HTTPS_REQUIRED", "VALIDATION_FAILED", "JOB_ALREADY_RUNNING"},
			Handle: func(c *api.Ctx) (any, error) {
				var in HostDomainInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				cd := d.Services.CustomDomain
				if cd == nil {
					return nil, errHTTPSRequired
				}
				ctx := c.R.Context()
				// G-207 (AG-36) : une émission en cours pour le domaine du panneau tient la
				// ressource host:domain ; tout autre changement attend sa fin (409).
				if id := d.Jobs.Holder(hostDomainLock); id != "" {
					return nil, &api.Error{Status: http.StatusConflict, Code: "JOB_ALREADY_RUNNING", Message: "une autre opération est en cours sur le domaine du panneau",
						Details: map[string]string{"jobId": id, "resource": hostDomainLock}}
				}
				cert := HostDomainCertInput{}
				if in.Certificate != nil {
					cert = *in.Certificate
				}
				pem := cert.Certificate != "" || cert.PrivateKey != "" || cert.Chain != ""
				if strings.TrimSpace(in.DomainName) == "" {
					if in.Certificate != nil {
						return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"certificate": {"sans objet pour retirer le domaine"}})
					}
					if err := cd.Disable(ctx); err != nil {
						return nil, err
					}
					d.audit(ctx, c, customdomain.EventDisable, map[string]any{})
					c.Message = "domaine retiré"
					return hostDomain(ctx, cd)
				}
				if cert.Type == "" {
					cert.Type = certTypeLetsEncrypt
				}
				bad := map[string][]string{}
				switch cert.Type {
				case certTypeLetsEncrypt, certTypeSelfSigned:
					if pem {
						bad["certificate"] = []string{"certificate, privateKey et chain sans objet pour un certificat " + cert.Type}
					}
					if cert.Type == certTypeSelfSigned && cert.Validation != "" {
						bad["certificate.validation"] = []string{"sans objet pour un certificat self-signed"}
					}
				case certTypeCustom:
				default:
					bad["certificate.type"] = []string{"une valeur parmi : letsencrypt, self-signed, custom"}
				}
				domain, msgs, err := cd.Validate(ctx, in.DomainName)
				if err != nil {
					return nil, err
				}
				if len(msgs) > 0 {
					bad["domainName"] = msgs
				}
				// G-207 (AG-39) : DNS-01 automatique gardé, jamais remplacé en silence par HTTP-01.
				if cert.Type == certTypeLetsEncrypt && len(bad) == 0 {
					cur, err := cd.Status(ctx)
					if err != nil {
						return nil, err
					}
					sameDNS := cur != nil && cur.Domain == domain && cur.Source == customdomain.SourceLetsEncryptDNS
					switch cert.Validation {
					case "", "http-01":
						if cert.Validation == "" && sameDNS {
							return hostDomain(ctx, cd) // rien à refaire : renouvelé par ACME-DNS
						}
					case "dns-01-acmedns":
						if sameDNS {
							return hostDomain(ctx, cd)
						}
						bad["certificate.validation"] = []string{"dns-01-acmedns se règle dans le panneau (Paramètres > Général) ; l'API ne garde que ce qui est déjà en place pour ce domaine"}
					default:
						bad["certificate.validation"] = []string{"une valeur parmi : http-01, dns-01-acmedns"}
					}
				}
				if len(bad) > 0 {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées par W3Panel", bad)
				}
				switch cert.Type {
				case certTypeSelfSigned:
					if err := cd.EnableSelfSigned(ctx, domain); err != nil {
						return nil, err
					}
					d.audit(ctx, c, customdomain.EventEnable, map[string]any{"domainName": domain, "certificate": customdomain.SourceSelfSigned})
					return hostDomain(ctx, cd)
				case certTypeCustom:
					v, err := cd.Import(ctx, domain, certs.Cert{CertPEM: cert.Certificate, KeyPEM: cert.PrivateKey, ChainPEM: cert.Chain})
					if err != nil {
						return nil, err
					}
					if len(v) > 0 {
						out := map[string][]string{}
						prefixed(out, "certificate", v, certFieldRename)
						return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées par W3Panel", out)
					}
					d.audit(ctx, c, customdomain.EventEnable, map[string]any{"domainName": domain, "certificate": customdomain.SourceImported})
					return hostDomain(ctx, cd)
				}
				return d.submitLocked(c, "host.domain", domain, []jobs.Lock{jobs.Exclusive(hostDomainLock), siteLock(domain, true)}, func(ctx context.Context, logf func(string, ...any)) (any, error) {
					logf("certificat Let's Encrypt demandé pour le domaine du panneau %s", domain)
					done := HostDomainDone{DomainName: domain}
					err := cd.EnableLetsEncrypt(ctx, domain)
					if errors.Is(err, customdomain.ErrNotServedYet) { // émis et installé : servi dans la minute
						done.Note, err = err.Error(), nil
					}
					if err != nil {
						return nil, domainJobError(err)
					}
					d.audit(ctx, c, customdomain.EventEnable, map[string]any{"domainName": domain, "certificate": customdomain.SourceLetsEncrypt})
					logf("panneau publié sous %s", domain)
					return done, nil
				})
			}},
		api.Route{Method: "GET", Path: "/host/database-servers", Paginated: true, Tag: tag, Summary: "Serveurs de bases", Scope: apikey.ScopeHostRead, Response: []DatabaseServer{},
			Description: "Serveurs SQL enregistrés dans le panneau, par hôte ; jamais de mot de passe.",
			Handle: func(c *api.Ctx) (any, error) {
				// Lecture sans le secret applicatif : la liste reste lisible s'il est perdu.
				list, err := (&databases.Service{DB: d.PanelDB}).ListServers(c.R.Context())
				if err != nil {
					return nil, err
				}
				out := []DatabaseServer{}
				for _, r := range list {
					out = append(out, DatabaseServer{ID: r.ID, Engine: r.Engine, Version: r.Version, Host: r.Host, Port: r.Port, UserName: r.User, Active: r.Active, Default: r.Default})
				}
				return out, nil
			}},
		api.Route{Method: "GET", Path: "/host/database-servers/{server}/credentials", Tag: tag, Summary: "Identifiants maîtres d'un serveur de bases",
			Description: "Équivalent de `wpanelctl db:show:master-credentials`, pour le serveur désigné par son `id`. Portée à part, à réserver à l'administration ; " +
				"chaque lecture est inscrite au journal d'audit.",
			Scope: apikey.ScopeDatabasesCredentials, Response: MasterCredentials{}, Errors: []string{"DATABASE_SERVER_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				notFound := api.NotFound("DATABASE_SERVER_NOT_FOUND", "serveur de bases inconnu : "+c.Param("server"))
				id, err := strconv.ParseInt(c.Param("server"), 10, 64)
				if err != nil || id < 1 || strconv.FormatInt(id, 10) != c.Param("server") {
					return nil, notFound
				}
				svc, err := d.databaseService()
				if err != nil {
					return nil, err
				}
				sv, err := svc.ServerByID(c.R.Context(), id)
				if errors.Is(err, databases.ErrNoServer) {
					return nil, notFound
				}
				if err != nil {
					return nil, err
				}
				// Lecture d'un secret : inscrite au journal d'audit du panneau (audit de l'API, API-3).
				d.audit(context.WithoutCancel(c.R.Context()), c, "API_DATABASE_CREDENTIALS_READ", map[string]any{"server": sv.ID, "host": sv.Host, "port": sv.Port, "userName": sv.User})
				return MasterCredentials{Host: sv.Host, Port: sv.Port, UserName: sv.User, Password: sv.Password}, nil
			}},
	)
}
