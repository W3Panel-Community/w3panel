package panel

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"w3panel/internal/certs"
	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/site"
)

// letsEncryptTimeout borne une émission Let's Encrypt (essai à blanc puis production,
// jusqu'à 90 s par défi et 90 s pour l'émission).
const letsEncryptTimeout = 10 * time.Minute

// registerCertificatePages : import, Let's Encrypt (HTTP-01 ; DNS-01 manuel dans
// letsencryptdns.go, G-078), réinstallation et suppression des certificats d'un site (lot
// G14). La liste est dans sitepages.go.
func (p *Panel) registerCertificatePages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/{domainName}/certificates/new", p.certificateNew) // type choisi dans la liste (G-424)
	mux.HandleFunc("GET /site/{domainName}/certificate/import", p.certificateImport)
	mux.HandleFunc("POST /site/{domainName}/certificate/import", p.certificateImport)
	mux.HandleFunc("GET /site/{domainName}/lets-encrypt-certificate/new", p.letsEncryptNew)
	mux.HandleFunc("POST /site/{domainName}/lets-encrypt-certificate/new", p.letsEncryptNew)
	mux.HandleFunc("POST /site/{domainName}/certificate/install", p.certificateInstall)
	mux.HandleFunc("POST /site/{domainName}/certificate/delete/{uid}", p.certificateDelete)
	p.registerDNSValidationPages(mux)
	p.registerACMEDNSSitePages(mux)
}

// certManager renvoie le gestionnaire de certificats des sites. Repli sans DNS-01 automatique
// pour les tests seulement : le panneau en service reçoit celui de services.Build (G-211, AG-61).
func (p *Panel) certManager() *certs.Manager {
	if p.Certs != nil {
		return p.Certs
	}
	return &certs.Manager{DB: p.DB, Run: p.System, Now: p.Now, KeyBits: p.SiteKeyBits, Cipher: p.cipher()}
}

// certificatesURL renvoie l'adresse de la page des certificats du site.
func certificatesURL(s *site.Site) string { return "/site/" + s.DomainName + "/certificates" }

// textarea construit une zone de texte de formulaire (5 lignes).
func textarea(name, label string, required bool) *form.Field {
	return &form.Field{Name: name, Kind: form.Textarea, Required: required, Label: label,
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "rows", Value: "5"}}}
}

// certificateImport : import et installation d'un certificat (clé privée, certificat, chaîne
// facultative), contrôlés par certs.Validate avant l'installation.
func (p *Panel) certificateImport(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	// La clé privée peut être réaffichée dans le formulaire : jamais mise en cache.
	w.Header().Set("Cache-Control", "no-store")
	f := form.New("site_import_certificate", "/site/"+s.DomainName+"/certificate/import")
	f.Add(textarea("privateKey", "Private Key", true))
	f.Add(textarea("certificate", "Certificate", true))
	f.Add(textarea("certificateChain", "Certificate Chain", false))
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Import and Install", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, session.From(r.Context()).ValidCSRF) {
		c := certs.Cert{KeyPEM: submittedValue(f, "privateKey"), CertPEM: submittedValue(f, "certificate"), ChainPEM: submittedValue(f, "certificateChain")}
		v := certs.Validate(c)
		for field, msgs := range v {
			if fd := f.Field(field); fd != nil {
				fd.Errors = append(fd.Errors, msgs...)
			}
		}
		if len(v) == 0 && f.Valid() {
			if _, err := p.certManager().Import(r.Context(), s, c, false); err != nil {
				p.actionFailed(r, err)
			} else {
				p.audit(r, "SITE_CERTIFICATE_INSTALL", map[string]any{"site": s.DomainName})
				session.From(r.Context()).AddFlash("success", p.translator(r)("Certificate has been installed."))
				http.Redirect(w, r, certificatesURL(s), http.StatusFound)
				return
			}
		}
	}
	p.render(w, r, "Frontend/Site/import-certificate.html.twig", map[string]any{"site": siteMap(s, nil), "form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// submittedDomains : liste « domains[] » nettoyée comme le PHP (trim, vides et doublons
// retirés), pour le réaffichage.
func submittedDomains(raw []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, d := range raw {
		d = strings.TrimSpace(d)
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// letsEncryptNew : création d'un certificat Let's Encrypt pour les domaines choisis
// (« domains[] »). L'émission se poursuit si le navigateur abandonne la
// requête (pas de certificat émis puis perdu) ; le délai d'écriture de la réponse est
// prolongé d'autant.
func (p *Panel) letsEncryptNew(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	f := form.New("site_lets_encrypt_certificate", "/site/"+s.DomainName+"/lets-encrypt-certificate/new")
	f.Attr = []form.Attr{{Key: "id", Value: "create-lets-encrypt-certificate-form"}}
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Create and Install", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	// Noms du site, domaines associés compris (G-346), sans les jokers (HTTP-01).
	domains, err := certs.SiteDomains(r.Context(), p.DB, s, true)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		domains = []string{}
		if f.Submitted(r) {
			domains = submittedDomains(r.PostForm["domains[]"])
			if f.Bind(r, session.From(r.Context()).ValidCSRF) && f.Valid() {
				if clean, err := certs.CleanDomains(domains); err != nil {
					f.Errors = append(f.Errors, p.translator(r)(err.Error()))
				} else if p.issueLetsEncrypt(w, r, s, f, clean) {
					return
				}
			}
		}
	}
	p.render(w, r, "Frontend/Site/new-lets-encrypt-certificate.html.twig", map[string]any{"site": siteMap(s, nil), "domains": domains, "form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// issueLetsEncrypt demande un certificat Let's Encrypt pour les domaines donnés ; renvoie
// vrai si la réponse est déjà écrite.
func (p *Panel) issueLetsEncrypt(w http.ResponseWriter, r *http.Request, s *site.Site, f *form.Form, domains []string) bool {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(letsEncryptTimeout + time.Minute))
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), letsEncryptTimeout)
	defer cancel()
	_, err := p.certManager().IssueLetsEncrypt(ctx, s, domains)
	var ve certs.ValidationError
	switch {
	case errors.As(err, &ve):
		f.Errors = append(f.Errors, ve.Messages()...)
		return false
	case err != nil:
		p.actionFailed(r, err)
		return false
	}
	p.audit(r, "SITE_CERTIFICATE_INSTALL", map[string]any{"site": s.DomainName})
	session.From(r.Context()).AddFlash("success", p.translator(r)("Certificate has been installed."))
	http.Redirect(w, r, certificatesURL(s), http.StatusFound)
	return true
}

// certificateOutcome : certificat inconnu, d'un autre site ou action refusée → liste des
// sites (comme le PHP) ; sinon message et retour à la liste des certificats.
func (p *Panel) certificateOutcome(w http.ResponseWriter, r *http.Request, s *site.Site, err error, event, success string) {
	switch {
	case errors.Is(err, certs.ErrNotFound), errors.Is(err, certs.ErrRefused):
		http.Redirect(w, r, "/", http.StatusFound)
		return
	case err != nil:
		p.actionFailed(r, err)
	default:
		p.audit(r, event, map[string]any{"site": s.DomainName})
		session.From(r.Context()).AddFlash("success", p.translator(r)(success))
	}
	http.Redirect(w, r, certificatesURL(s), http.StatusFound)
}

// certificateInstall réinstalle un certificat du site (paramètre uid). Jeton « certificate-install »
// exigé (le PHP n'en demandait pas pour cette action par GET).
func (p *Panel) certificateInstall(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok || !p.tokenOK(w, r, "certificate-install") {
		return
	}
	err := p.certManager().Reinstall(r.Context(), s, r.URL.Query().Get("uid"))
	p.certificateOutcome(w, r, s, err, "SITE_CERTIFICATE_INSTALL", "Certificate has been installed.")
}

// certificateDelete supprime un certificat du site (jeton « certificate-delete »).
func (p *Panel) certificateDelete(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok || !p.tokenOK(w, r, "certificate-delete") {
		return
	}
	err := p.certManager().Delete(r.Context(), s, r.PathValue("uid"))
	p.certificateOutcome(w, r, s, err, "SITE_CERTIFICATE_DELETE", "Certificate has been deleted.")
}

// certificateTypes : types de certificats proposés dans la liste de l'onglet SSL/TLS (G-424) et
// la page de chacun.
var certificateTypes = map[string]string{
	"letsencrypt": "/lets-encrypt-certificate/new",
	"dns":         "/lets-encrypt-dns/new",
	"acmedns":     "/lets-encrypt-acmedns",
	"import":      "/certificate/import",
}

// certificateNew : renvoie à la page du type de certificat choisi (formulaire GET, sans
// JavaScript) ; type inconnu : retour à l'onglet.
func (p *Panel) certificateNew(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	base := "/site/" + s.DomainName
	if to, ok := certificateTypes[r.URL.Query().Get("type")]; ok {
		http.Redirect(w, r, base+to, http.StatusFound)
		return
	}
	http.Redirect(w, r, base+"/certificates", http.StatusFound)
}
