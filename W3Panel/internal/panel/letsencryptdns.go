package panel

import (
	"context"
	"errors"
	"net/http"
	"time"

	"w3panel/internal/certs"
	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/site"
)

// Let's Encrypt par DNS-01 manuel (G-078) : l'utilisateur demande un certificat (jokers
// admis), publie lui-même chez son fournisseur DNS les enregistrements TXT affichés, vérifie
// leur propagation, puis lance la validation ; le certificat est émis et installé. Aucune API
// ni clé de fournisseur DNS. Ouvert à tout compte qui a accès au site ; une commande en
// attente au plus par site. Les clés privées ne sont jamais affichées.

// dnsValidationCSRF : identifiant du jeton CSRF des actions de la page de validation.
const dnsValidationCSRF = "lets-encrypt-dns"

// dnsCheckTimeout borne la vérification de propagation (requêtes DNS directes).
const dnsCheckTimeout = time.Minute

// Événements du journal d'audit propres au DNS-01 manuel (l'émission réussie reste
// SITE_CERTIFICATE_INSTALL).
const (
	eventDNSRequest = "SITE_CERTIFICATE_DNS_REQUEST"
	eventDNSCancel  = "SITE_CERTIFICATE_DNS_CANCEL"
)

// registerDNSValidationPages : pages du DNS-01 manuel d'un site.
func (p *Panel) registerDNSValidationPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/{domainName}/lets-encrypt-dns/new", p.letsEncryptDNSNew)
	mux.HandleFunc("POST /site/{domainName}/lets-encrypt-dns/new", p.letsEncryptDNSNew)
	mux.HandleFunc("GET /site/{domainName}/lets-encrypt-dns", p.letsEncryptDNS)
	mux.HandleFunc("POST /site/{domainName}/lets-encrypt-dns/check", p.letsEncryptDNSCheck)
	mux.HandleFunc("POST /site/{domainName}/lets-encrypt-dns/validate", p.letsEncryptDNSValidate)
	mux.HandleFunc("POST /site/{domainName}/lets-encrypt-dns/cancel", p.letsEncryptDNSCancel)
}

// dnsValidationURL : page de la validation DNS en cours du site.
func dnsValidationURL(s *site.Site) string { return "/site/" + s.DomainName + "/lets-encrypt-dns" }

// letsEncryptDNSNew : formulaire de demande (noms, jokers admis) ; l'envoi ouvre la commande
// chez Let's Encrypt (à la place d'une commande en attente) et mène à la page des TXT.
func (p *Panel) letsEncryptDNSNew(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	f := form.New("site_lets_encrypt_dns", "/site/"+s.DomainName+"/lets-encrypt-dns/new")
	f.Attr = []form.Attr{{Key: "id", Value: "request-lets-encrypt-dns-form"}}
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Request", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	// Noms du site, domaines associés et jokers compris (G-346).
	domains, err := certs.SiteDomains(r.Context(), p.DB, s, false)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		domains = []string{}
		if f.Submitted(r) {
			domains = submittedDomains(r.PostForm["domains[]"])
			if f.Bind(r, session.From(r.Context()).ValidCSRF) && f.Valid() {
				if clean, err := certs.CleanDomainsDNS(domains); err != nil {
					f.Errors = append(f.Errors, p.translator(r)(err.Error()))
				} else {
					ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
					_, err := p.certManager().StartDNSOrder(ctx, s, clean)
					cancel()
					if err == nil {
						p.audit(r, eventDNSRequest, map[string]any{"site": s.DomainName, "domains": clean})
						http.Redirect(w, r, dnsValidationURL(s), http.StatusFound)
						return
					}
					f.Errors = append(f.Errors, p.translator(r)(err.Error()))
				}
			}
		}
	}
	p.render(w, r, "Frontend/Site/lets-encrypt-dns-new.html.twig", map[string]any{"site": siteMap(s, nil), "domains": domains, "form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// letsEncryptDNS affiche la validation en cours du site (sinon retour aux certificats).
func (p *Panel) letsEncryptDNS(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	o, err := p.certManager().DNSOrder(r.Context(), s)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if o == nil {
		http.Redirect(w, r, certificatesURL(s), http.StatusFound)
		return
	}
	p.renderDNSOrder(w, r, s, o, nil, nil)
}

// dnsActionAllowed : site chargé, jeton CSRF valide et commande en attente ; sinon la
// réponse est écrite (403 pour le jeton, retour aux certificats sans commande).
func (p *Panel) dnsActionAllowed(w http.ResponseWriter, r *http.Request) (*site.Site, *certs.DNSOrder, bool) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return nil, nil, false
	}
	if !session.From(r.Context()).ValidCSRF(dnsValidationCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return nil, nil, false
	}
	o, err := p.certManager().DNSOrder(r.Context(), s)
	if err != nil {
		p.renderInternalError(w, r, err)
		return nil, nil, false
	}
	if o == nil {
		http.Redirect(w, r, certificatesURL(s), http.StatusFound)
		return nil, nil, false
	}
	return s, o, true
}

// letsEncryptDNSCheck vérifie les TXT sur les serveurs faisant autorité (rien n'est envoyé
// à Let's Encrypt) et réaffiche la page avec l'état de chacun.
func (p *Panel) letsEncryptDNSCheck(w http.ResponseWriter, r *http.Request) {
	s, o, ok := p.dnsActionAllowed(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dnsCheckTimeout)
	defer cancel()
	p.renderDNSOrder(w, r, s, o, p.certManager().CheckDNS(ctx, o.Challenges), nil)
}

// letsEncryptDNSValidate lance la validation : TXT vérifiés d'abord, puis validation par
// Let's Encrypt, émission et installation. La requête se poursuit si le navigateur
// l'abandonne (certificat émis jamais perdu) ; le délai d'écriture est prolongé d'autant.
func (p *Panel) letsEncryptDNSValidate(w http.ResponseWriter, r *http.Request) {
	s, o, ok := p.dnsActionAllowed(w, r)
	if !ok {
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(letsEncryptTimeout + time.Minute))
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), letsEncryptTimeout)
	defer cancel()
	_, statuses, err := p.certManager().ValidateDNSOrder(ctx, s)
	tr := p.translator(r)
	var ve certs.ValidationError
	switch {
	case err == nil:
		p.audit(r, "SITE_CERTIFICATE_INSTALL", map[string]any{"site": s.DomainName, "validationMethod": certs.ChallengeDNS01})
		session.From(r.Context()).AddFlash("success", tr("Certificate has been installed."))
		http.Redirect(w, r, certificatesURL(s), http.StatusFound)
		return
	case errors.Is(err, certs.ErrNoDNSOrder):
		http.Redirect(w, r, certificatesURL(s), http.StatusFound)
		return
	case errors.As(err, &ve):
		// Commande devenue invalide : relue pour afficher son nouvel état.
		if fresh, ferr := p.certManager().DNSOrder(r.Context(), s); ferr == nil && fresh != nil {
			o = fresh
		}
		p.renderDNSOrder(w, r, s, o, statuses, ve.Messages())
	default:
		p.renderDNSOrder(w, r, s, o, statuses, []string{tr(err.Error())})
	}
}

// letsEncryptDNSCancel abandonne la validation en cours du site.
func (p *Panel) letsEncryptDNSCancel(w http.ResponseWriter, r *http.Request) {
	s, _, ok := p.dnsActionAllowed(w, r)
	if !ok {
		return
	}
	if err := p.certManager().CancelDNSOrder(r.Context(), s); err != nil {
		p.actionFailed(r, err)
	} else {
		p.audit(r, eventDNSCancel, map[string]any{"site": s.DomainName})
		session.From(r.Context()).AddFlash("success", p.translator(r)("The DNS validation has been cancelled."))
	}
	http.Redirect(w, r, certificatesURL(s), http.StatusFound)
}

// renderDNSOrder affiche la commande : un enregistrement TXT par défi (nom, valeur, état si
// une vérification vient d'être faite), échéance, renouvellement éventuel et erreurs.
func (p *Panel) renderDNSOrder(w http.ResponseWriter, r *http.Request, s *site.Site, o *certs.DNSOrder, statuses []certs.DNSRecordStatus, errs []string) {
	checked := map[string]certs.DNSRecordStatus{}
	for _, st := range statuses {
		checked[st.Domain] = st
	}
	records := []any{}
	for _, c := range o.Challenges {
		rec := map[string]any{"domain": c.Domain, "record": c.Record, "value": c.Value, "checked": false, "visible": false, "detail": ""}
		if st, ok := checked[c.Domain]; ok {
			rec["checked"], rec["visible"], rec["detail"] = true, st.Visible, st.Detail
		}
		records = append(records, rec)
	}
	order := map[string]any{"domains": o.Domains, "status": o.Status, "invalid": o.Status == certs.DNSOrderInvalid, "renewal": o.RenewCertificateID > 0,
		"lastError": o.LastError, "expiresAt": o.ExpiresAt, "hasExpiry": !o.ExpiresAt.IsZero(), "expired": o.Expired(time.Now())}
	p.render(w, r, "Frontend/Site/lets-encrypt-dns.html.twig", map[string]any{"site": siteMap(s, nil), "order": order, "records": records,
		"checked": len(statuses) > 0, "allVisible": len(statuses) > 0 && certs.AllVisible(statuses), "formErrors": errs})
}
