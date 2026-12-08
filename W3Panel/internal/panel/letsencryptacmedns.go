package panel

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"time"

	"w3panel/internal/acmedns"
	"w3panel/internal/certs"
	"w3panel/internal/session"
	"w3panel/internal/site"
)

// Let's Encrypt par DNS-01 automatique (ACME-DNS, G-191). Page d'un site :
//  1. noms du certificat (jokers admis) ; « Prepare » crée sur le serveur ACME-DNS un compte
//     par enregistrement « _acme-challenge.<nom> » et affiche le CNAME à créer, une fois pour
//     toutes, chez le fournisseur DNS du domaine ;
//  2. le panneau contrôle chaque CNAME sur les serveurs faisant autorité du domaine ;
//  3. « Issue Certificate » (tous les CNAME vus) : commande, TXT publiés par l'API, validation,
//     émission, installation ; ensuite renouvellement sans intervention (tâche quotidienne).
// Ouvert à tout compte qui a accès au site, comme le DNS-01 manuel ; les identifiants
// ACME-DNS ne sont jamais affichés.

const (
	acmeDNSSiteCSRF       = "lets-encrypt-acmedns"
	eventACMEDNSPrepare   = "SITE_CERTIFICATE_ACMEDNS_PREPARE"
	acmeDNSIssueTimeout   = 5 * time.Minute
	acmeDNSCheckTimeout   = time.Minute
	acmeDNSPrepareTimeout = 30 * time.Second
)

func (p *Panel) registerACMEDNSSitePages(mux *http.ServeMux) {
	mux.HandleFunc("GET /site/{domainName}/lets-encrypt-acmedns", p.letsEncryptACMEDNS)
	mux.HandleFunc("POST /site/{domainName}/lets-encrypt-acmedns", p.letsEncryptACMEDNSPost)
}

// acmeDNSDomains : noms proposés : ceux du certificat actif s'il vient d'ACME-DNS, sinon les
// noms par défaut du site.
func (p *Panel) acmeDNSDomains(ctx context.Context, s *site.Site) []string {
	if s.CertificateID.Valid {
		var challenge, certPEM sql.NullString
		p.DB.QueryRowContext(ctx, `SELECT challenge_type, certificate FROM certificate WHERE id = ?`, s.CertificateID.Int64).Scan(&challenge, &certPEM)
		if challenge.String == certs.ChallengeACMEDNS {
			if d := certs.Domains(certPEM.String); len(d) > 0 {
				return d
			}
		}
	}
	// Noms du site, domaines associés et jokers compris (G-346).
	if d, err := certs.SiteDomains(ctx, p.DB, s, false); err == nil {
		return d
	}
	return certs.DefaultDomains(s.DomainName)
}

func (p *Panel) letsEncryptACMEDNS(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	p.renderACMEDNSSite(w, r, s, p.acmeDNSDomains(r.Context(), s), nil)
}

// renderACMEDNSSite affiche la page ; checks : contrôle des CNAME à afficher (nil : état
// enregistré).
func (p *Panel) renderACMEDNSSite(w http.ResponseWriter, r *http.Request, s *site.Site, domains []string, checks map[string]acmedns.CNAMEStatus) {
	ctx := r.Context()
	st, err := acmedns.LoadSettings(ctx, p.DB)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	accts, err := p.acmeDNSService().Accounts(ctx, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	wanted := acmedns.Records(domains)
	var rows []map[string]any
	allOK := len(wanted) > 0
	for _, rec := range wanted {
		row := map[string]any{"record": rec, "registered": false}
		for _, a := range accts {
			if a.Record != rec {
				continue
			}
			row["registered"], row["target"], row["ok"] = true, a.FullDomain, a.CNAMEOK
			if !a.CheckedAt.IsZero() {
				row["checkedAt"] = a.CheckedAt
			}
			if c, ok := checks[rec]; ok {
				row["ok"], row["detail"] = c.OK, c.Detail
			}
		}
		if row["ok"] != true {
			allOK = false
		}
		rows = append(rows, row)
	}
	data := map[string]any{"site": siteMap(s, nil), "domains": domains, "enabled": st.Enabled && st.Zone != "", "zone": st.Zone,
		"rows": rows, "allOk": allOK, "isAdmin": isAdmin(ctx)}
	if s.CertificateID.Valid {
		var challenge sql.NullString
		var expires time.Time
		if p.DB.QueryRowContext(ctx, `SELECT challenge_type, expires_at FROM certificate WHERE id = ?`, s.CertificateID.Int64).Scan(&challenge, &expires) == nil &&
			challenge.String == certs.ChallengeACMEDNS {
			data["current"] = map[string]any{"expiresAt": expires, "renewAt": expires.AddDate(0, 0, -certs.DNSRenewDaysBeforeExpiration)}
		}
	}
	p.render(w, r, "Frontend/Site/lets-encrypt-acmedns.html.twig", data)
}

// letsEncryptACMEDNSPost : action « prepare » (comptes et CNAME), « check » (contrôle des
// CNAME) ou « issue » (émission).
func (p *Panel) letsEncryptACMEDNSPost(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	sess := session.From(ctx)
	if !sess.ValidCSRF(acmeDNSSiteCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	tr := p.translator(r)
	domains, err := certs.CleanDomainsDNS(submittedDomains(r.PostForm["domains[]"]))
	if err != nil {
		sess.AddFlash("danger", tr(err.Error()))
		p.renderACMEDNSSite(w, r, s, submittedDomains(r.PostForm["domains[]"]), nil)
		return
	}
	svc := p.acmeDNSService()
	switch r.PostFormValue("action") {
	case "prepare":
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), acmeDNSPrepareTimeout)
		_, err := svc.Ensure(pctx, s.ID, domains)
		cancel()
		if err != nil {
			p.actionFailed(r, err)
			break
		}
		p.audit(r, eventACMEDNSPrepare, map[string]any{"site": s.DomainName, "domains": domains})
		p.renderACMEDNSSite(w, r, s, domains, p.checkACMEDNS(ctx, s, domains))
		return
	case "check":
		p.renderACMEDNSSite(w, r, s, domains, p.checkACMEDNS(ctx, s, domains))
		return
	case "issue":
		checks := p.checkACMEDNS(ctx, s, domains)
		for _, rec := range acmedns.Records(domains) {
			if c, ok := checks[rec]; !ok || !c.OK {
				sess.AddFlash("danger", tr("Create the CNAME records shown below at your DNS provider first, then check them again."))
				p.renderACMEDNSSite(w, r, s, domains, checks)
				return
			}
		}
		ictx, cancel := context.WithTimeout(context.WithoutCancel(ctx), acmeDNSIssueTimeout)
		uid, err := p.certManager().IssueAutoDNS(ictx, s, domains)
		cancel()
		if err != nil {
			p.actionFailed(r, err)
			p.renderACMEDNSSite(w, r, s, domains, checks)
			return
		}
		p.audit(r, "SITE_CERTIFICATE_INSTALL", map[string]any{"site": s.DomainName, "uid": uid, "domains": domains, "challenge": certs.ChallengeACMEDNS})
		sess.AddFlash("success", tr("Certificate has been installed."))
		http.Redirect(w, r, certificatesURL(s), http.StatusFound)
		return
	}
	p.renderACMEDNSSite(w, r, s, domains, nil)
}

// checkACMEDNS contrôle les CNAME des comptes de ces noms (comptes absents : non contrôlés).
func (p *Panel) checkACMEDNS(ctx context.Context, s *site.Site, domains []string) map[string]acmedns.CNAMEStatus {
	cctx, cancel := context.WithTimeout(ctx, acmeDNSCheckTimeout)
	defer cancel()
	svc := p.acmeDNSService()
	accts, err := svc.Accounts(cctx, s.ID)
	out := map[string]acmedns.CNAMEStatus{}
	if err != nil {
		return out
	}
	wanted := acmedns.Records(domains)
	for _, a := range accts {
		if slices.Contains(wanted, a.Record) {
			out[a.Record] = svc.CheckCNAME(cctx, a)
		}
	}
	return out
}

func isAdmin(ctx context.Context) bool {
	u := CurrentUser(ctx)
	return u != nil && u.IsAdmin()
}
