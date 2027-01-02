package certs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/site"
	"w3panel/internal/store"
)

// ChallengeDNS01 : valeur de certificate.challenge_type d'un certificat validé par DNS-01
// manuel (G-078) ; NULL : HTTP-01.
const ChallengeDNS01 = "dns-01"

// États d'une commande DNS-01 en attente (table w3panel_dns_order).
const (
	DNSOrderPending = "pending" // TXT à publier, validation pas encore demandée
	DNSOrderInvalid = "invalid" // validation refusée par l'autorité : commande à refaire
)

// Erreurs du DNS-01 manuel (messages affichés tels quels, en anglais).
var (
	ErrNoDNSOrder      = errors.New("No DNS validation is in progress for this site.")
	ErrDNSOrderInvalid = errors.New("This DNS validation was refused by Let's Encrypt: start a new request.")
	ErrDNSOrderExpired = errors.New("This DNS validation has expired: start a new request.")
	ErrDNSNotVisible   = errors.New("The TXT records are not all visible on the authoritative name servers yet.")
	ErrNoDNSIssuer     = errors.New("the certificate authority does not support DNS-01 validation")
)

// DNSOrder : commande DNS-01 en attente d'un site (une au plus par site).
type DNSOrder struct {
	ID                 int64
	SiteID             int64
	CreatedAt          time.Time
	Domains            []string
	URL                string
	Challenges         []DNSChallenge
	ExpiresAt          time.Time // zéro si l'autorité n'a pas donné d'échéance
	Status             string
	RenewCertificateID int64 // certificat renouvelé en place, 0 pour un nouveau certificat
	LastError          string
}

// Expired indique si l'échéance annoncée par l'autorité est passée.
func (o *DNSOrder) Expired(now time.Time) bool {
	return !o.ExpiresAt.IsZero() && !o.ExpiresAt.After(now)
}

// StartDNSOrder ouvre une commande DNS-01 pour les noms donnés (nettoyés par
// CleanDomainsDNS) et l'enregistre, à la place de la commande en attente du site s'il y en
// a une. Les TXT à publier sont dans DNSOrder.Challenges.
func (m *Manager) StartDNSOrder(ctx context.Context, s *site.Site, domains []string) (*DNSOrder, error) {
	ctx, unlockSite, err := site.Repo{DB: m.DB}.Lock(ctx, s) // G-204
	if err != nil {
		return nil, err
	}
	defer unlockSite()
	if err := m.reserveOrder(ctx, s); err != nil {
		return nil, err
	}
	return m.startDNSOrder(ctx, s, domains, 0)
}

// startDNSOrder : StartDNSOrder ; renewID : certificat renouvelé en place (0 : nouveau).
func (m *Manager) startDNSOrder(ctx context.Context, s *site.Site, domains []string, renewID int64) (*DNSOrder, error) {
	unlock := lockSite(s.DomainName)
	defer unlock()
	key, err := m.AccountKey(ctx)
	if err != nil {
		return nil, err
	}
	// Autorité de production seulement : pas d'essai à blanc, les TXT publiés pour l'annuaire
	// de test ne serviraient pas à la production.
	iss, ok := m.issuer(false, key).(DNSIssuer)
	if !ok {
		return nil, ErrNoDNSIssuer
	}
	data, err := iss.OrderDNS(ctx, domains)
	if err != nil {
		return nil, err
	}
	chals, err := json.Marshal(data.Challenges)
	if err != nil {
		return nil, err
	}
	var expires, renew any
	if !data.Expires.IsZero() {
		expires = store.FormatTime(data.Expires.UTC())
	}
	if renewID > 0 {
		renew = renewID
	}
	ts := store.FormatTime(m.now())
	err = m.DB.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM w3panel_dns_order WHERE site_id = ?`, s.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO w3panel_dns_order (site_id, created_at, updated_at, domains, order_url, challenges, expires_at, status, renew_certificate_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, s.ID, ts, ts, strings.Join(domains, ","), data.URL, string(chals), expires, DNSOrderPending, renew)
		return err
	})
	if err != nil {
		return nil, err
	}
	return m.DNSOrder(ctx, s)
}

// DNSOrder renvoie la commande DNS-01 en attente du site (nil s'il n'y en a pas).
func (m *Manager) DNSOrder(ctx context.Context, s *site.Site) (*DNSOrder, error) {
	var o DNSOrder
	var domains, chals string
	var expires sql.NullTime
	var renew sql.NullInt64
	var lastErr sql.NullString
	err := m.DB.QueryRowContext(ctx, `SELECT id, site_id, created_at, domains, order_url, challenges, expires_at, status, renew_certificate_id, last_error
		FROM w3panel_dns_order WHERE site_id = ?`, s.ID).
		Scan(&o.ID, &o.SiteID, &o.CreatedAt, &domains, &o.URL, &chals, &expires, &o.Status, &renew, &lastErr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(chals), &o.Challenges); err != nil {
		return nil, fmt.Errorf("défis DNS-01 illisibles : %w", err)
	}
	if domains != "" {
		o.Domains = strings.Split(domains, ",")
	}
	o.ExpiresAt, o.RenewCertificateID, o.LastError = expires.Time, renew.Int64, lastErr.String
	return &o, nil
}

// CancelDNSOrder abandonne la commande DNS-01 en attente du site (rien s'il n'y en a pas).
func (m *Manager) CancelDNSOrder(ctx context.Context, s *site.Site) error {
	ctx, unlockSite, err := site.Repo{DB: m.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return err
	}
	defer unlockSite()
	_, err = m.DB.ExecContext(ctx, `DELETE FROM w3panel_dns_order WHERE site_id = ?`, s.ID)
	return err
}

// ValidateDNSOrder valide la commande en attente du site puis émet et installe le
// certificat. Les TXT sont d'abord vérifiés sur les serveurs faisant autorité : s'ils ne
// sont pas tous visibles, rien n'est envoyé à l'autorité (ErrDNSNotVisible), pour ne pas
// faire échouer la commande. Un refus de l'autorité rend la commande invalide
// (ValidationError) ; sinon clé et CSR neuves (bibliothèque standard), émission,
// installation (en place pour un renouvellement) et commande supprimée. Renvoie l'uid du
// certificat et l'état des TXT.
func (m *Manager) ValidateDNSOrder(ctx context.Context, s *site.Site) (string, []DNSRecordStatus, error) {
	ctx, unlockSite, err := site.Repo{DB: m.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return "", nil, err
	}
	defer unlockSite()
	unlock := lockSite(s.DomainName)
	defer unlock()
	o, err := m.DNSOrder(ctx, s)
	switch {
	case err != nil:
		return "", nil, err
	case o == nil:
		return "", nil, ErrNoDNSOrder
	case o.Status == DNSOrderInvalid:
		return "", nil, ErrDNSOrderInvalid
	case o.Expired(m.now()):
		return "", nil, ErrDNSOrderExpired
	}
	statuses := m.CheckDNS(ctx, o.Challenges)
	if !AllVisible(statuses) {
		return "", statuses, ErrDNSNotVisible
	}
	key, err := m.AccountKey(ctx)
	if err != nil {
		return "", statuses, err
	}
	iss, ok := m.issuer(false, key).(DNSIssuer)
	if !ok {
		return "", statuses, ErrNoDNSIssuer
	}
	if errs := iss.ValidateDNS(ctx, o.Challenges); len(errs) > 0 {
		ve := ValidationError(errs)
		if _, err := m.DB.ExecContext(ctx, `UPDATE w3panel_dns_order SET status = ?, last_error = ?, updated_at = ? WHERE id = ?`,
			DNSOrderInvalid, ve.Error(), store.FormatTime(m.now()), o.ID); err != nil {
			return "", statuses, errors.Join(ve, err)
		}
		return "", statuses, ve
	}
	keyPEM, csrDER, csrPEM, err := NewKeyAndCSR(o.Domains, m.keyBits())
	if err != nil {
		return "", statuses, err
	}
	der, err := iss.FinalizeOrder(ctx, o.URL, csrDER)
	if err != nil {
		return "", statuses, err
	}
	certPEM, chainPEM, err := SplitChain(der)
	if err != nil {
		return "", statuses, err
	}
	c := Cert{KeyPEM: keyPEM, CertPEM: certPEM, ChainPEM: chainPEM, CSRPEM: csrPEM}
	uid, err := m.installDNSCertificate(ctx, s, o, c)
	if err != nil {
		return "", statuses, err
	}
	if _, err := m.DB.ExecContext(ctx, `DELETE FROM w3panel_dns_order WHERE id = ?`, o.ID); err != nil {
		return uid, statuses, err
	}
	return uid, statuses, nil
}

// installDNSCertificate installe le certificat émis par une commande DNS-01 : en place si
// elle renouvelle un certificat du site, sinon comme nouveau certificat actif. Si
// l'installation échoue, le certificat est gardé inactif dans l'historique (keepIssued).
func (m *Manager) installDNSCertificate(ctx context.Context, s *site.Site, o *DNSOrder, c Cert) (string, error) {
	return m.installIssued(ctx, s, o.RenewCertificateID, c, ChallengeDNS01)
}

// installIssued : installDNSCertificate pour un défi donné (DNS-01 manuel ou ACME-DNS) ;
// renewID : certificat renouvelé en place (0 : nouveau certificat).
func (m *Manager) installIssued(ctx context.Context, s *site.Site, renewID int64, c Cert, challenge string) (string, error) {
	if renewID > 0 {
		var uid string
		err := m.DB.QueryRowContext(ctx, `SELECT uid FROM certificate WHERE id = ? AND site_id = ?`, renewID, s.ID).Scan(&uid)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
		if err == nil {
			cur, err := m.byUID(ctx, uid)
			if err != nil {
				return "", err
			}
			if err := m.replaceInPlace(ctx, s, cur, c, challenge); err != nil {
				return "", err
			}
			return uid, nil
		}
		// Certificat renouvelé supprimé entre-temps : nouveau certificat.
	}
	uid, err := m.addChallenge(ctx, s, site.CertLetsEncrypt, c, false, challenge)
	var ie installError
	if errors.As(err, &ie) {
		return "", m.keepIssuedChallenge(ctx, s, c, ie.err, challenge)
	}
	return uid, err
}

// renewDNS renouvelle un certificat validé par DNS-01 manuel (G-078). Sans joker, HTTP-01
// est tenté d'abord, automatiquement (le domaine pointe peut-être vers le serveur) ; s'il
// réussit, la commande DNS-01 en attente du site est retirée. Sinon (joker ou échec), une
// commande DNS-01 de renouvellement est préparée s'il n'y a pas déjà une commande valable
// pour le site, et une notification demande de publier les TXT : avertissement, puis rappel
// critique à 7 jours de l'échéance. Seule une erreur de la base ou de la notification est
// renvoyée ; les autres vont dans RenewResult.Err (avec la notification d'échec habituelle).
func (m *Manager) renewDNS(ctx context.Context, domain string, cur *Stored, days int) (RenewResult, error) {
	res := RenewResult{Domain: domain}
	s, err := site.Repo{DB: m.DB}.ByDomain(ctx, domain)
	if err != nil {
		return res, err
	}
	if s == nil {
		res.Err = ErrNotFound
		return res, nil
	}
	domains := Domains(cur.Cert.CertPEM)
	wildcard := false
	for _, d := range domains {
		wildcard = wildcard || IsWildcard(d)
	}
	// Le principal et sa forme redirigée, s'ils sont dans le certificat, ne sont pas écartés ici :
	// les TXT permettent de les garder même sans HTTP.
	var keep []string
	for _, d := range DefaultDomains(domain) {
		if slices.Contains(domains, d) {
			keep = append(keep, d)
		}
	}
	if !wildcard && m.renew(ctx, domain, cur, keep) == nil {
		return res, m.CancelDNSOrder(ctx, s)
	}
	o, err := m.DNSOrder(ctx, s)
	if err != nil {
		return res, err
	}
	if o == nil || o.Status == DNSOrderInvalid || o.Expired(m.now()) {
		if _, err := m.startDNSOrder(ctx, s, domains, cur.ID); err != nil {
			res.Err = err
			subject := fmt.Sprintf("Let's Encrypt Certificate renew failed: %s.", domain)
			_, nerr := notify.Add(ctx, m.DB, notify.SeverityCritical, subject, err.Error(), m.now())
			return res, nerr
		}
	}
	res.Pending = true
	severity, subject := notify.SeverityWarning, fmt.Sprintf("Let's Encrypt certificate of %s must be renewed: publish its DNS TXT records.", domain)
	if days <= RenewDaysBeforeExpiration {
		severity, subject = notify.SeverityCritical, fmt.Sprintf("Let's Encrypt certificate of %s expires soon: its DNS validation is not done.", domain)
	}
	msg := fmt.Sprintf("The certificate expires in %d days. Open the SSL/TLS page of the site to see the TXT records to create, then start the validation.", days)
	_, err = notify.Add(ctx, m.DB, severity, subject, msg, m.now())
	return res, err
}
