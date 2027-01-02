package certs

// Certificats et domaines associés des sites (todo_domaines-multiples.md, lot D3, G-346).
//
//   - SiteDomains : noms proposés pour un certificat : domaine principal et forme redirigée
//     (DefaultDomains), puis domaines associés, servis ou redirigés.
//   - Renouvellement : noms du certificat en place, plus les noms actuels du site (un alias
//     ajouté depuis est couvert ; un nom ajouté à la main à l'émission est gardé). Un alias
//     retiré disparaît du certificat par la réémission qui suit son retrait (AliasesChanged).
//   - Un nom autre que le domaine principal qui échoue au défi est écarté, sa forme redirigée
//     (www ou sans www) comprise (ARC2-039) : le certificat est émis pour les autres noms et une
//     alerte nomme ceux écartés (décision 4 du plan) ; le principal n'expire jamais à cause d'un
//     autre nom.
//   - AliasesChanged : après un ajout, une modification ou un retrait d'alias, le certificat
//     actif suit les noms du site (décision 5) : auto-signé refait, Let's Encrypt réémis
//     (ACME-DNS si un joker est en jeu ou si le certificat en vient), importé ou DNS-01
//     manuel laissé tel quel.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/site"
	"w3panel/internal/sitedomain"
)

// SiteDomains : noms d'un site pour un certificat, sans doublon : DefaultDomains, puis ses
// domaines associés (ordre des noms). httpOnly : sans les jokers (défi HTTP-01 impossible),
// pour les noms proposés à une émission par HTTP-01.
func SiteDomains(ctx context.Context, q sitedomain.Querier, s *site.Site, httpOnly bool) ([]string, error) {
	aliases, err := sitedomain.Aliases(ctx, q, s.ID)
	if err != nil {
		return nil, err
	}
	out := DefaultDomains(s.DomainName)
	for _, a := range aliases {
		if !httpOnly || !sitedomain.IsWildcard(a.Name) {
			out = appendNew(out, a.Name)
		}
	}
	return out, nil
}

// appendNew ajoute les noms absents de list.
func appendNew(list []string, names ...string) []string {
	for _, n := range names {
		found := false
		for _, x := range list {
			found = found || x == n
		}
		if !found {
			list = append(list, n)
		}
	}
	return list
}

// renewNames : noms d'un renouvellement : ceux du certificat en place, puis les noms du site
// qui n'y sont pas encore.
func (m *Manager) renewNames(ctx context.Context, s *site.Site, cur *Stored) ([]string, error) {
	names, err := SiteDomains(ctx, m.DB, s, false)
	if err != nil {
		return nil, err
	}
	return appendNew(Domains(cur.Cert.CertPEM), names...), nil
}

// mandatoryNames : nom qu'un renouvellement de cur n'écarte jamais, le domaine principal ; s'il
// n'est déjà pas couvert, aucun nom n'est obligatoire : le certificat continue de servir les siens.
func mandatoryNames(domain string, cur *Stored) []string {
	if !Covers(Domains(cur.Cert.CertPEM), domain) {
		return nil
	}
	return []string{domain}
}

// hasWildcard : un des noms est un joker.
func hasWildcard(names []string) bool {
	for _, n := range names {
		if sitedomain.IsWildcard(n) {
			return true
		}
	}
	return false
}

// failed : le nom a échoué à la validation (un joker est validé sous son domaine de base).
func failed(ve ValidationError, name string) bool {
	if _, ok := ve[name]; ok {
		return true
	}
	_, ok := ve[strings.TrimPrefix(name, sitedomain.WildcardPrefix)]
	return sitedomain.IsWildcard(name) && ok
}

// obtainKeeping : obtain pour names ; si la validation n'échoue que pour d'autres noms que
// mandatory, nouvel essai sans eux. Rend le certificat et les noms écartés.
func obtainKeeping(names []string, mandatory []string, obtain func([]string) (Cert, error)) (Cert, []string, error) {
	c, err := obtain(names)
	var ve ValidationError
	if err == nil || !errors.As(err, &ve) {
		return c, nil, err
	}
	var keep, dropped []string
	for _, n := range names {
		if !failed(ve, n) {
			keep = append(keep, n)
			continue
		}
		if slices.Contains(mandatory, n) {
			return Cert{}, nil, err
		}
		dropped = append(dropped, n)
	}
	if len(dropped) == 0 || len(keep) == 0 {
		return Cert{}, nil, err
	}
	c, err = obtain(keep)
	return c, dropped, err
}

// splitWildcards : pour HTTP-01, les jokers sont écartés d'avance (aucun défi HTTP possible).
func splitWildcards(names []string) (keep, wild []string) {
	for _, n := range names {
		if sitedomain.IsWildcard(n) {
			wild = append(wild, n)
		} else {
			keep = append(keep, n)
		}
	}
	return keep, wild
}

// notifyDropped : alerte pour les noms écartés d'un certificat (une par site tant qu'elle n'est
// pas lue).
func (m *Manager) notifyDropped(ctx context.Context, domain string, dropped []string) error {
	if len(dropped) == 0 {
		return nil
	}
	subject := fmt.Sprintf("Certificate of %s issued without some associated domains.", domain)
	msg := fmt.Sprintf("These domains could not be validated and are not covered by the certificate: %s. Check that their DNS points to this server (or, for a wildcard, that ACME-DNS is set up for it); they are tried again at the next renewal or change of domains.", strings.Join(dropped, ", "))
	_, err := notify.Add(ctx, m.DB, notify.SeverityWarning, subject, msg, m.now())
	return err
}

// obtainHTTP : HTTP-01 avec écart des noms en échec (jokers écartés d'avance) ; mandatory :
// noms jamais écartés (mandatoryNames).
func (m *Manager) obtainHTTP(ctx context.Context, s *site.Site, names, mandatory []string, dryRun bool) (Cert, []string, error) {
	keep, wild := splitWildcards(names)
	c, dropped, err := obtainKeeping(keep, mandatory, func(n []string) (Cert, error) { return m.obtain(ctx, s, n, dryRun) })
	return c, append(wild, dropped...), err
}

// issueAutoDNSKeeping : ACME-DNS avec écart des noms en échec (sauf mandatory),
// installation (en place si renewID), alerte pour les noms écartés.
func (m *Manager) issueAutoDNSKeeping(ctx context.Context, s *site.Site, names, mandatory []string, renewID int64) (string, error) {
	if m.AutoDNS == nil {
		return "", ErrNoAutoDNS
	}
	unlock := lockSite(s.DomainName)
	defer unlock()
	c, dropped, err := obtainKeeping(names, mandatory, func(n []string) (Cert, error) { return m.obtainAutoDNS(ctx, s.ID, n) })
	if err != nil {
		return "", err
	}
	uid, err := m.installIssued(ctx, s, renewID, c, ChallengeACMEDNS)
	if err != nil {
		return "", err
	}
	return uid, m.notifyDropped(ctx, s.DomainName, dropped)
}

// Résultats de AliasesChanged.
const (
	AliasCertSelfSigned = "self-signed" // certificat auto-signé refait
	AliasCertIssued     = "issued"      // Let's Encrypt réémis
	AliasCertUnchanged  = "unchanged"   // importé, DNS-01 manuel, aucun certificat, déjà à jour
)

// AliasesChanged met le certificat actif du site en accord avec ses noms après un changement
// de ses domaines associés (verrou du site pris ici ; appelé hors de l'opération sur les alias,
// en arrière-plan par le panneau). Un échec de Let's Encrypt donne une notification et laisse
// le certificat en place.
func (m *Manager) AliasesChanged(ctx context.Context, s *site.Site) (string, error) {
	own := *s // copie : le verrou recharge le site, que l'appelant lit encore de son côté
	s = &own
	ctx, unlockSite, err := site.Repo{DB: m.DB}.Lock(ctx, s)
	if err != nil {
		return "", err
	}
	defer unlockSite()
	cur, err := m.active(ctx, s.ID)
	if err != nil || cur == nil {
		return AliasCertUnchanged, err
	}
	names, err := SiteDomains(ctx, m.DB, s, false)
	if err != nil {
		return "", err
	}
	switch cur.Type {
	case site.CertSelfSigned:
		c, err := SelfSignedCert(names, m.keyBits(), m.now())
		if err != nil {
			return "", err
		}
		return AliasCertSelfSigned, m.replaceInPlace(ctx, s, cur, c, "")
	case site.CertLetsEncrypt:
	default:
		return AliasCertUnchanged, nil
	}
	var challenge string
	if err := m.DB.QueryRowContext(ctx, `SELECT COALESCE(challenge_type, '') FROM certificate WHERE id = ?`, cur.ID).Scan(&challenge); err != nil {
		return "", err
	}
	if challenge == ChallengeDNS01 || sameNames(Domains(cur.Cert.CertPEM), names) {
		return AliasCertUnchanged, nil
	}
	if err := m.reserveOrder(ctx, s); err != nil {
		return "", m.notifyReissue(ctx, s.DomainName, err)
	}
	if challenge == ChallengeACMEDNS || hasWildcard(names) {
		if m.AutoDNS == nil {
			return "", m.notifyReissue(ctx, s.DomainName, ErrNoAutoDNS)
		}
		if _, err := m.issueAutoDNSKeeping(ctx, s, names, []string{s.DomainName}, cur.ID); err != nil {
			return "", m.notifyReissue(ctx, s.DomainName, err)
		}
		return AliasCertIssued, nil
	}
	c, dropped, err := m.obtainHTTP(ctx, s, names, []string{s.DomainName}, true)
	if err != nil {
		return "", m.notifyReissue(ctx, s.DomainName, err)
	}
	if err := m.replaceInPlace(ctx, s, cur, c, ""); err != nil {
		return "", err
	}
	return AliasCertIssued, m.notifyDropped(ctx, s.DomainName, dropped)
}

// notifyReissue : réémission impossible (notification critique, erreur rendue).
func (m *Manager) notifyReissue(ctx context.Context, domain string, cause error) error {
	subject := fmt.Sprintf("Certificate of %s not updated after a change of its domains.", domain)
	if _, err := notify.Add(ctx, m.DB, notify.SeverityCritical, subject, cause.Error(), m.now()); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

// sameNames : mêmes noms, quel que soit l'ordre.
func sameNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	set := map[string]bool{}
	for _, n := range a {
		set[n] = true
	}
	for _, n := range b {
		if !set[n] {
			return false
		}
	}
	return true
}

// SelfSignedCert : certificat auto-signé d'un site pour ces noms (le premier en nom commun),
// RSA, 365 jours, avec sa demande de signature (même forme qu'à la création du site).
func SelfSignedCert(names []string, bits int, now time.Time) (Cert, error) {
	keyPEM, _, csrPEM, err := NewKeyAndCSR(names, bits)
	if err != nil {
		return Cert{}, err
	}
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return Cert{}, errors.New("clé illisible")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return Cert{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return Cert{}, err
	}
	subject := pkix.Name{CommonName: names[0]}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: subject, Issuer: subject, DNSNames: names,
		NotBefore: now, NotAfter: now.AddDate(0, 0, 365), SignatureAlgorithm: x509.SHA256WithRSA,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return Cert{}, errors.New("clé sans partie publique")
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), key)
	if err != nil {
		return Cert{}, err
	}
	return Cert{KeyPEM: keyPEM, CSRPEM: csrPEM, CertPEM: strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))}, nil
}

// Covers : un certificat de ces noms (SAN) couvre name : nom identique, ou joker « *.<base> »
// pour un seul niveau sous <base> (règle de TLS) ; un joker n'est couvert que par lui-même.
func Covers(sans []string, name string) bool {
	for _, san := range sans {
		if san == name {
			return true
		}
		if !sitedomain.IsWildcard(name) && sitedomain.IsWildcard(san) {
			base := strings.TrimPrefix(san, sitedomain.WildcardPrefix)
			if label, ok := strings.CutSuffix(name, "."+base); ok && label != "" && !strings.Contains(label, ".") {
				return true
			}
		}
	}
	return false
}

// Uncovered : noms du site que le certificat (PEM) ne couvre pas.
func Uncovered(certPEM string, names []string) []string {
	sans := Domains(certPEM)
	var out []string
	for _, n := range names {
		if !Covers(sans, n) {
			out = append(out, n)
		}
	}
	return out
}
