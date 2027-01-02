package certs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/site"
)

// DNS-01 automatique par ACME-DNS (G-191, demande de l'utilisateur du 22 nov. 2026) : les TXT
// sont publiés par l'API d'un serveur ACME-DNS vers lequel chaque « _acme-challenge.<nom> »
// est délégué par CNAME, une fois pour toutes. Même commande, validation, émission et
// installation que le DNS-01 manuel (G-078) ; pas de commande gardée en base : tout s'enchaîne
// dans l'appel. Renouvellement sans intervention (RenewAll), jokers compris.

// ChallengeACMEDNS : défi d'un certificat émis par DNS-01 automatique (colonne challenge_type).
const ChallengeACMEDNS = "dns-01-acmedns"

// AutoDNS publie les TXT des défis (internal/acmedns). siteID : site propriétaire des comptes,
// ou 0 pour le domaine personnalisé du panneau (acmedns.PanelOwner, G-193).
type AutoDNS interface {
	// Publish publie la valeur pour l'enregistrement « _acme-challenge.<nom> » du site.
	Publish(ctx context.Context, siteID int64, record, value string) error
	// Visible : le serveur sert ces valeurs pour l'enregistrement (contrôle avant validation).
	Visible(ctx context.Context, siteID int64, record string, values []string) error
}

// Erreurs du DNS-01 automatique.
var (
	ErrNoAutoDNS     = errors.New("ACME-DNS is not configured on this server (Settings > ACME-DNS).")
	ErrAutoDNSNotSet = errors.New("The TXT records could not be published on the ACME-DNS server.")
)

// AutoDNSVisibleWait : attente des TXT sur le serveur ACME-DNS après publication.
var AutoDNSVisibleWait = 10 * time.Second

// IssueAutoDNS émet et installe un nouveau certificat pour les noms donnés (CleanDomainsDNS :
// jokers admis), par DNS-01 automatique. Renvoie l'uid du certificat.
func (m *Manager) IssueAutoDNS(ctx context.Context, s *site.Site, domains []string) (string, error) {
	if m.AutoDNS == nil {
		return "", ErrNoAutoDNS
	}
	ctx, unlockSite, err := site.Repo{DB: m.DB}.Lock(ctx, s) // G-204
	if err != nil {
		return "", err
	}
	defer unlockSite()
	if err := m.reserveOrder(ctx, s); err != nil {
		return "", err
	}
	return m.issueAutoDNS(ctx, s, domains, 0)
}

func (m *Manager) issueAutoDNS(ctx context.Context, s *site.Site, domains []string, renewID int64) (string, error) {
	if m.AutoDNS == nil {
		return "", ErrNoAutoDNS
	}
	unlock := lockSite(s.DomainName)
	defer unlock()
	c, err := m.obtainAutoDNS(ctx, s.ID, domains)
	if err != nil {
		return "", err
	}
	return m.installIssued(ctx, s, renewID, c, ChallengeACMEDNS)
}

// ObtainAutoDNS émet un certificat par DNS-01 automatique sans l'installer (domaine
// personnalisé du panneau, G-193) : TXT publiés pour les comptes de owner (0 : domaine du
// panneau). lockKey sérialise les commandes d'un même nom, comme Obtain.
func (m *Manager) ObtainAutoDNS(ctx context.Context, lockKey string, owner int64, domains []string) (Cert, error) {
	if m.AutoDNS == nil {
		return Cert{}, ErrNoAutoDNS
	}
	unlock := lockSite(lockKey)
	defer unlock()
	return m.obtainAutoDNS(ctx, owner, domains)
}

// obtainAutoDNS : commande, TXT publiés par l'API ACME-DNS puis vus sur le serveur,
// validation, émission (clé neuve). Appelant : verrou pris, AutoDNS présent.
func (m *Manager) obtainAutoDNS(ctx context.Context, owner int64, domains []string) (Cert, error) {
	key, err := m.AccountKey(ctx)
	if err != nil {
		return Cert{}, err
	}
	iss, ok := m.issuer(false, key).(DNSIssuer)
	if !ok {
		return Cert{}, ErrNoDNSIssuer
	}
	data, err := iss.OrderDNS(ctx, domains)
	if err != nil {
		return Cert{}, err
	}
	if len(data.Challenges) > 0 {
		// Valeurs par enregistrement : « exemple.fr » et « *.exemple.fr » en ont deux au même nom.
		byRecord := map[string][]string{}
		var records []string
		for _, c := range data.Challenges {
			if _, ok := byRecord[c.Record]; !ok {
				records = append(records, c.Record)
			}
			byRecord[c.Record] = append(byRecord[c.Record], c.Value)
		}
		for _, r := range records {
			for _, v := range byRecord[r] {
				if err := m.AutoDNS.Publish(ctx, owner, r, v); err != nil {
					return Cert{}, fmt.Errorf("%w %v", ErrAutoDNSNotSet, err)
				}
			}
		}
		deadline := m.now().Add(AutoDNSVisibleWait)
		for _, r := range records {
			for {
				err := m.AutoDNS.Visible(ctx, owner, r, byRecord[r])
				if err == nil {
					break
				}
				if !m.now().Before(deadline) {
					return Cert{}, fmt.Errorf("%w %v", ErrAutoDNSNotSet, err)
				}
				select {
				case <-ctx.Done():
					return Cert{}, ctx.Err()
				case <-time.After(500 * time.Millisecond):
				}
			}
		}
		if errs := iss.ValidateDNS(ctx, data.Challenges); len(errs) > 0 {
			return Cert{}, ValidationError(errs)
		}
	}
	keyPEM, csrDER, csrPEM, err := NewKeyAndCSR(domains, m.keyBits())
	if err != nil {
		return Cert{}, err
	}
	der, err := iss.FinalizeOrder(ctx, data.URL, csrDER)
	if err != nil {
		return Cert{}, err
	}
	certPEM, chainPEM, err := SplitChain(der)
	if err != nil {
		return Cert{}, err
	}
	return Cert{KeyPEM: keyPEM, CertPEM: certPEM, ChainPEM: chainPEM, CSRPEM: csrPEM}, nil
}

// renewAutoDNS renouvelle en place un certificat émis par DNS-01 automatique. Un échec est
// signalé par une notification (avertissement, puis critique à RenewDaysBeforeExpiration de
// l'échéance) et retenté au passage suivant de la tâche quotidienne.
func (m *Manager) renewAutoDNS(ctx context.Context, domain string, cur *Stored, days int) (RenewResult, error) {
	res := RenewResult{Domain: domain}
	s, err := site.Repo{DB: m.DB}.ByDomain(ctx, domain)
	if err != nil {
		return res, err
	}
	if s == nil {
		res.Err = ErrNotFound
		return res, nil
	}
	if len(Domains(cur.Cert.CertPEM)) == 0 {
		res.Err = errors.New("aucun domaine dans le certificat actuel")
	} else if domains, err := m.renewNames(ctx, s, cur); err != nil {
		res.Err = err
	} else {
		// Noms du certificat et du site (G-346) ; un nom autre que le principal, en échec, est écarté avec une alerte.
		_, res.Err = m.issueAutoDNSKeeping(ctx, s, domains, mandatoryNames(s.DomainName, cur), cur.ID)
	}
	if res.Err == nil {
		return res, nil
	}
	// Sujets distincts : une notification encore non lue n'est pas répétée (notify.Add).
	severity, subject := notify.SeverityWarning, fmt.Sprintf("Let's Encrypt Certificate renew failed: %s.", domain)
	if days <= RenewDaysBeforeExpiration {
		severity, subject = notify.SeverityCritical, fmt.Sprintf("Let's Encrypt certificate of %s expires soon: its automatic DNS validation failed.", domain)
	}
	msg := fmt.Sprintf("Automatic DNS validation (ACME-DNS) failed, it will be tried again tomorrow. The certificate expires in %d days. %s", days, res.Err.Error())
	_, err = notify.Add(ctx, m.DB, severity, subject, msg, m.now())
	return res, err
}
