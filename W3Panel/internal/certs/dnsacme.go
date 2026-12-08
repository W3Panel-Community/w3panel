package certs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// DNSChallenge : défi DNS-01 d'un nom (G-078) : enregistrement TXT que l'utilisateur publie
// lui-même chez son fournisseur DNS, sans API. Aucune donnée secrète : la valeur TXT est
// publique une fois publiée.
type DNSChallenge struct {
	Domain string `json:"domain"` // nom demandé (« *.example.com » pour un joker)
	Record string `json:"record"` // nom de l'enregistrement : _acme-challenge.<nom sans « *. »>
	Value  string `json:"value"`  // valeur TXT attendue par l'autorité
	Token  string `json:"token"`
	URL    string `json:"url"`   // adresse du défi chez l'autorité
	Authz  string `json:"authz"` // adresse de l'autorisation
}

// DNSOrderData : commande DNS-01 ouverte chez l'autorité.
type DNSOrderData struct {
	URL     string
	Expires time.Time // échéance annoncée par l'autorité (zéro si absente)
	// Challenges : un défi par nom dont l'autorisation n'est pas déjà valide (vide si
	// l'autorité a gardé des validations récentes pour tous les noms).
	Challenges []DNSChallenge
}

// DNSIssuer : autorité qui sait traiter le défi DNS-01 en plusieurs temps (commande, puis
// validation après publication des TXT par l'utilisateur, puis émission). ACME l'implémente ;
// remplaçable dans les tests.
type DNSIssuer interface {
	// OrderDNS enregistre le compte (ou le retrouve) et crée la commande.
	OrderDNS(ctx context.Context, domains []string) (*DNSOrderData, error)
	// ValidateDNS déclenche et attend la vérification de chaque défi ; renvoie nom →
	// message pour les échecs (vide si tout est validé).
	ValidateDNS(ctx context.Context, chals []DNSChallenge) map[string]string
	// FinalizeOrder envoie la CSR (DER) pour la commande orderURL et renvoie les
	// certificats (feuille puis chaîne, DER).
	FinalizeOrder(ctx context.Context, orderURL string, csr []byte) ([][]byte, error)
}

// DNSRecordName : nom de l'enregistrement TXT du défi DNS-01 d'un nom (joker retiré).
func DNSRecordName(domain string) string {
	return "_acme-challenge." + strings.TrimPrefix(domain, "*.")
}

// OrderDNS : commande pour les noms donnés (jokers admis) et défis DNS-01 des autorisations
// encore en attente. Pour un joker, l'autorité renvoie le nom sans « *. » et l'indicateur
// Wildcard ; le nom affiché garde le « *. ».
func (a *ACME) OrderDNS(ctx context.Context, domains []string) (*DNSOrderData, error) {
	if err := a.register(ctx); err != nil {
		return nil, err
	}
	wrap := func(err error) error {
		return fmt.Errorf("An error occurred while requesting an order, error message: %w", err)
	}
	o, err := a.Client.AuthorizeOrder(ctx, acme.DomainIDs(domains...))
	if err != nil {
		return nil, wrap(err)
	}
	out := &DNSOrderData{URL: o.URI, Expires: o.Expires}
	for _, zurl := range o.AuthzURLs {
		z, err := a.Client.GetAuthorization(ctx, zurl)
		if err != nil {
			return nil, wrap(err)
		}
		if z.Status == acme.StatusValid {
			continue
		}
		name := z.Identifier.Value
		if z.Wildcard {
			name = "*." + name
		}
		var chal *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "dns-01" {
				chal = c
				break
			}
		}
		if chal == nil {
			return nil, wrap(fmt.Errorf("No DNS-01 challenge returned for domain: %s", name))
		}
		value, err := a.Client.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			return nil, wrap(err)
		}
		out.Challenges = append(out.Challenges, DNSChallenge{Domain: name, Record: DNSRecordName(name), Value: value,
			Token: chal.Token, URL: chal.URI, Authz: z.URI})
	}
	return out, nil
}

// ValidateDNS demande la validation de chaque défi DNS-01 et attend son résultat.
func (a *ACME) ValidateDNS(ctx context.Context, chals []DNSChallenge) map[string]string {
	errs := map[string]string{}
	for _, c := range chals {
		if err := a.accept(ctx, c.URL, "dns-01", c.Token, c.Authz); err != nil {
			errs[c.Domain] = fmt.Sprintf("Domain could not be validated, error message: %s", err)
		}
	}
	return errs
}

// FinalizeOrder attend que la commande orderURL soit prête puis envoie la CSR.
func (a *ACME) FinalizeOrder(ctx context.Context, orderURL string, csr []byte) ([][]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, a.FinalizeTimeout)
	defer cancel()
	wrap := func(err error) error {
		return fmt.Errorf("An error occurred while finalizing the order, error message: %w", err)
	}
	ord, err := a.Client.WaitOrder(ctx, orderURL)
	if err != nil {
		return nil, wrap(err)
	}
	der, _, err := a.Client.CreateCertFromOrder(ctx, ord, csr, true)
	if err != nil {
		return nil, wrap(err)
	}
	return der, nil
}

// accept demande la validation d'un défi (type http-01 ou dns-01) et attend l'autorisation.
func (a *ACME) accept(ctx context.Context, url, typ, token, authz string) error {
	ctx, cancel := context.WithTimeout(ctx, a.ValidationTimeout)
	defer cancel()
	if _, err := a.Client.Accept(ctx, &acme.Challenge{URI: url, Type: typ, Token: token}); err != nil {
		return err
	}
	if _, err := a.Client.WaitAuthorization(ctx, authz); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("validation timed out after %d seconds", int(a.ValidationTimeout/time.Second))
		}
		return err
	}
	return nil
}
