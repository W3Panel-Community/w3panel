package certs

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"net/http"
	"time"

	"golang.org/x/crypto/acme"
)

// Annuaires ACME de Let's Encrypt.
const (
	LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Challenge : défi HTTP-01 à déposer dans <racine>/.well-known/acme-challenge/<Token>.
type Challenge struct {
	Domain  string
	Token   string
	KeyAuth string // contenu du fichier (verificationContent)
	url     string
	authz   string
}

// Order : commande en cours.
type Order struct {
	Challenges []Challenge // domaines dont l'autorisation n'est pas encore valide
	order      *acme.Order
}

// Issuer : autorité de certification (LetsEncryptClient). Remplaçable dans les tests.
type Issuer interface {
	// Order enregistre le compte (ou le retrouve) et crée la commande.
	Order(ctx context.Context, domains []string) (*Order, error)
	// Validate déclenche et attend la vérification de chaque défi ; renvoie domaine →
	// message pour les échecs (vide si tout est validé).
	Validate(ctx context.Context, o *Order) map[string]string
	// Finalize envoie la CSR (DER) et renvoie les certificats (feuille puis chaîne, DER).
	Finalize(ctx context.Context, o *Order, csr []byte) ([][]byte, error)
}

// ACME : Issuer RFC 8555 fondé sur golang.org/x/crypto/acme. Différences avec le client du
// PHP : TLS vérifié, requêtes POST-as-GET signées, autorisation déjà valide acceptée,
// statut final de la commande toujours contrôlé.
type ACME struct {
	Client *acme.Client
	// ValidationTimeout et FinalizeTimeout : attente de chaque défi et de l'émission
	// (90 s dans le PHP).
	ValidationTimeout time.Duration
	FinalizeTimeout   time.Duration
}

// NewACME prépare un client pour l'annuaire donné, signé par la clé du compte.
func NewACME(directory string, key crypto.Signer, httpClient *http.Client) *ACME {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &ACME{
		Client:            &acme.Client{Key: key, DirectoryURL: directory, HTTPClient: httpClient, UserAgent: "W3Panel"},
		ValidationTimeout: 90 * time.Second, FinalizeTimeout: 90 * time.Second,
	}
}

// register crée (ou retrouve) le compte ACME de la clé du panneau.
func (a *ACME) register(ctx context.Context) error {
	if _, err := a.Client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("An error occurred while registering an account, error message: %w", err)
	}
	return nil
}

// Order : registerAccount + requestOrder.
func (a *ACME) Order(ctx context.Context, domains []string) (*Order, error) {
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
	out := &Order{order: o}
	for _, zurl := range o.AuthzURLs {
		z, err := a.Client.GetAuthorization(ctx, zurl)
		if err != nil {
			return nil, wrap(err)
		}
		if z.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "http-01" {
				chal = c
				break
			}
		}
		if chal == nil {
			return nil, wrap(fmt.Errorf("No challenges returned for domain: %s", z.Identifier.Value))
		}
		ka, err := a.Client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return nil, wrap(err)
		}
		out.Challenges = append(out.Challenges, Challenge{Domain: z.Identifier.Value, Token: chal.Token, KeyAuth: ka, url: chal.URI, authz: z.URI})
	}
	return out, nil
}

// Validate : validateDomains.
func (a *ACME) Validate(ctx context.Context, o *Order) map[string]string {
	errs := map[string]string{}
	for _, c := range o.Challenges {
		if err := a.validate(ctx, c); err != nil {
			errs[c.Domain] = fmt.Sprintf("Domain could not be validated, error message: %s", err)
		}
	}
	return errs
}

// validate demande la validation d'un défi HTTP-01 et attend son résultat.
func (a *ACME) validate(ctx context.Context, c Challenge) error {
	return a.accept(ctx, c.url, "http-01", c.Token, c.authz)
}

// Finalize : finalizeOrder.
func (a *ACME) Finalize(ctx context.Context, o *Order, csr []byte) ([][]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, a.FinalizeTimeout)
	defer cancel()
	wrap := func(err error) error {
		return fmt.Errorf("An error occurred while finalizing the order, error message: %w", err)
	}
	ord, err := a.Client.WaitOrder(ctx, o.order.URI)
	if err != nil {
		return nil, wrap(err)
	}
	der, _, err := a.Client.CreateCertFromOrder(ctx, ord, csr, true)
	if err != nil {
		return nil, wrap(err)
	}
	return der, nil
}

// Directories : fabrique d'autorités pour Manager.NewIssuer (annuaire de production et
// annuaire de l'essai à blanc ; staging vide : pas d'essai à blanc).
func Directories(production, staging string) func(bool, crypto.Signer) Issuer {
	return func(isStaging bool, key crypto.Signer) Issuer {
		if !isStaging {
			return NewACME(production, key, nil)
		}
		if staging == "" {
			return nil
		}
		return NewACME(staging, key, nil)
	}
}
