// Package customdomain : domaine personnalisé du panneau (Admin > Réglages > General).
//
// Le panneau n'est jamais derrière nginx (G-003) : il présente lui-même le certificat du
// domaine (SNI, internal/tlsconf) sur son port. Ce certificat est auto-signé, généré par
// W3Panel au nom du domaine, importé par l'administrateur (G-079), ou émis par
// Let's Encrypt (G-088, letsencrypt.go : nginx ne sert alors que les défis du port 80 et la
// redirection). Le PHP publiait le panneau par un vhost nginx en proxy ; le vhost du port 80
// des versions 0.4.7 et antérieures (custom-domain.conf) est retiré s'il existe. Le
// certificat de l'adresse IP du panneau ne change jamais.
package customdomain

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"w3panel/internal/certs"
	"w3panel/internal/notify"
	"w3panel/internal/psl"
	"w3panel/internal/sitedomain"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/tlsconf"
	"w3panel/internal/validate"
)

// Événements d'audit (aucune clé ni certificat dans les données).
const (
	EventEnable  = "ADMIN_CUSTOM_DOMAIN_ENABLE"
	EventDisable = "ADMIN_CUSTOM_DOMAIN_DISABLE"
)

// Clés de la table config : domaine, et source de son certificat.
const (
	ConfigKey       = "custom_domain"
	ConfigSourceKey = "custom_domain_certificate"
)

// Sources du certificat du domaine (SourceLetsEncrypt, SourceLetsEncryptDNS : letsencrypt.go). Un domaine
// enregistré sans source (installation antérieure à G-079) est traité comme importé : il n'est
// pas renouvelé, son expiration est notifiée.
const (
	SourceSelfSigned = "self-signed"
	SourceImported   = "imported"
)

// SelfSignedValidity : durée du certificat auto-signé généré pour le domaine.
const SelfSignedValidity = 10 * 365 * 24 * time.Hour

// Seuils des notifications d'expiration d'un certificat importé (jours).
const (
	ExpiryWarningDays  = 30
	ExpiryCriticalDays = 7
)

// Chemins par défaut.
const (
	// DefaultLegacyVhost : vhost nginx du port 80 écrit par les versions précédentes (défis
	// ACME du domaine) ; retiré dès qu'il existe.
	DefaultLegacyVhost = "/etc/nginx/sites-enabled/custom-domain.conf"
	DefaultMotdFile    = "/etc/.wpanel_custom_domain"
)

// Erreurs (messages affichés tels quels, en anglais).
var (
	ErrHTTPSRequired  = errors.New("The custom domain requires the panel to serve HTTPS itself.")
	ErrNameNotCovered = errors.New("The certificate does not cover this domain name.")
	ErrExpired        = errors.New("The certificate has expired.")
)

// Service : dépendances.
type Service struct {
	DB  *store.DB
	Run system.Runner
	Now func() time.Time
	// CertFile, KeyFile : paire lue par le serveur Go (server.tls.custom_domain_*) ; vides :
	// le panneau ne sert pas HTTPS lui-même et le domaine personnalisé est indisponible.
	CertFile, KeyFile string
	LegacyVhost       string // "" : DefaultLegacyVhost
	MotdFile          string // "" : DefaultMotdFile
	// Let's Encrypt (G-088) : client ACME (nil : source indisponible), port du panneau
	// (redirection du port 80 et vérification ; 0 : DefaultPanelPort), racine des défis
	// ("" : DefaultChallengeRoot), vhost du port 80 ("" : DefaultVhost), rechargement immédiat
	// du certificat dans le processus du panneau (nil depuis wpanelctl : rechargement
	// périodique, attendu ServedWait au plus ; 0 : 75 s).
	Certs         *certs.Manager
	PanelPort     int
	ChallengeRoot string
	Vhost         string
	Reload        func()
	ServedWait    time.Duration
	// Dépendances réseau, remplaçables dans les essais (nil : réseau réel) : résolution DNS,
	// GET HTTP sans redirection (contrôle par jeton), certificat présenté par le panneau.
	LookupHost func(ctx context.Context, host string) ([]string, error)
	HTTPGet    func(ctx context.Context, url string) (int, string, error)
	ServedLeaf func(ctx context.Context, addr, domain string) ([]byte, error)
	// LocalGet : GET http://127.0.0.1<path> avec l'en-tête Host (contrôle local du jeton) ;
	// LocalWait : attente au plus (0 : 10 s).
	LocalGet  func(ctx context.Context, host, path string) (int, string, error)
	LocalWait time.Duration
}

// now renvoie l'heure courante (horloge du test si fournie).
func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// paths renvoie l'ancien vhost nginx et le message de connexion du domaine personnalisé.
func (s *Service) paths() (legacyVhost, motd string) {
	legacyVhost, motd = s.LegacyVhost, s.MotdFile
	if legacyVhost == "" {
		legacyVhost = DefaultLegacyVhost
	}
	if motd == "" {
		motd = DefaultMotdFile
	}
	return
}

// configValue lit une clé de la table config (vide si absente).
func (s *Service) configValue(ctx context.Context, key string) (string, error) {
	var v sql.NullString
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return strings.TrimSpace(v.String), err
}

// Current : domaine enregistré (vide sinon).
func (s *Service) Current(ctx context.Context) (string, error) {
	return s.configValue(ctx, ConfigKey)
}

// Source : source du certificat du domaine enregistré (SourceImported pour un domaine
// enregistré sans source ; vide sans domaine).
func (s *Service) Source(ctx context.Context) (string, error) {
	domain, err := s.Current(ctx)
	if err != nil || domain == "" {
		return "", err
	}
	src, err := s.configValue(ctx, ConfigSourceKey)
	if err != nil {
		return "", err
	}
	if src != SourceSelfSigned && src != SourceLetsEncrypt && src != SourceLetsEncryptDNS {
		src = SourceImported
	}
	return src, nil
}

// Validate : nom DNS sous un suffixe public, absent des sites (le PHP n'en contrôlait rien).
func (s *Service) Validate(ctx context.Context, domain string) (string, []string, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	clean, err := certs.CleanDomains([]string{domain})
	if err != nil || len(clean) != 1 {
		return domain, []string{validate.MsgNotValid}, nil
	}
	if parts, err := psl.Resolve(domain); err != nil || parts.RegistrableDomain == "" {
		return domain, []string{validate.MsgNotValid}, nil
	}
	// Aucun site ne doit servir ce nom (AM-20) : domaine ou forme redirigée d'un site, alias,
	// joker qui le couvre (contrôle commun sitedomain, G-343).
	conflict, err := sitedomain.Check(ctx, s.DB, domain, sitedomain.Scope{IgnorePanel: true})
	if err != nil {
		return domain, nil, err
	}
	if conflict != nil {
		return domain, []string{"This value already exists."}, nil
	}
	return domain, nil, nil
}

// available renvoie ErrHTTPSRequired si le panneau ne sert pas HTTPS lui-même.
func (s *Service) available() error {
	if s.CertFile == "" || s.KeyFile == "" {
		return ErrHTTPSRequired
	}
	return nil
}

// EnableSelfSigned publie le panneau sur domain (déjà validé) avec un certificat auto-signé
// généré à ce nom (clé ECDSA de la bibliothèque standard, SelfSignedValidity).
func (s *Service) EnableSelfSigned(ctx context.Context, domain string) error {
	if err := s.available(); err != nil {
		return err
	}
	crt, key, err := tlsconf.SelfSigned([]string{domain}, SelfSignedValidity, s.now())
	if err != nil {
		return err
	}
	return s.publish(ctx, domain, certs.Cert{CertPEM: string(crt), KeyPEM: string(key)}, SourceSelfSigned)
}

// ImportViolations : contrôles d'un certificat importé, par champ (certs.Field*).
type ImportViolations map[string][]string

// Import publie le panneau sur domain (déjà validé) avec le certificat fourni : clé
// appariée et chaîne continue (certs.Validate), certificat qui couvre le nom (joker admis)
// et non expiré. Renvoie les refus par champ, ou une erreur d'écriture.
func (s *Service) Import(ctx context.Context, domain string, c certs.Cert) (ImportViolations, error) {
	if err := s.available(); err != nil {
		return nil, err
	}
	c = c.Normalize()
	if v := certs.Validate(c); len(v) > 0 {
		return ImportViolations(v), nil
	}
	leaf, err := certs.ParseCertificate(c.CertPEM)
	if err != nil {
		return ImportViolations{certs.FieldCertificate: {validate.MsgNotValid}}, nil
	}
	if leaf.VerifyHostname(domain) != nil {
		return ImportViolations{certs.FieldCertificate: {ErrNameNotCovered.Error()}}, nil
	}
	if !leaf.NotAfter.After(s.now()) {
		return ImportViolations{certs.FieldCertificate: {ErrExpired.Error()}}, nil
	}
	return nil, s.publish(ctx, domain, c, SourceImported)
}

// publish écrit la paire (rechargée à chaud par le serveur), retire l'ancien vhost nginx,
// écrit le message de connexion et enregistre domaine et source.
func (s *Service) publish(ctx context.Context, domain string, c certs.Cert, source string) error {
	if err := system.WriteFile(ctx, s.Run, system.File{Path: s.KeyFile, Content: []byte(c.KeyPEM), Mode: "600", As: system.AsPanel}); err != nil {
		return err
	}
	if err := system.WriteFile(ctx, s.Run, system.File{Path: s.CertFile, Content: []byte(c.FullChain()), Mode: "644", As: system.AsPanel}); err != nil {
		return err
	}
	s.removeLegacyVhost(ctx)
	if !isLetsEncrypt(source) {
		s.removeVhost(ctx) // plus de défis à servir ni de redirection
	}
	_, motd := s.paths()
	if err := system.WriteFile(ctx, s.Run, system.File{Path: motd, Content: []byte(domain), Mode: "644", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
		return err
	}
	return s.DB.InTx(ctx, func(tx *sql.Tx) error {
		for k, v := range map[string]string{ConfigKey: domain, ConfigSourceKey: source} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, k, v); err != nil {
				return err
			}
		}
		return nil
	})
}

// removeLegacyVhost retire le vhost nginx du port 80 des versions précédentes s'il existe,
// puis recharge nginx. Sans effet sur le panneau : un échec (nginx arrêté) est ignoré.
func (s *Service) removeLegacyVhost(ctx context.Context) {
	legacy, _ := s.paths()
	if _, err := os.Stat(legacy); err != nil {
		return
	}
	if rm, err := system.Remove(legacy, false, system.AsRoot); err == nil {
		if _, err := s.Run.Run(ctx, rm); err != nil {
			return
		}
	}
	if c, err := system.ServiceReload("nginx"); err == nil {
		_, _ = s.Run.Run(ctx, c)
	}
}

// Disable retire le domaine : paire, vhosts du port 80, message de connexion et réglages.
func (s *Service) Disable(ctx context.Context) error {
	s.removeLegacyVhost(ctx)
	s.removeVhost(ctx)
	_, motd := s.paths()
	for _, f := range []struct {
		path, as string
	}{{s.KeyFile, system.AsPanel}, {s.CertFile, system.AsPanel}, {motd, system.AsRoot}} {
		if f.path == "" {
			continue
		}
		c, err := system.Remove(f.path, false, f.as)
		if err != nil {
			return err
		}
		if _, err := s.Run.Run(ctx, c); err != nil {
			return err
		}
	}
	_, err := s.DB.ExecContext(ctx, `DELETE FROM config WHERE "key" IN (?, ?)`, ConfigKey, ConfigSourceKey)
	return err
}

// Status : état du certificat du domaine personnalisé, pour l'affichage.
type Status struct {
	Domain    string
	Source    string
	ExpiresAt time.Time
	Names     []string // noms couverts (SAN)
}

// Status lit le domaine, la source et le certificat en place (nil sans domaine ; dates et
// noms vides si le fichier est illisible).
func (s *Service) Status(ctx context.Context) (*Status, error) {
	domain, err := s.Current(ctx)
	if err != nil || domain == "" {
		return nil, err
	}
	src, err := s.Source(ctx)
	if err != nil {
		return nil, err
	}
	st := &Status{Domain: domain, Source: src}
	if leaf := s.leaf(); leaf != nil {
		st.ExpiresAt, st.Names = leaf.NotAfter, append([]string{}, leaf.DNSNames...)
	}
	return st, nil
}

// leaf lit le certificat en place (nil s'il est absent ou illisible).
func (s *Service) leaf() *x509.Certificate {
	if s.CertFile == "" {
		return nil
	}
	raw, err := os.ReadFile(s.CertFile)
	if err != nil {
		return nil
	}
	leaf, err := certs.ParseCertificate(string(raw))
	if err != nil {
		return nil
	}
	return leaf
}

// CheckExpiry notifie l'expiration proche du certificat importé du domaine (tâche
// quotidienne lets-encrypt:renew:certificates) : avertissement à 30 jours, critique à 7
// jours et une fois expiré (notifications dédoublonnées tant qu'elles ne sont pas lues).
// Rien pour un certificat auto-signé ni sans domaine. Renvoie le nombre de jours restants
// (-1 si rien à signaler).
func (s *Service) CheckExpiry(ctx context.Context) (int, error) {
	src, err := s.Source(ctx)
	if err != nil || src != SourceImported {
		return -1, err
	}
	leaf := s.leaf()
	if leaf == nil {
		return -1, nil
	}
	domain, _ := s.Current(ctx)
	days := certs.DaysToExpire(leaf.NotAfter, s.now())
	var severity int
	var subject string
	switch {
	case days <= 0:
		severity, subject = notify.SeverityCritical, fmt.Sprintf("The certificate of the W3Panel custom domain %s has expired.", domain)
	case days <= ExpiryCriticalDays:
		severity, subject = notify.SeverityCritical, fmt.Sprintf("The certificate of the W3Panel custom domain %s expires in less than %d days.", domain, ExpiryCriticalDays)
	case days <= ExpiryWarningDays:
		severity, subject = notify.SeverityWarning, fmt.Sprintf("The certificate of the W3Panel custom domain %s expires in less than %d days.", domain, ExpiryWarningDays)
	default:
		return -1, nil
	}
	msg := fmt.Sprintf("Import a new certificate in Admin > Settings (expiration: %s).", leaf.NotAfter.UTC().Format("2006-01-02"))
	_, err = notify.Add(ctx, s.DB, severity, subject, msg, s.now())
	return days, err
}
