// Package certs gère les certificats des sites : validation d'un import, installation
// (fichiers nginx, contrôle, rechargement), historique, émission et renouvellement
// Let's Encrypt (pages des certificats d'un site, commandes lets-encrypt:* et
// site:install:certificate).
package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Cert : contenu PEM d'un certificat (entité Certificate sans les métadonnées).
type Cert struct {
	KeyPEM   string
	CertPEM  string
	ChainPEM string // intermédiaires, facultatif
	CSRPEM   string // facultatif
}

// Messages de validation (contrainte Certificate et NotBlank) et noms des champs.
const (
	MsgNotBlank    = "This value should not be blank."
	MsgNotValid    = "This value is not valid."
	MsgKeyMismatch = "Does not match certificate."
	// Formes attendues, avec un exemple (24 nov. 2026) : auparavant, un certificat ou une clé
	// illisible était signalé comme une clé non appariée.
	MsgCertFormat    = "This is not a valid certificate: paste it in PEM format, from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----, for example -----BEGIN CERTIFICATE----- MIIFazCCA1OgAwIBAgIR… -----END CERTIFICATE-----."
	MsgKeyFormat     = "This is not a valid private key: paste it in PEM format and unencrypted (RSA, ECDSA or Ed25519), for example -----BEGIN PRIVATE KEY----- MIIEvQIBADANBgkqhkiG9w0BAQEFAASC… -----END PRIVATE KEY-----."
	MsgChainFormat   = "This certificate chain is not valid: paste the intermediate certificates in PEM format, each one issuing the previous one, for example -----BEGIN CERTIFICATE----- MIIFBjCCAu6gAwIBAgIR… -----END CERTIFICATE-----."
	FieldPrivateKey  = "privateKey"
	FieldCertificate = "certificate"
	FieldChain       = "certificateChain"
)

// Normalize retire les espaces de bord (le PHP stockait le contenu « trim » des
// fichiers et des champs).
func (c Cert) Normalize() Cert {
	c.KeyPEM, c.CertPEM, c.ChainPEM, c.CSRPEM = strings.TrimSpace(c.KeyPEM), strings.TrimSpace(c.CertPEM), strings.TrimSpace(c.ChainPEM), strings.TrimSpace(c.CSRPEM)
	return c
}

// FullChain : contenu de <domaine>.crt (certificat puis chaîne, Updater::installCertificate).
func (c Cert) FullChain() string {
	if c.ChainPEM == "" {
		return c.CertPEM
	}
	return c.CertPEM + "\n" + c.ChainPEM
}

var pemCertRe = regexp.MustCompile(`(?s)-{5}BEGIN\sCERTIFICATE-{5}(.*?)-{5}END\sCERTIFICATE-{5}`)

// Validate : NotBlank sur la clé et le certificat, puis CertificateValidator (clé
// appariée au certificat ; continuité émetteur → sujet de la chaîne). Différences avec le
// PHP : un certificat feuille illisible ou un bloc de chaîne illisible est refusé de la
// même façon qu'une clé non appariée ou une chaîne discontinue, au lieu d'échouer plus loin
// (calcul de la date d'expiration) avec une erreur générique.
func Validate(c Cert) map[string][]string {
	c = c.Normalize()
	v := map[string][]string{}
	if c.KeyPEM == "" {
		v[FieldPrivateKey] = append(v[FieldPrivateKey], MsgNotBlank)
	}
	if c.CertPEM == "" {
		v[FieldCertificate] = append(v[FieldCertificate], MsgNotBlank)
	}
	if len(v) > 0 {
		return v
	}
	leaf, err := ParseCertificate(c.CertPEM)
	if err != nil {
		v[FieldCertificate] = append(v[FieldCertificate], MsgCertFormat)
	}
	if _, kerr := ParsePrivateKey(c.KeyPEM); kerr != nil {
		v[FieldPrivateKey] = append(v[FieldPrivateKey], MsgKeyFormat)
	}
	if len(v) > 0 {
		return v
	}
	if !KeyMatches(c.KeyPEM, leaf) {
		v[FieldPrivateKey] = append(v[FieldPrivateKey], MsgKeyMismatch)
		return v
	}
	if c.ChainPEM != "" {
		if blocks := pemCertRe.FindAllString(c.ChainPEM, -1); len(blocks) > 0 {
			prev := leaf.RawIssuer
			for _, b := range blocks {
				ic, err := ParseCertificate(b)
				if err != nil || string(prev) != string(ic.RawSubject) {
					v[FieldChain] = append(v[FieldChain], MsgChainFormat)
					break
				}
				prev = ic.RawIssuer
			}
		}
	}
	return v
}

// ParseCertificate lit le premier bloc CERTIFICATE d'un PEM.
func ParseCertificate(s string) (*x509.Certificate, error) {
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("certificat PEM illisible")
		}
		if b.Type == "CERTIFICATE" {
			return x509.ParseCertificate(b.Bytes)
		}
	}
}

// ParsePrivateKey lit une clé PEM non chiffrée (PKCS#8, PKCS#1 ou EC).
func ParsePrivateKey(s string) (crypto.Signer, error) {
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("clé privée PEM illisible")
		}
		var k any
		var err error
		switch b.Type {
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
		case "EC PRIVATE KEY":
			k, err = x509.ParseECPrivateKey(b.Bytes)
		default:
			continue
		}
		if err != nil {
			return nil, err
		}
		switch key := k.(type) {
		case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey:
			return key.(crypto.Signer), nil
		}
		return nil, errors.New("type de clé non pris en charge")
	}
}

// KeyMatches : openssl_x509_check_private_key (clé publique du certificat égale à celle
// de la clé privée).
func KeyMatches(keyPEM string, cert *x509.Certificate) bool {
	k, err := ParsePrivateKey(keyPEM)
	if err != nil || cert == nil {
		return false
	}
	pub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(k.Public())
}

// ExpiresAt : date d'expiration (NotAfter, UTC) du certificat.
func ExpiresAt(certPEM string) (time.Time, error) {
	c, err := ParseCertificate(certPEM)
	if err != nil {
		return time.Time{}, err
	}
	return c.NotAfter.UTC(), nil
}

// Domains : noms DNS puis adresses IP du certificat (Certificate::getDomains), liste vide
// si le PEM est illisible.
func Domains(certPEM string) []string {
	c, err := ParseCertificate(certPEM)
	if err != nil {
		return []string{}
	}
	out := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

// NewUID : sha1 hexadécimal d'une valeur aléatoire (Certificate::__construct).
func NewUID() (string, error) {
	var b [20]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	sum := sha1.Sum(b[:])
	return hex.EncodeToString(sum[:]), nil
}

// NewKeyAndCSR : clé RSA (PKCS#8) et CSR SHA-256, CN = premier domaine, SAN = tous les
// domaines (RsaKeyGenerator + DistinguishedName + CsrGenerator).
func NewKeyAndCSR(domains []string, bits int) (keyPEM string, csrDER []byte, csrPEM string, err error) {
	if len(domains) == 0 {
		return "", nil, "", errors.New("aucun domaine")
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return "", nil, "", err
	}
	csrDER, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: domains[0]}, DNSNames: domains, SignatureAlgorithm: x509.SHA256WithRSA}, key)
	if err != nil {
		return "", nil, "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", nil, "", err
	}
	keyPEM = strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	csrPEM = strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})))
	return keyPEM, csrDER, csrPEM, nil
}

// SplitChain : certificat feuille et chaîne (PEM) à partir des certificats DER renvoyés
// par l'autorité.
func SplitChain(der [][]byte) (certPEM, chainPEM string, err error) {
	if len(der) == 0 {
		return "", "", errors.New("aucun certificat renvoyé")
	}
	enc := func(b []byte) string {
		return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})))
	}
	certPEM = enc(der[0])
	var chain []string
	for _, b := range der[1:] {
		chain = append(chain, enc(b))
	}
	return certPEM, strings.Join(chain, "\n"), nil
}

// hostnameRe : nom DNS ASCII, sans joker (le « *. » du DNS-01 est retiré avant le contrôle).
var hostnameRe = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?\.)+[a-z][-a-z0-9]{0,61}[a-z0-9]$`)

// MaxDomains : noms par certificat acceptés par Let's Encrypt.
const MaxDomains = 100

// CleanDomains : liste saisie nettoyée (trim, minuscules, vides et doublons retirés en gardant
// l'ordre) puis contrôlée pour le défi HTTP-01 : au moins un nom, MaxDomains au plus, noms
// valides, sans joker. Le PHP ne contrôlait rien : l'autorité refusait plus tard, après le
// dépôt des fichiers de défi.
func CleanDomains(raw []string) ([]string, error) { return cleanDomains(raw, false) }

// CleanDomainsDNS : CleanDomains pour le défi DNS-01 manuel (G-078), qui admet un joker en
// étiquette la plus à gauche (« *.example.com »).
func CleanDomainsDNS(raw []string) ([]string, error) { return cleanDomains(raw, true) }

// IsWildcard indique si le nom est un joker (« *.example.com »).
func IsWildcard(domain string) bool { return strings.HasPrefix(domain, "*.") }

// cleanDomains : CleanDomains, jokers admis si wildcard.
func cleanDomains(raw []string, wildcard bool) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, d := range raw {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, errors.New("At least one domain name is required.")
	}
	if len(out) > MaxDomains {
		return nil, fmt.Errorf("A certificate cannot contain more than %d domain names.", MaxDomains)
	}
	for _, d := range out {
		name := d
		if wildcard && IsWildcard(d) {
			name = strings.TrimPrefix(d, "*.")
		}
		if len(d) > 253 || !hostnameRe.MatchString(name) {
			return nil, fmt.Errorf("Domain name \"%s\" is not valid.", d)
		}
	}
	return out, nil
}
