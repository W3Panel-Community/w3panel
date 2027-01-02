package certs

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/psl"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// SSLDir : dossier des certificats des sites (Updater::NGINX_SSL_CERTIFICATES_DIRECTORY).
const SSLDir = "/etc/nginx/ssl-certificates"

// RenewDaysBeforeExpiration : LetsEncryptRenewCertificatesCommand::RENEW_DAYS_BEFORE_EXPIRATION ;
// sert depuis G-381 au rappel critique d'un certificat DNS-01 non renouvelé.
const RenewDaysBeforeExpiration = 7

// HTTPRenewDaysBeforeExpiration : un certificat validé par HTTP-01 est renouvelé à 30 jours
// de son échéance (OPS-13, G-381 ; 7 jours avant), comme le DNS-01 et le domaine du panneau :
// un mois de passes quotidiennes pour une panne de l'autorité, une limite de débit ou un site
// occupé au moment du passage.
const HTTPRenewDaysBeforeExpiration = 30

// DNSRenewDaysBeforeExpiration : un certificat validé par DNS-01 manuel est préparé au
// renouvellement 30 jours avant son échéance (G-078), pour laisser à l'utilisateur le temps
// de publier les nouveaux TXT ; rappel critique à RenewDaysBeforeExpiration.
const DNSRenewDaysBeforeExpiration = 30

// ConfigAccountKey : clé de configuration de la clé du compte ACME.
const ConfigAccountKey = "le_private_key"

// Manager gère les certificats des sites : installation, historique, émission et
// renouvellement Let's Encrypt.
type Manager struct {
	DB      *store.DB
	Run     system.Runner
	Now     func() time.Time
	KeyBits int // clés RSA des certificats et du compte (0 : 4096)
	// NewIssuer fournit l'autorité ; staging : essai à blanc avant la production (le PHP
	// le faisait pour ne pas consommer les quotas de production en cas d'échec). nil :
	// Let's Encrypt. Renvoie nil pour staging si l'essai à blanc est désactivé.
	NewIssuer func(staging bool, accountKey crypto.Signer) Issuer
	// DNS : interrogations de la vérification de propagation des TXT du DNS-01 manuel
	// (G-078) ; champs nil : DNS réel.
	DNS DNSLookup
	// AutoDNS : publication des TXT du DNS-01 automatique (ACME-DNS, G-191) ; nil : non
	// configuré.
	AutoDNS AutoDNS
	// Cipher : clé du compte ACME et clés des certificats chiffrées en base par le secret
	// applicatif ; nil : une clé encore en clair peut être réinstallée, mais aucun certificat
	// n'est commandé ni ajouté.
	Cipher *secret.Cipher
}

// now renvoie l'heure courante (horloge du test si fournie).
func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// keyBits renvoie la taille des clés RSA (KeyBits, 4096 par défaut).
func (m *Manager) keyBits() int {
	if m.KeyBits == 0 {
		return 4096
	}
	return m.KeyBits
}

// ErrNotFound : certificat absent ou d'un autre site. ErrRefused : certificat actif, ou
// par défaut pour une suppression.
var (
	ErrNotFound = errors.New("certificat inconnu pour ce site")
	ErrRefused  = errors.New("action refusée sur ce certificat")
)

// Stored : ligne de la table certificate. Cert.KeyPEM est vide : la clé n'est déchiffrée qu'au
// moment de s'en servir (Manager.open).
type Stored struct {
	ID        int64
	UID       string
	SiteID    int64
	Type      int
	Default   bool
	ExpiresAt time.Time
	Cert      Cert
	key       string // clé telle qu'enregistrée : chiffrée (secret.Seal), ou en clair avant
}

// open rend le certificat enregistré avec sa clé déchiffrée.
func (m *Manager) open(st *Stored) (Cert, error) {
	c := st.Cert
	var err error
	if c.KeyPEM, err = secret.Open(m.Cipher, st.key); err != nil {
		return Cert{}, fmt.Errorf("clé privée du certificat enregistré : %w", err)
	}
	return c, nil
}

// seal chiffre la clé de c pour l'enregistrer. À appeler avant de toucher aux fichiers de nginx :
// il ne doit pas servir un certificat que la base n'a pas pu garder.
func (m *Manager) seal(c Cert) (string, error) {
	key, err := secret.Seal(m.Cipher, c.KeyPEM)
	if err != nil {
		return "", fmt.Errorf("clé privée du certificat : %w", err)
	}
	return key, nil
}

// byUID charge un certificat enregistré par son identifiant, sans déchiffrer sa clé : une clé
// illisible ne doit pas empêcher de renouveler ou de supprimer le certificat.
func (m *Manager) byUID(ctx context.Context, uid string) (*Stored, error) {
	var s Stored
	var typ string
	var csr, chain sql.NullString
	err := m.DB.QueryRowContext(ctx, `SELECT id, uid, site_id, type, default_certificate, expires_at, csr, private_key, certificate, certificate_chain FROM certificate WHERE uid = ?`, uid).
		Scan(&s.ID, &s.UID, &s.SiteID, &typ, &s.Default, &s.ExpiresAt, &csr, &s.key, &s.Cert.CertPEM, &chain)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	s.Type, _ = strconv.Atoi(typ)
	s.Cert.CSRPEM, s.Cert.ChainPEM = csr.String, chain.String
	return &s, nil
}

// active : certificat actif du site (nil s'il n'y en a pas).
func (m *Manager) active(ctx context.Context, siteID int64) (*Stored, error) {
	var uid sql.NullString
	err := m.DB.QueryRowContext(ctx, `SELECT c.uid FROM site s JOIN certificate c ON c.id = s.certificate_id WHERE s.id = ?`, siteID).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) || !uid.Valid {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return m.byUID(ctx, uid.String)
}

// sitePaths : fichiers nginx du certificat d'un site, nommés par site.Site.FileKey (compte, ou
// domaine d'un site non migré, G-358).
func sitePaths(fileKey string) (key, crt string) {
	return path.Join(SSLDir, fileKey+".key"), path.Join(SSLDir, fileKey+".crt")
}

// writeFiles pose la clé et le certificat du domaine dans le dossier de nginx, en paire :
// les deux sont d'abord écrits sous des noms provisoires (<fichier>.new), puis mis en place par
// deux renommages lancés avec un contexte non annulable. Avant, la clé était écrite puis le
// certificat : un échec ou un client déconnecté entre les deux laissait une clé et un
// certificat dépareillés, et « nginx -t » échouait alors pour tout le serveur (revue du 17 nov.
// 2026, L234). Un échec avant les renommages ne touche pas à la paire en place.
func (m *Manager) writeFiles(ctx context.Context, domain string, c Cert) error {
	if c.KeyPEM == "" || secret.Sealed(c.KeyPEM) { // nginx refuserait toute sa configuration
		return errors.New("clé privée absente ou chiffrée : fichiers de nginx non écrits")
	}
	key, crt := sitePaths(domain)
	newKey, newCrt := key+".new", crt+".new"
	undo, cancel := system.UndoContext(ctx)
	defer cancel()
	cleanup := func() {
		for _, p := range []string{newKey, newCrt} {
			if rm, err := system.Remove(p, false, system.AsRoot); err == nil {
				_, _ = m.Run.Run(undo, rm)
			}
		}
	}
	if err := system.WriteFile(ctx, m.Run, system.File{Path: newKey, Content: system.EchoContent(c.KeyPEM), Mode: "600", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
		cleanup()
		return err
	}
	if err := system.WriteFile(ctx, m.Run, system.File{Path: newCrt, Content: system.EchoContent(c.FullChain()), Mode: "644", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
		cleanup()
		return err
	}
	for _, pair := range [][2]string{{newKey, key}, {newCrt, crt}} {
		mv, err := system.Move(pair[0], pair[1], system.AsRoot)
		if err == nil {
			_, err = m.Run.Run(undo, mv)
		}
		if err != nil {
			cleanup()
			return err
		}
	}
	return nil
}

// install : Updater::installCertificate. La clé doit correspondre au certificat ; la paire est
// posée (writeFiles), nginx -t contrôle la configuration ; en cas d'échec (écriture, contrôle
// ou rechargement), le certificat précédent (prev, s'il est connu) est remis avec un contexte
// non annulable avant de renvoyer l'erreur. nginx n'est rechargé qu'après un contrôle réussi.
// Le PHP écrivait puis rechargeait sans contrôle ni retour arrière.
func (m *Manager) install(ctx context.Context, domain string, c Cert, prev *Cert) error {
	leaf, err := ParseCertificate(c.CertPEM)
	if err != nil {
		return err
	}
	if !KeyMatches(c.KeyPEM, leaf) {
		return errors.New("la clé privée ne correspond pas au certificat")
	}
	// AM-22 : une seule séquence « écrire, nginx -t, recharger » à la fois, tous processus confondus.
	ctx, unlock, err := system.LockNginx(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	undo, cancel := system.UndoContext(ctx)
	defer cancel()
	restore := func(cause error) error {
		if prev == nil {
			return cause
		}
		if rerr := m.writeFiles(undo, domain, *prev); rerr != nil {
			return errors.Join(cause, fmt.Errorf("restauration du certificat précédent : %w", rerr))
		}
		return cause
	}
	if err := m.writeFiles(ctx, domain, c); err != nil {
		return restore(err)
	}
	if _, err := m.Run.Run(ctx, system.NginxTest()); err != nil {
		return restore(err)
	}
	// Paire en place et acceptée : le rechargement se fait même si le client est parti.
	reload, _ := system.ServiceReload("nginx")
	_, err = m.Run.Run(undo, reload)
	return err
}

// previous charge le certificat installé du site, à remettre si nginx refuse le nouveau (nil
// s'il n'y en a pas, ou si sa clé est illisible : voir rollback).
func (m *Manager) previous(ctx context.Context, siteID int64) (*Cert, error) {
	cur, err := m.active(ctx, siteID)
	if err != nil || cur == nil {
		return nil, err
	}
	return m.rollback(cur), nil
}

// rollback : certificat cur, clé déchiffrée, pour le retour arrière de install. Clé illisible :
// nil, l'installation se fait sans retour arrière ; sinon un secret applicatif changé
// empêcherait tout remplacement du certificat.
func (m *Manager) rollback(cur *Stored) *Cert {
	c, err := m.open(cur)
	if err != nil {
		slog.Warn("certificat en place impossible à remettre en cas d'échec", "certificat", cur.UID, "erreur", err)
		return nil
	}
	return &c
}

// insert ajoute un certificat à l'historique du site et, si activate, le rend actif ;
// sealedKey : clé chiffrée (seal) ; challenge : défi de l'émission (ChallengeDNS01, sinon vide :
// NULL, HTTP-01 ou sans objet).
func insert(ctx context.Context, tx *sql.Tx, siteID int64, typ int, c Cert, sealedKey string, now time.Time, activate bool, challenge string) (string, error) {
	exp, err := ExpiresAt(c.CertPEM)
	if err != nil {
		return "", err
	}
	uid, err := NewUID()
	if err != nil {
		return "", err
	}
	ts := store.FormatTime(now)
	res, err := tx.ExecContext(ctx, `INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, csr, private_key, certificate, certificate_chain, challenge_type)
		VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?)`, siteID, uid, ts, ts, store.FormatTime(exp), strconv.Itoa(typ), nullable(c.CSRPEM), sealedKey, c.CertPEM, nullable(c.ChainPEM), nullable(challenge))
	if err != nil {
		return "", err
	}
	if !activate {
		return uid, nil
	}
	id, _ := res.LastInsertId()
	if _, err := tx.ExecContext(ctx, `UPDATE site SET certificate_id = ?, updated_at = ? WHERE id = ?`, id, ts, siteID); err != nil {
		return "", err
	}
	return uid, nil
}

// nullable convertit une chaîne vide en NULL SQL.
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Import installe un certificat fourni (validé au préalable par Validate) puis l'ajoute à
// l'historique comme certificat actif (handleImportCertificateForm). replaceHistory :
// site:install:certificate, qui retire d'abord de l'historique les certificats non
// auto-signés. Renvoie l'uid du nouveau certificat.
func (m *Manager) Import(ctx context.Context, s *site.Site, c Cert, replaceHistory bool) (string, error) {
	ctx, unlockSite, err := site.Repo{DB: m.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return "", err
	}
	defer unlockSite()
	return m.add(ctx, s, site.CertImported, c.Normalize(), replaceHistory)
}

// add installe le certificat puis l'enregistre comme certificat actif du site (historique
// conservé ou remplacé) et renvoie son uid ; un échec d'installation est une installError.
func (m *Manager) add(ctx context.Context, s *site.Site, typ int, c Cert, replaceHistory bool) (string, error) {
	return m.addChallenge(ctx, s, typ, c, replaceHistory, "")
}

// addChallenge : add, avec le défi de l'émission enregistré dans challenge_type.
func (m *Manager) addChallenge(ctx context.Context, s *site.Site, typ int, c Cert, replaceHistory bool, challenge string) (string, error) {
	if _, err := ExpiresAt(c.CertPEM); err != nil {
		return "", err
	}
	sealedKey, err := m.seal(c)
	if err != nil {
		return "", err
	}
	prev, err := m.previous(ctx, s.ID)
	if err != nil {
		return "", err
	}
	if err := m.install(ctx, s.FileKey(), c, prev); err != nil {
		return "", installError{err}
	}
	var uid string
	err = m.DB.InTx(ctx, func(tx *sql.Tx) error {
		if replaceHistory {
			if _, err := tx.ExecContext(ctx, `DELETE FROM certificate WHERE site_id = ? AND type <> ?`, s.ID, strconv.Itoa(site.CertSelfSigned)); err != nil {
				return err
			}
		}
		var err error
		uid, err = insert(ctx, tx, s.ID, typ, c, sealedKey, m.now(), true, challenge)
		return err
	})
	return uid, err
}

// keepIssued : certificat émis mais non installé, gardé inactif dans l'historique pour
// une réinstallation ultérieure (le PHP le perdait, quota de l'autorité consommé).
func (m *Manager) keepIssued(ctx context.Context, s *site.Site, c Cert, installErr error) error {
	return m.keepIssuedChallenge(ctx, s, c, installErr, "")
}

// keepIssuedChallenge : keepIssued, avec le défi de l'émission.
func (m *Manager) keepIssuedChallenge(ctx context.Context, s *site.Site, c Cert, installErr error, challenge string) error {
	sealedKey, err := m.seal(c)
	if err != nil {
		return errors.Join(installErr, err)
	}
	err = m.DB.InTx(ctx, func(tx *sql.Tx) error {
		_, err := insert(ctx, tx, s.ID, site.CertLetsEncrypt, c, sealedKey, m.now(), false, challenge)
		return err
	})
	if err != nil {
		return errors.Join(installErr, err)
	}
	return fmt.Errorf("the certificate has been issued and added to the list, but could not be installed: %w", installErr)
}

// owned : certificat uid appartenant au site et différent du certificat actif.
func (m *Manager) owned(ctx context.Context, s *site.Site, uid string) (*Stored, error) {
	if uid == "" {
		return nil, ErrNotFound
	}
	c, err := m.byUID(ctx, uid)
	if err != nil {
		return nil, err
	}
	if c.SiteID != s.ID {
		return nil, ErrNotFound
	}
	if s.CertificateID.Valid && s.CertificateID.Int64 == c.ID {
		return nil, ErrRefused
	}
	return c, nil
}

// Reinstall : installCertificate (certificat de l'historique, autre que l'actif).
func (m *Manager) Reinstall(ctx context.Context, s *site.Site, uid string) error {
	ctx, unlockSite, err := site.Repo{DB: m.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return err
	}
	defer unlockSite()
	c, err := m.owned(ctx, s, uid)
	if err != nil {
		return err
	}
	cert, err := m.open(c)
	if err != nil {
		return err
	}
	prev, err := m.previous(ctx, s.ID)
	if err != nil {
		return err
	}
	if err := m.install(ctx, s.FileKey(), cert, prev); err != nil {
		return err
	}
	_, err = m.DB.ExecContext(ctx, `UPDATE site SET certificate_id = ?, updated_at = ? WHERE id = ?`, c.ID, store.FormatTime(m.now()), s.ID)
	return err
}

// Delete : deleteCertificate. Le certificat par défaut et le certificat actif sont
// refusés ; le PHP comparait le certificat actif à l'entité Site (comparaison toujours
// vraie) et laissait donc supprimer le certificat actif.
func (m *Manager) Delete(ctx context.Context, s *site.Site, uid string) error {
	ctx, unlockSite, err := site.Repo{DB: m.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return err
	}
	defer unlockSite()
	c, err := m.owned(ctx, s, uid)
	if err != nil {
		return err
	}
	if c.Default {
		return ErrRefused
	}
	_, err = m.DB.ExecContext(ctx, `DELETE FROM certificate WHERE id = ?`, c.ID)
	return err
}

// DefaultDomains : domaines proposés (domaine nu ou www. : [apex, www.apex] ; sinon le
// domaine du site).
func DefaultDomains(domain string) []string {
	parts, err := psl.Resolve(domain)
	if err != nil {
		return []string{domain}
	}
	if parts.Subdomain == "" || parts.Subdomain == "www" {
		return []string{parts.RegistrableDomain, "www." + parts.RegistrableDomain}
	}
	return []string{domain}
}

// AccountKey : clé du compte ACME (configuration le_private_key), chiffrée en base. Le PHP la
// générait (RSA 4096) dès qu'un utilisateur existait ; elle est ici générée à la première
// demande si elle est absente, puis conservée. Une clé que le secret applicatif ne déchiffre plus
// (il a changé) est remplacée par celle d'un nouveau compte : sans cela, plus aucun certificat
// ne serait renouvelé. Secret applicatif indisponible : erreur, rien n'est remplacé, et rien
// n'est commandé : la clé du certificat obtenu ne pourrait pas être enregistrée.
func (m *Manager) AccountKey(ctx context.Context) (crypto.Signer, error) {
	if m.Cipher == nil {
		return nil, fmt.Errorf("clé du compte ACME : %w", secret.ErrUnavailable)
	}
	read := func() (string, error) {
		var v string
		err := m.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, ConfigAccountKey).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return v, err
	}
	stored, err := read()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(stored) != "" {
		v, err := secret.Open(m.Cipher, strings.TrimSpace(stored))
		if err == nil {
			return ParsePrivateKey(v)
		}
		if !errors.Is(err, secret.ErrInvalid) {
			return nil, fmt.Errorf("clé du compte ACME : %w", err)
		}
		slog.Warn("clé du compte ACME indéchiffrable (secret applicatif changé) : nouveau compte créé")
	}
	key, err := rsa.GenerateKey(rand.Reader, m.keyBits())
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	sealed, err := secret.Seal(m.Cipher, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	if err != nil {
		return nil, fmt.Errorf("clé du compte ACME : %w", err)
	}
	// Une autre instance a pu l'écrire entre-temps : la valeur enregistrée prime, sauf celle qui
	// vient d'être lue et jugée indéchiffrable.
	if _, err := m.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value WHERE TRIM(config.value) = '' OR config.value = ?`, ConfigAccountKey, sealed, stored); err != nil {
		return nil, err
	}
	if stored, err = read(); err != nil {
		return nil, err
	}
	v, err := secret.Open(m.Cipher, strings.TrimSpace(stored))
	if err != nil {
		return nil, fmt.Errorf("clé du compte ACME : %w", err)
	}
	return ParsePrivateKey(v)
}

// issuer renvoie l'émetteur ACME (production ou essai) pour la clé donnée.
func (m *Manager) issuer(staging bool, key crypto.Signer) Issuer {
	if m.NewIssuer != nil {
		return m.NewIssuer(staging, key)
	}
	dir := LetsEncryptProduction
	if staging {
		dir = LetsEncryptStaging
	}
	return NewACME(dir, key, nil)
}

// ChallengeTarget : dossier des défis HTTP-01 et identité qui y écrit.
type ChallengeTarget struct {
	Dir string
	As  string
}

// siteTarget : <racine web>/.well-known/acme-challenge, sous l'utilisateur du site.
func siteTarget(s *site.Site) ChallengeTarget {
	return ChallengeTarget{Dir: path.Clean(fmt.Sprintf("/home/%s/htdocs/%s/.well-known/acme-challenge", s.User, s.RootDirectory)), As: s.User}
}

// removeChallenges supprime tout le dossier des défis HTTP-01 (t.Dir) sous l'identité t.As ;
// un dossier absent n'est pas une erreur.
func (m *Manager) removeChallenges(ctx context.Context, t ChallengeTarget) error {
	c, err := system.Remove(t.Dir, true, t.As)
	if err != nil {
		return err
	}
	_, err = m.Run.Run(ctx, c)
	return err
}

// writeChallenges : Updater::createLetsEncryptChallengeFiles, sous l'identité de la cible
// (le PHP écrivait en root puis faisait chown -R et chmod 750/770 sur tout .well-known).
func (m *Manager) writeChallenges(ctx context.Context, t ChallengeTarget, chals []Challenge) error {
	if err := m.removeChallenges(ctx, t); err != nil {
		return err
	}
	mk, err := system.Mkdir(t.Dir, "755", "", "", t.As)
	if err != nil {
		return err
	}
	if _, err := m.Run.Run(ctx, mk); err != nil {
		return err
	}
	for _, c := range chals {
		if c.Token == "" || strings.ContainsAny(c.Token, "/\\.") {
			return fmt.Errorf("jeton de défi invalide pour %s", c.Domain)
		}
		if err := system.WriteFile(ctx, m.Run, system.File{Path: path.Join(t.Dir, c.Token), Content: []byte(c.KeyAuth), Mode: "644", As: t.As}); err != nil {
			return err
		}
	}
	return nil
}

// ValidationError : échecs de validation par domaine (DomainValidationException).
type ValidationError map[string]string

// Messages renvoie « domaine: message » triés par domaine.
func (v ValidationError) Messages() []string {
	var out []string
	for d, msg := range v {
		out = append(out, d+": "+msg)
	}
	sort.Strings(out)
	return out
}

// Error réunit les messages de validation.
func (v ValidationError) Error() string { return strings.Join(v.Messages(), ", ") }

var siteLocks sync.Map // domaine → *sync.Mutex : une seule commande ACME par site et par processus

// lockSite empêche deux opérations de certificat simultanées sur un même domaine ; renvoie la
// fonction de déverrouillage.
func lockSite(domain string) func() {
	mu, _ := siteLocks.LoadOrStore(domain, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	return mu.(*sync.Mutex).Unlock
}

// obtain : commande, dépôt des défis, validation et émission. Le dossier de défi est
// toujours supprimé à la fin.
func (m *Manager) obtain(ctx context.Context, s *site.Site, domains []string, dryRun bool) (Cert, error) {
	return m.Obtain(ctx, s.DomainName, siteTarget(s), domains, dryRun)
}

// Obtain : commande, dépôt des défis dans target, validation et émission (clé RSA neuve).
// lockKey sérialise les commandes d'un même nom ; dryRun fait d'abord un essai sur
// l'annuaire de test. Le dossier de défi est toujours supprimé à la fin.
func (m *Manager) Obtain(ctx context.Context, lockKey string, target ChallengeTarget, domains []string, dryRun bool) (c Cert, err error) {
	unlock := lockSite(lockKey)
	defer unlock()
	key, err := m.AccountKey(ctx)
	if err != nil {
		return Cert{}, err
	}
	defer func() {
		if rerr := m.removeChallenges(context.WithoutCancel(ctx), target); rerr != nil && err == nil {
			err = rerr
		}
	}()
	run := func(iss Issuer) (*Order, error) {
		o, err := iss.Order(ctx, domains)
		if err != nil {
			return nil, err
		}
		if err := m.writeChallenges(ctx, target, o.Challenges); err != nil {
			return nil, err
		}
		if errs := iss.Validate(ctx, o); len(errs) > 0 {
			return nil, ValidationError(errs)
		}
		return o, nil
	}
	if dryRun {
		if staging := m.issuer(true, key); staging != nil {
			if _, err := run(staging); err != nil {
				return Cert{}, err
			}
		}
	}
	iss := m.issuer(false, key)
	o, err := run(iss)
	if err != nil {
		return Cert{}, err
	}
	keyPEM, csrDER, csrPEM, err := NewKeyAndCSR(domains, m.keyBits())
	if err != nil {
		return Cert{}, err
	}
	der, err := iss.Finalize(ctx, o, csrDER)
	if err != nil {
		return Cert{}, err
	}
	certPEM, chainPEM, err := SplitChain(der)
	if err != nil {
		return Cert{}, err
	}
	return Cert{KeyPEM: keyPEM, CertPEM: certPEM, ChainPEM: chainPEM, CSRPEM: csrPEM}, nil
}

// IssueLetsEncrypt : handleLetsEncryptCertificateForm et lets-encrypt:install:certificate
// (essai à blanc puis production, nouvelle clé, installation, historique). Renvoie une
// ValidationError si un domaine n'a pas pu être validé ; si l'installation échoue, le
// certificat émis est gardé inactif dans l'historique (keepIssued).
func (m *Manager) IssueLetsEncrypt(ctx context.Context, s *site.Site, domains []string) (string, error) {
	ctx, unlockSite, err := site.Repo{DB: m.DB}.Lock(ctx, s) // G-204
	if err != nil {
		return "", err
	}
	defer unlockSite()
	if err := m.reserveOrder(ctx, s); err != nil {
		return "", err
	}
	c, err := m.obtain(ctx, s, domains, true)
	if err != nil {
		return "", err
	}
	uid, err := m.add(ctx, s, site.CertLetsEncrypt, c, false)
	var ie installError
	if errors.As(err, &ie) {
		return "", m.keepIssued(ctx, s, c, ie.err)
	}
	return uid, err
}

// installError : échec de l'installation (fichiers, nginx -t, rechargement).
type installError struct{ err error }

// Error renvoie le message de l'erreur d'installation.
func (e installError) Error() string { return e.err.Error() }

// Unwrap donne accès à l'erreur d'origine.
func (e installError) Unwrap() error { return e.err }

// DaysToExpire : round((expiresAt - now) / 86400) du PHP.
func DaysToExpire(expires, now time.Time) int {
	return int(math.Round(float64(expires.Unix()-now.Unix()) / 86400))
}

// RenewResult : issue du renouvellement d'un site.
type RenewResult struct {
	Domain string
	Err    error
	// Pending : certificat DNS-01 manuel non renouvelé, commande préparée et TXT à publier
	// par l'utilisateur (Err nil).
	Pending bool
}

// RenewAll : lets-encrypt:renew:certificates. Pour chaque site dont le certificat actif
// est Let's Encrypt et expire dans 7 jours ou moins : nouvelle commande pour les mêmes
// domaines (sans essai à blanc), nouvelle clé, installation et mise à jour en place (même
// uid). Un échec donne une notification critique et n'arrête pas les autres sites ; un
// site sans certificat actif est ignoré (le PHP s'arrêtait sur une erreur fatale). Un
// certificat validé par DNS-01 manuel suit renewDNS dès 30 jours de l'échéance, un certificat
// validé par ACME-DNS est renouvelé seul dès 30 jours (renewAutoDNS, retenté chaque jour). Une
// erreur de la base ou de la notification sur un site n'arrête plus les suivants (G-282,
// LP-AUDIT-171 : base occupée au 3e site, sites 4 à N non renouvelés ce jour-là) : elle est
// ajoutée à son résultat, et toutes sont renvoyées ensemble à la fin. Seule l'annulation du
// contexte arrête la passe.
func (m *Manager) RenewAll(ctx context.Context) ([]RenewResult, error) {
	rows, err := m.DB.QueryContext(ctx, `SELECT s.domain_name, s.user, c.uid, COALESCE(c.challenge_type, '') FROM site s JOIN certificate c ON c.id = s.certificate_id WHERE c.type = ? ORDER BY s.id`, strconv.Itoa(site.CertLetsEncrypt))
	if err != nil {
		return nil, err
	}
	type item struct{ domain, user, uid, challenge string }
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.domain, &it.user, &it.uid, &it.challenge); err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []RenewResult
	var errs []error
	for _, it := range items {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		// Verrou du site (G-204) : site occupé (suppression, restauration, émission lancée
		// ailleurs) : passé, repris le lendemain.
		siteCtx, unlockSite, err := sitelock.LockCtx(ctx, it.user, sitelock.Wait)
		if errors.Is(err, sitelock.ErrBusy) {
			out = append(out, RenewResult{Domain: it.domain, Err: err})
			continue
		}
		if err != nil {
			out = append(out, RenewResult{Domain: it.domain, Err: err})
			errs = append(errs, fmt.Errorf("%s : %w", it.domain, err))
			continue
		}
		res, stop, err := m.renewOne(siteCtx, it.uid, it.domain, it.challenge)
		unlockSite()
		if stop && err != nil {
			if res == nil {
				res = &RenewResult{Domain: it.domain}
			}
			if res.Err == nil {
				res.Err = err
			}
			errs = append(errs, fmt.Errorf("%s : %w", it.domain, err))
		}
		if res != nil {
			out = append(out, *res)
		}
	}
	return out, errors.Join(errs...)
}

// renewOne : renouvellement d'un certificat de RenewAll (verrou du site pris par l'appelant).
// res : résultat à ajouter (nil : rien à faire) ; stop : erreur de la base ou de la
// notification, qui arrête RenewAll.
func (m *Manager) renewOne(ctx context.Context, uid, domain, challenge string) (res *RenewResult, stop bool, err error) {
	cur, err := m.byUID(ctx, uid)
	if err != nil {
		return nil, true, err
	}
	days := DaysToExpire(cur.ExpiresAt, m.now())
	switch challenge {
	case ChallengeACMEDNS, ChallengeDNS01:
		if days > DNSRenewDaysBeforeExpiration {
			return nil, false, nil
		}
		renew := m.renewDNS
		if challenge == ChallengeACMEDNS {
			renew = m.renewAutoDNS
		}
		r, err := renew(ctx, domain, cur, days)
		return &r, err != nil, err
	}
	if days > HTTPRenewDaysBeforeExpiration {
		return nil, false, nil
	}
	r := RenewResult{Domain: domain, Err: m.renew(ctx, domain, cur, mandatoryNames(domain, cur))}
	if r.Err != nil {
		subject := fmt.Sprintf("Let's Encrypt Certificate renew failed: %s.", domain)
		if _, nerr := notify.Add(ctx, m.DB, notify.SeverityCritical, subject, r.Err.Error(), m.now()); nerr != nil {
			return &r, true, nerr
		}
	}
	return &r, false, nil
}

// Échéances des certificats importés des sites (G-208, AG-27) : avertissement à 30 jours,
// critique à 7 jours et une fois expiré, comme pour le domaine du panneau (G-079).
const (
	ImportedWarningDays  = 30
	ImportedCriticalDays = 7
)

// ImportedExpiry : certificat importé actif d'un site proche de l'échéance (Days <= 0 : expiré).
type ImportedExpiry struct {
	Domain string
	Days   int
}

// CheckImportedExpiry notifie l'échéance proche des certificats importés actifs des sites
// (tâche quotidienne lets-encrypt:renew:certificates) ; W3Panel ne les renouvelle pas : le
// site perdait son HTTPS sans alerte. Notifications dédoublonnées tant qu'elles ne sont pas
// lues. Rend les sites signalés.
func (m *Manager) CheckImportedExpiry(ctx context.Context) ([]ImportedExpiry, error) {
	rows, err := m.DB.QueryContext(ctx, `SELECT s.domain_name, c.certificate FROM site s JOIN certificate c ON c.id = s.certificate_id WHERE c.type = ? ORDER BY s.domain_name`,
		strconv.Itoa(site.CertImported))
	if err != nil {
		return nil, err
	}
	type item struct{ domain, pem string }
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.domain, &it.pem); err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []ImportedExpiry
	for _, it := range items {
		leaf, err := ParseCertificate(it.pem)
		if err != nil {
			continue
		}
		days := DaysToExpire(leaf.NotAfter, m.now())
		var severity int
		var subject string
		switch {
		case days <= 0:
			severity, subject = notify.SeverityCritical, fmt.Sprintf("The imported certificate of the site %s has expired.", it.domain)
		case days <= ImportedCriticalDays:
			severity, subject = notify.SeverityCritical, fmt.Sprintf("The imported certificate of the site %s expires in less than %d days.", it.domain, ImportedCriticalDays)
		case days <= ImportedWarningDays:
			severity, subject = notify.SeverityWarning, fmt.Sprintf("The imported certificate of the site %s expires in less than %d days.", it.domain, ImportedWarningDays)
		default:
			continue
		}
		msg := fmt.Sprintf("Import a new certificate on the SSL/TLS page of the site, or request a Let's Encrypt certificate (expiration: %s).", leaf.NotAfter.UTC().Format("2006-01-02"))
		if _, err := notify.Add(ctx, m.DB, severity, subject, msg, m.now()); err != nil {
			return out, err
		}
		out = append(out, ImportedExpiry{Domain: it.domain, Days: days})
	}
	return out, nil
}

// ErrNotLetsEncrypt : le certificat actif du site n'est pas un certificat Let's Encrypt.
var ErrNotLetsEncrypt = errors.New("le certificat actif n'est pas un certificat Let's Encrypt")

// RenewSite renouvelle tout de suite, en place, le certificat Let's Encrypt actif du site
// (même chemin que RenewAll, sans attendre l'échéance) : API REST. Compté dans la limite des
// commandes du site (OrderLimit), contrairement au renouvellement de la tâche quotidienne.
func (m *Manager) RenewSite(ctx context.Context, s *site.Site) error {
	ctx, unlockSite, err := site.Repo{DB: m.DB}.Lock(ctx, s) // G-204
	if err != nil {
		return err
	}
	defer unlockSite()
	if !s.CertificateID.Valid { // certificat actif relu sous le verrou (ARC2-042)
		return ErrNotLetsEncrypt
	}
	if err := m.reserveOrder(ctx, s); err != nil {
		return err
	}
	var uid, challenge string
	if err := m.DB.QueryRowContext(ctx, `SELECT uid, COALESCE(challenge_type, '') FROM certificate WHERE id = ? AND type = ?`, s.CertificateID.Int64, strconv.Itoa(site.CertLetsEncrypt)).Scan(&uid, &challenge); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotLetsEncrypt
		}
		return err
	}
	cur, err := m.byUID(ctx, uid)
	if err != nil {
		return err
	}
	// Certificat émis par ACME-DNS (G-191) : renouvelé par le même chemin (jokers compris),
	// pour ses noms et ceux du site (G-346).
	if challenge == ChallengeACMEDNS {
		names, err := m.renewNames(ctx, s, cur)
		if err != nil {
			return err
		}
		_, err = m.issueAutoDNSKeeping(ctx, s, names, mandatoryNames(s.DomainName, cur), cur.ID)
		return err
	}
	return m.renew(ctx, s.DomainName, cur, mandatoryNames(s.DomainName, cur))
}

// renew renouvelle en place (même ligne, même uid) le certificat Let's Encrypt cur du
// domaine, pour les mêmes noms et sans essai à blanc ; mandatory : noms jamais écartés.
func (m *Manager) renew(ctx context.Context, domain string, cur *Stored, mandatory []string) error {
	s, err := site.Repo{DB: m.DB}.ByDomain(ctx, domain)
	if err != nil {
		return err
	}
	if s == nil {
		return ErrNotFound
	}
	if len(Domains(cur.Cert.CertPEM)) == 0 {
		return errors.New("aucun domaine dans le certificat actuel")
	}
	// Noms du certificat et du site (G-346) ; un nom en échec, hors de mandatory, est écarté avec une alerte.
	domains, err := m.renewNames(ctx, s, cur)
	if err != nil {
		return err
	}
	c, dropped, err := m.obtainHTTP(ctx, s, domains, mandatory, false)
	if err != nil {
		return err
	}
	if err := m.replaceInPlace(ctx, s, cur, c, ""); err != nil {
		return err
	}
	return m.notifyDropped(ctx, s.DomainName, dropped)
}

// replaceInPlace installe le certificat c à la place de cur (même ligne, même uid) et
// enregistre le défi de l'émission (vide : HTTP-01). Si l'installation échoue, c est gardé
// inactif dans l'historique (keepIssued) et cur reste en place.
func (m *Manager) replaceInPlace(ctx context.Context, s *site.Site, cur *Stored, c Cert, challenge string) error {
	sealedKey, err := m.seal(c)
	if err != nil {
		return err
	}
	if err := m.install(ctx, s.FileKey(), c, m.rollback(cur)); err != nil {
		return m.keepIssuedChallenge(ctx, s, c, err, challenge)
	}
	exp, err := ExpiresAt(c.CertPEM)
	if err != nil {
		return err
	}
	ts := store.FormatTime(m.now())
	_, err = m.DB.ExecContext(ctx, `UPDATE certificate SET csr = ?, private_key = ?, certificate = ?, certificate_chain = ?, expires_at = ?, challenge_type = ?, updated_at = ? WHERE id = ?`,
		nullable(c.CSRPEM), sealedKey, c.CertPEM, nullable(c.ChainPEM), store.FormatTime(exp), nullable(challenge), ts, cur.ID)
	return err
}
