// Package tlsconf charge, valide et recharge le certificat HTTPS du panneau.
//
// Le panneau Go termine TLS lui-même (pas de nginx devant). Le certificat et la clé sont
// vérifiés avant d'écouter : un fichier absent, illisible, mal formé ou une clé qui ne
// correspond pas au certificat empêchent le démarrage avec un message explicite. Ensuite,
// les fichiers sont surveillés : un certificat renouvelé est pris en compte sans
// redémarrage ; un fichier devenu invalide laisse l'ancien certificat en service.
package tlsconf

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"sync/atomic"
	"time"
)

// Info décrit le certificat chargé (affichage, journal, contrôle d'expiration).
type Info struct {
	Subject   string
	DNSNames  []string
	NotBefore time.Time
	NotAfter  time.Time
}

// Expired indique si le certificat est hors de sa période de validité à l'instant now.
func (i Info) Expired(now time.Time) bool { return now.Before(i.NotBefore) || now.After(i.NotAfter) }

// Load lit et vérifie la paire certificat/clé (PEM, fichiers ordinaires exigés).
func Load(certFile, keyFile string) (*tls.Certificate, Info, error) {
	for _, f := range []struct{ what, path string }{{"certificat", certFile}, {"clé privée", keyFile}} {
		st, err := os.Stat(f.path)
		if err != nil {
			return nil, Info{}, fmt.Errorf("TLS : %s %s : %w", f.what, f.path, err)
		}
		if !st.Mode().IsRegular() {
			return nil, Info{}, fmt.Errorf("TLS : %s %s : fichier ordinaire attendu", f.what, f.path)
		}
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		// Le message de crypto/tls ne contient pas la clé, seulement la nature de l'erreur.
		return nil, Info{}, fmt.Errorf("TLS : paire %s / %s invalide : %w", certFile, keyFile, err)
	}
	leaf := pair.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return nil, Info{}, fmt.Errorf("TLS : certificat %s illisible : %w", certFile, err)
		}
		pair.Leaf = leaf
	}
	return &pair, Info{
		Subject:   leaf.Subject.String(),
		DNSNames:  leaf.DNSNames,
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
	}, nil
}

// KeyPermissionWarning renvoie un avertissement si la clé privée est lisible par tous (bit de
// lecture « autres »), sinon "" (fichier introuvable compris).
func KeyPermissionWarning(keyFile string) string {
	st, err := os.Stat(keyFile)
	if err != nil {
		return ""
	}
	if st.Mode().Perm()&0o004 != 0 {
		return fmt.Sprintf("clé privée %s lisible par tous (mode %o) : attendu 0640 ou 0600", keyFile, st.Mode().Perm())
	}
	return ""
}

// stamp identifie une version des fichiers du certificat (dates de modification, tailles).
type stamp struct {
	certMod, keyMod   time.Time
	certSize, keySize int64
}

// readStamp relève la version des fichiers du certificat et de la clé.
func readStamp(certFile, keyFile string) (stamp, error) {
	c, err := os.Stat(certFile)
	if err != nil {
		return stamp{}, err
	}
	k, err := os.Stat(keyFile)
	if err != nil {
		return stamp{}, err
	}
	return stamp{c.ModTime(), k.ModTime(), c.Size(), k.Size()}, nil
}

// Manager fournit le certificat courant au serveur et le recharge à chaud.
type Manager struct {
	certFile, keyFile string
	log               *slog.Logger
	now               func() time.Time
	current           atomic.Pointer[tls.Certificate]
	info              atomic.Pointer[Info]
	last              stamp

	// Certificat du domaine personnalisé du panneau (facultatif), présenté quand le nom
	// demandé (SNI) figure dans le certificat ; fichiers absents : aucun.
	extraCert, extraKey string
	extra               atomic.Pointer[tls.Certificate]
	extraLast           stamp
}

// SetExtra déclare la paire du domaine personnalisé et la charge si elle existe.
func (m *Manager) SetExtra(certFile, keyFile string) error {
	m.extraCert, m.extraKey = certFile, keyFile
	_, err := m.reloadExtra()
	return err
}

// reloadExtra recharge la paire facultative si ses fichiers ont changé ou disparu.
func (m *Manager) reloadExtra() (bool, error) {
	if m.extraCert == "" {
		return false, nil
	}
	st, err := readStamp(m.extraCert, m.extraKey)
	if errors.Is(err, fs.ErrNotExist) {
		changed := m.extra.Swap(nil) != nil
		m.extraLast = stamp{}
		return changed, nil
	}
	if err != nil {
		return false, fmt.Errorf("TLS (domaine personnalisé) : %w", err)
	}
	if st == m.extraLast {
		return false, nil
	}
	pair, info, err := Load(m.extraCert, m.extraKey)
	if err != nil {
		return false, err
	}
	m.extra.Store(pair)
	m.extraLast = st
	m.log.Info("TLS : certificat du domaine personnalisé chargé", "noms", info.DNSNames, "expire", info.NotAfter.UTC().Format(time.RFC3339))
	return true, nil
}

// NewManager charge la paire initiale. Toute erreur est fatale pour le démarrage.
func NewManager(certFile, keyFile string, log *slog.Logger) (*Manager, error) {
	m := &Manager{certFile: certFile, keyFile: keyFile, log: log, now: time.Now}
	st, err := readStamp(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("TLS : %w", err)
	}
	pair, info, err := Load(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	m.store(pair, info, st)
	if w := KeyPermissionWarning(keyFile); w != "" {
		log.Warn("TLS", "avertissement", w)
	}
	return m, nil
}

// store remplace le certificat servi et ses informations.
func (m *Manager) store(pair *tls.Certificate, info Info, st stamp) {
	m.current.Store(pair)
	m.info.Store(&info)
	m.last = st
	attrs := []any{"sujet", info.Subject, "noms", info.DNSNames, "expire", info.NotAfter.UTC().Format(time.RFC3339)}
	if info.Expired(m.now()) {
		// Pas fatal : refuser de démarrer rendrait le panneau inaccessible au moment où il
		// faut justement renouveler le certificat. Le navigateur affichera l'alerte.
		m.log.Warn("TLS : certificat hors de sa période de validité", attrs...)
	} else {
		m.log.Info("TLS : certificat chargé", attrs...)
	}
}

// PublicKey renvoie la clé publique (SubjectPublicKeyInfo) du certificat principal en service ;
// refresh relit d'abord les fichiers (certificat renouvelé entre deux contrôles périodiques).
// Sert au relais du panneau pour reconnaître w3panel-api, qui sert ce même certificat (AX-1).
func (m *Manager) PublicKey(refresh bool) []byte {
	if refresh {
		if _, err := m.Reload(); err != nil {
			m.log.Warn("TLS : rechargement impossible, certificat précédent conservé", "erreur", err)
		}
	}
	if c := m.current.Load(); c != nil && c.Leaf != nil {
		return c.Leaf.RawSubjectPublicKeyInfo
	}
	return nil
}

// Info renvoie la description du certificat en service.
func (m *Manager) Info() Info { return *m.info.Load() }

// GetCertificate est branché sur tls.Config : certificat du domaine personnalisé si le nom
// demandé (SNI) y figure, sinon certificat principal.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if x := m.extra.Load(); x != nil && hello != nil && hello.ServerName != "" && x.Leaf != nil && x.Leaf.VerifyHostname(hello.ServerName) == nil {
		return x, nil
	}
	return m.current.Load(), nil
}

// Reload recharge les paires dont les fichiers ont changé. Renvoie true si le certificat
// servi a changé (principal ou du domaine personnalisé, retrait compris). En cas d'erreur,
// l'ancien reste en service ; une erreur sur la paire du domaine personnalisé est seulement
// journalisée.
func (m *Manager) Reload() (bool, error) {
	extraChanged, extraErr := m.reloadExtra()
	if extraErr != nil {
		m.log.Warn("TLS : certificat du domaine personnalisé non rechargé", "erreur", extraErr)
	}
	st, err := readStamp(m.certFile, m.keyFile)
	if err != nil {
		return false, fmt.Errorf("TLS : %w", err)
	}
	if st == m.last {
		return extraChanged, nil
	}
	pair, info, err := Load(m.certFile, m.keyFile)
	if err != nil {
		return extraChanged, err
	}
	m.store(pair, info, st)
	return true, nil
}

// Watch contrôle les fichiers à intervalle régulier jusqu'à l'annulation de ctx.
func (m *Manager) Watch(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := m.Reload(); err != nil {
				m.log.Warn("TLS : rechargement impossible, certificat précédent conservé", "erreur", err)
			}
		}
	}
}

// ServerConfig renvoie la configuration TLS du serveur : TLS 1.2 minimum, HTTP/2 puis
// HTTP/1.1, suites de chiffrement par défaut de Go (sûres et maintenues).
func (m *Manager) ServerConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
	}
}
