// Package keys : clés SSH Ed25519 propres à un site (docs/todo_module-git.md, §5.3, lot G2).
//
// Générées en Go (format OpenSSH, comme « ssh-keygen -t ed25519 »), jamais par ssh-keygen : sa
// passphrase passerait par -N, visible dans la liste des processus. La passphrase, facultative,
// chiffre la clé (bcrypt-pbkdf et AES, format OpenSSH) ; elle n'est jamais gardée : elle est
// redemandée à chaque opération (décision 2). La clé privée ne quitte le panneau que déchiffrée
// pour w3panel-root, au moment d'une opération (lot G3).
package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

// nameRe : nom d'une clé (« github_mon-site ») ; il ne sert jamais à construire un chemin.
var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)

// ValidName : nom de clé permis : minuscules, chiffres, « _ », « . », « - », 63 caractères au
// plus, sans « .. ».
func ValidName(name string) bool { return nameRe.MatchString(name) && !strings.Contains(name, "..") }

// SuggestName : nom proposé pour la clé d'un site : préfixe (fournisseur) et domaine ramené aux
// caractères permis.
func SuggestName(prefix, domain string) string {
	d := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return '-'
	}, domain)
	name := prefix + "_" + strings.Trim(d, "-")
	if len(name) > 63 {
		name = strings.TrimRight(name[:63], "-_.")
	}
	return name
}

// Passphrases : bornes.
const (
	MinPassphrase = 8
	MaxPassphrase = 1024
)

// Erreurs.
var (
	ErrName             = errors.New("invalid key name")
	ErrPassphraseLength = fmt.Errorf("the passphrase must be between %d and %d characters", MinPassphrase, MaxPassphrase)
	// ErrPassphrase : passphrase absente ou fausse.
	ErrPassphrase = errors.New("wrong or missing passphrase")
)

// Key : clé générée.
type Key struct {
	Name        string
	Public      string // « ssh-ed25519 AAAA… nom »
	Fingerprint string // « SHA256:… »
	Private     []byte // clé privée au format OpenSSH, chiffrée par la passphrase s'il y en a une
	Passphrase  bool
}

// Generate crée une clé Ed25519 nommée name, chiffrée par passphrase si elle n'est pas vide.
func Generate(name, passphrase string) (*Key, error) {
	if !ValidName(name) {
		return nil, ErrName
	}
	if passphrase != "" && (len(passphrase) < MinPassphrase || len(passphrase) > MaxPassphrase) {
		return nil, ErrPassphraseLength
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, name)
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, name, []byte(passphrase))
	}
	if err != nil {
		return nil, err
	}
	public := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + name
	return &Key{Name: name, Public: public, Fingerprint: ssh.FingerprintSHA256(sshPub), Private: pem.EncodeToMemory(block), Passphrase: passphrase != ""}, nil
}

// Unlock rend la clé privée en clair (format OpenSSH, sans passphrase), pour l'opération qui
// en a besoin. Clé chiffrée sans passphrase ou passphrase fausse : ErrPassphrase.
func Unlock(private []byte, passphrase string) ([]byte, error) {
	var raw any
	var err error
	if passphrase == "" {
		raw, err = ssh.ParseRawPrivateKey(private)
	} else {
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase(private, []byte(passphrase))
	}
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) || errors.Is(err, x509.IncorrectPasswordError) {
		return nil, ErrPassphrase
	}
	if err != nil {
		return nil, err
	}
	priv, ok := raw.(*ed25519.PrivateKey)
	if !ok {
		if p, ok2 := raw.(ed25519.PrivateKey); ok2 {
			priv = &p
		} else {
			return nil, errors.New("not an Ed25519 key")
		}
	}
	block, err := ssh.MarshalPrivateKey(*priv, "")
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(block), nil
}
