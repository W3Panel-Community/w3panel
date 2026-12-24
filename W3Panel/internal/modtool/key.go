// Package modtool : outils de publication des modules externes officiels
// (todo_modules-officiels.md, lot O7), utilisés par cmd/w3panel-modtool sur le poste de
// l'éditeur, jamais livrés dans le paquet de W3Panel : clé de signature chiffrée, contrôle et
// empaquetage reproductible d'un module, publication et vérification du catalogue signé.
//
// Les contrôles sont ceux d'internal/extmodule, les mêmes que ceux de w3panel-root à
// l'installation : un paquet publié ne peut pas être refusé ensuite par un serveur pour une
// règle que l'outil n'aurait pas vue.
package modtool

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

// KeyFormat : format du fichier de clé.
const KeyFormat = "w3panel-signing-key-1"

// MinPassphrase : longueur minimale de la phrase secrète.
const MinPassphrase = 12

// Paramètres d'argon2id des nouvelles clés (fichier ouvert à chaque publication : une seconde
// environ). Variables pour les essais, qui les réduisent.
var (
	kdfTime    uint32 = 3
	kdfMemory  uint32 = 256 << 10 // Kio : 256 Mio
	kdfThreads uint8  = 4
)

// minKDFMemory : mémoire minimale d'argon2id acceptée à l'ouverture (Kio).
var minKDFMemory uint32 = 64 << 10

// ErrPassphrase : phrase secrète fausse (ou fichier modifié).
var ErrPassphrase = errors.New("phrase secrète fausse, ou fichier de clé modifié")

// keyFile : fichier de clé. La graine ed25519 (32 octets) est chiffrée par AES-256-GCM, avec une
// clé tirée de la phrase secrète par argon2id ; la clé publique, en clair, est liée au chiffré
// (données associées) : la changer rend le fichier illisible.
type keyFile struct {
	Format     string `json:"format"`
	KDF        string `json:"kdf"`
	Time       uint32 `json:"time"`
	Memory     uint32 `json:"memory"`
	Threads    uint8  `json:"threads"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	Public     string `json:"public"`
}

// EncodePublicKey : clé publique en base64, telle qu'elle est compilée dans W3Panel.
func EncodePublicKey(pub ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(pub) }

// DecodePublicKey lit une clé publique en base64.
func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("clé publique %q illisible", s)
	}
	return ed25519.PublicKey(b), nil
}

func gcm(passphrase []byte, salt []byte, t, mem uint32, threads uint8) (cipher.AEAD, error) {
	block, err := aes.NewCipher(argon2.IDKey(passphrase, salt, t, mem, threads, 32))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// GenerateKey crée une clé ed25519 et rend le fichier qui la garde, chiffré par la phrase
// secrète, et la clé publique.
func GenerateKey(passphrase []byte) ([]byte, ed25519.PublicKey, error) {
	if len([]rune(string(passphrase))) < MinPassphrase {
		return nil, nil, fmt.Errorf("phrase secrète de moins de %d caractères", MinPassphrase)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	aead, err := gcm(passphrase, salt, kdfTime, kdfMemory, kdfThreads)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	enc := base64.StdEncoding.EncodeToString
	kf := keyFile{Format: KeyFormat, KDF: "argon2id", Time: kdfTime, Memory: kdfMemory, Threads: kdfThreads,
		Salt: enc(salt), Nonce: enc(nonce), Ciphertext: enc(aead.Seal(nil, nonce, priv.Seed(), pub)), Public: EncodePublicKey(pub)}
	out, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return append(out, '\n'), pub, nil
}

// PublicKeyOf : clé publique d'un fichier de clé, sans la phrase secrète.
func PublicKeyOf(file []byte) (ed25519.PublicKey, error) {
	kf, err := parseKeyFile(file)
	if err != nil {
		return nil, err
	}
	return DecodePublicKey(kf.Public)
}

func parseKeyFile(file []byte) (*keyFile, error) {
	var kf keyFile
	dec := json.NewDecoder(bytes.NewReader(file))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&kf); err != nil || kf.Format != KeyFormat || kf.KDF != "argon2id" {
		return nil, errors.New("fichier de clé illisible (format " + KeyFormat + " attendu)")
	}
	// Bornes : un fichier modifié ne doit pas faire allouer des gigaoctets.
	if kf.Time < 1 || kf.Time > 10 || kf.Memory < minKDFMemory || kf.Memory > 1<<20 || kf.Threads < 1 || kf.Threads > 16 {
		return nil, errors.New("fichier de clé : paramètres d'argon2id hors bornes")
	}
	return &kf, nil
}

// OpenKey déchiffre un fichier de clé avec la phrase secrète.
func OpenKey(file, passphrase []byte) (ed25519.PrivateKey, error) {
	kf, err := parseKeyFile(file)
	if err != nil {
		return nil, err
	}
	pub, err := DecodePublicKey(kf.Public)
	if err != nil {
		return nil, err
	}
	dec := base64.StdEncoding.DecodeString
	salt, err1 := dec(kf.Salt)
	nonce, err2 := dec(kf.Nonce)
	sealed, err3 := dec(kf.Ciphertext)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, errors.New("fichier de clé : base64 illisible")
	}
	aead, err := gcm(passphrase, salt, kf.Time, kf.Memory, kf.Threads)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, ErrPassphrase
	}
	seed, err := aead.Open(nil, nonce, sealed, pub)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, ErrPassphrase
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
		return nil, ErrPassphrase
	}
	return priv, nil
}
