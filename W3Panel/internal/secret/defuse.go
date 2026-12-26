// Package secret lit et écrit les secrets chiffrés de la base au format de
// defuse/php-encryption v2, mode « mot de passe » (Crypto::encryptWithPassword), avec
// APP_SECRET comme mot de passe. Les mots de passe des serveurs
// et utilisateurs SQL sont chiffrés ainsi.
//
// Format (classes Core, Crypto et KeyOrPassword de la bibliothèque), en hexadécimal :
//
//	DE F5 02 00 | sel (32) | IV (16) | AES-256-CTR(texte) | HMAC-SHA256 (32)
//
// prékey = PBKDF2-SHA256(SHA256(mot de passe), sel, 100 000 itérations, 32 octets)
// akey = HKDF-SHA256(prékey, 32, "DefusePHP|V2|KeyForAuthentication", sel)
// ekey = HKDF-SHA256(prékey, 32, "DefusePHP|V2|KeyForEncryption", sel)
// Le HMAC (clé akey) porte sur tout ce qui précède. Le format « legacy » (v1) n'est pas
// lu : le panneau n'a jamais produit que du v2.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
)

const (
	headerSize = 4
	saltSize   = 32
	ivSize     = 16
	macSize    = 32
	keySize    = 32
	minSize    = headerSize + saltSize + ivSize + macSize // 84, Core::MINIMUM_CIPHERTEXT_SIZE
)

// iterations : fixé par le format. Variable et non constante pour les seuls essais qui chiffrent
// des centaines de mots de passe (internal/sitestaging) ; rien dans le programme ne la change.
var iterations = 100000

var version = []byte{0xDE, 0xF5, 0x02, 0x00}

const (
	infoEncryption     = "DefusePHP|V2|KeyForEncryption"
	infoAuthentication = "DefusePHP|V2|KeyForAuthentication"
)

// ErrInvalid regroupe toutes les causes d'échec du déchiffrement (encodage, en-tête,
// longueur, HMAC). Le message ne dit rien du contenu ni du secret.
var ErrInvalid = errors.New("secret chiffré illisible (données altérées ou APP_SECRET différent)")

// Cipher chiffre et déchiffre avec un APP_SECRET donné.
type Cipher struct {
	password []byte
	rand     io.Reader
}

// New renvoie un Cipher. Un secret vide est refusé (le PHP l'acceptait silencieusement).
func New(appSecret []byte) (*Cipher, error) {
	if len(appSecret) == 0 {
		return nil, errors.New("APP_SECRET vide")
	}
	return &Cipher{password: append([]byte(nil), appSecret...), rand: rand.Reader}, nil
}

// deriveKeys dérive les clés d'authentification et de chiffrement (PBKDF2, comme Defuse).
func deriveKeys(password, salt []byte) (akey, ekey []byte, err error) {
	prehash := sha256.Sum256(password)
	prekey, err := pbkdf2.Key(sha256.New, string(prehash[:]), salt, iterations, keySize)
	if err != nil {
		return nil, nil, err
	}
	if akey, err = hkdf.Key(sha256.New, prekey, salt, infoAuthentication, keySize); err != nil {
		return nil, nil, err
	}
	if ekey, err = hkdf.Key(sha256.New, prekey, salt, infoEncryption, keySize); err != nil {
		return nil, nil, err
	}
	return akey, ekey, nil
}

func aesCTR(key, iv, in []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(in))
	cipher.NewCTR(block, iv).XORKeyStream(out, in)
	return out, nil
}

// Encrypt chiffre plaintext et renvoie la forme hexadécimale (comme encryptWithPassword
// avec $raw_binary = false).
func (c *Cipher) Encrypt(plaintext string) (string, error) {
	buf := make([]byte, saltSize+ivSize)
	if _, err := io.ReadFull(c.rand, buf); err != nil {
		return "", err
	}
	salt, iv := buf[:saltSize], buf[saltSize:]
	akey, ekey, err := deriveKeys(c.password, salt)
	if err != nil {
		return "", err
	}
	body, err := aesCTR(ekey, iv, []byte(plaintext))
	if err != nil {
		return "", err
	}
	msg := make([]byte, 0, minSize+len(body))
	msg = append(msg, version...)
	msg = append(msg, salt...)
	msg = append(msg, iv...)
	msg = append(msg, body...)
	mac := hmac.New(sha256.New, akey)
	mac.Write(msg)
	msg = mac.Sum(msg)
	return hex.EncodeToString(msg), nil
}

// Decrypt déchiffre une valeur produite par Encrypt ou par la bibliothèque PHP defuse.
// Toute erreur est ErrInvalid.
func (c *Cipher) Decrypt(ciphertextHex string) (string, error) {
	msg, err := hex.DecodeString(ciphertextHex)
	if err != nil || len(msg) < minSize {
		return "", ErrInvalid
	}
	if !hmac.Equal(msg[:headerSize], version) {
		return "", ErrInvalid
	}
	salt := msg[headerSize : headerSize+saltSize]
	iv := msg[headerSize+saltSize : headerSize+saltSize+ivSize]
	body := msg[headerSize+saltSize+ivSize : len(msg)-macSize]
	tag := msg[len(msg)-macSize:]
	akey, ekey, err := deriveKeys(c.password, salt)
	if err != nil {
		return "", ErrInvalid
	}
	mac := hmac.New(sha256.New, akey)
	mac.Write(msg[:len(msg)-macSize])
	if !hmac.Equal(mac.Sum(nil), tag) {
		return "", ErrInvalid
	}
	plain, err := aesCTR(ekey, iv, body)
	if err != nil {
		return "", ErrInvalid
	}
	return string(plain), nil
}
