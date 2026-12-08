// Package auth regroupe les primitives d'authentification : mots de passe, TOTP,
// limitation des tentatives.
package auth

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// Longueur maximale admise d'un mot de passe.
const maxPasswordLength = 4096

// Paramètres Argon2id des nouveaux hachages (m=64 Mio, t=4, p=1).
const (
	argonMemoryKiB = 64 * 1024
	argonTime      = 4
	argonThreads   = 1
	argonKeyLen    = 32
	argonSaltLen   = 16
)

// hashSlots borne les calculs de hachage simultanés (Argon2id : 64 Mio chacun ; bcrypt) :
// des centaines de connexions parallèles saturaient la mémoire et faisaient tuer le panneau
// (audit AM-1). Les requêtes en surplus attendent leur tour.
var hashSlots = make(chan struct{}, max(2, runtime.NumCPU()))

// ErrUnsupportedHash : format de hachage inconnu (refusé, jamais comparé en clair).
var ErrUnsupportedHash = errors.New("format de hachage de mot de passe non pris en charge")

// VerifyPassword vérifie plain contre un hachage produit par le PHP (hacheur
// « auto » : bcrypt $2y$, ou Argon2id de sodium) ou par HashPassword. needsRehash est
// vrai si le hachage n'est pas un Argon2id aux paramètres courants (ADR-008 : réécriture
// à la connexion réussie).
//
// Règles :
// mot de passe vide ou de plus de 4 096 octets refusé ; pour bcrypt, un mot de passe de
// plus de 72 octets ou contenant NUL est d'abord remplacé par base64(sha512(mot de passe)).
func VerifyPassword(hash, plain string) (ok, needsRehash bool, err error) {
	if plain == "" || len(plain) > maxPasswordLength {
		return false, false, nil
	}
	hashSlots <- struct{}{}
	defer func() { <-hashSlots }()
	switch {
	case strings.HasPrefix(hash, "$2"):
		p := plain
		if len(p) > 72 || strings.ContainsRune(p, 0) {
			sum := sha512.Sum512([]byte(p))
			p = base64.StdEncoding.EncodeToString(sum[:])
		}
		err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(p))
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return false, false, nil
		}
		if err != nil {
			return false, false, fmt.Errorf("hachage bcrypt invalide : %w", err)
		}
		return true, true, nil
	case strings.HasPrefix(hash, "$argon2id$"):
		params, salt, key, err := parseArgon2id(hash)
		if err != nil {
			return false, false, err
		}
		got := argon2.IDKey([]byte(plain), salt, params.time, params.memory, params.threads, uint32(len(key)))
		if subtle.ConstantTimeCompare(got, key) != 1 {
			return false, false, nil
		}
		current := params.time == argonTime && params.memory == argonMemoryKiB && params.threads == argonThreads
		return true, !current, nil
	}
	return false, false, ErrUnsupportedHash
}

// HashPassword produit un hachage Argon2id au format PHC, lisible par password_verify et
// sodium_crypto_pwhash_str_verify du PHP ; erreur si plain est vide ou dépasse 4 096 octets.
func HashPassword(plain string) (string, error) {
	if plain == "" || len(plain) > maxPasswordLength {
		return "", errors.New("mot de passe vide ou trop long")
	}
	hashSlots <- struct{}{}
	defer func() { <-hashSlots }()
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(plain), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyLen)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemoryKiB, argonTime, argonThreads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// argonParams sont les paramètres Argon2 lus dans une empreinte de mot de passe.
type argonParams struct {
	memory  uint32
	time    uint32
	threads uint8
}

// parseArgon2id lit $argon2id$v=19$m=…,t=…,p=…$sel$clé (base64 sans remplissage).
func parseArgon2id(hash string) (argonParams, []byte, []byte, error) {
	var p argonParams
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return p, nil, nil, ErrUnsupportedHash
	}
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return p, nil, nil, ErrUnsupportedHash
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return p, nil, nil, ErrUnsupportedHash
		}
		switch k {
		case "m":
			p.memory = uint32(n)
		case "t":
			p.time = uint32(n)
		case "p":
			if n > 255 {
				return p, nil, nil, ErrUnsupportedHash
			}
			p.threads = uint8(n)
		default:
			return p, nil, nil, ErrUnsupportedHash
		}
	}
	// Bornes : évite qu'un hachage forgé en base ne bloque le serveur (mémoire, durée).
	if p.memory < 8 || p.memory > 1<<20 || p.time < 1 || p.time > 16 || p.threads < 1 {
		return p, nil, nil, ErrUnsupportedHash
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	key, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(key) < 16 || len(key) > 64 {
		return p, nil, nil, ErrUnsupportedHash
	}
	return p, salt, key, nil
}
