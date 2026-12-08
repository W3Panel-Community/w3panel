package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP : HMAC-SHA1, pas de 30 s, 6 chiffres, secret base32 de 16 caractères, tolérance
// de ±2 pas.
const (
	TOTPPeriod       = 30
	TOTPDigits       = 6
	TOTPWindow       = 2
	TOTPSecretLength = 16 // User::MFA_SECRET_LENGTH
)

const base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// NewTOTPSecret produit un secret comme MfaAuthenticator::createSecret : chaque octet
// aléatoire réduit à 5 bits (& 31) donne un caractère base32.
func NewTOTPSecret() (string, error) {
	buf := make([]byte, TOTPSecretLength)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, TOTPSecretLength)
	for i, b := range buf {
		out[i] = base32Alphabet[b&31]
	}
	return string(out), nil
}

// TimeSlice renvoie le pas de temps de t (floor(time() / 30)).
func TimeSlice(t time.Time) int64 { return t.Unix() / TOTPPeriod }

// decodeSecret décode un secret TOTP en base32 majuscule ; les « = » de fin sont ignorés.
func decodeSecret(secret string) ([]byte, error) {
	s := strings.TrimRight(secret, "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("secret TOTP invalide")
	}
	return key, nil
}

// TOTPCode calcule le code d'un pas de temps (MfaAuthenticator::getCode).
func TOTPCode(secret string, slice int64) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(slice))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000), nil
}

// VerifyTOTP vérifie code dans la fenêtre ±2 pas autour de now. lastSlice est le dernier
// pas déjà accepté pour ce compte (0 si aucun) : un pas inférieur ou égal est refusé
// (anti-rejeu, absent du PHP : S8). Renvoie le pas accepté.
func VerifyTOTP(secret, code string, now time.Time, lastSlice int64) (int64, bool) {
	if len(code) != TOTPDigits {
		return 0, false
	}
	cur := TimeSlice(now)
	matched := int64(0)
	ok := false
	// Parcours complet de la fenêtre (durée constante), on retient le pas le plus récent.
	for i := int64(-TOTPWindow); i <= TOTPWindow; i++ {
		want, err := TOTPCode(secret, cur+i)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && cur+i > lastSlice {
			matched, ok = cur+i, true
		}
	}
	return matched, ok
}

// TOTPURI renvoie l'URI d'enrôlement otpauth:// (MfaAuthenticator::getQrCodeLink). Le
// libellé est encodé (le PHP l'insérait brut).
func TOTPURI(secret, accountName, issuer string) string {
	return fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s", url.PathEscape(accountName), secret, url.QueryEscape(issuer))
}
