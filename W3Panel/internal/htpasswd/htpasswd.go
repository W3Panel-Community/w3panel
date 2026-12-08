// Package htpasswd produit les fichiers de mots de passe de la basic auth nginx
// (/etc/nginx/basic-auth/<domaine>). Les mots de passe sont hachés en SHA-512 crypt
// (« $6$ », crypt(3) de la glibc et de libxcrypt, lu par nginx via crypt()) avec un sel
// aléatoire. Le PHP utilisait crypt($mot_de_passe, base64($mot_de_passe)) : DES
// traditionnel, mot de passe tronqué à 8 caractères et sel déduit du mot de passe.
//
// SHA-512 crypt plutôt que bcrypt : nginx calcule le hachage à chaque requête
// authentifiée (pas de cache) ; bcrypt coûterait des dizaines de millisecondes de
// processeur par requête, SHA-512 crypt (5000 tours) environ une milliseconde.
package htpasswd

import (
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"strconv"
	"strings"
)

const (
	prefix       = "$6$"
	defaultRound = 5000
	saltChars    = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// Hash renvoie le hachage SHA-512 crypt de password avec un sel aléatoire de 16 caractères.
func Hash(password string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	for i, v := range b {
		salt[i] = saltChars[int(v)%len(saltChars)]
	}
	return Crypt(password, prefix+string(salt))
}

// IsHash : valeur déjà hachée en SHA-512 crypt.
func IsHash(s string) bool { return strings.HasPrefix(s, prefix) && strings.Count(s, "$") >= 3 }

// Crypt : crypt(3) SHA-512 (spécification d'Ulrich Drepper) pour un réglage
// « $6$[rounds=N$]sel » ; le sel est limité à 16 caractères et N ramené entre 1000 et
// 999999999. Erreur si le réglage ne commence pas par « $6$ » ou si N est illisible.
func Crypt(password, setting string) (string, error) {
	if !strings.HasPrefix(setting, prefix) {
		return "", errors.New("réglage SHA-512 crypt attendu")
	}
	rest := setting[len(prefix):]
	rounds, customRounds := defaultRound, false
	if strings.HasPrefix(rest, "rounds=") {
		end := strings.IndexByte(rest, '$')
		if end < 0 {
			return "", errors.New("réglage rounds invalide")
		}
		n, err := strconv.Atoi(rest[len("rounds="):end])
		if err != nil {
			return "", errors.New("réglage rounds invalide")
		}
		rounds, customRounds = min(max(n, 1000), 999999999), true
		rest = rest[end+1:]
	}
	salt := rest
	if i := strings.IndexByte(salt, '$'); i >= 0 {
		salt = salt[:i]
	}
	if len(salt) > 16 {
		salt = salt[:16]
	}
	p, s := []byte(password), []byte(salt)

	b := sha512.New()
	b.Write(p)
	b.Write(s)
	b.Write(p)
	sumB := b.Sum(nil)

	a := sha512.New()
	a.Write(p)
	a.Write(s)
	for i := len(p); i > 0; i -= 64 {
		a.Write(sumB[:min(i, 64)])
	}
	for i := len(p); i > 0; i >>= 1 {
		if i&1 != 0 {
			a.Write(sumB)
		} else {
			a.Write(p)
		}
	}
	sumA := a.Sum(nil)

	dp := sha512.New()
	for range len(p) {
		dp.Write(p)
	}
	sumDP := dp.Sum(nil)
	pBytes := make([]byte, 0, len(p))
	for i := len(p); i > 0; i -= 64 {
		pBytes = append(pBytes, sumDP[:min(i, 64)]...)
	}

	ds := sha512.New()
	for range 16 + int(sumA[0]) {
		ds.Write(s)
	}
	sumDS := ds.Sum(nil)
	sBytes := sumDS[:len(s)]

	c := sumA
	for i := 0; i < rounds; i++ {
		h := sha512.New()
		if i&1 != 0 {
			h.Write(pBytes)
		} else {
			h.Write(c)
		}
		if i%3 != 0 {
			h.Write(sBytes)
		}
		if i%7 != 0 {
			h.Write(pBytes)
		}
		if i&1 != 0 {
			h.Write(c)
		} else {
			h.Write(pBytes)
		}
		c = h.Sum(nil)
	}

	var out strings.Builder
	out.WriteString(prefix)
	if customRounds {
		out.WriteString("rounds=" + strconv.Itoa(rounds) + "$")
	}
	out.WriteString(salt)
	out.WriteByte('$')
	enc := func(b2, b1, b0 byte, n int) {
		w := uint(b2)<<16 | uint(b1)<<8 | uint(b0)
		for ; n > 0; n-- {
			out.WriteByte(saltChars[w&0x3f])
			w >>= 6
		}
	}
	order := [][3]int{{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4}, {47, 5, 26}, {6, 27, 48}, {28, 49, 7}, {50, 8, 29},
		{9, 30, 51}, {31, 52, 10}, {53, 11, 32}, {12, 33, 54}, {34, 55, 13}, {56, 14, 35}, {15, 36, 57}, {37, 58, 16}, {59, 17, 38},
		{18, 39, 60}, {40, 61, 19}, {62, 20, 41}}
	for _, o := range order {
		enc(c[o[0]], c[o[1]], c[o[2]], 4)
	}
	enc(0, 0, c[63], 2)
	return out.String(), nil
}

// Line : ligne « utilisateur:hachage » du fichier.
func Line(user, hash string) string { return user + ":" + hash }
