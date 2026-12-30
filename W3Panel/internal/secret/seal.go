package secret

import (
	"errors"
	"strings"
)

// Prefix marque, dans une colonne ou un réglage, une valeur chiffrée (« enc: » puis la forme
// hexadécimale de Encrypt). Sans lui, la valeur est en clair : écrite par une version qui ne la
// chiffrait pas encore. Aucune valeur en clair de ces champs ne peut commencer ainsi (PEM,
// base32, jetons au format contrôlé, JSON).
const Prefix = "enc:"

// ErrUnavailable : pas de secret applicatif (fichier illisible). À ne pas confondre avec
// ErrInvalid (le secret est là, mais ne déchiffre pas cette valeur) : ici rien ne permet de dire
// que la valeur est perdue, elle ne doit pas être remplacée.
var ErrUnavailable = errors.New("secret applicatif indisponible : valeur ni chiffrée ni déchiffrée")

// Sealed dit si stored est une valeur chiffrée par Seal.
func Sealed(stored string) bool { return strings.HasPrefix(stored, Prefix) }

// Seal chiffre plain pour l'enregistrer. Une valeur vide reste vide ; sans chiffreur (c nil) :
// ErrUnavailable, jamais un enregistrement en clair.
func Seal(c *Cipher, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if c == nil {
		return "", ErrUnavailable
	}
	enc, err := c.Encrypt(plain)
	if err != nil {
		return "", err
	}
	return Prefix + enc, nil
}

// Open rend la valeur enregistrée : telle quelle si elle est en clair, déchiffrée sinon.
// ErrUnavailable sans chiffreur, ErrInvalid si le secret applicatif n'est pas celui qui l'a
// chiffrée. Chaque déchiffrement coûte plusieurs dizaines de millisecondes (PBKDF2) : n'ouvrir
// une valeur qu'au moment de s'en servir, pas à chaque lecture de ligne.
func Open(c *Cipher, stored string) (string, error) {
	enc, ok := strings.CutPrefix(stored, Prefix)
	if !ok {
		return stored, nil
	}
	if c == nil {
		return "", ErrUnavailable
	}
	return c.Decrypt(enc)
}
