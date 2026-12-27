// Package stagingname : noms d'un site de Staging (G-451, todo_deploiement-git-staging.md, §3).
// Ils sont calculés depuis ceux de la production, jamais saisis. Paquet feuille : sitecreate et
// databases y lisent le préfixe qu'ils refusent partout ailleurs.
package stagingname

import (
	"errors"
	"fmt"
	"strings"

	"w3panel/internal/psl"
)

const (
	// Prefix : préfixe du compte Unix, des bases, des utilisateurs SQL (« _ » est interdit dans
	// les noms SQL) et du sous-domaine.
	Prefix = "staging-"
	// bareLabel : étiquette ajoutée devant un domaine nu.
	bareLabel = "staging."
)

// Longueurs maximales des noms préfixés : compte Linux ; nom de base accepté par les scripts
// d'export et d'import PostgreSQL (le rôle propriétaire y ajoute un suffixe) ; utilisateur de
// MySQL 8.
const (
	MaxAccount  = 32
	MaxDatabase = 56
	MaxSQLUser  = 32
	maxDomain   = 128
	maxLabel    = 63 // étiquette DNS
)

// ErrTooLong : nom trop long une fois préfixé. Jamais raccourci en silence.
var ErrTooLong = errors.New("name too long once prefixed")

// TooLongError : ErrTooLong, avec le nom refusé et la longueur permise.
type TooLongError struct {
	Name  string
	Limit int
}

func (e *TooLongError) Error() string {
	return fmt.Sprintf("%s: %v (%d characters at most)", e.Name, ErrTooLong, e.Limit)
}

func (e *TooLongError) Is(target error) bool { return target == ErrTooLong }

// MsgReserved : message des formulaires pour un nom réservé.
const MsgReserved = "Names starting with \"staging-\" are reserved for staging sites."

// Reserved : nom de compte, de base ou d'utilisateur SQL réservé aux Staging.
func Reserved(name string) bool { return strings.HasPrefix(strings.ToLower(name), Prefix) }

// Domain : domaine du Staging. « blog.example.com » donne « staging-blog.example.com » (G-455).
// « example.com » et « www.example.com » donnent « staging.example.com » : « staging-example.com »
// serait un autre nom de domaine, que le client ne possède pas.
func Domain(production string) (string, error) {
	parts, err := psl.Resolve(production)
	if err != nil {
		return "", err
	}
	if parts.RegistrableDomain == "" {
		return "", fmt.Errorf("domain %q: no registrable domain", production)
	}
	d := Prefix + production
	if parts.Subdomain == "" || parts.Subdomain == "www" {
		d = bareLabel + parts.RegistrableDomain
	}
	if label, _, _ := strings.Cut(d, "."); len(label) > maxLabel {
		return "", &TooLongError{Name: label, Limit: maxLabel}
	}
	if len(d) > maxDomain {
		return "", &TooLongError{Name: d, Limit: maxDomain}
	}
	return d, nil
}

// Account : compte Unix du Staging.
func Account(production string) (string, error) { return prefixed(production, MaxAccount) }

// Database : base du Staging.
func Database(production string) (string, error) {
	return prefixed(production, MaxDatabase)
}

// SQLUser : utilisateur SQL du Staging.
func SQLUser(production string) (string, error) {
	return prefixed(production, MaxSQLUser)
}

func prefixed(name string, limit int) (string, error) {
	n := Prefix + name
	if len(n) > limit {
		return "", &TooLongError{Name: n, Limit: limit}
	}
	return n, nil
}
