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
	// Prefix : préfixe du compte Unix, des bases et des utilisateurs SQL (« _ » est interdit dans
	// les noms SQL).
	Prefix = "staging-"
	// DomainPrefix : étiquette ajoutée devant le domaine.
	DomainPrefix = "staging."
)

// Longueurs maximales des noms préfixés : compte Linux ; nom de base accepté par les scripts
// d'export et d'import PostgreSQL (le rôle propriétaire y ajoute un suffixe) ; utilisateur de
// MySQL 8.
const (
	MaxAccount  = 32
	MaxDatabase = 56
	MaxSQLUser  = 32
	maxDomain   = 128
)

// ErrTooLong : nom trop long une fois préfixé. Jamais raccourci en silence.
var ErrTooLong = errors.New("name too long once prefixed")

// MsgReserved : message des formulaires pour un nom réservé.
const MsgReserved = "Names starting with \"staging-\" are reserved for staging sites."

// Reserved : nom de compte, de base ou d'utilisateur SQL réservé aux Staging.
func Reserved(name string) bool { return strings.HasPrefix(strings.ToLower(name), Prefix) }

// Domain : domaine du Staging. « example.com » et « www.example.com » donnent
// « staging.example.com », « blog.example.com » donne « staging.blog.example.com ».
func Domain(production string) (string, error) {
	parts, err := psl.Resolve(production)
	if err != nil {
		return "", err
	}
	if parts.RegistrableDomain == "" {
		return "", fmt.Errorf("domain %q: no registrable domain", production)
	}
	base := production
	if parts.Subdomain == "www" {
		base = parts.RegistrableDomain
	}
	d := DomainPrefix + base
	if len(d) > maxDomain {
		return "", fmt.Errorf("domain %s: %w (%d characters at most)", d, ErrTooLong, maxDomain)
	}
	return d, nil
}

// Account : compte Unix du Staging.
func Account(production string) (string, error) { return prefixed("site user", production, MaxAccount) }

// Database : base du Staging.
func Database(production string) (string, error) {
	return prefixed("database", production, MaxDatabase)
}

// SQLUser : utilisateur SQL du Staging.
func SQLUser(production string) (string, error) {
	return prefixed("database user", production, MaxSQLUser)
}

func prefixed(what, name string, limit int) (string, error) {
	n := Prefix + name
	if len(n) > limit {
		return "", fmt.Errorf("%s %s: %w (%d characters at most)", what, n, ErrTooLong, limit)
	}
	return n, nil
}
