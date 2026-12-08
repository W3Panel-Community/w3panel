// Package versioncheck : bouton « Update available » du pied de page de l'administration
// (AppController::checkAppVersion).
//
// Le PHP interrogeait le service de versions de l'éditeur (chemin /v2, ou /v2-test sur le
// canal « test »), TLS non vérifié, et comparait la réponse à sa propre version. Ce service
// n'est pas utilisé (ADR-010) et sa version n'a pas de sens pour W3Panel : sans adresse
// configurée (app.version_check_url), aucune requête n'est faite et la route répond toujours {}.
package versioncheck

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// TTL : durée de conservation d'une réponse, échec compris (cache de 3600 s du PHP).
const TTL = time.Hour

// Timeout : délai d'une requête (HTTP_CLIENT_TIMEOUT du PHP).
const Timeout = 10 * time.Second

var versionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)

// Checker interroge une adresse qui rend la dernière version en texte brut.
type Checker struct {
	// URL : adresse interrogée ; vide : contrôle désactivé. « -test » est ajouté sur le
	// canal de publication « test », comme le PHP.
	URL  string
	HTTP *http.Client
	Now  func() time.Time

	mu      sync.Mutex
	cache   map[string]entry
	inUse   map[string]chan struct{}
	fetched int // nombre de requêtes faites (tests)
}

// entry : résultat mis en cache pour une adresse (version, "" en cas d'échec) et heure de
// la requête.
type entry struct {
	version string
	at      time.Time
}

// now renvoie l'heure courante (horloge du test si fournie).
func (c *Checker) now() time.Time {
	if c.Now == nil {
		return time.Now()
	}
	return c.Now()
}

// Enabled indique si une adresse est configurée.
func (c *Checker) Enabled() bool { return c != nil && c.URL != "" }

// Latest : dernière version publiée sur ce canal ("" si désactivé, injoignable, réponse
// invalide ou ctx annulé pendant l'attente d'une requête en cours). Une seule requête à la
// fois par adresse ; résultat, échec compris, gardé TTL.
func (c *Checker) Latest(ctx context.Context, channel string) string {
	if !c.Enabled() {
		return ""
	}
	url := c.URL
	if channel == "test" {
		url += "-test"
	}
	for {
		c.mu.Lock()
		if e, ok := c.cache[url]; ok && c.now().Sub(e.at) < TTL {
			c.mu.Unlock()
			return e.version
		}
		if wait, busy := c.inUse[url]; busy {
			c.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return ""
			}
		}
		if c.inUse == nil {
			c.inUse, c.cache = map[string]chan struct{}{}, map[string]entry{}
		}
		done := make(chan struct{})
		c.inUse[url] = done
		c.fetched++
		c.mu.Unlock()

		v := c.fetch(url)
		c.mu.Lock()
		c.cache[url] = entry{version: v, at: c.now()}
		delete(c.inUse, url)
		close(done)
		c.mu.Unlock()
		return v
	}
}

// fetch : GET de l'adresse (délai propre, indépendant de la requête de la page pour que le
// résultat profite aux suivantes). Renvoie les 256 premiers octets sans espaces s'ils
// forment une version (versionRe) et que le code est 200, sinon "".
func (c *Checker) fetch(url string) string {
	ctx, cancel := context.WithTimeout(context.Background(), Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "W3Panel")
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: Timeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	v := strings.TrimSpace(string(b))
	if !versionRe.MatchString(v) {
		return ""
	}
	return v
}

// UpdateAvailable : latest est plus récente que current (version_compare > 0) ; faux si
// l'une est vide.
func UpdateAvailable(latest, current string) bool {
	return latest != "" && current != "" && Compare(latest, current) > 0
}

// --- version_compare de PHP ---------------------------------------------------------------
// Transcription de ext/standard/versioning.c, vérifiée contre PHP (TestCompareMatchesPHP).

// isDigit indique si c est un chiffre ASCII.
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// isAlnum indique si c est une lettre ou un chiffre ASCII.
func isAlnum(c byte) bool { return isDigit(c) || (c|0x20 >= 'a' && c|0x20 <= 'z') }

// canonical : php_canonicalize_version. Le premier caractère est recopié tel quel ; ensuite
// « - », « _ », « + » et tout caractère non alphanumérique deviennent « . » (jamais deux de
// suite), et un « . » est inséré entre un chiffre et un caractère qui n'en est pas un.
func canonical(v string) string {
	if v == "" {
		return ""
	}
	q := []byte{v[0]}
	lp := v[0]
	dig := func(c byte) bool { return isDigit(c) }
	ndig := func(c byte) bool { return !isDigit(c) && c != '.' }
	for i := 1; i < len(v); i++ {
		p := v[i]
		last := q[len(q)-1]
		switch {
		case p == '-' || p == '_' || p == '+':
			if last != '.' {
				q = append(q, '.')
			}
		case (ndig(lp) && dig(p)) || (dig(lp) && ndig(p)):
			if last != '.' {
				q = append(q, '.')
			}
			q = append(q, p)
		case !isAlnum(p):
			if last != '.' {
				q = append(q, '.')
			}
		default:
			q = append(q, p)
		}
		lp = p
	}
	return string(q)
}

// specialOrder : compare_special_version_forms (préfixe ; forme inconnue : -1).
func specialOrder(s string) int {
	for _, f := range []struct {
		prefix string
		order  int
	}{{"dev", 0}, {"alpha", 1}, {"a", 1}, {"beta", 2}, {"b", 2}, {"RC", 3}, {"rc", 3}, {"#", 4}, {"pl", 5}, {"p", 5}} {
		if strings.HasPrefix(s, f.prefix) {
			return f.order
		}
	}
	return -1
}

// signOf renvoie -1, 0 ou 1 selon le signe de n.
func signOf(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// leadingInt : strtol en base 10 (chiffres de tête, borné comme LONG_MAX).
func leadingInt(s string) int64 {
	var n int64
	for i := 0; i < len(s) && isDigit(s[i]); i++ {
		d := int64(s[i] - '0')
		if n > (1<<63-1-d)/10 {
			return 1<<63 - 1
		}
		n = n*10 + d
	}
	return n
}

// firstByte renvoie le premier octet de la chaîne (0 si vide).
func firstByte(s string) byte {
	if s == "" {
		return 0
	}
	return s[0]
}

// Compare : version_compare($a, $b) de PHP (-1, 0, 1).
func Compare(a, b string) int {
	if a == "" || b == "" {
		switch {
		case a == "" && b == "":
			return 0
		case a != "":
			return 1
		}
		return -1
	}
	v1, v2 := a, b
	if a[0] != '#' {
		v1 = canonical(a)
	}
	if b[0] != '#' {
		v2 = canonical(b)
	}
	p1, p2 := v1, v2
	more1, more2 := true, true
	compare := 0
	for p1 != "" && p2 != "" && more1 && more2 {
		s1, rest1, has1 := strings.Cut(p1, ".")
		s2, rest2, has2 := strings.Cut(p2, ".")
		more1, more2 = has1, has2
		d1, d2 := isDigit(firstByte(s1)), isDigit(firstByte(s2))
		switch {
		case d1 && d2:
			x, y := leadingInt(s1), leadingInt(s2)
			switch {
			case x < y:
				compare = -1
			case x > y:
				compare = 1
			default:
				compare = 0
			}
		case !d1 && !d2:
			compare = signOf(specialOrder(s1) - specialOrder(s2))
		case d1:
			compare = signOf(specialOrder("#N#") - specialOrder(s2))
		default:
			compare = signOf(specialOrder(s1) - specialOrder("#N#"))
		}
		if compare != 0 {
			break
		}
		if has1 {
			p1 = rest1
		}
		if has2 {
			p2 = rest2
		}
	}
	// Un reste vide (séparateur final : « 2.0. », « 1.2- ») ne compte pas, comme le
	// montre PHP.
	if compare == 0 {
		switch {
		case more1 && p1 != "":
			if isDigit(firstByte(p1)) {
				compare = 1
			} else {
				compare = Compare(p1, "#N#")
			}
		case more2 && p2 != "":
			if isDigit(firstByte(p2)) {
				compare = -1
			} else {
				compare = Compare("#N#", p2)
			}
		}
	}
	return compare
}
