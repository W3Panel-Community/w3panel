// Package routes contient la table des 118 routes du panneau (table.go, générée à
// l'origine depuis le config/routes.yaml du PHP, tenue à la main depuis) et la
// génération d'URL (fonction path() des gabarits).
package routes

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Route est une entrée de la table.
type Route struct {
	Name       string
	Path       string // syntaxe identique aux motifs de http.ServeMux : /site/{domainName}
	Controller string // nom du contrôleur (référence)
}

var byName = func() map[string]Route {
	m := make(map[string]Route, len(table))
	for _, r := range table {
		m[r.Name] = r
	}
	return m
}()

// All renvoie une copie de toutes les routes, dans l'ordre de routes.yaml.
func All() []Route { return append([]Route(nil), table...) }

// Get renvoie une route par son nom.
func Get(name string) (Route, bool) {
	r, ok := byName[name]
	return r, ok
}

// Path génère l'URL relative d'une route. Les paramètres du chemin sont encodés par
// encodeSegment ; un paramètre absent ou nil, une valeur vide ou contenant « / » est refusé
// (exigence par défaut [^/]+). Les autres paramètres non nil forment la chaîne de requête
// (RFC 3986, caractères de queryDecoded en clair), triés par clé.
func Path(name string, params map[string]any) (string, error) {
	r, ok := byName[name]
	if !ok {
		return "", fmt.Errorf("route inconnue : %s", name)
	}
	return pathFor(r.Path, params)
}

// pathFor remplit les paramètres du motif de route et ajoute les autres en chaîne de requête.
func pathFor(pattern string, params map[string]any) (string, error) {
	name := pattern
	used := map[string]bool{}
	var b strings.Builder
	p := pattern
	for {
		i := strings.IndexByte(p, '{')
		if i < 0 {
			b.WriteString(p)
			break
		}
		j := strings.IndexByte(p[i:], '}')
		if j < 0 {
			return "", fmt.Errorf("route %s : motif invalide", name)
		}
		b.WriteString(p[:i])
		key := p[i+1 : i+j]
		v, ok := params[key]
		if !ok || v == nil {
			return "", fmt.Errorf("route %s : paramètre %q manquant", name, key)
		}
		s := scalarString(v)
		if s == "" || strings.Contains(s, "/") {
			return "", fmt.Errorf("route %s : valeur invalide pour %q", name, key)
		}
		b.WriteString(encodeSegment(s))
		used[key] = true
		p = p[i+j+1:]
	}
	var extra []string
	for k := range params {
		if !used[k] && params[k] != nil {
			extra = append(extra, k)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		q := make([]string, 0, len(extra))
		for _, k := range extra {
			q = append(q, rawURLEncode(k)+"="+rawURLEncode(scalarString(params[k])))
		}
		b.WriteString("?" + queryDecoded.Replace(strings.Join(q, "&")))
	}
	return b.String(), nil
}

// scalarString convertit un paramètre de route en chaîne.
func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "1"
		}
		return "0"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case fmt.Stringer:
		return x.String()
	}
	return fmt.Sprint(v)
}

// rawURLEncode reproduit rawurlencode (RFC 3986 : seuls A-Z a-z 0-9 - _ . ~ restent).
func rawURLEncode(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

// decoded : caractères qu'un segment de chemin laisse en clair après rawURLEncode.
var decoded = strings.NewReplacer("%40", "@", "%3A", ":", "%3B", ";", "%2C", ",", "%3D", "=", "%2B", "+", "%21", "!", "%2A", "*", "%7C", "|")

// queryDecoded : caractères laissés en clair dans la chaîne de requête (« & », « = » et
// « + » restent encodés).
var queryDecoded = strings.NewReplacer("%2F", "/", "%3F", "?", "%40", "@", "%3A", ":", "%21", "!", "%3B", ";", "%2C", ",", "%2A", "*")

// encodeSegment encode un segment de chemin (rawURLEncode puis decoded).
func encodeSegment(s string) string { return decoded.Replace(rawURLEncode(s)) }
