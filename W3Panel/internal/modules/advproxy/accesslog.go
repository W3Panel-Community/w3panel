package advproxy

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Lecteur du journal d'accès d'un proxy avancé (format « w3panel_proxy » de la configuration de
// nginx livrée, §8.5). Chaque ligne finit par le backend qui a servi, son code, son temps de
// réponse et l'état du cache. L'état des backends (lot P2) et celui du cache (lot P3) en sont
// tirés : W3Panel observe les requêtes réelles, il n'interroge pas les backends.

// Attempt : un essai de nginx vers un backend. Une requête rejouée en a plusieurs.
type Attempt struct {
	// Backend : « adresse:port » ; vide quand aucun backend n'a été joint.
	Backend string
	// Status : code du backend, tel que nginx l'écrit : celui de sa réponse, ou 502 (connexion
	// refusée ou coupée) et 504 (délai dépassé) quand il n'a pas répondu ; 0 si nginx n'a rien écrit.
	Status int
	// Duration : temps mis par le backend pour commencer à répondre (en-tête reçu), connexion
	// comprise ; négatif s'il manque. La durée entière d'un WebSocket ou d'un flux n'y est pas.
	Duration time.Duration
}

// Entry : ligne du journal d'accès.
type Entry struct {
	Time time.Time
	// Status : code rendu au visiteur.
	Status   int
	Attempts []Attempt
	// Cache : HIT, MISS, BYPASS, EXPIRED, STALE… ; vide sans cache.
	Cache string
}

// proxyLineRe : date et code du format « w3panel », puis la fin propre à « w3panel_proxy ». Les
// trois listes ne portent ni guillemet ni antislash : nginx ne les tire que de ses variables.
var proxyLineRe = regexp.MustCompile(`^\S+ - \S+ \[([^\]]+)\] "(?:[^"\\]|\\.)*" (\d{3}) .* up="([^"]*)" ust="([^"]*)" urt="([^"]*)" cache="([A-Z-]*)"$`)

// ParseAccessLog : lignes au format « w3panel_proxy », dans l'ordre du journal. Les lignes d'un
// autre format (écrites avant que le site devienne un proxy avancé) sont ignorées.
func ParseAccessLog(content string) []Entry {
	var out []Entry
	for _, line := range strings.Split(content, "\n") {
		m := proxyLineRe.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		e := Entry{Cache: strings.Trim(m[6], "-")}
		e.Time, _ = time.Parse("02/Jan/2006:15:04:05 -0700", m[1])
		e.Status, _ = strconv.Atoi(m[2])
		addrs, codes, times := splitUpstream(m[3]), splitUpstream(m[4]), splitUpstream(m[5])
		for i, a := range addrs {
			at := Attempt{Backend: a, Duration: -1}
			if i < len(codes) {
				at.Status, _ = strconv.Atoi(codes[i])
			}
			if i < len(times) {
				if s, err := strconv.ParseFloat(times[i], 64); err == nil {
					at.Duration = time.Duration(s * float64(time.Second))
				}
			}
			if at.Backend != "" || at.Status != 0 {
				e.Attempts = append(e.Attempts, at)
			}
		}
		out = append(out, e)
	}
	return out
}

// splitUpstream découpe une variable $upstream_* : essais séparés par « , », groupes d'une
// redirection interne par « : ». Une valeur absente s'écrit « - » : rendue vide.
func splitUpstream(v string) []string {
	if v = strings.TrimSpace(v); v == "" || v == "-" {
		return nil
	}
	var out []string
	for _, group := range strings.Split(v, " : ") {
		for _, p := range strings.Split(group, ",") {
			if p = strings.TrimSpace(p); p == "-" {
				p = ""
			}
			out = append(out, p)
		}
	}
	return out
}
