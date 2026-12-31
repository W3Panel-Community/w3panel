package logevents

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Event transforme une entrée brute en événement. Les secrets sont masqués dans le texte entier
// d'abord (un nom et sa valeur sont encore côte à côte), puis dans chaque champ quand le texte a des
// échappements : l'analyse les retire, et ils pouvaient en cacher un. false : rien d'exploitable.
func (s Source) Event(raw Raw) (Event, bool) {
	text, truncated := cut(raw.Text, MaxRaw)
	raw.Text = Mask(Clean(strings.TrimRight(text, "\r\n")))
	if s.parse == nil || strings.TrimSpace(raw.Text) == "" {
		return Event{}, false
	}
	e := Event{Level: Info, Service: s.Service, Category: s.Category, Message: raw.Text, Truncated: truncated}
	if raw.Journal {
		e.Timestamp, e.PID, e.Process, e.Level = raw.Time, raw.PID, raw.Identifier, PriorityLevel(raw.Priority)
		if e.Service == "" {
			e.Service = raw.Identifier
		}
		if e.Service == "" {
			e.Service = strings.TrimSuffix(raw.Unit, ".service")
		}
		if e.Service == "" {
			e.Service = "system"
		}
		e.set("unit", raw.Unit)
		if raw.UID >= 1000 {
			e.set("uid", strconv.Itoa(raw.UID)) // écrit par un compte ordinaire, pas par le service
		}
	}
	if !s.parse(raw, &e) || e.Timestamp.IsZero() {
		return Event{}, false
	}
	e.finish(strings.IndexByte(raw.Text, '\\') >= 0)
	return e, true
}

// finish borne tous les champs. decoded : l'analyse a pu retirer des échappements, les champs sont
// nettoyés et masqués de nouveau ; sinon ce sont des morceaux d'un texte qui l'est déjà.
func (e *Event) finish(decoded bool) {
	field := func(v string, max int) string {
		if decoded {
			v = Mask(Clean(v))
		}
		v, c := cut(v, max)
		e.Truncated = e.Truncated || c
		return v
	}
	e.Timestamp = e.Timestamp.UTC()
	// Message sur une ligne ; la suite va dans la pile.
	if first, rest, ok := strings.Cut(strings.TrimSpace(e.Message), "\n"); ok {
		e.Message = strings.TrimSpace(first)
		e.Stack = strings.Trim(rest+"\n"+e.Stack, "\n")
	}
	e.Message = field(strings.TrimSpace(e.Message), MaxMessage)
	e.Stack = field(e.Stack, MaxStack)
	e.Service, _ = cut(Clean(e.Service), MaxMetaKey)
	e.Process, _ = cut(Clean(e.Process), MaxMetaKey)
	e.Site, _ = cut(Clean(e.Site), 253)
	e.RequestID, _ = cut(Clean(e.RequestID), 128)

	keys := make([]string, 0, len(e.Metadata))
	for k := range e.Metadata {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if len(keys) > MaxMetadata {
		keys, e.Truncated = keys[:MaxMetadata], true
	}
	meta := make(map[string]string, len(keys))
	for _, k := range keys {
		v := e.Metadata[k]
		if secretName(k) {
			v = maskValue(v)
		}
		name, _ := cut(Clean(k), MaxMetaKey)
		meta[name] = field(v, MaxMetaValue)
	}
	e.Metadata = meta
}

// parsePlain : texte sans forme connue ; niveau de journald gardé.
func parsePlain(raw Raw, e *Event) bool {
	switch raw.Identifier {
	case "sudo", "su", "runuser", "login", "systemd-logind", "useradd", "userdel", "usermod", "groupadd", "groupdel", "gpasswd", "chpasswd", "passwd":
		e.Category = CategoryAuth
	}
	return true
}

// --- W3Panel (slog, texte ou JSON) et modules externes ---

func parseSlog(raw Raw, e *Event) bool {
	fields, ok := slogFields(raw.Text)
	if !ok {
		return true // texte libre : message et niveau de journald
	}
	applyFields(fields, e)
	// Ligne d'accès du panneau : « requête » seul ne dit rien dans un tableau.
	if m := e.Metadata; m["méthode"] != "" && m["chemin"] != "" && m["statut"] != "" {
		e.Message = m["méthode"] + " " + m["chemin"] + " " + m["statut"]
	}
	return true
}

// redisRe : « pid:rôle date marque message » ; la marque donne le niveau.
var redisRe = regexp.MustCompile(`(?s)^\d+:[A-Z] \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d\.\d+ ([.\-*#]) (.*)$`)

// parsePanelService : services annexes du panneau (Adminer, ClamAV, relais, Redis des sites).
func parsePanelService(raw Raw, e *Event) bool {
	if m := redisRe.FindStringSubmatch(raw.Text); m != nil {
		e.Message = m[2]
		e.Level = map[string]Level{".": Debug, "-": Debug, "*": Info, "#": Warning}[m[1]]
		return true
	}
	return parseSlog(raw, e)
}

// applyFields : clés de slog. La date reste celle de journald, que le programme ne choisit pas.
func applyFields(fields map[string]string, e *Event) {
	for k, v := range fields {
		switch k {
		case "time", "timestamp":
		case "level":
			if l, ok := ParseLevel(v); ok {
				e.Level = l
			}
		case "msg", "message":
			e.Message = v
		case "request_id":
			e.RequestID = v
		case "stack":
			e.Stack = v
		default:
			e.set(k, v)
		}
	}
}

// slogFields lit une ligne de slog.TextHandler (clé=valeur, valeurs entre guillemets de Go) ou un
// objet JSON. false si la ligne entière n'a pas cette forme, ou n'a ni niveau ni message.
func slogFields(s string) (map[string]string, bool) {
	if strings.HasPrefix(s, "{") {
		return jsonFields(s)
	}
	out := map[string]string{}
	for s != "" {
		k, rest, ok := strings.Cut(s, "=")
		if !ok {
			return nil, false
		}
		if strings.HasPrefix(k, `"`) || k == "" || strings.ContainsAny(k, " \t\n") {
			return nil, false
		}
		var v string
		if strings.HasPrefix(rest, `"`) {
			q, err := strconv.QuotedPrefix(rest)
			if err != nil {
				return nil, false
			}
			v, _ = strconv.Unquote(q)
			rest = rest[len(q):]
		} else {
			i := strings.IndexByte(rest, ' ')
			if i < 0 {
				i = len(rest)
			}
			v, rest = rest[:i], rest[i:]
		}
		out[k] = v
		s = strings.TrimLeft(rest, " ")
	}
	return out, out["level"] != "" && out["msg"] != ""
}

func jsonFields(s string) (map[string]string, bool) {
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if dec.Decode(&obj) != nil {
		return nil, false
	}
	out := map[string]string{}
	for k, v := range obj {
		if sub, ok := v.(map[string]any); ok && k == "metadata" {
			for mk, mv := range sub {
				if _, reserved := obj[mk]; !reserved {
					out[mk] = jsonValue(mv)
				}
			}
			continue
		}
		out[k] = jsonValue(v)
	}
	return out, out["msg"] != "" || out["message"] != ""
}

func jsonValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// parseModule : un module externe peut écrire une ligne JSON aux clés du modèle. Il choisit son
// niveau et son message, pas son service, sa catégorie ni son site.
func parseModule(raw Raw, e *Event) bool {
	id := strings.TrimSuffix(strings.TrimPrefix(raw.Unit, "w3panel-mod-"), ".service")
	if fields, ok := slogFields(raw.Text); ok {
		for _, k := range []string{"service", "category", "site", "source", "unit", "pid", "process", "id"} {
			delete(fields, k)
		}
		applyFields(fields, e)
	}
	e.Service = "module-" + id
	return true
}

// --- nginx ---

var (
	nginxStart = regexp.MustCompile(`^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[[a-z]+\] `)
	nginxRe    = regexp.MustCompile(`(?s)^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[([a-z]+)\] (?:(\d+)#\d+: )?(?:\*(\d+) )?(.*)$`)
	nginxField = regexp.MustCompile(`, (client|server|request|upstream|host|referrer): ("[^"]*"|[^,]*)`)
)

// nginxReopenRe : à chaque rotation, les processus de travail (www-data) essaient de rouvrir les
// journaux des sites, dans des dossiers qui leur sont fermés, et gardent le fichier que le maître
// (root) a ouvert. nginx l'écrit en « emerg », deux fois par site et par nuit, sans conséquence. Le
// maître ne reçoit jamais ce refus : une vraie panne au démarrage a un autre message.
var nginxReopenRe = regexp.MustCompile(`^open\(\) "/var/log/w3panel/nginx/[^"]+" failed \(13: Permission denied\)$`)

func parseNginx(raw Raw, e *Event) bool {
	m := nginxRe.FindStringSubmatch(raw.Text)
	if m == nil {
		return raw.Journal
	}
	if !raw.Journal {
		t, err := time.ParseInLocation("2006/01/02 15:04:05", m[1], raw.loc())
		if err != nil {
			return false
		}
		e.Timestamp = t
	}
	// Le niveau est celui du texte : systemd transmet tout ce que nginx écrit en « info ».
	if l, ok := ParseLevel(m[2]); ok {
		e.Level = l
	}
	e.PID, _ = strconv.Atoi(m[3])
	e.set("connection", m[4])
	e.Message = m[5]
	if nginxReopenRe.MatchString(m[5]) {
		e.Level = Info
	}
	if i := strings.Index(m[5], ", client: "); i >= 0 {
		e.Message = m[5][:i]
		for _, f := range nginxField.FindAllStringSubmatch(m[5][i:], -1) {
			if v := strings.Trim(f[2], `"`); e.Metadata[f[1]] == "" {
				e.set(f[1], v)
			}
		}
		if s := e.Metadata["server"]; s != "" && s != "_" {
			e.Site = s
		}
	}
	return true
}

// --- PHP ---

var (
	phpStart = regexp.MustCompile(`^\[\d\d-[A-Z][a-z]{2}-\d{4} \d\d:\d\d:\d\d[^\]]*\] `)
	phpRe    = regexp.MustCompile(`(?s)^\[(\d\d-[A-Z][a-z]{2}-\d{4} \d\d:\d\d:\d\d)(?:\.\d+)?(?: ([^\]]+))?\] (.*)$`)
	phpKind  = regexp.MustCompile(`^PHP ((?:Recoverable fatal|Fatal|Parse|Core|Compile|Core compile) error|(?:Core |Compile )?Warning|Notice|Deprecated|Strict Standards): +`)
	phpWhere = regexp.MustCompile(` in (/[^\n]+?)(?: on line |:)(\d+)(?:\n|$)`)
	fpmRe    = regexp.MustCompile(`(?s)^(?:\[([A-Z]+)\] |([A-Z]+): )(?:\[pool ([^\]]+)\] )?(.*)$`)
)

const phpDate = "02-Jan-2006 15:04:05"

// parsePHP : journal d'erreurs PHP d'un site. Le site écrit ce qu'il veut dans ce fichier.
func parsePHP(raw Raw, e *Event) bool {
	m := phpRe.FindStringSubmatch(raw.Text)
	if m == nil {
		return false
	}
	t, err := time.ParseInLocation(phpDate, m[1], zone(m[2], raw.loc()))
	if err != nil {
		return false
	}
	e.Timestamp, e.Message = t, m[3]
	if k := phpKind.FindStringSubmatch(m[3]); k != nil {
		e.Message = m[3][len(k[0]):]
		e.set("type", k[1])
		switch {
		case strings.HasSuffix(k[1], "error"):
			e.Level = Error
		case strings.HasSuffix(k[1], "Warning"):
			e.Level = Warning
		}
		if w := phpWhere.FindStringSubmatch(e.Message); w != nil {
			e.set("file", w[1])
			e.Line, _ = strconv.Atoi(w[2])
		}
	}
	return true
}

// parsePHPFPM : processus maître de PHP-FPM, par fichier (date) ou par journald (sans date).
func parsePHPFPM(raw Raw, e *Event) bool {
	text := raw.Text
	if m := phpRe.FindStringSubmatch(text); m != nil {
		if !raw.Journal {
			t, err := time.ParseInLocation(phpDate, m[1], raw.loc())
			if err != nil {
				return false
			}
			e.Timestamp = t
		}
		text = m[3]
	} else if !raw.Journal {
		return false
	}
	e.Message = text
	if m := fpmRe.FindStringSubmatch(text); m != nil {
		if l, ok := ParseLevel(m[1] + m[2]); ok {
			e.Level, e.Message = l, m[4]
			e.set("pool", m[3])
		}
	}
	if u := phpUnitRe.FindStringSubmatch(raw.Unit); u != nil {
		e.set("version", u[1])
		e.set("account", u[2])
	}
	return true
}

// zones : fuseaux déjà lus. Leur nom vient du journal d'un site : nombre borné.
var zones = struct {
	sync.Mutex
	m map[string]*time.Location
}{m: map[string]*time.Location{}}

const maxZones = 128

func zone(name string, def *time.Location) *time.Location {
	if name == "" || name == "Local" || len(name) > 64 {
		return def
	}
	zones.Lock()
	defer zones.Unlock()
	if l, ok := zones.m[name]; ok {
		if l == nil {
			return def
		}
		return l
	}
	l, err := time.LoadLocation(name)
	if err != nil {
		l = nil
	}
	if len(zones.m) < maxZones {
		zones.m[name] = l
	}
	if l == nil {
		return def
	}
	return l
}

// --- Bases de données ---

var (
	mariadbRe  = regexp.MustCompile(`(?s)^\d{4}-\d\d-\d\d +\d{1,2}:\d\d:\d\d (\d+) \[(\w+)\] (.*)$`)
	postgresRe = regexp.MustCompile(`(?s)^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?) (\S+) \[(\d+)\] (?:([^\s@]*)@(\S*) )?([A-Z]+\d?):  ?(.*)$`)
)

// parseMariaDB : journald ne connaît que « info » pour MariaDB, le niveau est dans le texte.
func parseMariaDB(raw Raw, e *Event) bool {
	if m := mariadbRe.FindStringSubmatch(raw.Text); m != nil {
		if l, ok := ParseLevel(m[2]); ok {
			e.Level = l
		}
		if m[1] != "0" {
			e.set("connection", m[1])
		}
		e.Message = m[3]
	}
	return true
}

// postgresDetails : lignes qui complètent l'entrée précédente.
var postgresDetails = []string{"DETAIL", "HINT", "STATEMENT", "CONTEXT", "QUERY", "LOCATION"}

func postgresStart(line string) bool {
	m := postgresRe.FindStringSubmatch(line)
	return m != nil && !slices.Contains(postgresDetails, m[6])
}

func parsePostgres(raw Raw, e *Event) bool {
	var detail string // clé en cours, vide : le message
	var pid string
	for i, line := range strings.Split(raw.Text, "\n") {
		m := postgresRe.FindStringSubmatch(line)
		switch {
		case i == 0:
			if m == nil || slices.Contains(postgresDetails, m[6]) {
				return false
			}
			t, err := postgresTime(m[1], m[2], raw.loc())
			if err != nil {
				return false
			}
			e.Timestamp, e.Message, pid = t, m[7], m[3]
			e.PID, _ = strconv.Atoi(pid)
			e.set("user", m[4])
			e.set("database", m[5])
			if l, ok := ParseLevel(m[6]); ok {
				e.Level = l
			}
		case m != nil && m[3] == pid:
			detail = strings.ToLower(m[6])
			e.set(detail, m[7])
		case m != nil:
			// Complément d'un autre processus, écrit entre-temps : gardé tel quel.
			e.Stack += line + "\n"
		case detail != "":
			e.set(detail, e.Metadata[detail]+"\n"+strings.TrimPrefix(line, "\t"))
		default:
			e.Stack += strings.TrimPrefix(line, "\t") + "\n"
		}
	}
	return true
}

// postgresTime : le fuseau est une abréviation (« CET »). Go lui donne un décalage nul quand il ne
// la connaît pas dans loc : la date est alors relue dans le fuseau du serveur.
func postgresTime(date, abbr string, loc *time.Location) (time.Time, error) {
	if abbr == "UTC" || abbr == "GMT" {
		loc = time.UTC
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04:05 MST", date+" "+abbr, loc); err == nil && t.Location() == loc {
		return t, nil
	}
	return time.ParseInLocation("2006-01-02 15:04:05", date, loc)
}

// --- Accès et pare-feu ---

// sshNoiseRe : échange coupé ou invalide avant toute authentification.
var sshNoiseRe = regexp.MustCompile(`\[preauth\]\s*$|^(?:error|fatal): (?:kex_|banner exchange|Protocol major versions differ|beginning MaxStartups)`)

// parseSSH : sshd classe en « error » et en « fatal » les échecs d'inconnus venus d'Internet, avant
// toute connexion. Ce ne sont pas des pannes : avertissement au plus.
func parseSSH(raw Raw, e *Event) bool {
	if e.Level.Rank() > Warning.Rank() && sshNoiseRe.MatchString(raw.Text) {
		e.Level = Warning
	}
	return true
}

var proftpdRe = regexp.MustCompile(`(?s)^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),(\d{3}) \S+ proftpd\[(\d+)\] (\S+)(?: \(([^)]*)\))?: (.*)$`)

func parseProFTPD(raw Raw, e *Event) bool {
	m := proftpdRe.FindStringSubmatch(raw.Text)
	if m == nil {
		return false
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05.000", m[1]+"."+m[2], raw.loc())
	if err != nil {
		return false
	}
	e.Timestamp, e.Message = t, m[6]
	e.PID, _ = strconv.Atoi(m[3])
	e.set("client", m[5])
	low := strings.ToLower(m[6])
	for _, w := range []string{"login failed", "no such user", "error:", "maximum login attempts"} {
		if strings.Contains(low, w) {
			e.Level = Warning
		}
	}
	return true
}

var ufwRe = regexp.MustCompile(`^\[UFW ([A-Z ]+)\] (.*)$`)

// parseFirewall : le noyau écrit en « warning » chaque paquet refusé. Un refus est le travail
// normal du pare-feu (des milliers par jour sur un serveur public) : information.
func parseFirewall(raw Raw, e *Event) bool {
	m := ufwRe.FindStringSubmatch(raw.Text)
	if m == nil {
		return true
	}
	e.Level = Info
	f := map[string]string{}
	for _, w := range strings.Fields(m[2]) {
		if k, v, ok := strings.Cut(w, "="); ok && v != "" && f[k] == "" {
			f[k] = v
		}
	}
	for key, name := range map[string]string{"SRC": "src", "DST": "dst", "PROTO": "proto", "SPT": "sport", "DPT": "dport", "IN": "in", "OUT": "out"} {
		e.set(name, f[key])
	}
	e.set("action", m[1])
	if f["SRC"] != "" && f["DST"] != "" {
		e.Message = "UFW " + m[1] + " " + strings.TrimSpace(f["PROTO"]+" "+f["SRC"]) + " → " + f["DST"]
		if f["DPT"] != "" {
			e.Message += " port " + f["DPT"]
		}
	}
	return true
}
