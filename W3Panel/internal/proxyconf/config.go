package proxyconf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Document de configuration d'un reverse proxy (G-480, G-488). Un document
// par site, en JSON, avec un numéro de format. Il ne contient que des valeurs prises dans des
// listes fermées ou contrôlées par une expression stricte : aucun texte libre n'entre dans la
// configuration de nginx. Le même document sert aux pages, à l'API et à wpanelctl.

// FormatVersion : format du document. Un champ ajouté par un lot suivant garde ce numéro tant
// qu'un document qui ne le porte pas garde son sens.
const FormatVersion = 1

// Bornes du document.
const (
	MaxGroups   = 10
	MaxBackends = 20
	MaxRules    = 20
	// MaxHeaders : lignes d'en-têtes d'une règle.
	MaxHeaders = 10
	// MaxHeaderValue : longueur de la valeur d'un en-tête.
	MaxHeaderValue = 256
	// MaxWeight : poids d'un backend (1 : part égale).
	MaxWeight = 100
	// MaxConnections : limite de connexions simultanées d'un backend.
	MaxConnections = 100000
	// MaxDocument : taille du document enregistré ou reçu.
	MaxDocument = 64 << 10
)

// Valeurs des listes fermées.
const (
	SchemeHTTP  = "http"
	SchemeHTTPS = "https"

	// Méthodes de répartition d'un groupe : à tour de rôle, au backend le moins chargé, ou
	// toujours le même backend pour une même adresse de visiteur (décision D2).
	MethodRoundRobin = "round_robin"
	MethodLeastConn  = "least_conn"
	MethodIPHash     = "ip_hash"

	// Rôles d'un backend : il reçoit des requêtes ; il n'en reçoit que si aucun backend actif ne
	// répond ; il n'en reçoit aucune (maintenance), sans perdre sa ligne.
	RoleActive   = "active"
	RoleBackup   = "backup"
	RoleDisabled = "disabled"

	PresetHTTP      = "http"
	PresetWebSocket = "websocket"
	PresetSSE       = "sse"
	PresetGRPC      = "grpc"

	RewriteKeep    = "keep"
	RewriteStrip   = "strip"
	RewriteReplace = "replace"

	// Actions d'une ligne d'en-tête : envoyer au backend, retirer de la réponse, ajouter à la
	// réponse.
	HeaderSend   = "send"
	HeaderRemove = "remove"
	HeaderAdd    = "add"

	// DefaultGroup, DefaultGroupName : identifiant et nom du groupe créé avec le site. Le panneau
	// traduit ce nom ; un nom choisi par l'utilisateur est montré tel quel.
	DefaultGroup     = "g1"
	DefaultGroupName = "Default"
)

// Config : document d'un site.
type Config struct {
	Version int     `json:"version" doc:"format of the document: 1"`
	Groups  []Group `json:"groups" doc:"backend groups, 1 to 10"`
	Rules   []Rule  `json:"rules" doc:"routing rules, 1 to 20; the rule of the path / for all the domains is required"`
	// Cache : réglages du cache (lot P3, cache.go). Absent d'un document écrit avant ce lot : le
	// cache est coupé, et le document garde son texte.
	Cache *Cache `json:"cache,omitempty" doc:"cache settings; absent: the cache is disabled"`
}

// Group : backends qui rendent le même service.
type Group struct {
	// ID : identifiant stable, cité par les règles et par le vhost ; jamais saisi.
	ID   string `json:"id" doc:"stable identifier named by the rules: g1 to g999"`
	Name string `json:"name" doc:"1 to 40 letters, digits, spaces, dots, dashes and underscores"`
	// Scheme : protocole parlé aux backends du groupe.
	Scheme   string    `json:"scheme" enum:"http,https" doc:"protocol spoken to the backends of the group"`
	Method   string    `json:"method" enum:"round_robin,least_conn,ip_hash" doc:"balancing method; ip_hash has no backup backend"`
	Backends []Backend `json:"backends" doc:"1 to 20 backends, at least one active"`
}

// Backend : serveur d'un groupe.
type Backend struct {
	// Host : adresse IP, ou nom d'hôte dans un groupe d'un seul backend (décision D4).
	Host string `json:"host" doc:"IP address; a host name is allowed only in a group of a single backend without connection limit"`
	Port int    `json:"port" doc:"1 to 65535"`
	// Weight : part des requêtes, de 1 à MaxWeight.
	Weight int    `json:"weight" doc:"share of the requests, 1 to 100"`
	Role   string `json:"role" enum:"active,backup,disabled" doc:"backup: used only when no active backend answers; disabled: receives nothing"`
	// MaxConns : connexions simultanées permises vers ce backend ; 0 : sans limite.
	MaxConns int `json:"max_conns,omitempty" doc:"simultaneous connections allowed, 1 to 100000; absent: no limit"`
}

// Rule : pour ce domaine et ce préfixe de chemin, envoyer vers ce groupe.
//
// Le chemin est un préfixe par segments : « /api » vaut pour « /api » et « /api/… », pas pour
// « /apitest ». Quand plusieurs règles valent pour une requête, une règle propre au domaine
// demandé passe avant les règles de tous les domaines ; entre règles de même sorte, celle au
// chemin le plus long l'emporte (Config.Match).
type Rule struct {
	// Domain : vide pour tous les domaines du site, sinon un des domaines servis par le site.
	Domain  string  `json:"domain" doc:"empty: all the domains of the site; otherwise one of the domains served by the site"`
	Path    string  `json:"path" doc:"path prefix, by segments: /api matches /api and /api/…, not /apitest"`
	Group   string  `json:"group" doc:"identifier of the group that receives the requests"`
	Preset  string  `json:"preset" enum:"http,websocket,sse,grpc" doc:"http: 60 seconds to answer; websocket: one hour without traffic; sse, grpc: streams, never cached"`
	Rewrite Rewrite `json:"rewrite" doc:"path asked to the backend"`
	// Host : nom annoncé au backend (en-tête Host, et nom TLS vers un backend en https). Vide :
	// le nom demandé par le visiteur.
	Host string `json:"host,omitempty" doc:"host name announced to the backend; absent: the name asked by the visitor"`
	// Headers : en-têtes ajoutés ou retirés, MaxHeaders lignes au plus.
	Headers []Header `json:"headers,omitempty" doc:"header lines, 10 at most"`
}

// Rewrite : chemin demandé au backend. RewriteKeep : celui du visiteur ; RewriteStrip : le
// préfixe de la règle est retiré ; RewriteReplace : il est remplacé par To.
//
// Règle d'un chemin autre que / : To ne finit pas par « / », et la suite du chemin le suit
// (« /api » remplacé par « /v2 » : « /api/users » devient « /v2/users »). Règle du chemin / : le
// « / » de tête est remplacé par To tel quel, comme le fait un reverse proxy simple dont
// l'adresse porte un chemin (« /app/ » : « /page » devient « /app/page »).
type Rewrite struct {
	Mode string `json:"mode" enum:"keep,strip,replace" doc:"keep the path of the visitor, remove the path of the rule, or replace it with to"`
	To   string `json:"to,omitempty" doc:"replacement path, with mode replace only"`
}

// Header : ligne d'en-tête d'une règle. Value est vide pour HeaderRemove.
type Header struct {
	Action string `json:"action" enum:"send,remove,add" doc:"send to the backend, remove from the response, or add to the response"`
	Name   string `json:"name" doc:"1 to 64 letters, digits and dashes; the headers managed by W3Panel are refused"`
	Value  string `json:"value,omitempty" doc:"1 to 256 printable characters; absent with remove"`
}

// Invalid : document refusé. Field désigne la valeur en cause (« groups[0].backends[0].port ») ;
// Message est en anglais, clé du catalogue de traductions. Value : élément en cause tel que
// l'utilisateur le connaît (adresse d'un backend, domaine d'une règle), quand ce peut être un autre
// que celui qu'il vient d'envoyer ; vide sinon.
type Invalid struct{ Field, Message, Value string }

func (e *Invalid) Error() string {
	if e.Value != "" {
		return e.Field + ": " + e.Message + " (" + e.Value + ")"
	}
	return e.Field + ": " + e.Message
}

func invalid(field, format string, args ...any) error {
	return &Invalid{Field: field, Message: fmt.Sprintf(format, args...)}
}

// invalidItem : refus qui nomme l'élément en cause (Invalid.Value).
func invalidItem(field, value, message string) error {
	return &Invalid{Field: field, Message: message, Value: value}
}

var (
	groupIDRe = regexp.MustCompile(`^g[1-9][0-9]{0,2}$`)
	// nameRe : libellé d'un groupe. Il n'entre jamais dans le vhost.
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$`)
	// hostRe : nom d'hôte (étiquettes de lettres, chiffres et tirets).
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	// pathRe : préfixe de chemin (§8.3).
	pathRe = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{0,199}$`)
	// headerNameRe : nom d'un en-tête (§8.3) : lettres, chiffres et tirets.
	headerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)
)

// managedHeaders : en-têtes écrits par W3Panel dans chaque règle, ou qui fixent le découpage de
// la requête et de la réponse. Une ligne d'en-tête ne peut pas les nommer (« x-forwarded- » :
// toute la famille).
var managedHeaders = map[string]bool{"host": true, "connection": true, "upgrade": true, "x-real-ip": true,
	"content-length": true, "transfer-encoding": true}

const managedHeaderPrefix = "x-forwarded-"

// ValidPath : préfixe de chemin d'une règle ou chemin de remplacement, sans « // » ni « .. ».
func ValidPath(p string) bool {
	return pathRe.MatchString(p) && !strings.Contains(p, "//") && !strings.Contains(p, "..")
}

// validHeaderValue : caractères imprimables de l'ASCII, sans guillemet, antislash, « $ », « ; »
// ni accolade (§8.3, règle de la configuration PHP additionnelle, AE-8) : rien qui ferme la
// chaîne où la valeur est écrite dans le vhost, ni qui y nomme une variable de nginx. Pas
// d'espace en tête ni en fin.
func validHeaderValue(v string) bool {
	if v == "" || len(v) > MaxHeaderValue || v != strings.TrimSpace(v) {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < 0x20 || c > 0x7e || strings.IndexByte("\"\\$;{}", c) >= 0 {
			return false
		}
	}
	return true
}

// Parse lit un document : champs inconnus refusés, rien après le document. Le document n'est
// pas encore contrôlé (Validate).
func Parse(raw []byte) (*Config, error) {
	if len(raw) > MaxDocument {
		return nil, invalid("document", "The configuration is too large.")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, invalid("document", "The configuration is not valid JSON of the expected form.")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, invalid("document", "The configuration is not valid JSON of the expected form.")
	}
	return &c, nil
}

// Encode rend le document enregistré : même document, même texte.
func (c *Config) Encode() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Indented : le même document, indenté pour être lu et modifié à la main (wpanelctl). Parse le
// relit tel quel.
func (c *Config) Indented() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Validate contrôle le document. checkTarget est le contrôle des adresses du cœur (reverse proxy
// simple : liens locaux et ports du panneau refusés) ; il rend un message, vide si l'adresse est
// permise.
//
// Une valeur que le rendu ne sait pas écrire n'est jamais acceptée. Les domaines des règles sont
// contrôlés ici dans leur forme ; CheckDomains dit s'ils sont ceux du site.
func (c *Config) Validate(checkTarget func(rawURL string) string) error {
	if c.Version != FormatVersion {
		return invalid("version", "This configuration format is not supported.")
	}
	if len(c.Groups) == 0 || len(c.Groups) > MaxGroups {
		return invalid("groups", "A proxy has between 1 and %d groups.", MaxGroups)
	}
	groups := map[string]bool{}
	for i, g := range c.Groups {
		f := "groups[" + strconv.Itoa(i) + "]"
		switch {
		case !groupIDRe.MatchString(g.ID):
			return invalid(f+".id", "The group identifier is not valid.")
		case groups[g.ID]:
			return invalid(f+".id", "Two groups have the same identifier.")
		case !nameRe.MatchString(g.Name):
			return invalid(f+".name", "The group name takes 1 to 40 letters, digits, spaces, dots, dashes and underscores, and starts with a letter or a digit.")
		case g.Scheme != SchemeHTTP && g.Scheme != SchemeHTTPS:
			return invalid(f+".scheme", "The protocol is http or https.")
		case !methods[g.Method]:
			return invalid(f+".method", "This balancing method is not available.")
		case len(g.Backends) == 0 || len(g.Backends) > MaxBackends:
			return invalid(f+".backends", "A group has between 1 and %d backends.", MaxBackends)
		}
		groups[g.ID] = true
		if err := g.validateBackends(f+".backends", checkTarget); err != nil {
			return err
		}
	}
	if len(c.Rules) == 0 || len(c.Rules) > MaxRules {
		return invalid("rules", "A proxy has between 1 and %d rules.", MaxRules)
	}
	seen := map[[2]string]bool{}
	for i, r := range c.Rules {
		f := "rules[" + strconv.Itoa(i) + "]"
		key := [2]string{r.Domain, r.Path}
		switch {
		case r.Domain != "" && !validDomain(r.Domain):
			return invalid(f+".domain", "The domain of the rule is not valid.")
		case !ValidPath(r.Path):
			return invalid(f+".path", "The path starts with / and takes letters, digits, dots, dashes, underscores, tildes and slashes.")
		case r.Path != "/" && strings.HasSuffix(r.Path, "/"):
			return invalid(f+".path", "The path does not end with /.")
		case seen[key]:
			return invalid(f+".path", "Two rules have the same domain and the same path.")
		case !groups[r.Group]:
			return invalid(f+".group", "The rule names a group that does not exist.")
		case !presets[r.Preset]:
			return invalid(f+".preset", "This preset is not available.")
		case r.Host != "" && !validHost(r.Host):
			return invalid(f+".host", "The name given to the backend is a host name.")
		}
		seen[key] = true
		if err := r.Rewrite.validate(f+".rewrite", r.Path); err != nil {
			return err
		}
		if r.Preset == PresetGRPC && r.Rewrite.Mode != RewriteKeep {
			return invalid(f+".rewrite.mode", "A gRPC rule keeps the path of the visitor.")
		}
		if err := validateHeaders(f+".headers", r.Headers); err != nil {
			return err
		}
	}
	if !seen[[2]string{"", "/"}] {
		return invalid("rules", "The default rule, on the path / for all the domains, cannot be removed.")
	}
	if c.Cache != nil {
		return c.Cache.validate()
	}
	return nil
}

// presets : préréglages d'une règle.
var presets = map[string]bool{PresetHTTP: true, PresetWebSocket: true, PresetSSE: true, PresetGRPC: true}

// methods, roles : méthodes de répartition d'un groupe, rôles d'un backend.
var (
	methods = map[string]bool{MethodRoundRobin: true, MethodLeastConn: true, MethodIPHash: true}
	roles   = map[string]bool{RoleActive: true, RoleBackup: true, RoleDisabled: true}
)

// Messages de refus propres aux groupes de plusieurs backends.
const (
	MsgNameInBalancedGroup = "A host name is allowed only in a group of a single backend without connection limit: give an IP address."
	MsgNoActiveBackend     = "A group has at least one active backend."
	MsgIPHashBackup        = "IP hash has no backup backend: choose another method, or another role for this backend."
	MsgDuplicateBackend    = "Two backends of the group have the same address."
)

// Balanced : le groupe est rendu par un bloc « upstream » de nginx : il a plusieurs backends, ou
// son backend a une limite de connexions. Un groupe d'un seul backend sans limite est écrit tel
// quel dans la règle, comme un reverse proxy simple (lot P0) : son vhost ne change pas.
func (g *Group) Balanced() bool {
	return len(g.Backends) > 1 || (len(g.Backends) == 1 && g.Backends[0].MaxConns > 0)
}

// Primary : premier backend actif du groupe (nil dans un document non contrôlé).
func (g *Group) Primary() *Backend {
	for i := range g.Backends {
		if g.Backends[i].Role == RoleActive {
			return &g.Backends[i]
		}
	}
	return nil
}

// validateBackends contrôle les backends du groupe, un par un puis ensemble.
//
// Dans un bloc « upstream », nginx résout un nom au chargement : un nom introuvable y ferait
// refuser toute la configuration du serveur, et « localhost » y donnerait deux serveurs (IPv4 et
// IPv6). Un groupe rendu par un bloc « upstream » ne prend donc que des adresses IP (décision D4).
// nginx refuse un backend de secours avec la méthode « ip_hash » (essayé sur nginx 1.28).
func (g *Group) validateBackends(f string, checkTarget func(string) string) error {
	seen := map[string]bool{}
	active := false
	for j, b := range g.Backends {
		bf := f + "[" + strconv.Itoa(j) + "]"
		if err := b.validate(bf, g.Scheme, checkTarget); err != nil {
			return err
		}
		switch {
		case g.Balanced() && !b.isIP():
			return invalidItem(bf+".host", b.Address(), MsgNameInBalancedGroup)
		case seen[b.Address()]:
			return invalidItem(bf+".host", b.Address(), MsgDuplicateBackend)
		case g.Method == MethodIPHash && b.Role == RoleBackup:
			return invalidItem(bf+".role", b.Address(), MsgIPHashBackup)
		}
		seen[b.Address()] = true
		active = active || b.Role == RoleActive
	}
	if !active {
		return invalid(f, MsgNoActiveBackend)
	}
	return nil
}

// validHost : nom d'hôte en minuscules.
func validHost(h string) bool { return len(h) <= 253 && hostRe.MatchString(h) }

// validDomain : domaine d'une règle. Comme tout domaine d'un site, il porte un point : un nom
// d'une seule étiquette n'est jamais servi, et « default », « include », « hostnames » ou
// « volatile » sont des mots réservés de la table « map » où le rendu écrit les domaines.
func validDomain(d string) bool { return validHost(d) && strings.Contains(d, ".") }

// MsgDomainNotServed : règle d'un domaine que le site ne sert pas (ou plus).
const MsgDomainNotServed = "This domain is not served by the site. Choose one of its domains, or remove the rule."

// CheckDomains : chaque règle propre à un domaine nomme un des domaines servis par le site
// (§8.3). Contrôle à part de Validate : un domaine retiré du site laisse une règle sans effet,
// et le document enregistré doit rester lisible et rendu.
func (c *Config) CheckDomains(served []string) error {
	ok := map[string]bool{}
	for _, d := range served {
		ok[d] = true
	}
	for i, r := range c.Rules {
		if r.Domain != "" && !ok[r.Domain] {
			return invalidItem("rules["+strconv.Itoa(i)+"].domain", r.Domain, MsgDomainNotServed)
		}
	}
	return nil
}

// validateHeaders contrôle les lignes d'en-têtes d'une règle.
func validateHeaders(f string, headers []Header) error {
	if len(headers) > MaxHeaders {
		return invalid(f, "A rule has at most %d header lines.", MaxHeaders)
	}
	seen := map[[2]string]bool{}
	for i, h := range headers {
		hf := f + "[" + strconv.Itoa(i) + "]"
		lower := strings.ToLower(h.Name)
		key := [2]string{h.Action, lower}
		switch {
		case h.Action != HeaderSend && h.Action != HeaderRemove && h.Action != HeaderAdd:
			return invalid(hf+".action", "This header action is not available.")
		case !headerNameRe.MatchString(h.Name):
			return invalid(hf+".name", "The name of a header takes 1 to 64 letters, digits and dashes.")
		case managedHeaders[lower] || strings.HasPrefix(lower, managedHeaderPrefix):
			return invalid(hf+".name", "This header is managed by W3Panel.")
		case seen[key]:
			return invalid(hf+".name", "Two header lines do the same thing to the same header.")
		case h.Action == HeaderRemove && h.Value != "":
			return invalid(hf+".value", "A header removed from the response has no value.")
		case h.Action != HeaderRemove && !validHeaderValue(h.Value):
			return invalid(hf+".value", "The value of a header takes 1 to %d printable characters, without quotation mark, backslash, dollar sign, semicolon or brace.", MaxHeaderValue)
		}
		seen[key] = true
	}
	return nil
}

func (b Backend) validate(f, scheme string, checkTarget func(string) string) error {
	host := b.Host
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" || host != a.String() {
			return invalid(f+".host", "The address of the backend is not valid.")
		}
	} else if len(host) > 253 || !hostRe.MatchString(host) {
		return invalid(f+".host", "The address of the backend is an IP address or a host name.")
	}
	switch {
	case b.Port < 1 || b.Port > 65535:
		return invalid(f+".port", "The port is between 1 and 65535.")
	case b.Weight < 1 || b.Weight > MaxWeight:
		return invalid(f+".weight", "The weight of a backend is between 1 and %d.", MaxWeight)
	case !roles[b.Role]:
		return invalid(f+".role", "This role is not available.")
	case b.MaxConns < 0 || b.MaxConns > MaxConnections:
		return invalid(f+".max_conns", "The connection limit is between 1 and %d, or empty for no limit.", MaxConnections)
	}
	if checkTarget != nil {
		if msg := checkTarget(b.URL(scheme)); msg != "" {
			return &Invalid{Field: f + ".host", Message: msg}
		}
	}
	return nil
}

// validate contrôle la réécriture d'une règle du chemin path.
func (w Rewrite) validate(f, path string) error {
	switch w.Mode {
	case RewriteKeep, RewriteStrip:
		if w.To != "" {
			return invalid(f+".to", "Only a rule that replaces the path has a replacement.")
		}
		if w.Mode == RewriteStrip && path == "/" {
			return invalid(f+".mode", "The path / has no prefix to remove.")
		}
	case RewriteReplace:
		if !ValidPath(w.To) {
			return invalid(f+".to", "The path starts with / and takes letters, digits, dots, dashes, underscores, tildes and slashes.")
		}
		if path != "/" && strings.HasSuffix(w.To, "/") {
			return invalid(f+".to", "The replacement path does not end with /. To send only the rest of the path, remove the prefix instead.")
		}
	default:
		return invalid(f+".mode", "This way of rewriting the path is not available.")
	}
	return nil
}

// Address : « hôte:port » du backend, adresse IPv6 entre crochets.
func (b Backend) Address() string { return net.JoinHostPort(b.Host, strconv.Itoa(b.Port)) }

// URL : adresse du backend, avec le protocole de son groupe.
func (b Backend) URL(scheme string) string { return scheme + "://" + b.Address() }

// IsName : le backend est désigné par un nom d'hôte, que nginx résout à chaque requête. Une
// adresse IP n'en est pas un, « localhost » non plus (lu dans /etc/hosts au chargement de nginx) :
// même règle que le reverse proxy simple du cœur (vhost, G-218).
func (b Backend) IsName() bool {
	if strings.EqualFold(b.Host, "localhost") {
		return false
	}
	_, err := netip.ParseAddr(b.Host)
	return err != nil
}

// isIP : le backend est désigné par une adresse IP.
func (b Backend) isIP() bool {
	_, err := netip.ParseAddr(b.Host)
	return err == nil
}

// Group : groupe de cet identifiant (nil s'il n'existe pas).
func (c *Config) Group(id string) *Group {
	for i := range c.Groups {
		if c.Groups[i].ID == id {
			return &c.Groups[i]
		}
	}
	return nil
}

// DefaultRule : règle du chemin / pour tous les domaines (nil dans un document non contrôlé).
func (c *Config) DefaultRule() *Rule {
	for i := range c.Rules {
		if c.Rules[i].Domain == "" && c.Rules[i].Path == "/" {
			return &c.Rules[i]
		}
	}
	return nil
}

// Covers : une règle du chemin rule vaut pour le chemin path (préfixe par segments).
func Covers(rule, path string) bool {
	return rule == "/" || path == rule || strings.HasPrefix(path, rule+"/")
}

// Match : indice de la règle qui sert une requête du domaine domain pour le chemin path, -1 sans
// règle (document non contrôlé). Une règle propre au domaine passe avant les règles de tous les
// domaines ; entre règles de même sorte, celle au chemin le plus long l'emporte. C'est la règle
// que le rendu écrit dans le vhost (TestRenderFollowsMatch).
func (c *Config) Match(domain, path string) int {
	best := func(d string) int {
		at := -1
		for i, r := range c.Rules {
			if r.Domain == d && Covers(r.Path, path) && (at < 0 || len(r.Path) > len(c.Rules[at].Path)) {
				at = i
			}
		}
		return at
	}
	if domain != "" {
		if at := best(domain); at >= 0 {
			return at
		}
	}
	return best("")
}

// Rule : indice de la règle de ce domaine et de ce chemin, -1 si elle n'existe pas.
func (c *Config) Rule(domain, path string) int {
	for i, r := range c.Rules {
		if r.Domain == domain && r.Path == path {
			return i
		}
	}
	return -1
}

// Sort range les règles : celles de tous les domaines d'abord, puis domaine par domaine ; pour
// un domaine, par chemin. La règle par défaut est donc la première. L'ordre ne change rien à ce
// qui est servi (Match) : il rend le document et le vhost stables d'un enregistrement à l'autre.
func (c *Config) Sort() {
	sort.SliceStable(c.Rules, func(i, j int) bool {
		a, b := c.Rules[i], c.Rules[j]
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		return a.Path < b.Path
	})
	if c.Cache != nil {
		c.Cache.sort()
	}
}

// Clone : copie du document, que l'on peut modifier sans toucher à l'original.
func (c *Config) Clone() *Config {
	out := &Config{Version: c.Version, Groups: make([]Group, len(c.Groups)), Rules: make([]Rule, len(c.Rules))}
	for i, g := range c.Groups {
		g.Backends = append([]Backend(nil), g.Backends...)
		out.Groups[i] = g
	}
	for i, r := range c.Rules {
		r.Headers = append([]Header(nil), r.Headers...)
		out.Rules[i] = r
	}
	if c.Cache != nil {
		out.Cache = c.Cache.clone()
	}
	return out
}

// NextGroupID : premier identifiant de groupe libre (vide quand MaxGroups est atteint).
func (c *Config) NextGroupID() string {
	for n := 1; n <= MaxGroups; n++ {
		if id := "g" + strconv.Itoa(n); c.Group(id) == nil {
			return id
		}
	}
	return ""
}

// SimpleURL : adresse d'un reverse proxy simple qui sert comme la règle par défaut : premier
// backend actif de son groupe, suivi du chemin de remplacement. Elle est rendue au cœur quand le
// site redevient un reverse proxy simple.
func (c *Config) SimpleURL() string {
	r := c.DefaultRule()
	if r == nil {
		return ""
	}
	g := c.Group(r.Group)
	if g == nil || g.Primary() == nil {
		return ""
	}
	u := g.Primary().URL(g.Scheme)
	if r.Rewrite.Mode == RewriteReplace {
		u += r.Rewrite.To
	}
	return u
}

// SingleBackend : la configuration n'a qu'un backend en tout. Son adresse se règle alors aussi dans
// les Paramètres du site (décision D3).
func (c *Config) SingleBackend() bool { return len(c.Groups) == 1 && len(c.Groups[0].Backends) == 1 }

// WithAddress : copie d'une configuration à un seul backend, vers l'adresse raw (celle des
// Paramètres) : protocole, hôte et port du backend, chemin envoyé par la règle par défaut. Le reste
// ne change pas.
func (c *Config) WithAddress(raw string) (*Config, error) {
	from, err := FromSimpleURL(raw)
	if err != nil {
		return nil, err
	}
	next := c.Clone()
	rule := next.DefaultRule()
	if !next.SingleBackend() || rule == nil {
		return nil, errNotConvertible
	}
	g, target := &next.Groups[0], from.Groups[0]
	g.Scheme, g.Backends[0].Host, g.Backends[0].Port = target.Scheme, target.Backends[0].Host, target.Backends[0].Port
	rule.Rewrite = from.DefaultRule().Rewrite
	return next, nil
}

// errNotConvertible : adresse d'un reverse proxy simple qu'un document ne sait pas reprendre.
var errNotConvertible = errors.New("adresse non reprise")

// FromSimpleURL : document d'un reverse proxy simple converti (§8.1) : un groupe d'un backend
// et la règle par défaut, en préréglage WebSocket (délais du reverse proxy simple, décision D5).
// Le site répond comme avant. errNotConvertible : adresse avec arguments, fragment ou
// identifiants, que le document ne porte pas.
func FromSimpleURL(raw string) (*Config, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != SchemeHTTP && u.Scheme != SchemeHTTPS) || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || strings.Contains(raw, "#") {
		return nil, errNotConvertible
	}
	port := 80
	if u.Scheme == SchemeHTTPS {
		port = 443
	}
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil {
			return nil, errNotConvertible
		}
	}
	host := strings.ToLower(u.Hostname())
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.String()
	}
	rw := Rewrite{Mode: RewriteKeep}
	if p := u.EscapedPath(); p != "" {
		rw = Rewrite{Mode: RewriteReplace, To: p}
	}
	c := &Config{Version: FormatVersion,
		Groups: []Group{{ID: DefaultGroup, Name: DefaultGroupName, Scheme: u.Scheme, Method: MethodRoundRobin,
			Backends: []Backend{{Host: host, Port: port, Weight: 1, Role: RoleActive}}}},
		Rules: []Rule{{Path: "/", Group: DefaultGroup, Preset: PresetWebSocket, Rewrite: rw}}}
	// L'adresse rendue au cœur doit être celle reçue, au port par défaut près : sinon la
	// conversion changerait ce que le site sert.
	if err := c.Validate(nil); err != nil {
		return nil, errNotConvertible
	}
	return c, nil
}
