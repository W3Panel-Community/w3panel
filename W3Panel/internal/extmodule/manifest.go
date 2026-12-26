package extmodule

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ManifestVersion : seule version du manifeste comprise. Tout nouveau champ la fait passer à 2.
const ManifestVersion = 1

// ProtocolVersion, UIVersion : versions du protocole et des pages que le panneau parle.
const (
	ProtocolVersion = 1
	UIVersion       = 1
)

// MaxManifestSize : taille maximale de module.json.
const MaxManifestSize = 64 << 10

// Permission : une permission du §8 de la spécification.
type Permission struct {
	Name string
	// Job : ne s'exerce que pendant une tâche ouverte par un utilisateur.
	Job bool
	// ModuleSites : ne vaut que sur les sites créés par le module ; exige sites.create.
	ModuleSites bool
}

// Permissions : permissions connues, dans l'ordre de la spécification.
var Permissions = []Permission{
	{Name: "server.read"},
	{Name: "server.php.read"},
	{Name: "databases.servers.read"},
	{Name: "clients.read"},
	{Name: "net.fetch"},
	{Name: "sites.create", Job: true},
	{Name: "site.databases.create", Job: true, ModuleSites: true},
	{Name: "site.databases.execute", Job: true, ModuleSites: true},
	{Name: "site.archive.deploy", Job: true, ModuleSites: true},
	{Name: "site.files.read", Job: true, ModuleSites: true},
	{Name: "site.files.write", Job: true, ModuleSites: true},
	{Name: "site.php.run", Job: true, ModuleSites: true},
	{Name: "sites.assign", Job: true, ModuleSites: true},
	{Name: "mail.send", Job: true, ModuleSites: true},
	{Name: "audit.write"},
}

// LookupPermission renvoie la permission de ce nom.
func LookupPermission(name string) (Permission, bool) {
	for _, p := range Permissions {
		if p.Name == name {
			return p, true
		}
	}
	return Permission{}, false
}

// Architectures : architectures des paquets.
var Architectures = []string{"amd64", "arm64"}

// Ressources par défaut et plafonds (§7).
const (
	DefaultMemoryMB   = 128
	DefaultCPUPercent = 50
	DefaultTasks      = 64
	MaxMemoryMB       = 1024
	MaxCPUPercent     = 100
	MaxTasks          = 512
)

// Rôles des comptes, tels que le protocole les transmet.
const (
	RoleAdmin       = "admin"
	RoleSiteManager = "site_manager"
	RoleClient      = "client"
)

// Points d'accroche : HookNewSiteCard, carte de la page /site/new ; HookSettingsPage, page de
// réglages montrée aux administrateurs dans /admin/modules/<id>.
const (
	HookNewSiteCard  = "new_site_card"
	HookSettingsPage = "settings_page"
)

// Manifest : contenu de module.json.
type Manifest struct {
	ManifestVersion   int               `json:"manifest_version"`
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Description       map[string]string `json:"description"`
	Version           string            `json:"version"`
	MinW3PanelVersion string            `json:"min_w3panel_version"`
	Architecture      []string          `json:"architecture"`
	Protocol          Range             `json:"protocol"`
	UI                Range             `json:"ui"`
	Entrypoint        string            `json:"entrypoint"`
	Permissions       []string          `json:"permissions"`
	Hosts             Hosts             `json:"hosts"`
	VhostTemplates    []string          `json:"vhost_templates"`
	Resources         Resources         `json:"resources"`
	Hooks             []Hook            `json:"hooks"`
	API               []APIRoute        `json:"api"`
	Links             []Link            `json:"links"`
}

// Link : lien d'information (documentation, site du logiciel) montré à l'administrateur.
type Link struct {
	Label map[string]string `json:"label"`
	URL   string            `json:"url"`
}

// installedRoute : page de fin de création, montrée hors des réglages.
const installedRoute = "installed"

// SettingsRoute : page de réglages du module ; "" s'il n'en a pas.
func (m *Manifest) SettingsRoute() string {
	for _, h := range m.Hooks {
		if h.Type == HookSettingsPage {
			return h.Route
		}
	}
	return ""
}

// Range : versions min et max comprises par le module.
type Range struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// Hosts : hôtes que le cœur joint pour le module.
type Hosts struct {
	Fetch    []string `json:"fetch"`
	Archives []string `json:"archives"`
}

// Resources : limites de l'unité ; zéro = valeur par défaut.
type Resources struct {
	MemoryMB   int `json:"memory_mb"`
	CPUPercent int `json:"cpu_percent"`
	Tasks      int `json:"tasks"`
}

// Hook : point d'accroche. Une page de réglages n'a que Type et Route.
type Hook struct {
	Type  string            `json:"type"`
	Label map[string]string `json:"label"`
	Badge string            `json:"badge"`
	Route string            `json:"route"`
	Roles []string          `json:"roles"`
}

// APIRoute : route d'API du module (/api/v1/modules/<id>/<path>, ou
// /api/v1/sites/{site}/<id>/<path> si Site).
type APIRoute struct {
	Method  string          `json:"method"`
	Path    string          `json:"path"`
	Scope   string          `json:"scope"`
	MinRole string          `json:"min_role"`
	Site    bool            `json:"site"`
	Schema  json.RawMessage `json:"schema"`
	// Summary : titre de la route dans la documentation de l'API (facultatif).
	Summary map[string]string `json:"summary"`
}

// Pattern : adresse de la route sous /api/v1.
func (a *APIRoute) Pattern(id string) string {
	if a.Site {
		return "/sites/{site}/" + id + "/" + a.Path
	}
	return "/modules/" + id + "/" + a.Path
}

var (
	langRe     = regexp.MustCompile(`^[a-z]{2}(_[A-Za-z]{2,4})?$`)
	hostRe     = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	templateRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	routeRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	segmentRe  = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,31}|\{[a-z][a-zA-Z0-9]{0,31}\})$`)
)

// ParseManifest lit module.json strictement : champ inconnu, valeur en trop, doublon ou
// règle non tenue font refuser le manifeste. builtin : modules intégrés enregistrés (leurs
// identifiants sont refusés). Les ressources nulles reçoivent leur valeur par défaut.
func ParseManifest(data []byte, builtin ...string) (*Manifest, error) {
	if len(data) > MaxManifestSize {
		return nil, invalid("module.json : plus de %d octets", MaxManifestSize)
	}
	if !utf8.Valid(data) {
		return nil, invalid("module.json : UTF-8 invalide")
	}
	if err := checkDuplicateKeys(data); err != nil {
		return nil, err
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, invalid("module.json : %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalid("module.json : contenu après l'objet")
	}
	if err := m.validate(builtin); err != nil {
		return nil, err
	}
	return &m, nil
}

func (m *Manifest) validate(builtin []string) error {
	if m.ManifestVersion != ManifestVersion {
		return invalid("manifest_version %d : seule la version %d est comprise", m.ManifestVersion, ManifestVersion)
	}
	if err := ValidID(m.ID, builtin...); err != nil {
		return err
	}
	if err := plainText("name", m.Name, 64, true); err != nil {
		return err
	}
	if err := texts("description", m.Description, 300); err != nil {
		return err
	}
	if _, err := ParseVersion(m.Version); err != nil {
		return err
	}
	if _, err := ParseVersion(m.MinW3PanelVersion); err != nil {
		return invalid("min_w3panel_version : %v", err)
	}
	if len(m.Architecture) == 0 {
		return invalid("architecture vide")
	}
	if err := subset("architecture", m.Architecture, Architectures); err != nil {
		return err
	}
	for name, r := range map[string]Range{"protocol": m.Protocol, "ui": m.UI} {
		if r.Min < 1 || r.Max < r.Min {
			return invalid("%s : min %d, max %d", name, r.Min, r.Max)
		}
	}
	if m.Protocol.Min > ProtocolVersion || m.Protocol.Max < ProtocolVersion {
		return invalid("protocol : le panneau parle la version %d", ProtocolVersion)
	}
	if m.UI.Min > UIVersion || m.UI.Max < UIVersion {
		return invalid("ui : le panneau dessine la version %d", UIVersion)
	}
	if m.Entrypoint != "bin/"+m.ID {
		return invalid("entrypoint %q : bin/%s attendu", m.Entrypoint, m.ID)
	}
	if err := m.validatePermissions(); err != nil {
		return err
	}
	if err := m.validateResources(); err != nil {
		return err
	}
	if err := m.validateHooks(); err != nil {
		return err
	}
	if err := m.validateLinks(); err != nil {
		return err
	}
	return m.validateAPI()
}

func (m *Manifest) validateLinks() error {
	if len(m.Links) > 10 {
		return invalid("links : 10 au plus")
	}
	for i, l := range m.Links {
		if err := texts("links label", l.Label, 64); err != nil {
			return err
		}
		if err := plainText("links url", l.URL, 200, true); err != nil {
			return err
		}
		// Host est comparé en entier : ni port, ni identifiants.
		u, err := url.Parse(l.URL)
		if err != nil || u.Scheme != "https" || u.User != nil || !hostRe.MatchString(u.Host) {
			return invalid("links[%d] : adresse https attendue", i)
		}
	}
	return nil
}

func (m *Manifest) validatePermissions() error {
	seen := map[string]bool{}
	for _, p := range m.Permissions {
		if _, ok := LookupPermission(p); !ok {
			return invalid("permission inconnue %q", p)
		}
		if seen[p] {
			return invalid("permission %q en double", p)
		}
		seen[p] = true
	}
	for _, p := range m.Permissions {
		if perm, _ := LookupPermission(p); perm.ModuleSites && !seen["sites.create"] {
			return invalid("permission %q : ne vaut que sur les sites du module, sites.create exigée", p)
		}
	}
	lists := []struct {
		field, perm string
		values      []string
		re          *regexp.Regexp
	}{
		{"hosts.fetch", "net.fetch", m.Hosts.Fetch, hostRe},
		{"hosts.archives", "site.archive.deploy", m.Hosts.Archives, hostRe},
		{"vhost_templates", "sites.create", m.VhostTemplates, templateRe},
	}
	for _, l := range lists {
		if seen[l.perm] != (len(l.values) > 0) {
			return invalid("%s et la permission %s vont ensemble", l.field, l.perm)
		}
		if len(l.values) > 10 {
			return invalid("%s : 10 valeurs au plus", l.field)
		}
		for i, v := range l.values {
			if !l.re.MatchString(v) {
				return invalid("%s : %q invalide", l.field, v)
			}
			if slices.Contains(l.values[:i], v) {
				return invalid("%s : %q en double", l.field, v)
			}
		}
	}
	return nil
}

func (m *Manifest) validateResources() error {
	r := &m.Resources
	for _, f := range []struct {
		name     string
		v        *int
		def, lim int
		min      int
	}{
		{"memory_mb", &r.MemoryMB, DefaultMemoryMB, MaxMemoryMB, 16},
		{"cpu_percent", &r.CPUPercent, DefaultCPUPercent, MaxCPUPercent, 1},
		{"tasks", &r.Tasks, DefaultTasks, MaxTasks, 4},
	} {
		if *f.v == 0 {
			*f.v = f.def
		}
		if *f.v < f.min || *f.v > f.lim {
			return invalid("resources.%s : de %d à %d", f.name, f.min, f.lim)
		}
	}
	return nil
}

func (m *Manifest) validateHooks() error {
	cards, settings := 0, 0
	routes := map[string]bool{}
	for i, h := range m.Hooks {
		if !routeRe.MatchString(h.Route) || routes[h.Route] {
			return invalid("hooks[%d] : route %q invalide ou en double", i, h.Route)
		}
		routes[h.Route] = true
		if h.Type == HookSettingsPage {
			if settings++; settings > 1 {
				return invalid("hooks : une seule page de réglages")
			}
			if h.Route == installedRoute || len(h.Label)+len(h.Badge)+len(h.Roles) > 0 {
				return invalid("hooks[%d] : une page de réglages n'a qu'une route, autre que %q", i, installedRoute)
			}
			continue
		}
		if h.Type != HookNewSiteCard {
			return invalid("hooks[%d] : type %q inconnu", i, h.Type)
		}
		cards++
		if cards > 1 {
			return invalid("hooks : une seule carte %s", HookNewSiteCard)
		}
		if !slices.Contains(m.Permissions, "sites.create") {
			return invalid("hooks[%d] : une carte de création exige sites.create", i)
		}
		if err := texts("hooks label", h.Label, 32); err != nil {
			return err
		}
		if err := plainText("hooks badge", h.Badge, 8, false); err != nil {
			return err
		}
		if len(h.Roles) == 0 {
			return invalid("hooks[%d] : roles vide", i)
		}
		// Pas de rôle Client : les pages de création du cœur le refusent aussi.
		if err := subset("hooks roles", h.Roles, []string{RoleAdmin, RoleSiteManager}); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manifest) validateAPI() error {
	if len(m.API) > 50 {
		return invalid("api : 50 routes au plus")
	}
	seen := map[string]bool{}
	for i, a := range m.API {
		switch a.Method {
		case "GET":
			if a.Scope != "read" {
				return invalid("api[%d] : GET avec la portée read", i)
			}
		case "POST", "PUT", "PATCH", "DELETE":
			if a.Scope != "write" {
				return invalid("api[%d] : %s avec la portée write", i, a.Method)
			}
		default:
			return invalid("api[%d] : méthode %q", i, a.Method)
		}
		segs := strings.Split(a.Path, "/")
		if a.Path == "" || len(segs) > 5 {
			return invalid("api[%d] : chemin %q (1 à 5 segments)", i, a.Path)
		}
		for _, s := range segs {
			if !segmentRe.MatchString(s) || s == "{site}" {
				return invalid("api[%d] : segment %q invalide", i, s)
			}
		}
		if !slices.Contains([]string{RoleAdmin, RoleSiteManager, RoleClient}, a.MinRole) {
			return invalid("api[%d] : min_role %q", i, a.MinRole)
		}
		key := a.Method + " " + boolKey(a.Site) + a.Path
		if seen[key] {
			return invalid("api[%d] : %s %s en double", i, a.Method, a.Path)
		}
		seen[key] = true
		if len(a.Schema) > 0 {
			if len(a.Schema) > 16<<10 {
				return invalid("api[%d] : schema de plus de 16 Kio", i)
			}
			if a.Method == "GET" {
				return invalid("api[%d] : GET sans corps, donc sans schema", i)
			}
			if _, err := ParseSchema(a.Schema); err != nil {
				return fmt.Errorf("api[%d] : %w", i, err)
			}
		}
		if len(a.Summary) > 0 {
			if err := texts("api summary", a.Summary, 120); err != nil {
				return err
			}
		}
	}
	return m.checkRoutes()
}

// checkRoutes : deux routes que le routeur ne saurait départager (« a/{x} » et « {y}/b ») feraient
// paniquer l'API ; http.ServeMux est seul juge.
func (m *Manifest) checkRoutes() (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = invalid("api : routes en conflit : %v", p)
		}
	}()
	mux := http.NewServeMux()
	for i := range m.API {
		mux.Handle(m.API[i].Method+" "+m.API[i].Pattern("x"), http.NotFoundHandler())
	}
	return nil
}

func boolKey(b bool) string {
	if b {
		return "site:"
	}
	return ""
}

// Has : permission déclarée.
func (m *Manifest) Has(permission string) bool { return slices.Contains(m.Permissions, permission) }

// plainText : texte brut d'une ligne, sans caractère de contrôle, max runes au plus.
func plainText(field, s string, max int, required bool) error {
	if s == "" {
		if required {
			return invalid("%s vide", field)
		}
		return nil
	}
	if strings.TrimSpace(s) != s {
		return invalid("%s : espaces en bordure", field)
	}
	if utf8.RuneCountInString(s) > max {
		return invalid("%s : %d caractères au plus", field, max)
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return invalid("%s : caractère de contrôle", field)
		}
	}
	return nil
}

// texts : textes par langue, l'anglais obligatoire.
func texts(field string, t map[string]string, max int) error {
	if t["en"] == "" {
		return invalid("%s : texte anglais (en) obligatoire", field)
	}
	if len(t) > 40 {
		return invalid("%s : 40 langues au plus", field)
	}
	for lang, s := range t {
		if !langRe.MatchString(lang) {
			return invalid("%s : langue %q invalide", field, lang)
		}
		if err := plainText(field+"."+lang, s, max, true); err != nil {
			return err
		}
	}
	return nil
}

// subset : valeurs sans doublon, toutes dans allowed.
func subset(field string, values, allowed []string) error {
	for i, v := range values {
		if !slices.Contains(allowed, v) {
			return invalid("%s : %q inconnu", field, v)
		}
		if slices.Contains(values[:i], v) {
			return invalid("%s : %q en double", field, v)
		}
	}
	return nil
}

// checkDuplicateKeys refuse un objet JSON qui répète une clé, à toute profondeur (le décodeur
// de la bibliothèque standard garderait la dernière sans rien dire).
func checkDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var walk func(depth int) error
	walk = func(depth int) error {
		if depth > 32 {
			return invalid("JSON trop imbriqué")
		}
		tok, err := dec.Token()
		if err != nil {
			return invalid("JSON : %v", err)
		}
		switch tok {
		case json.Delim('{'):
			keys := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return invalid("JSON : %v", err)
				}
				key, _ := k.(string)
				if keys[key] {
					return invalid("clé %q en double", key)
				}
				keys[key] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = dec.Token()
		case json.Delim('['):
			for dec.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = dec.Token()
		}
		if err != nil {
			return invalid("JSON : %v", err)
		}
		return nil
	}
	return walk(0)
}
