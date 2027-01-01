// Package pagecache : cache de pages de nginx des sites WordPress et Generic
// (todo_cache-nginx.md, lot C4 ; remplace Varnish, internal/varnish).
//
// La base est la référence (table w3panel_site_page_cache, migration 35) :
//   - le fichier ~/.wpanel-cache/settings.json, lu par le contrôleur PHP du site (chargé par
//     auto_prepend_file quand le cache est actif), en est une copie écrite par le panneau sous
//     l'identité du site, avec le contrôleur (~/.wpanel-cache/controller.php) ;
//   - les zones de nginx et les jetons de purge (conf.d/w3panel-cache.conf, 600 root) en sont
//     tirés par « w3panel-root cache zones » (SyncZones) ;
//   - le vhost du site reçoit les directives du cache ({{page_cache}}, {{page_cache_purge}}) quand
//     le cache est actif (siteops.VhostSite lit la même table).
//
// Ordre imposé par nginx -t : la zone existe avant le vhost qui s'en sert (activation), le vhost
// ne s'en sert plus avant que la zone parte (désactivation, suppression du site).
package pagecache

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/psl"
	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/validate"
)

const (
	// Dir : dossier du contrôleur et de ses réglages, dans le dossier du site.
	Dir = ".wpanel-cache"
	// ConfigDefaultSizeKey : taille par défaut des zones (table config ; absent : DefaultSizeMiB).
	ConfigDefaultSizeKey = "page_cache_default_size_mib"
	// DefaultSizeMiB : 256 Mio par site (décision de l'utilisateur du 29 nov. 2026).
	DefaultSizeMiB = 256
	// DefaultLifetime : durée de garde d'une page sans réglage du modèle (7 jours).
	DefaultLifetime = 604800
	// MaxLifetime : un an.
	MaxLifetime = 31536000
)

// MinSizeMiB, MaxSizeMiB : bornes de w3panel-root (rootop.CacheMinMiB, CacheMaxMiB).
const (
	MinSizeMiB = rootop.CacheMinMiB
	MaxSizeMiB = rootop.CacheMaxMiB
)

var (
	controllerRe = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	paramRe      = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,64}$`)
	lifetimeRe   = regexp.MustCompile(`^[0-9]{1,10}$`)
	sizeRe       = regexp.MustCompile(`^[0-9]{1,6}$`)
)

// Erreurs.
var (
	// ErrNoCache : le site n'a pas de cache de pages (modèle sans réglages de cache).
	ErrNoCache = errors.New("This site has no page cache.")
	// ErrDisabled : purge demandée alors que le cache est coupé.
	ErrDisabled = errors.New("The page cache of this site is disabled.")
)

// SettingsFile : réglages lus par le contrôleur du site.
func SettingsFile(user string) string { return "/home/" + user + "/" + Dir + "/settings.json" }

// ControllerFile : contrôleur du site (auto_prepend_file).
func ControllerFile(user string) string { return "/home/" + user + "/" + Dir + "/controller.php" }

// Settings : cache de pages d'un site.
type Settings struct {
	Controller     string
	Enabled        bool
	Token          string
	Lifetime       int
	Excludes       []string
	ExcludedParams []string
	// SizeMiB : taille fixée par l'administrateur ; 0 : réglage par défaut.
	SizeMiB int
}

// NewToken : jeton de purge, 64 caractères hexadécimaux.
func NewToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// FromTemplate : réglages d'un site créé depuis un modèle à réglages de cache (méta
// varnishCacheSettings du modèle, nom gardé : controller, cacheLifetime, excludes,
// excludedParams). Cache coupé, jeton neuf.
func FromTemplate(meta string) (*Settings, error) {
	var raw struct {
		Controller     string          `json:"controller"`
		CacheLifetime  json.RawMessage `json:"cacheLifetime"`
		Excludes       []string        `json:"excludes"`
		ExcludedParams []string        `json:"excludedParams"`
	}
	if err := json.Unmarshal([]byte(meta), &raw); err != nil {
		return nil, fmt.Errorf("réglages du cache du modèle illisibles : %w", err)
	}
	if !controllerRe.MatchString(raw.Controller) {
		return nil, fmt.Errorf("contrôleur du cache %q invalide", raw.Controller)
	}
	lifetime := DefaultLifetime
	if len(raw.CacheLifetime) > 0 {
		v := strings.Trim(string(raw.CacheLifetime), `"`)
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= MaxLifetime {
			lifetime = n
		}
	}
	token, err := NewToken()
	if err != nil {
		return nil, err
	}
	return &Settings{Controller: raw.Controller, Token: token, Lifetime: lifetime, Excludes: nonNil(raw.Excludes), ExcludedParams: nonNil(raw.ExcludedParams)}, nil
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// execer : base ou transaction.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Insert enregistre les réglages d'un site (création, dans la transaction du site).
func Insert(ctx context.Context, db execer, siteID int64, st *Settings, now time.Time) error {
	ex, _ := json.Marshal(nonNil(st.Excludes))
	pa, _ := json.Marshal(nonNil(st.ExcludedParams))
	var size any
	if st.SizeMiB > 0 {
		size = st.SizeMiB
	}
	_, err := db.ExecContext(ctx, `INSERT INTO w3panel_site_page_cache (site_id, controller, enabled, purge_token, cache_lifetime, excludes, excluded_params, size_mib, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(site_id) DO UPDATE SET controller = excluded.controller, enabled = excluded.enabled, purge_token = excluded.purge_token,
			cache_lifetime = excluded.cache_lifetime, excludes = excluded.excludes, excluded_params = excluded.excluded_params, size_mib = excluded.size_mib,
			updated_at = excluded.updated_at`,
		siteID, st.Controller, st.Enabled, st.Token, st.Lifetime, string(ex), string(pa), size, store.FormatTime(now))
	return err
}

// Service regroupe les dépendances.
type Service struct {
	Ops *siteops.Ops
	// ResourcesDir : ressources du paquet (contrôleurs dans page-cache/controller/<nom>/).
	ResourcesDir string
}

func (s *Service) now() time.Time {
	if s.Ops.Now != nil {
		return s.Ops.Now()
	}
	return time.Now()
}

// Get : réglages d'un site ; nil sans cache de pages.
func (s *Service) Get(ctx context.Context, siteID int64) (*Settings, error) {
	var st Settings
	var ex, pa string
	var size sql.NullInt64
	err := s.Ops.DB.QueryRowContext(ctx, `SELECT controller, enabled, purge_token, cache_lifetime, excludes, excluded_params, size_mib FROM w3panel_site_page_cache WHERE site_id = ?`, siteID).
		Scan(&st.Controller, &st.Enabled, &st.Token, &st.Lifetime, &ex, &pa, &size)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(ex), &st.Excludes)
	_ = json.Unmarshal([]byte(pa), &st.ExcludedParams)
	st.Excludes, st.ExcludedParams = nonNil(st.Excludes), nonNil(st.ExcludedParams)
	if size.Valid {
		st.SizeMiB = int(size.Int64)
	}
	return &st, nil
}

// DefaultSize : taille par défaut des zones.
func (s *Service) DefaultSize(ctx context.Context) (int, error) {
	var v string
	err := s.Ops.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, ConfigDefaultSizeKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultSizeMiB, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < MinSizeMiB || n > MaxSizeMiB {
		return DefaultSizeMiB, nil
	}
	return n, nil
}

// ValidSize : taille d'une zone dans les bornes de w3panel-root.
func ValidSize(mib int) bool { return mib >= MinSizeMiB && mib <= MaxSizeMiB }

// SetDefaultSize enregistre la taille par défaut et réécrit les zones (sites sans taille propre).
func (s *Service) SetDefaultSize(ctx context.Context, mib int) error {
	if !ValidSize(mib) {
		return fmt.Errorf("taille de %d à %d Mio attendue", MinSizeMiB, MaxSizeMiB)
	}
	if _, err := s.Ops.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, ConfigDefaultSizeKey, strconv.Itoa(mib)); err != nil {
		return err
	}
	return s.SyncZones(ctx)
}

// Zones : zone de chaque site au cache de pages actif, dans l'ordre des domaines, puis zone de
// chaque reverse proxy qui a un cache (proxyzone.go). Une clé n'y est qu'une fois : root
// refuserait toute la liste, et nginx une zone déclarée deux fois.
func (s *Service) Zones(ctx context.Context) ([]rootop.CacheZone, error) {
	def, err := s.DefaultSize(ctx)
	if err != nil {
		return nil, err
	}
	// Clé : compte du site s'il est migré, sinon son domaine (G-358, site.Site.FileKey).
	rows, err := s.Ops.DB.QueryContext(ctx, `SELECT CASE WHEN s.names_by_account THEN s.user ELSE s.domain_name END, s.domain_name, c.purge_token, c.size_mib
		FROM w3panel_site_page_cache c JOIN site s ON s.id = c.site_id WHERE c.enabled = 1 ORDER BY s.domain_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []rootop.CacheZone
	for rows.Next() {
		var z rootop.CacheZone
		var size sql.NullInt64
		if err := rows.Scan(&z.Key, &z.Domain, &z.Token, &size); err != nil {
			return nil, err
		}
		z.SizeMiB = def
		if size.Valid && ValidSize(int(size.Int64)) {
			z.SizeMiB = int(size.Int64)
		}
		out = append(out, z)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	proxies, err := s.proxyZones(ctx, def)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, z := range out {
		seen[z.Key] = true
	}
	for _, z := range proxies {
		if !seen[z.Key] {
			out = append(out, z)
		}
	}
	return out, nil
}

// SyncZones réécrit les zones de nginx depuis la base (w3panel-root cache zones, nginx -t),
// puis recharge nginx, sous le verrou de nginx.
func (s *Service) SyncZones(ctx context.Context) error {
	return s.SyncZonesWith(ctx)
}

// SyncZonesWith : SyncZones, avec des zones de plus (zone de transition d'un site dont les noms
// changent, domaine « - » : déclarée sans jeton, G-359). Une zone de plus qui porte la clé d'une
// zone de la base la remplace (zone d'un reverse proxy dont la taille change, G-483).
func (s *Service) SyncZonesWith(ctx context.Context, extra ...rootop.CacheZone) error {
	return s.syncZones(ctx, func(zones []rootop.CacheZone) []rootop.CacheZone { return mergeZones(zones, extra) })
}

// SyncZonesWithout : SyncZones, sans la zone de clé key : zone d'un reverse proxy qui perd son
// cache, retirée (avec ce qu'elle garde) après son vhost et avant que la base le dise (G-483).
func (s *Service) SyncZonesWithout(ctx context.Context, key string) error {
	return s.syncZones(ctx, func(zones []rootop.CacheZone) []rootop.CacheZone {
		out := zones[:0]
		for _, z := range zones {
			if z.Key != key {
				out = append(out, z)
			}
		}
		return out
	})
}

// syncZones écrit les zones de la base, passées par edit, puis recharge nginx.
func (s *Service) syncZones(ctx context.Context, edit func([]rootop.CacheZone) []rootop.CacheZone) error {
	zones, err := s.Zones(ctx)
	if err != nil {
		return err
	}
	zones = edit(zones)
	var b strings.Builder
	for _, z := range zones {
		b.WriteString(rootop.CacheZoneLine(z))
	}
	ctx, unlock, err := system.LockNginx(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := s.Ops.Run.Run(ctx, system.CacheZones([]byte(b.String()))); err != nil {
		return err
	}
	reload, _ := system.ServiceReload("nginx")
	_, err = s.Ops.Run.Run(ctx, reload)
	return err
}

// fileContent : settings.json du contrôleur.
func fileContent(st *site.Site, set *Settings) []byte {
	b, _ := json.MarshalIndent(map[string]any{
		"enabled": set.Enabled, "cacheLifetime": strconv.Itoa(set.Lifetime), "excludes": nonNil(set.Excludes),
		"excludedParams": nonNil(set.ExcludedParams), "purgeToken": set.Token, "domain": st.DomainName,
	}, "", "    ")
	return append(b, '\n')
}

// controllerSource : contrôleur livré.
func (s *Service) controllerSource(name string) ([]byte, error) {
	if !controllerRe.MatchString(name) {
		return nil, fmt.Errorf("contrôleur du cache %q invalide", name)
	}
	src, err := os.ReadFile(filepath.Join(s.ResourcesDir, "page-cache", "controller", name, "controller.php"))
	if err != nil {
		return nil, fmt.Errorf("contrôleur du cache de pages : %w", err)
	}
	return src, nil
}

// WriteFiles écrit, sous l'identité du site, le dossier du cache, ses réglages et le
// contrôleur (640 : lisibles par le PHP du site seulement, jeton compris).
func (s *Service) WriteFiles(ctx context.Context, st *site.Site, set *Settings) error {
	src, err := s.controllerSource(set.Controller)
	if err != nil {
		return err
	}
	run := s.Ops.Run
	dir := "/home/" + st.User + "/" + Dir
	if cm, err := system.Mkdir(dir, "750", "", "", st.User); err != nil {
		return err
	} else if _, err := run.Run(ctx, cm); err != nil {
		return err
	}
	if err := system.WriteFile(ctx, run, system.File{Path: SettingsFile(st.User), Content: fileContent(st, set), Mode: "640", As: st.User}); err != nil {
		return err
	}
	return system.WriteFile(ctx, run, system.File{Path: ControllerFile(st.User), Content: src, Mode: "640", As: st.User})
}

// Input : formulaire de l'onglet Cache.
type Input struct {
	Enabled        bool
	CacheLifetime  string
	ExcludedParams string // séparés par des virgules
	Excludes       string // un par ligne
	// SizeMiB : taille propre au site ; pris en compte seulement pour l'administrateur
	// (Admin) ; vide : réglage par défaut.
	SizeMiB string
	Admin   bool
}

// Violations : champ → messages.
type Violations map[string][]string

func splitClean(raw, sep string) []string {
	out := []string{}
	for _, v := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), sep) {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// apply : réglages modifiés par le formulaire (contrôleur, jeton gardés).
func apply(cur Settings, in Input) (*Settings, Violations) {
	next := cur
	v := Violations{}
	next.Enabled = in.Enabled
	lt := strings.TrimSpace(in.CacheLifetime)
	if msgs := validate.Check(validate.Of(lt), validate.NotBlank); len(msgs) > 0 {
		v["cacheLifetime"] = msgs
	} else if n, err := strconv.Atoi(lt); err != nil || !lifetimeRe.MatchString(lt) || n > MaxLifetime {
		v["cacheLifetime"] = []string{validate.MsgNotValid}
	} else {
		next.Lifetime = n
	}
	next.ExcludedParams = splitClean(in.ExcludedParams, ",")
	for _, p := range next.ExcludedParams {
		if !paramRe.MatchString(p) {
			v["excludedParams"] = []string{validate.MsgNotValid}
			break
		}
	}
	next.Excludes = splitClean(in.Excludes, "\n")
	for _, e := range next.Excludes {
		if len(e) > 255 || strings.ContainsFunc(e, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			v["excludes"] = []string{validate.MsgNotValid}
			break
		}
	}
	if in.Admin {
		size := strings.TrimSpace(in.SizeMiB)
		next.SizeMiB = 0
		if size != "" {
			n, err := strconv.Atoi(size)
			if err != nil || !sizeRe.MatchString(size) || !ValidSize(n) {
				v["sizeMiB"] = []string{validate.MsgNotValid}
			} else {
				next.SizeMiB = n
			}
		}
	}
	return &next, v
}

// Save : réglages de l'onglet Cache. Base, puis fichiers du site, puis zones et vhost dans
// l'ordre que demande nginx -t ; en cas d'échec, l'ancien état est remis.
func (s *Service) Save(ctx context.Context, st *site.Site, in Input) (*Settings, Violations, error) {
	ctx, unlock, err := site.Repo{DB: s.Ops.DB}.Lock(ctx, st) // ARC2-043
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	cur, err := s.Get(ctx, st.ID)
	if err != nil {
		return nil, nil, err
	}
	if cur == nil {
		return nil, nil, ErrNoCache
	}
	next, v := apply(*cur, in)
	if len(v) > 0 {
		return nil, v, nil
	}
	if next.Token == "" {
		if next.Token, err = NewToken(); err != nil {
			return nil, nil, err
		}
	}
	if err := s.switchTo(ctx, st, cur, next); err != nil {
		return nil, nil, err
	}
	return next, nil, nil
}

// switchTo passe des réglages cur à next (base, fichiers, zones, vhost) ; remet cur en cas
// d'échec.
func (s *Service) switchTo(ctx context.Context, st *site.Site, cur, next *Settings) error {
	now := s.now()
	if err := Insert(ctx, s.Ops.DB, st.ID, next, now); err != nil {
		return err
	}
	restore := func(cause error) error {
		undo, cancel := system.UndoContext(ctx)
		defer cancel()
		errs := []error{cause}
		if err := Insert(undo, s.Ops.DB, st.ID, cur, now); err != nil {
			errs = append(errs, err)
		}
		if err := s.WriteFiles(undo, st, cur); err != nil {
			errs = append(errs, err)
		}
		if cur.Enabled != next.Enabled {
			if err := s.applyVhost(undo, st); err != nil {
				errs = append(errs, err)
			}
		}
		if err := s.SyncZones(undo); err != nil {
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	}
	if err := s.WriteFiles(ctx, st, next); err != nil {
		return restore(err)
	}
	switch {
	case next.Enabled && !cur.Enabled:
		if err := s.SyncZones(ctx); err != nil {
			return restore(err)
		}
		if err := s.applyVhost(ctx, st); err != nil {
			return restore(err)
		}
	case !next.Enabled && cur.Enabled:
		if err := s.applyVhost(ctx, st); err != nil {
			return restore(err)
		}
		if err := s.SyncZones(ctx); err != nil {
			return restore(err)
		}
	case next.Enabled && next.SizeMiB != cur.SizeMiB:
		if err := s.SyncZones(ctx); err != nil {
			return restore(err)
		}
	}
	return nil
}

// applyVhost réécrit le vhost du site depuis la base (cache actif ou non).
func (s *Service) applyVhost(ctx context.Context, st *site.Site) error {
	vs, err := s.Ops.VhostSite(ctx, st)
	if err != nil {
		return err
	}
	return s.Ops.ApplyVhost(ctx, st, vs)
}

// PurgeAll vide le cache du site (w3panel-root cache purge).
func (s *Service) PurgeAll(ctx context.Context, st *site.Site) error {
	set, err := s.Get(ctx, st.ID)
	if err != nil {
		return err
	}
	if set == nil {
		return ErrNoCache
	}
	if !set.Enabled {
		return ErrDisabled
	}
	_, err = s.Ops.Run.Run(ctx, system.CachePurge(st.FileKey()))
	return err
}

// siteHosts : noms acceptés pour une adresse purgée (domaine du site, et domaine nu / www.).
func siteHosts(domain string) map[string]bool {
	out := map[string]bool{domain: true}
	if p, err := psl.Resolve(domain); err == nil && (p.Subdomain == "" || p.Subdomain == "www") {
		out[p.RegistrableDomain], out["www."+p.RegistrableDomain] = true, true
	}
	return out
}

// PurgeURLs retire du cache les pages données (adresses du site, séparées par des virgules) ;
// rend les adresses purgées, ou un message de validation.
func (s *Service) PurgeURLs(ctx context.Context, st *site.Site, raw string) ([]string, string, error) {
	values := splitClean(raw, ",")
	if len(values) == 0 {
		return nil, validate.MsgNotBlank, nil
	}
	hosts := siteHosts(st.DomainName)
	type page struct{ host, path string }
	var pages []page
	for _, v := range values {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || !hosts[strings.ToLower(u.Hostname())] {
			return nil, validate.MsgNotValid, nil
		}
		pages = append(pages, page{strings.ToLower(u.Hostname()), u.RequestURI()})
	}
	set, err := s.Get(ctx, st.ID)
	if err != nil {
		return nil, "", err
	}
	if set == nil {
		return nil, "", ErrNoCache
	}
	if !set.Enabled {
		return nil, "", ErrDisabled
	}
	for _, p := range pages {
		if _, err := s.Ops.Run.Run(ctx, system.CachePurgePage(st.FileKey(), p.host, p.path)); err != nil {
			return nil, "", err
		}
	}
	return values, "", nil
}

// UpdateControllers réécrit le contrôleur et les réglages de chaque site qui a un cache de
// pages, quand ils diffèrent de la version livrée et de la base (mise à jour de W3Panel). Un
// site en échec n'arrête pas les autres ; updated : domaines mis à jour.
func (s *Service) UpdateControllers(ctx context.Context) (updated []string, err error) {
	rows, err := s.Ops.DB.QueryContext(ctx, `SELECT s.domain_name FROM w3panel_site_page_cache c JOIN site s ON s.id = c.site_id ORDER BY s.domain_name`)
	if err != nil {
		return nil, err
	}
	var domains []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return nil, err
		}
		domains = append(domains, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var errs []error
	for _, d := range domains {
		st, err := site.Repo{DB: s.Ops.DB}.ByDomain(ctx, d)
		if err != nil || st == nil {
			continue
		}
		set, err := s.Get(ctx, st.ID)
		if err != nil || set == nil {
			continue
		}
		src, err := s.controllerSource(set.Controller)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", d, err))
			continue
		}
		read := func(path string) string {
			res, err := s.Ops.Run.Run(ctx, system.Cmd{Name: "lecture du cache de pages", Program: system.ProgCat, Args: []string{"--", path}, As: st.User, Timeout: 10 * time.Second})
			if err != nil {
				return ""
			}
			return string(res.Stdout)
		}
		if read(ControllerFile(st.User)) == string(src) && read(SettingsFile(st.User)) == string(fileContent(st, set)) {
			continue
		}
		if err := s.WriteFiles(ctx, st, set); err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", d, err))
			continue
		}
		updated = append(updated, d)
	}
	return updated, errors.Join(errs...)
}

// SiteDeleted : crochet de siteops.Ops.OnDelete, lancé une fois le site retiré (vhost et ligne,
// réglages du cache compris par la clé étrangère) : sa zone part avec la réécriture des zones.
func (s *Service) SiteDeleted(ctx context.Context, _ *site.Site) error {
	return s.SyncZones(ctx)
}
