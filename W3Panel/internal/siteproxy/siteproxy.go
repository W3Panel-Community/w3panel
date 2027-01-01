// Package siteproxy : configuration des reverse proxys et vhost qui en est tiré
// (todo_reverse-proxy-natif.md, lot R0, G-488).
//
// Un reverse proxy est simple, configuré, ou à vhost manuel (proxyconf.Mode, lu par Read). Un site
// simple garde le vhost du modèle livré tant qu'aucun réglage n'est enregistré ; le premier
// enregistrement (Save) écrit son document et son vhost, et le site devient configuré. Un vhost
// manuel n'est jamais remplacé par Save, seulement par Generate, sur demande explicite. Reset
// ramène un site configuré au vhost simple.
//
// Le vhost est mis en service par le chemin de tous les vhosts (siteops.ApplyVhost : contrôle par
// root, « nginx -t », rechargement, ancien vhost remis en cas d'échec) ; le modèle, l'adresse du
// site, la zone de cache et le document sont enregistrés ensemble, en une transaction. Un refus ou
// un échec à n'importe quelle étape remet tout comme avant.
//
// Cache (G-483) : un vhost peut citer la zone de cache du site. Ce paquet la déclare avant d'écrire
// un vhost qui la cite, la retire après avoir écrit un vhost qui ne la cite plus, et enregistre son
// existence (internal/pagecache, table w3panel_site_proxy_cache) dans la même transaction.
package siteproxy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"w3panel/internal/pagecache"
	"w3panel/internal/proxyconf"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/sitedomain"
	"w3panel/internal/sitelogs"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
	"w3panel/resources"
)

// Service : opérations sur les reverse proxys.
type Service struct {
	Ops *siteops.Ops
}

// Messages des refus (anglais, clés du catalogue de traductions).
const (
	MsgNotProxy       = "This site is not a reverse proxy."
	MsgManualVhost    = "The vhost of this reverse proxy is not the one W3Panel generates: it was changed by hand, or comes from an older version."
	MsgNotConvertible = "The address of this reverse proxy carries arguments, credentials or unusual characters: routing, load balancing and cache cannot use it."
	MsgVhostFailed    = "nginx refused the configuration. Nothing was changed."
	MsgNoResolver     = "No DNS server is known on this server: a backend given by a name could not be reached. Give its IP address instead."
	MsgCacheSize      = "The cache size is between 16 and 102400 MiB."
	MsgNoCache        = "The cache is disabled: there is nothing to remove."
	MsgSeveral        = "This reverse proxy has several backends: they are set in the Load Balancing tab."
	MsgPurgePath      = "The address to remove from the cache is not valid."
)

func refusal(code, msg string) error { return &proxyconf.Error{Code: code, Message: msg} }

// load : reverse proxy désigné.
func (s *Service) load(ctx context.Context, siteID int64) (*site.Site, error) {
	st, err := site.Repo{DB: s.Ops.DB}.ByID(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("site %d introuvable", siteID)
	}
	if st.Type != site.TypeReverseProxy {
		return nil, refusal(proxyconf.CodeNotProxy, MsgNotProxy)
	}
	return st, nil
}

// names : noms servis par le vhost du site (proxyconf.Proxy.Names).
func (s *Service) names(ctx context.Context, st *site.Site) ([]string, error) {
	aliases, err := sitedomain.Aliases(ctx, s.Ops.DB, st.ID)
	if err != nil {
		return nil, err
	}
	names := []string{st.DomainName}
	for _, a := range aliases {
		if !a.Redirect {
			names = append(names, a.Name)
		}
	}
	return names, nil
}

// Read : reverse proxy, son état et sa configuration. Rien n'est écrit. Un document illisible est
// une erreur : il n'est jamais remplacé en silence par un autre.
func (s *Service) Read(ctx context.Context, siteID int64) (*proxyconf.Proxy, error) {
	st, err := s.load(ctx, siteID)
	if err != nil {
		return nil, err
	}
	p := &proxyconf.Proxy{ID: st.ID, Domain: st.DomainName, User: st.User, URL: st.ReverseProxyURL}
	if p.Names, err = s.names(ctx, st); err != nil {
		return nil, err
	}
	var doc string // updated_at : colonne DATETIME, rendue en time.Time (UTC) par le pilote
	err = s.Ops.DB.QueryRowContext(ctx, `SELECT document, updated_by, updated_at FROM w3panel_site_proxy WHERE site_id = ?`, st.ID).Scan(&doc, &p.UpdatedBy, &p.UpdatedAt)
	if err == nil {
		if p.Config, err = proxyconf.Parse([]byte(doc)); err != nil {
			return nil, err
		}
		p.Mode = proxyconf.ModeConfigured
		return p, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	vs, err := s.Ops.VhostSite(ctx, st)
	if err != nil {
		return nil, err
	}
	p.Mode = proxyconf.ModeManual
	if _, standard := simplePrefix(st, vs); !standard {
		p.Reason = MsgManualVhost
		return p, nil
	}
	c, err := proxyconf.FromSimpleURL(st.ReverseProxyURL)
	if err != nil {
		p.Reason = MsgNotConvertible
		return p, nil
	}
	p.Mode, p.Config = proxyconf.ModeSimple, c
	return p, nil
}

// AccessLog : dernières lignes du journal d'accès du site, lues sous son compte.
func (s *Service) AccessLog(ctx context.Context, siteID int64, lines int) (string, error) {
	st, err := s.load(ctx, siteID)
	if err != nil {
		return "", err
	}
	return sitelogs.Read(ctx, s.Ops.Run, st.User, "nginx", "access.log", lines)
}

// cache : zones de nginx (cache de pages et reverse proxys), écrites par la même commande de root.
func (s *Service) cache() *pagecache.Service { return &pagecache.Service{Ops: s.Ops} }

// CacheDefaultMiB : taille par défaut d'une zone de cache (réglage du cache de pages).
func (s *Service) CacheDefaultMiB(ctx context.Context) (int, error) {
	return s.cache().DefaultSize(ctx)
}

// CheckTarget contrôle l'adresse d'un backend comme celle d'un reverse proxy simple (liens locaux
// et ports du panneau refusés) ; message en anglais, vide si elle est permise.
func (s *Service) CheckTarget(rawURL string) string { return siteops.ValidateReverseProxyURL(rawURL) }

// maxPurgePath : longueur du chemin d'une adresse purgée.
const maxPurgePath = 2048

// validPurgePath : chemin demandé, tel que nginx le met dans la clé du cache : « / » en tête,
// caractères imprimables de l'ASCII, sans espace. Il part en argument d'une commande de root,
// qui le contrôle de nouveau.
func validPurgePath(p string) bool {
	if !strings.HasPrefix(p, "/") || len(p) > maxPurgePath {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] <= 0x20 || p[i] > 0x7e {
			return false
		}
	}
	return true
}

// Purge vide le cache du site (address vide), ou en retire une adresse (proxyconf.PurgeTarget) ;
// rend les noms et le chemin retirés, aucun pour le site entier. La commande de root est celle du
// cache de pages : même dossier, même forme de clé.
func (s *Service) Purge(ctx context.Context, siteID int64, address string) (hosts []string, path string, err error) {
	st, err := s.load(ctx, siteID)
	if err != nil {
		return nil, "", err
	}
	zone, err := pagecache.ProxyZoneOf(ctx, s.Ops.DB, siteID)
	if err != nil {
		return nil, "", err
	}
	if zone == nil {
		return nil, "", refusal(proxyconf.CodeNoCache, MsgNoCache)
	}
	if address == "" {
		_, err = s.Ops.Run.Run(ctx, system.CachePurge(st.FileKey()))
		return nil, "", err
	}
	names, err := s.names(ctx, st)
	if err != nil {
		return nil, "", err
	}
	if hosts, path, err = proxyconf.PurgeTarget(address, names); err != nil {
		return nil, "", err
	}
	if !validPurgePath(path) {
		return nil, "", refusal(proxyconf.CodeInvalid, MsgPurgePath)
	}
	for _, host := range hosts {
		if _, err := s.Ops.Run.Run(ctx, system.CachePurgePage(st.FileKey(), host, path)); err != nil {
			return nil, "", err
		}
	}
	return hosts, path, nil
}

// Save enregistre la configuration d'un reverse proxy, simple ou déjà configuré, et la met en
// service. by : compte enregistré avec elle. Le droit d'écrire est contrôlé par l'appelant.
//
// Les règles sont rangées (Config.Sort) : deux documents qui disent la même chose donnent le même
// texte. Un vhost manuel est refusé (CodeManualVhost) : il serait perdu.
func (s *Service) Save(ctx context.Context, siteID int64, by string, c *proxyconf.Config) error {
	if c == nil {
		return errors.New("siteproxy : configuration absente")
	}
	return s.change(ctx, siteID, save, by, c, "")
}

// SetAddress change l'adresse du reverse proxy, telle que les Paramètres la donnent. Site
// configuré : celle de son seul backend, et le chemin envoyé par la règle par défaut ; plusieurs
// backends : refusé. Autre site : son vhost garde son modèle. Le droit de choisir cette adresse est
// contrôlé par l'appelant.
func (s *Service) SetAddress(ctx context.Context, siteID int64, by, address string) error {
	st, err := s.load(ctx, siteID)
	if err != nil {
		return err
	}
	configured, err := site.Repo{DB: s.Ops.DB}.ProxyConfigured(ctx, st.ID)
	if err != nil {
		return err
	}
	if !configured {
		return s.Ops.UpdateReverseProxyURL(ctx, st, address) // relu sous le verrou
	}
	return s.change(ctx, siteID, setAddress, by, nil, address)
}

// Generate met en service la configuration que donne l'adresse du site, lue sous son verrou. Un
// site déjà configuré n'est pas touché. force : un vhost manuel est remplacé, et ses changements
// sont perdus ; sans force il est refusé, comme par Save.
func (s *Service) Generate(ctx context.Context, siteID int64, by string, force bool) error {
	if force {
		return s.change(ctx, siteID, generateForced, by, nil, "")
	}
	return s.change(ctx, siteID, generate, by, nil, "")
}

// Reset ramène un site configuré au vhost simple, vers site.reverse_proxy_url (le premier backend
// du groupe de la règle par défaut, tenu à jour par Save). La configuration est effacée, et le
// cache avec elle. Le document n'est pas lu : un document abîmé n'empêche pas d'en sortir.
func (s *Service) Reset(ctx context.Context, siteID int64) error {
	return s.change(ctx, siteID, reset, "", nil, "")
}

// Sens d'un changement.
const (
	save = iota
	setAddress
	generate
	generateForced
	reset
)

func (s *Service) change(ctx context.Context, siteID int64, way int, by string, c *proxyconf.Config, address string) error {
	st, err := s.load(ctx, siteID)
	if err != nil {
		return err
	}
	db, repo := s.Ops.DB, site.Repo{DB: s.Ops.DB}
	ctx, unlock, err := repo.Lock(ctx, st) // site relu sous son verrou
	if err != nil {
		return err
	}
	defer unlock()
	if st.Type != site.TypeReverseProxy {
		return refusal(proxyconf.CodeNotProxy, MsgNotProxy)
	}
	configured, err := repo.ProxyConfigured(ctx, st.ID)
	if err != nil {
		return err
	}
	vs, err := s.Ops.VhostSite(ctx, st)
	if err != nil {
		return err
	}
	// prefix : bloc de redirection www, gardé d'un changement au suivant.
	var prefix string
	switch {
	case configured:
		if way == generate || way == generateForced {
			return nil
		}
		if way == setAddress {
			if address == st.ReverseProxyURL {
				return nil
			}
			if c, err = s.readdress(ctx, st.ID, address); err != nil {
				return err
			}
		}
		i := strings.Index(st.VhostTemplate, proxyconf.Marker)
		if i >= 0 {
			prefix = st.VhostTemplate[:i]
		} else { // base retouchée : le site peut toujours être réglé, ou ramené au vhost simple
			prefix = defaultPrefix(st, vs)
		}
	case way == reset || way == setAddress: // revenu au vhost simple entre-temps
		return refusal(proxyconf.CodeNotHeld, proxyconf.MsgNotConfigured)
	default:
		var standard bool
		if prefix, standard = simplePrefix(st, vs); !standard {
			if way != generateForced {
				return refusal(proxyconf.CodeManualVhost, MsgManualVhost)
			}
			if prefix == "" {
				prefix = defaultPrefix(st, vs)
			}
		}
		if way != save {
			if c, err = proxyconf.FromSimpleURL(st.ReverseProxyURL); err != nil {
				return refusal(proxyconf.CodeInvalid, MsgNotConvertible)
			}
		}
	}
	next, nvs := *st, *vs
	var body string
	var doc []byte
	if way == reset {
		if msg := siteops.ValidateReverseProxyURL(st.ReverseProxyURL); msg != "" {
			return refusal(proxyconf.CodeInvalid, msg)
		}
		if body, err = s.simpleTemplate(ctx, vs); err != nil {
			return err
		}
	} else {
		if body, doc, err = s.build(ctx, st, c); err != nil {
			return err
		}
		// Backend désigné par un nom : résolu à chaque requête, donc jamais sans serveur DNS. nginx
		// chargerait ce vhost sans rien dire et le site répondrait 502.
		if len(vs.Resolvers) == 0 && strings.Contains(body, vhost.ProxyResolverToken) {
			return refusal(proxyconf.CodeInvalid, MsgNoResolver)
		}
		body = proxyconf.Marker + body
		next.ReverseProxyURL, nvs.ReverseProxyURL = c.SimpleURL(), c.SimpleURL()
	}
	next.VhostTemplate = prefix + body
	if len(next.VhostTemplate) > siteops.MaxVhostTemplate {
		return refusal(proxyconf.CodeInvalid, "Vhost template is too large.")
	}
	// Zone de cache : celle que la base connaît (had), celle que le nouveau vhost cite (want).
	// nginx refuse un vhost qui cite une zone inconnue : la zone est écrite avant le vhost qui
	// s'en sert (zonesFirst : cache activé, ou taille changée), et retirée après le vhost qui ne
	// s'en sert plus (zonesLast), avec ce qu'elle garde.
	pc := s.cache()
	had, err := pagecache.ProxyZoneOf(ctx, db, st.ID)
	if err != nil {
		return err
	}
	var want *pagecache.ProxyZone
	if way != reset && c.Cache != nil && c.Cache.Enabled {
		if c.Cache.SizeMiB != 0 && !pagecache.ValidSize(c.Cache.SizeMiB) {
			return refusal(proxyconf.CodeInvalid, MsgCacheSize)
		}
		want = &pagecache.ProxyZone{SizeMiB: c.Cache.SizeMiB}
	}
	zonesFirst := want != nil && (had == nil || *had != *want)
	zonesLast := want == nil && had != nil
	// restore remet ce qui a été fait avant un échec : les zones de la base, et l'ancien vhost
	// (applied : le nouveau a été mis en service), dans l'ordre que nginx accepte.
	restore := func(cause error, applied bool) error {
		undoCtx, cancel := system.UndoContext(ctx)
		defer cancel()
		errs := []error{cause}
		if zonesLast {
			if rerr := pc.SyncZones(undoCtx); rerr != nil {
				errs = append(errs, fmt.Errorf("remise de la zone de cache : %w", rerr))
			}
		}
		if applied {
			if rerr := s.Ops.ApplyVhost(undoCtx, st, vs); rerr != nil {
				errs = append(errs, fmt.Errorf("remise de l'ancien vhost : %w", rerr))
			}
		}
		if zonesFirst {
			if rerr := pc.SyncZones(undoCtx); rerr != nil {
				errs = append(errs, fmt.Errorf("remise des zones de cache : %w", rerr))
			}
		}
		return errors.Join(errs...)
	}
	if zonesFirst {
		zone, err := pc.ProxyCacheZone(ctx, st, want.SizeMiB)
		if err != nil {
			return err
		}
		if err := pc.SyncZonesWith(ctx, zone); err != nil {
			return err // root a remis le fichier des zones
		}
	}
	if err := s.Ops.ApplyVhost(ctx, &next, &nvs); err != nil {
		// L'ancien vhost est déjà remis (ApplyVhost) ; restent les zones.
		if zonesFirst {
			err = restore(err, false)
		}
		if rerr := siteops.VhostRefusal(err); errors.Is(rerr, siteops.ErrInvalidVhost) {
			return &proxyconf.Error{Code: proxyconf.CodeVhostFailed, Message: MsgVhostFailed, Detail: strings.TrimSpace(strings.TrimPrefix(rerr.Error(), siteops.ErrInvalidVhost.Error()+" :"))}
		}
		return err
	}
	if zonesLast {
		if err := pc.SyncZonesWithout(ctx, st.FileKey()); err != nil {
			zonesLast = false // la zone est restée : seul le vhost est à remettre
			return restore(err, true)
		}
	}
	now := store.FormatTime(s.Ops.Now())
	err = db.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE site SET vhost_template = ?, reverse_proxy_url = ?, updated_at = ? WHERE id = ?`,
			next.VhostTemplate, next.ReverseProxyURL, now, st.ID); err != nil {
			return err
		}
		if zonesFirst || zonesLast {
			if err := pagecache.SetProxyZone(ctx, tx, st.ID, want, s.Ops.Now()); err != nil {
				return err
			}
		}
		return s.write(ctx, tx, st.ID, doc, by, now)
	})
	if err != nil {
		// Base inchangée : les zones et le vhost d'avant sont remis en service.
		return restore(err, true)
	}
	return nil
}

// readdress : document enregistré d'un site configuré, vers une autre adresse.
func (s *Service) readdress(ctx context.Context, siteID int64, address string) (*proxyconf.Config, error) {
	var doc string
	if err := s.Ops.DB.QueryRowContext(ctx, `SELECT document FROM w3panel_site_proxy WHERE site_id = ?`, siteID).Scan(&doc); err != nil {
		return nil, err
	}
	c, err := proxyconf.Parse([]byte(doc))
	if err != nil {
		return nil, err
	}
	if !c.SingleBackend() {
		return nil, refusal(proxyconf.CodeInvalid, MsgSeveral)
	}
	if c, err = c.WithAddress(address); err != nil {
		return nil, refusal(proxyconf.CodeInvalid, MsgNotConvertible)
	}
	return c, nil
}

// build contrôle le document (adresses et domaines compris) et rend sa partie du vhost et son
// texte enregistré.
func (s *Service) build(ctx context.Context, st *site.Site, c *proxyconf.Config) (text string, doc []byte, err error) {
	c.Sort()
	if err := c.Validate(s.CheckTarget); err != nil {
		return "", nil, proxyconf.Refused(err)
	}
	names, err := s.names(ctx, st)
	if err != nil {
		return "", nil, err
	}
	if err := c.CheckDomains(names); err != nil {
		return "", nil, proxyconf.Refused(err)
	}
	if text, err = proxyconf.Render(c, st.ID); err != nil {
		return "", nil, proxyconf.Refused(err)
	}
	doc, err = c.Encode()
	return text, doc, err
}

// write enregistre le document (celui en place devient le précédent), ou l'efface (doc nil).
func (s *Service) write(ctx context.Context, tx *sql.Tx, siteID int64, doc []byte, by, now string) error {
	if doc == nil {
		_, err := tx.ExecContext(ctx, `DELETE FROM w3panel_site_proxy WHERE site_id = ?`, siteID)
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO w3panel_site_proxy (site_id, document, previous, updated_by, created_at, updated_at) VALUES (?, ?, '', ?, ?, ?)
		ON CONFLICT (site_id) DO UPDATE SET previous = w3panel_site_proxy.document, document = excluded.document, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
		siteID, string(doc), by, now, now)
	return err
}

// defaultPrefix : bloc de redirection www qu'un site neuf reçoit : domaine nu ou « www »
// seulement, noms rendus.
func defaultPrefix(st *site.Site, vs *vhost.Site) string {
	if vs.Subdomain != "" && vs.Subdomain != "www" {
		return ""
	}
	return vhost.RenderNames(siteops.RedirectTemplate(st.VhostTemplate), vs)
}

// simplePrefix : bloc de redirection www en tête du modèle d'un reverse proxy simple, tel que la
// création l'a écrit (noms rendus ; vide pour un sous-domaine). standard : le vhost en service a
// les mêmes directives, dans le même ordre, que celui qu'un reverse proxy simple reçoit du
// modèle livré ; faux pour un vhost modifié à la main ou issu d'un modèle d'une autre version.
func simplePrefix(st *site.Site, vs *vhost.Site) (prefix string, standard bool) {
	current := directives(vhost.Render(st.VhostTemplate, vs))
	for _, redirect := range []string{resources.RedirectVhostHTTP3, resources.RedirectVhost, ""} {
		p := vhost.RenderNames(redirect, vs)
		if !strings.HasPrefix(st.VhostTemplate, p) {
			continue
		}
		return p, directives(vhost.Render(p+resources.ReverseProxyVhost, vs)) == current
	}
	return "", false
}

// directives : texte d'un vhost réduit à ses directives, une par ligne, sans commentaire, ligne
// vide ni retrait : deux vhosts qui ne diffèrent que par là servent la même chose.
func directives(vhostText string) string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(vhostText, "\r\n", "\n"), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// simpleTemplate : modèle d'un reverse proxy simple, celui que reçoit un site créé aujourd'hui
// (table vhost_template ; le modèle livré si la ligne manque), noms rendus comme à la création.
func (s *Service) simpleTemplate(ctx context.Context, vs *vhost.Site) (string, error) {
	var tpl string
	err := s.Ops.DB.QueryRowContext(ctx, `SELECT template FROM vhost_template WHERE name = ?`, sitecreate.TemplateReverseProxy).Scan(&tpl)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && strings.TrimSpace(tpl) == "") {
		tpl, err = resources.ReverseProxyVhost, nil
	}
	if err != nil {
		return "", err
	}
	names := *vs
	names.Aliases = nil // comme à la création : les domaines associés sont rendus à chaque écriture
	return vhost.RenderNames(tpl, &names), nil
}
