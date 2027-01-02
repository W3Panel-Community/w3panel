// Package siteops : opérations système sur les sites (écriture du vhost, pools PHP-FPM,
// rechargement des services), utilisées par les cas d'usage web et CLI. L'ordre des
// opérations ne laisse pas le site hors service en cas d'échec.
package siteops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"w3panel/internal/phpfpm"
	"w3panel/internal/psl"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/sitedomain"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
	"w3panel/resources"
)

// Ops regroupe les dépendances des opérations sur les sites.
type Ops struct {
	DB       *store.DB
	Run      system.Runner
	VhostDir string // /etc/nginx/sites-enabled
	PHPRoot  string // /etc/php
	Now      func() time.Time
	// Cipher : clés privées des certificats chiffrées en base par le secret applicatif ; nil :
	// aucun site ne peut être créé (sitecreate).
	Cipher *secret.Cipher
	// PortInUse remplace la lecture de /proc/net (tests) ; nil : fonction PortInUse.
	PortInUse func(port int) bool
	// Resolvers remplace la lecture de /etc/resolv.conf (tests) ; nil : serveurs de la machine.
	Resolvers func() []string
	// OnDelete : nettoyages des modules après la suppression d'un site (G-202, AG-64), lancés
	// une fois la ligne du site retirée ; remplis à l'assemblage (services.Build, panneau).
	OnDelete []DeleteHook
	// FPMDir : pools des sites (phpfpm.SiteDir si vide), un dossier par version (G-268).
	FPMDir string
	// GroupFile remplace /etc/group pour lire le modèle d'accès de nginx (tests) ; vide :
	// /etc/group.
	GroupFile string
	// PasswdFile remplace /etc/passwd pour savoir si le compte d'un site existe encore à la
	// suppression (tests) ; vide : /etc/passwd.
	PasswdFile string
	// CronDir remplace /etc/cron.d pour reposer les droits des tâches cron (tests).
	CronDir string
}

// quicListenRe : directive « listen … quic » (vhost servi en HTTP/3).
var quicListenRe = regexp.MustCompile(`(?m)^\s*listen\s+[^;]*\bquic\b`)

// RedirectTemplate : bloc de redirection www d'un site et de ses alias redirigés (G-345) ; variante HTTP/3 si le
// vhost du site écoute déjà en QUIC (APP_HTTP3 à sa création).
func RedirectTemplate(vhostTemplate string) string {
	if quicListenRe.MatchString(vhostTemplate) {
		return resources.RedirectVhostHTTP3
	}
	return resources.RedirectVhost
}

// VhostFile renvoie le chemin du vhost d'un site.
// VhostFile : vhost d'un site, nommé par site.Site.FileKey (compte, ou domaine non migré, G-358).
func (o *Ops) VhostFile(key string) string { return filepath.Join(o.VhostDir, key+".conf") }

// VhostSite rassemble les données de rendu du vhost (SitesController::getSite +
// réglages du type). Les réglages Varnish sont lus dans ~/.varnish-cache/settings.json
// sous l'identité de l'utilisateur du site ; un fichier absent ou illisible est ignoré,
// comme dans le PHP.
func (o *Ops) VhostSite(ctx context.Context, s *site.Site) (*vhost.Site, error) {
	parts, err := psl.Resolve(s.DomainName)
	if err != nil {
		return nil, err
	}
	vs := &vhost.Site{
		Type: s.Type, DomainName: s.DomainName, FileKey: s.FileKey(), RegistrableDomain: parts.RegistrableDomain, Subdomain: parts.Subdomain,
		User: s.User, RootDirectory: s.RootDirectory, CloudflareOnly: s.CloudflareOnly,
		ReverseProxyURL: s.ReverseProxyURL,
		VarnishCache:    s.VarnishCache,
	}
	// Suspension (G-412) : relue en base, pas prise dans s, chargé peut-être avant elle.
	if vs.Suspended, err = o.suspended(ctx, s.ID); err != nil {
		return nil, err
	}
	if s.Type == site.TypeReverseProxy {
		vs.Resolvers = o.resolvers() // nom d'hôte résolu à chaque requête (G-218)
	}
	// Domaines associés (G-344) : servis directement, ou redirigés vers le principal.
	aliases, err := sitedomain.Aliases(ctx, o.DB, s.ID)
	if err != nil {
		return nil, err
	}
	setAliases(vs, aliases, s.VhostTemplate)
	var active sql.NullBool
	var ips sql.NullString
	err = o.DB.QueryRowContext(ctx, `SELECT b.is_active, b.whitelisted_ips FROM site s JOIN basic_auth b ON b.id = s.basic_auth_id WHERE s.id = ?`, s.ID).Scan(&active, &ips)
	if err == nil {
		vs.BasicAuth = &vhost.BasicAuth{Active: active.Bool, WhitelistedIPs: ips.String}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if vs.BlockedBots, err = queryColumn(ctx, o.DB, `SELECT name FROM blocked_bot WHERE site_id = ? ORDER BY name ASC`, s.ID); err != nil {
		return nil, err
	}
	if vs.BlockedIPs, err = queryColumn(ctx, o.DB, `SELECT ip FROM blocked_ip WHERE site_id = ? ORDER BY ip ASC`, s.ID); err != nil {
		return nil, err
	}
	// Pare-feu applicatif (G-101) : actif en Detection ou Blocking (sans ligne : coupé).
	var wafMode string
	err = o.DB.QueryRowContext(ctx, `SELECT mode FROM w3panel_site_waf WHERE site_id = ?`, s.ID).Scan(&wafMode)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	vs.WAF = err == nil && wafMode != "off"
	// Limite des tentatives de connexion (G-142) : sans ligne ou désactivée, aucune.
	var limitOn bool
	var limitPath string
	var limitAttempts int
	err = o.DB.QueryRowContext(ctx, `SELECT enabled, path, attempts FROM w3panel_site_login_limit WHERE site_id = ?`, s.ID).Scan(&limitOn, &limitPath, &limitAttempts)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil && limitOn {
		vs.LoginLimit = &vhost.LoginLimit{Path: limitPath, Attempts: limitAttempts}
	}
	// Accès MCP par le domaine du site (G-504) : une ligne, activé.
	if err = o.DB.QueryRowContext(ctx, `SELECT site_id FROM w3panel_site_mcp_domain WHERE site_id = ?`, s.ID).Scan(&vs.MCPSite); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	repo := site.Repo{DB: o.DB}
	switch s.Type {
	case site.TypePHP:
		p, err := repo.PHPSettingsOf(ctx, s.ID)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, fmt.Errorf("site %s : réglages PHP absents", s.DomainName)
		}
		vs.PHP = &vhost.PHPSettings{PoolPort: p.PoolPort, PoolSocket: phpfpm.SocketPath(s.User, p.PHPVersion), MemoryLimit: p.MemoryLimit, MaxExecutionTime: p.MaxExecutionTime, MaxInputTime: p.MaxInputTime,
			MaxInputVars: p.MaxInputVars, PostMaxSize: p.PostMaxSize, UploadMaxFileSize: p.UploadMaxFileSize, AdditionalConfiguration: p.AdditionalConfiguration}
		if s.VarnishCache {
			// Cache de pages de nginx (todo_cache-nginx.md, internal/pagecache) : la base est la
			// référence. Les réglages de l'ancien Varnish ne servent plus qu'à un modèle enregistré
			// qui cite encore {{varnish_proxy_pass}} (site d'avant le cache de pages).
			var enabled bool
			err := o.DB.QueryRowContext(ctx, `SELECT enabled FROM w3panel_site_page_cache WHERE site_id = ?`, s.ID).Scan(&enabled)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, err
			}
			vs.PageCache = enabled
			if strings.Contains(s.VhostTemplate, "{{varnish_proxy_pass}}") {
				vs.Varnish = o.varnishSettings(ctx, s.User)
			}
		}
	case site.TypeNodejs, site.TypePython:
		var a *site.AppSettings
		if s.Type == site.TypeNodejs {
			a, err = repo.NodejsSettingsOf(ctx, s.ID)
		} else {
			a, err = repo.PythonSettingsOf(ctx, s.ID)
		}
		if err != nil {
			return nil, err
		}
		if a == nil {
			return nil, fmt.Errorf("site %s : réglages de l'application absents", s.DomainName)
		}
		// Porte tenue par root dans les deux modes (G-214, G-217 ; mode port : G-266).
		vs.AppPort, vs.AppSocket = a.Port, site.AppProxySocketPath(s.User)
	}
	return vs, nil
}

// queryColumn renvoie la première colonne de chaque ligne du résultat.
func queryColumn(ctx context.Context, db *store.DB, q string, args ...any) ([]string, error) {
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// varnishSettings lit les réglages Varnish du site (nil si le fichier est absent,
// illisible, invalide ou vide).
func (o *Ops) varnishSettings(ctx context.Context, user string) *vhost.VarnishSettings {
	res, err := o.Run.Run(ctx, system.Cmd{Name: "lecture des réglages Varnish", Program: system.ProgCat,
		Args: []string{"--", fmt.Sprintf("/home/%s/.varnish-cache/settings.json", user)}, As: user, Timeout: 10 * time.Second})
	if err != nil {
		return nil
	}
	var raw map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(string(res.Stdout))), &raw) != nil || len(raw) == 0 {
		return nil
	}
	v := &vhost.VarnishSettings{}
	v.Enabled, _ = raw["enabled"].(bool) // « === true » du PHP
	// Serveur invalide (fichier modifié par l'utilisateur du site) : ignoré, le vhost garde
	// le serveur interne 127.0.0.1:8080.
	if srv, ok := raw["server"]; ok && srv != nil && vhost.ValidVarnishServer(fmt.Sprint(srv)) {
		v.Server, v.HasServer = fmt.Sprint(srv), true
	}
	return v
}

// ErrWAFNeedsSettings : vhost sans {{settings}} alors que le pare-feu applicatif du site est
// actif (message affiché tel quel).
var ErrWAFNeedsSettings = errors.New("the vhost must keep {{settings}} while the application firewall of the site is enabled")

// ErrLoginLimitNeedsSettings : vhost sans {{settings}} alors que la limite des tentatives de
// connexion du site est active (message affiché tel quel).
var ErrLoginLimitNeedsSettings = errors.New("the vhost must keep {{settings}} while the login attempt limit of the site is enabled")

// ErrMCPNeedsSettings : vhost sans {{settings}} alors que l'accès MCP par le domaine du site est
// activé (message affiché tel quel).
var ErrMCPNeedsSettings = errors.New("the vhost must keep {{settings}} while the MCP access through the domain of the site is enabled")

// ErrMCPLocation : le vhost du site a déjà sa propre règle pour /mcp (message affiché tel quel).
var ErrMCPLocation = errors.New("the vhost already has its own \"location = /mcp\": remove it, or disable the MCP access through the domain of the site")

// ApplyVhost écrit le vhost rendu, contrôle la configuration (nginx -t) et recharge
// nginx. En cas d'échec, rollback : l'ancien vhost est remis en place (ou le nouveau
// fichier retiré s'il n'y en avait pas) et, si nginx avait déjà été rechargé, rechargé à
// nouveau ; l'erreur de nginx est renvoyée. L'appelant n'enregistre la modification en base
// qu'après succès. Le PHP ne contrôlait que pour l'éditeur et le reverse proxy, et ne
// défaisait rien après un rechargement en échec.
func (o *Ops) ApplyVhost(ctx context.Context, s *site.Site, vs *vhost.Site) error {
	return o.applyVhost(ctx, s, vs, "")
}

// RenameVhost bascule le vhost d'un site de l'ancien nom de fichier oldKey vers son nom actuel
// (s.FileKey(), G-359), en une seule étape contrôlée : nouveau fichier écrit et ancien retiré
// ensemble (les deux ensemble serviraient deux fois les mêmes noms), nginx -t, rechargement. En
// cas d'échec, l'ancien est remis et le nouveau retiré.
func (o *Ops) RenameVhost(ctx context.Context, s *site.Site, vs *vhost.Site, oldKey string) error {
	return o.applyVhost(ctx, s, vs, oldKey)
}

func (o *Ops) applyVhost(ctx context.Context, s *site.Site, vs *vhost.Site, oldKey string) error {
	content := vhost.Render(s.VhostTemplate, vs)
	// Pare-feu applicatif actif : le vhost doit garder {{settings}} dans son bloc 443, sinon le
	// site ne serait plus analysé sans que rien ne le dise (un gestionnaire de sites pouvait
	// ainsi couper un pare-feu réservé à l'administrateur).
	if vs.WAF && !strings.Contains(content, vhost.WAFInclude(s.FileKey())) {
		return ErrWAFNeedsSettings
	}
	// Limite des tentatives de connexion (G-142) : même exigence, sinon la limite serait
	// déclarée sans être appliquée, sans que rien ne le dise.
	if vhost.LoginLimitActive(vs) && !strings.Contains(content, vhost.LoginLimitDirective(s.FileKey(), vs.LoginLimit.Attempts)) {
		return ErrLoginLimitNeedsSettings
	}
	if vs.MCPSite != 0 && !strings.Contains(content, vhost.SiteMCPBlock(vs.MCPSite, vs.BasicAuth != nil && vs.BasicAuth.Active)) {
		return ErrMCPNeedsSettings
	}
	// Application Node.js ou Python (G-214, AG-05) : le vhost doit viser le socket en mode socket
	// et le port en mode port ; sinon le trafic irait vers un port que n'importe quel compte peut
	// prendre, ou vers un socket que l'application ne crée pas.
	if err := checkAppUpstream(s, vs); err != nil {
		return err
	}
	// AM-22 : une seule séquence « écrire, nginx -t, recharger » à la fois, tous processus confondus.
	ctx, unlock, err := system.LockNginx(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	file := o.VhostFile(s.FileKey())
	old, readErr := os.ReadFile(file) // lisible par le panneau (644 root)
	if err := system.WriteFile(ctx, o.Run, system.File{Path: file, Content: system.EchoContent(content), Mode: "644", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
		return err
	}
	// Bascule de nom (G-359) : l'ancien fichier est retiré avant nginx -t, et remis en cas d'échec.
	var oldFile string
	var oldContent []byte
	if oldKey != "" && oldKey != s.FileKey() {
		oldFile = o.VhostFile(oldKey)
		var err error
		if oldContent, err = os.ReadFile(oldFile); err != nil {
			oldFile = "" // déjà retiré (migration reprise) : rien à remettre
		} else {
			rm, err := system.Remove(oldFile, false, system.AsRoot)
			if err == nil {
				_, err = o.Run.Run(ctx, rm)
			}
			if err != nil {
				return errors.Join(err, o.restoreVhost(ctx, file, old, readErr == nil, false))
			}
		}
	}
	rollback := func(cause error, reload bool) error {
		rerr := o.restoreVhost(ctx, file, old, readErr == nil, reload && oldFile == "")
		if oldFile != "" {
			rerr = errors.Join(rerr, o.restoreVhost(ctx, oldFile, oldContent, true, reload))
		}
		if rerr != nil {
			return errors.Join(cause, fmt.Errorf("restauration du vhost : %w", rerr))
		}
		return cause
	}
	if _, err := o.Run.Run(ctx, system.NginxTest()); err != nil {
		if vs.MCPSite != 0 && vhost.OwnSiteMCPLocation(content) {
			err = errors.Join(ErrMCPLocation, err)
		}
		return rollback(err, false) // nginx tourne encore avec l'ancienne configuration
	}
	reload, _ := system.ServiceReload("nginx")
	if _, err := o.Run.Run(ctx, reload); err != nil {
		return rollback(err, true)
	}
	return nil
}

// restoreVhost remet l'ancien vhost (ou retire le fichier s'il n'en existait pas) avec un
// contexte non annulé, puis recharge nginx si demandé.
func (o *Ops) restoreVhost(ctx context.Context, file string, old []byte, existed, reload bool) error {
	undoCtx, cancel := system.UndoContext(ctx)
	defer cancel()
	var err error
	if existed {
		err = system.WriteFile(undoCtx, o.Run, system.File{Path: file, Content: old, Mode: "644", Owner: "root", Group: "root", As: system.AsRoot})
	} else {
		var rm system.Cmd
		if rm, err = system.Remove(file, false, system.AsRoot); err == nil {
			_, err = o.Run.Run(undoCtx, rm)
		}
	}
	if err != nil || !reload {
		return err
	}
	c, _ := system.ServiceReload("nginx")
	_, err = o.Run.Run(undoCtx, c)
	return err
}

// PHPFPMUnit : unité systemd de PHP-FPM d'une version (php<v>-fpm).
func PHPFPMUnit(version string) string { return "php" + version + "-fpm" }

// fpmDir : dossier des pools des sites.
func (o *Ops) fpmDir() string {
	if o.FPMDir != "" {
		return o.FPMDir
	}
	return phpfpm.SiteDir
}

// PoolPath : fichier du pool d'un site pour une version ; key : site.Site.FPMKey (G-358).
func (o *Ops) PoolPath(version, domain string) string {
	return phpfpm.PoolFile(o.fpmDir(), version, domain)
}

// buildPool : pool du site, processus au plus proportionnés à sa mémoire (G-268).
func (o *Ops) buildPool(ctx context.Context, s *site.Site, version string, limits phpfpm.Limits) (string, Limits, error) {
	sl, err := o.SiteLimits(ctx, s.ID)
	if err != nil {
		return "", sl, err
	}
	limits = limits.OrDefault()
	limits.MaxChildren = phpfpm.MaxChildrenFor(sl.MemoryMiB, limits.MemoryLimit)
	return phpfpm.Build(phpfpm.Pool{Name: s.FPMKey(), Socket: phpfpm.SocketPath(s.User, version), User: s.User, Group: s.User, WebUser: system.WebServerUser, Limits: limits}), sl, nil
}

// CreatePool écrit le pool du site dans la version donnée, sur son socket Unix
// (phpfpm.SocketPath, audit AC-3), avec ses réglages PHP (forme refusée : défaut), puis lance
// ou recharge le service PHP-FPM du site pour cette version (w3panel-php-fpm@, G-268) et y
// pose les limites du site. Réécrit un pool existant de la même façon.
func (o *Ops) CreatePool(ctx context.Context, s *site.Site, version string, limits phpfpm.Limits) error {
	content, sl, err := o.buildPool(ctx, s, version, limits)
	if err != nil {
		return err
	}
	if err := o.ensurePoolDir(ctx, version); err != nil {
		return err
	}
	path := o.PoolPath(version, s.FPMKey())
	write := func(c []byte) error {
		return system.WriteFile(ctx, o.Run, system.File{Path: path, Content: c, Mode: "644", Owner: "root", Group: "root", As: system.AsRoot})
	}
	// Ancien pool (0640 root:wpanel, lisible par le panneau ; le mode et le groupe sont ceux de la
	// règle de w3panel-root, SEC-07), remis si le nouveau est refusé.
	old, _ := os.ReadFile(path)
	if err := write(system.EchoContent(content)); err != nil {
		return err
	}
	err = o.startPool(ctx, version, s.FPMKey(), sl)
	if err != nil && len(old) > 0 && string(old) != string(system.EchoContent(content)) {
		// Rechargement refusé (php-fpm -t dans ExecReload, G-280, LP-AUDIT-169) : le maître garde
		// l'ancienne configuration ; le fichier aussi, pour le prochain démarrage.
		undo, cancel := system.UndoContext(ctx)
		defer cancel()
		if rerr := system.WriteFile(undo, o.Run, system.File{Path: path, Content: old, Mode: "644", Owner: "root", Group: "root", As: system.AsRoot}); rerr != nil {
			return errors.Join(err, fmt.Errorf("ancien pool non remis : %w", rerr))
		}
		return fmt.Errorf("pool refusé, ancien pool remis : %w", err)
	}
	return err
}

// ensurePoolDir crée le dossier des pools d'une version (root, 0755 ; sans effet s'il existe).
func (o *Ops) ensurePoolDir(ctx context.Context, version string) error {
	c, err := system.Mkdir(phpfpm.PoolDir(o.fpmDir(), version), "755", "", "", system.AsRoot)
	if err != nil {
		return err
	}
	_, err = o.Run.Run(ctx, c)
	return err
}

// startPool lance le service PHP-FPM du site (sans effet s'il tourne), le recharge (pool relu)
// et y pose les limites du site.
func (o *Ops) startPool(ctx context.Context, version, domain string, sl Limits) error {
	return o.runPool(ctx, version, domain, sl, true)
}

// ensurePool : comme startPool, sans rechargement (pool inchangé).
func (o *Ops) ensurePool(ctx context.Context, version, domain string, sl Limits) error {
	return o.runPool(ctx, version, domain, sl, false)
}

func (o *Ops) runPool(ctx context.Context, version, domain string, sl Limits, reload bool) error {
	unit := phpfpm.Unit(version, domain)
	// Unité propre au site (todo_sites-autonomes.md) écrite avant l'activation, qui pose alors
	// le lien d'activation vers elle ; rejouable, sans effet si elle est en place.
	steps := []func(string) (system.Cmd, error){system.SiteUnitWrite, system.ServiceEnableNow}
	if reload {
		steps = append(steps, system.ServiceReload)
	}
	for _, build := range steps {
		c, err := build(unit)
		if err != nil {
			return err
		}
		if _, err := o.Run.Run(ctx, c); err != nil {
			return err
		}
	}
	c, err := system.ServiceLimits(unit, sl.MemoryMiB, sl.CPUPercent, sl.Tasks)
	if err != nil {
		return err
	}
	_, err = o.Run.Run(ctx, c)
	return err
}

// RemovePool arrête le service PHP-FPM du site pour une version, le retire du démarrage et
// supprime son pool (rejouable).
func (o *Ops) RemovePool(ctx context.Context, domain, version string) error {
	stop, err := system.ServiceDisableNow(phpfpm.Unit(version, domain))
	if err != nil {
		return err
	}
	if _, err := o.Run.Run(ctx, stop); err != nil {
		return err
	}
	rm, err := system.Remove(o.PoolPath(version, domain), false, system.AsRoot)
	if err != nil {
		return err
	}
	if _, err := o.Run.Run(ctx, rm); err != nil {
		return err
	}
	// Unité propre au site et fichier principal (todo_sites-autonomes.md).
	unit, err := system.SiteUnitRemove(phpfpm.Unit(version, domain))
	if err != nil {
		return err
	}
	_, err = o.Run.Run(ctx, unit)
	return err
}

// WriteCertificateFiles écrit le certificat actif du site depuis la base (clé, certificat et
// chaîne) sous le nom key (site.Site.FileKey, G-358) : reconstruction après la perte du serveur
// (LP-AUDIT-181), migration des noms du site (G-359). Sans certificat enregistré : rien.
func (o *Ops) WriteCertificateFiles(ctx context.Context, s *site.Site, key string) error {
	if !s.CertificateID.Valid {
		return nil
	}
	var pkey, crt string
	var chain sql.NullString
	err := o.DB.QueryRowContext(ctx, `SELECT private_key, certificate, certificate_chain FROM certificate WHERE id = ?`, s.CertificateID.Int64).Scan(&pkey, &crt, &chain)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if pkey, err = secret.Open(o.Cipher, pkey); err != nil { // jamais le texte chiffré dans un fichier de nginx
		return fmt.Errorf("clé privée du certificat enregistré : %w", err)
	}
	full := strings.TrimRight(crt, "\n") + "\n"
	if chain.Valid && strings.TrimSpace(chain.String) != "" {
		full += strings.TrimRight(chain.String, "\n") + "\n"
	}
	if err := system.WriteFile(ctx, o.Run, system.File{Path: "/etc/nginx/ssl-certificates/" + key + ".key", Content: system.EchoContent(pkey), Mode: "600", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
		return err
	}
	return system.WriteFile(ctx, o.Run, system.File{Path: "/etc/nginx/ssl-certificates/" + key + ".crt", Content: system.EchoContent(full), Mode: "644", Owner: "root", Group: "root", As: system.AsRoot})
}
