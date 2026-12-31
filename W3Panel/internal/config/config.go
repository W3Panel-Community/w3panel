// Package config charge et valide la configuration du panneau.
//
// Ordre de priorité : valeurs par défaut < fichier TOML < variables d'environnement.
// Le fichier est strict : une clé inconnue est une erreur (faute de frappe repérée au
// démarrage plutôt qu'ignorée).
package config

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// DefaultPath est le fichier lu quand ni --config ni W3PANEL_CONFIG ne sont donnés.
const DefaultPath = "/etc/w3panel/config.toml"

// Modes de HTTP clair. Le mode par défaut ("") est HTTPS natif.
const (
	PlainHTTPOff   = ""
	PlainHTTPDev   = "dev"   // développement local, adresse de bouclage seulement
	PlainHTTPProxy = "proxy" // derrière un proxy inverse déclaré dans trusted_proxies
)

// Config est la configuration complète de W3Panel (fichier TOML et variables d'environnement).
type Config struct {
	Server   Server   `toml:"server"`
	Database Database `toml:"database"`
	Log      Log      `toml:"log"`
	App      App      `toml:"app"`
	System   System   `toml:"system"`
	API      API      `toml:"api"`
}

// API règle le service w3panel-api (decisions.md G-037). Même certificat et même mode
// HTTPS/HTTP que le panneau (server.tls, server.plain_http).
type API struct {
	// Listen : adresse d'écoute, par exemple ":8444".
	Listen string `toml:"listen"`
	// DatabasePath : base propre à l'API (clés, tâches, audit), distincte de celle du panneau.
	DatabasePath string `toml:"database_path"`
	// RateLimitPerMinute : requêtes permises par clé et par minute.
	RateLimitPerMinute int `toml:"rate_limit_per_minute"`
	// AllowedIPs : adresses ou réseaux CIDR autorisés ; vide : toutes.
	AllowedIPs []string `toml:"allowed_ips"`
	// AuditRetentionDays : durée de conservation du journal d'audit de l'API.
	AuditRetentionDays int `toml:"audit_retention_days"`

	allowedPrefixes []netip.Prefix
}

// CheckAPIListen : en mode développement (HTTP clair), l'API n'écoute que sur la boucle
// locale. Contrôlé au démarrage de w3panel-api, pour ne pas invalider la configuration du
// panneau quand l'API n'est pas utilisée.
func (c *Config) CheckAPIListen() error {
	h, _, err := net.SplitHostPort(c.API.Listen)
	if err != nil {
		return fmt.Errorf("api.listen %q : %w", c.API.Listen, err)
	}
	if c.Server.PlainHTTP == PlainHTTPDev && !isLoopbackHost(h) {
		return fmt.Errorf("server.plain_http = \"dev\" : api.listen limité à la boucle locale, reçu %q", c.API.Listen)
	}
	return nil
}

// AllowedPrefixes : réseaux validés de api.allowed_ips (après Validate).
func (a API) AllowedPrefixes() []netip.Prefix { return a.allowedPrefixes }

// System règle l'exécution des commandes système.
type System struct {
	// Chemin de sudo (le panneau tourne sous wpanel ; les commandes root passent par sudo).
	SudoPath string `toml:"sudo_path"`
	// DryRun : aucune commande système n'est exécutée (essai de l'interface).
	DryRun bool `toml:"dry_run"`
}

// Server : écoute HTTP(S), délais et mode HTTP clair.
type Server struct {
	// Adresse d'écoute, par exemple ":8443" ou "127.0.0.1:8443".
	Listen string `toml:"listen"`
	// "" (HTTPS natif, production), "dev" ou "proxy".
	PlainHTTP string `toml:"plain_http"`
	// Adresses ou réseaux CIDR des proxys dont on croit X-Forwarded-For (mode "proxy").
	TrustedProxies       []string `toml:"trusted_proxies"`
	ReadHeaderTimeoutS   int      `toml:"read_header_timeout_secs"`
	RequestTimeoutS      int      `toml:"request_timeout_secs"`
	IdleTimeoutS         int      `toml:"idle_timeout_secs"`
	ShutdownTimeoutS     int      `toml:"shutdown_timeout_secs"`
	MaxHeaderBytes       int      `toml:"max_header_bytes"`
	TLS                  TLS      `toml:"tls"`
	trustedProxyPrefixes []netip.Prefix
}

// TLS : certificat et clé du panneau, domaine personnalisé, rechargement.
type TLS struct {
	CertFile string `toml:"cert_file"`
	KeyFile  string `toml:"key_file"`
	// Intervalle de contrôle des fichiers pour recharger un certificat renouvelé.
	ReloadIntervalS int `toml:"reload_interval_secs"`
	// Paire du domaine personnalisé du panneau (page Réglages), présentée selon le nom
	// demandé (SNI) ; écrite par le panneau, absente tant qu'aucun domaine n'est configuré.
	CustomDomainCertFile string `toml:"custom_domain_cert_file"`
	CustomDomainKeyFile  string `toml:"custom_domain_key_file"`
}

// Database : chemin de la base SQLite et délai d'attente des verrous.
type Database struct {
	Path          string `toml:"path"`
	BusyTimeoutMs int    `toml:"busy_timeout_ms"`
}

// Log : niveau et format du journal.
type Log struct {
	Level  string `toml:"level"`  // debug, info, warn, error
	Format string `toml:"format"` // text, json
}

// Logger crée le journal écrit dans w (stderr, repris par journald sous systemd).
func (l Log) Logger(w io.Writer) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(l.Level))
	opts := &slog.HandlerOptions{Level: level}
	w = forJournal(w)
	if l.Format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

// App : réglages applicatifs (dossiers, services externes, limites).
type App struct {
	// Fichier contenant APP_SECRET, généré à l'installation : clé des secrets chiffrés en
	// base (format Defuse du PHP) et des cookies de session anonyme.
	SecretFile string `toml:"secret_file"`
	// Dossier des jetons d'autologin (fichiers .token_<jeton>), <projet>/var comme dans le PHP.
	AutologinTokenDir string `toml:"autologin_token_dir"`
	// Jeton d'installation, écrit par w3panel-setup à la création de la base : la page de
	// création du premier administrateur l'exige, puis le supprime (audit AE-1).
	SetupTokenFile string `toml:"setup_token_file"`
	// Ressources du paquet (resources/ du PHP : squelettes des comptes de site, gabarit
	// logrotate, blocs de redirection nginx, contrôleurs du cache de pages), lisibles par tous.
	ResourcesDir string `toml:"resources_dir"`
	// VhostTemplatesDir : modèles de vhost système lus par vhost-templates:import
	// (<application>/<nom du modèle>) ; vide : <resources_dir>/vhost-templates.
	VhostTemplatesDir string `toml:"vhost_templates_dir"`
	// HTTP3 : APP_HTTP3 du PHP (bloc de redirection redirect-http3 des nouveaux sites).
	HTTP3 bool `toml:"http3"`
	// ACMEDirectoryURL : annuaire ACME des certificats des sites (Let's Encrypt).
	ACMEDirectoryURL string `toml:"acme_directory_url"`
	// ACMEStagingDirectoryURL : annuaire de l'essai à blanc fait avant chaque émission
	// depuis le panneau ou lets-encrypt:install:certificate ; vide : pas d'essai à blanc.
	ACMEStagingDirectoryURL string `toml:"acme_staging_directory_url"`
	// FileManagerMaxMB : taille maximale d'un fichier chargé, lu ou téléchargé par le
	// gestionnaire de fichiers (le fichier transite en mémoire).
	FileManagerMaxMB int `toml:"file_manager_max_mb"`
	// BasicAuthFile : identifiants du basic auth du panneau (« utilisateur:hachage ») ;
	// fichier absent : pas de basic auth. Même chemin que le PHP, qui le faisait lire par son
	// vhost nginx ; ici le panneau le lit lui-même.
	BasicAuthFile string `toml:"basic_auth_file"`
	// VersionCheckURL : adresse HTTPS qui rend la dernière version de W3Panel en texte brut
	// (bouton « Update available » du pied de page) ; par défaut, le site de distribution
	// (G-429) ; vide : aucune requête (ADR-010).
	VersionCheckURL string `toml:"version_check_url"`
	// AdminerSocket : socket du PHP-FPM d'Adminer (service w3panel-adminer) ; vide : gestion
	// des bases par Adminer désactivée.
	AdminerSocket string `toml:"adminer_socket"`
	// AdminerScript : point d'entrée d'Adminer (extension W3Panel), sur la machine de PHP-FPM.
	AdminerScript string `toml:"adminer_script"`
}

// Default renvoie la configuration par défaut (production, HTTPS natif sur :8443).
func Default() Config {
	return Config{
		Server: Server{
			Listen:             ":8443",
			ReadHeaderTimeoutS: 10,
			RequestTimeoutS:    90,
			IdleTimeoutS:       120,
			ShutdownTimeoutS:   20,
			MaxHeaderBytes:     64 << 10,
			TLS: TLS{
				CertFile:             "/opt/w3panel/services/nginx/ssl-certificates/cert.crt",
				KeyFile:              "/opt/w3panel/services/nginx/ssl-certificates/private.key",
				ReloadIntervalS:      60,
				CustomDomainCertFile: "/opt/w3panel/services/nginx/ssl-certificates/custom-domain.crt",
				CustomDomainKeyFile:  "/opt/w3panel/services/nginx/ssl-certificates/custom-domain.key",
			},
		},
		Database: Database{
			Path:          "/opt/w3panel/htdocs/app/data/db.sq3",
			BusyTimeoutMs: 5000,
		},
		Log: Log{Level: "info", Format: "text"},
		App: App{SecretFile: "/etc/w3panel/app_secret", AutologinTokenDir: "/opt/w3panel/htdocs/app/files/var", SetupTokenFile: "/opt/w3panel/htdocs/app/data/setup_token", ResourcesDir: "/usr/share/w3panel/resources",
			ACMEDirectoryURL: "https://acme-v02.api.letsencrypt.org/directory", ACMEStagingDirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
			FileManagerMaxMB: 512, VersionCheckURL: "https://w3panel.siladel.fr/release/LATEST", BasicAuthFile: "/opt/w3panel/services/nginx/basic-auth/credentials",
			AdminerSocket: "/run/w3panel-adminer/php-fpm.sock", AdminerScript: "/usr/share/w3panel/adminer/index.php"},
		System: System{SudoPath: "/usr/bin/sudo"},
		API:    API{Listen: ":8444", DatabasePath: "/opt/w3panel/htdocs/app/data/w3panel-api.sq3", RateLimitPerMinute: 120, AuditRetentionDays: 90},
	}
}

// Env donne accès aux variables d'environnement (remplaçable dans les tests).
type Env func(key string) (string, bool)

// OSEnv lit l'environnement du processus.
func OSEnv(key string) (string, bool) { return os.LookupEnv(key) }

// Load lit la configuration. path vide : W3PANEL_CONFIG, sinon DefaultPath.
// Un fichier demandé explicitement (argument ou variable) doit exister ; le fichier par
// défaut peut manquer (valeurs par défaut + environnement).
func Load(path string, env Env) (*Config, error) {
	cfg := Default()
	explicit := path != ""
	if !explicit {
		if p, ok := env("W3PANEL_CONFIG"); ok && p != "" {
			path, explicit = p, true
		} else {
			path = DefaultPath
		}
	}
	if err := decodeFile(path, explicit, &cfg); err != nil {
		return nil, err
	}
	if err := applyEnv(&cfg, env); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// decodeFile lit le fichier TOML (absent : erreur seulement s'il a été désigné explicitement).
func decodeFile(path string, explicit bool, cfg *Config) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return nil
		}
		return fmt.Errorf("lecture de la configuration %s : %w", path, err)
	}
	md, err := toml.Decode(string(data), cfg)
	if err != nil {
		return fmt.Errorf("configuration %s : %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		return fmt.Errorf("configuration %s : clé(s) inconnue(s) : %s", path, strings.Join(keys, ", "))
	}
	return nil
}

// applyEnv applique les variables d'environnement W3PANEL_* à la configuration.
func applyEnv(cfg *Config, env Env) error {
	str := map[string]*string{
		"W3PANEL_LISTEN":              &cfg.Server.Listen,
		"W3PANEL_PLAIN_HTTP":          &cfg.Server.PlainHTTP,
		"W3PANEL_TLS_CERT_FILE":       &cfg.Server.TLS.CertFile,
		"W3PANEL_TLS_KEY_FILE":        &cfg.Server.TLS.KeyFile,
		"W3PANEL_DATABASE_PATH":       &cfg.Database.Path,
		"W3PANEL_LOG_LEVEL":           &cfg.Log.Level,
		"W3PANEL_LOG_FORMAT":          &cfg.Log.Format,
		"W3PANEL_APP_SECRET_FILE":     &cfg.App.SecretFile,
		"W3PANEL_SETUP_TOKEN_FILE":    &cfg.App.SetupTokenFile,
		"W3PANEL_RESOURCES_DIR":       &cfg.App.ResourcesDir,
		"W3PANEL_VHOST_TEMPLATES_DIR": &cfg.App.VhostTemplatesDir,
	}
	for key, dst := range str {
		if v, ok := env(key); ok {
			*dst = strings.TrimSpace(v)
		}
	}
	if v, ok := env("W3PANEL_TRUSTED_PROXIES"); ok {
		cfg.Server.TrustedProxies = nil
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				cfg.Server.TrustedProxies = append(cfg.Server.TrustedProxies, p)
			}
		}
	}
	if v, ok := env("W3PANEL_SYSTEM_DRY_RUN"); ok {
		cfg.System.DryRun = v == "1" || strings.EqualFold(v, "true")
	}
	if v, ok := env("W3PANEL_DATABASE_BUSY_TIMEOUT_MS"); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("W3PANEL_DATABASE_BUSY_TIMEOUT_MS : entier attendu")
		}
		cfg.Database.BusyTimeoutMs = n
	}
	return nil
}

// Validate contrôle la cohérence de la configuration. Les fichiers (certificat, base,
// secret) ne sont pas ouverts ici : leur contenu est vérifié par leurs propriétaires.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	host, port, err := net.SplitHostPort(c.Server.Listen)
	if err != nil {
		add("server.listen %q : adresse attendue sous la forme hôte:port ou :port", c.Server.Listen)
	} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		add("server.listen %q : port invalide", c.Server.Listen)
	}

	c.Server.trustedProxyPrefixes = nil
	for _, p := range c.Server.TrustedProxies {
		prefix, err := parsePrefix(p)
		if err != nil {
			add("server.trusted_proxies : %q n'est ni une adresse IP ni un réseau CIDR", p)
			continue
		}
		c.Server.trustedProxyPrefixes = append(c.Server.trustedProxyPrefixes, prefix)
	}

	switch c.Server.PlainHTTP {
	case PlainHTTPOff:
		if c.Server.TLS.CertFile == "" || c.Server.TLS.KeyFile == "" {
			add("server.tls.cert_file et server.tls.key_file sont obligatoires : le panneau sert lui-même HTTPS")
		}
		if c.Server.TLS.ReloadIntervalS < 1 {
			add("server.tls.reload_interval_secs doit être ≥ 1")
		}
		checkAbs(add, "server.tls.cert_file", c.Server.TLS.CertFile)
		checkAbs(add, "server.tls.key_file", c.Server.TLS.KeyFile)
		if (c.Server.TLS.CustomDomainCertFile == "") != (c.Server.TLS.CustomDomainKeyFile == "") {
			add("server.tls.custom_domain_cert_file et server.tls.custom_domain_key_file vont ensemble")
		}
		if c.Server.TLS.CustomDomainCertFile != "" {
			checkAbs(add, "server.tls.custom_domain_cert_file", c.Server.TLS.CustomDomainCertFile)
			checkAbs(add, "server.tls.custom_domain_key_file", c.Server.TLS.CustomDomainKeyFile)
		}
		if len(c.Server.TrustedProxies) > 0 {
			add("server.trusted_proxies n'a de sens qu'avec server.plain_http = \"proxy\"")
		}
	case PlainHTTPDev:
		if err == nil && !isLoopbackHost(host) {
			add("server.plain_http = \"dev\" : écoute limitée à la boucle locale (127.0.0.1, ::1 ou localhost), reçu %q", c.Server.Listen)
		}
	case PlainHTTPProxy:
		if len(c.Server.TrustedProxies) == 0 {
			add("server.plain_http = \"proxy\" exige server.trusted_proxies (adresse du proxy inverse)")
		}
	default:
		add("server.plain_http %q : valeurs admises \"\" (HTTPS), \"dev\", \"proxy\"", c.Server.PlainHTTP)
	}

	for name, v := range map[string]int{
		"server.read_header_timeout_secs": c.Server.ReadHeaderTimeoutS,
		"server.request_timeout_secs":     c.Server.RequestTimeoutS,
		"server.idle_timeout_secs":        c.Server.IdleTimeoutS,
		"server.shutdown_timeout_secs":    c.Server.ShutdownTimeoutS,
	} {
		if v < 1 {
			add("%s doit être ≥ 1", name)
		}
	}
	if c.Server.MaxHeaderBytes < 4096 {
		add("server.max_header_bytes doit être ≥ 4096")
	}

	if _, p, err := net.SplitHostPort(c.API.Listen); err != nil {
		add("api.listen %q : adresse attendue sous la forme hôte:port ou :port", c.API.Listen)
	} else if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		add("api.listen %q : port invalide", c.API.Listen)
	}
	if c.API.DatabasePath == "" {
		add("api.database_path est obligatoire")
	}
	checkAbs(add, "api.database_path", c.API.DatabasePath)
	if c.API.RateLimitPerMinute < 1 {
		add("api.rate_limit_per_minute doit être ≥ 1")
	}
	if c.API.AuditRetentionDays < 1 {
		add("api.audit_retention_days doit être ≥ 1")
	}
	c.API.allowedPrefixes = nil
	for _, p := range c.API.AllowedIPs {
		prefix, err := parsePrefix(p)
		if err != nil {
			add("api.allowed_ips : %q n'est ni une adresse IP ni un réseau CIDR", p)
			continue
		}
		c.API.allowedPrefixes = append(c.API.allowedPrefixes, prefix)
	}

	if c.Database.Path == "" {
		add("database.path est obligatoire")
	}
	checkAbs(add, "database.path", c.Database.Path)
	if c.Database.BusyTimeoutMs < 0 {
		add("database.busy_timeout_ms doit être ≥ 0")
	}

	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		add("log.level %q : valeurs admises debug, info, warn, error", c.Log.Level)
	}
	switch c.Log.Format {
	case "text", "json":
	default:
		add("log.format %q : valeurs admises text, json", c.Log.Format)
	}
	if c.App.SecretFile == "" {
		add("app.secret_file est obligatoire")
	}
	checkAbs(add, "app.secret_file", c.App.SecretFile)
	if c.App.AdminerSocket != "" {
		checkAbs(add, "app.adminer_socket", c.App.AdminerSocket)
		checkAbs(add, "app.adminer_script", c.App.AdminerScript)
	}
	checkAbs(add, "app.autologin_token_dir", c.App.AutologinTokenDir)
	checkAbs(add, "app.setup_token_file", c.App.SetupTokenFile)
	checkAbs(add, "app.resources_dir", c.App.ResourcesDir)
	if c.App.VhostTemplatesDir != "" {
		checkAbs(add, "app.vhost_templates_dir", c.App.VhostTemplatesDir)
	}
	checkHTTPS(add, "app.acme_directory_url", c.App.ACMEDirectoryURL, true)
	if c.App.FileManagerMaxMB < 1 || c.App.FileManagerMaxMB > 4096 {
		add("app.file_manager_max_mb %d : valeur admise de 1 à 4096", c.App.FileManagerMaxMB)
	}
	checkHTTPS(add, "app.acme_staging_directory_url", c.App.ACMEStagingDirectoryURL, false)
	if c.App.BasicAuthFile == "" {
		add("app.basic_auth_file est obligatoire")
	}
	checkAbs(add, "app.basic_auth_file", c.App.BasicAuthFile)
	checkHTTPS(add, "app.version_check_url", c.App.VersionCheckURL, false)
	if c.System.SudoPath == "" {
		add("system.sudo_path est obligatoire")
	}
	checkAbs(add, "system.sudo_path", c.System.SudoPath)

	return errors.Join(errs...)
}

// checkAbs signale un chemin qui n'est pas absolu.
func checkAbs(add func(string, ...any), name, path string) {
	if path != "" && !filepath.IsAbs(path) {
		add("%s %q : chemin absolu attendu", name, path)
	}
}

// isLoopbackHost indique si l'hôte est une adresse de bouclage (ou localhost).
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// parsePrefix lit un réseau CIDR, ou une adresse seule (réseau d'une adresse).
func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// TrustedProxyPrefixes renvoie les réseaux validés de server.trusted_proxies (après Validate).
func (s Server) TrustedProxyPrefixes() []netip.Prefix { return s.trustedProxyPrefixes }

// TLSEnabled indique si le serveur termine TLS lui-même.
func (s Server) TLSEnabled() bool { return s.PlainHTTP == PlainHTTPOff }

// ReadHeaderTimeout renvoie le délai de lecture des en-têtes.
func (s Server) ReadHeaderTimeout() time.Duration {
	return time.Duration(s.ReadHeaderTimeoutS) * time.Second
}

// RequestTimeout renvoie le délai maximal d'une requête.
func (s Server) RequestTimeout() time.Duration { return time.Duration(s.RequestTimeoutS) * time.Second }

// IdleTimeout renvoie le délai d'inactivité des connexions.
func (s Server) IdleTimeout() time.Duration { return time.Duration(s.IdleTimeoutS) * time.Second }

// ShutdownTimeout renvoie le délai d'arrêt gracieux.
func (s Server) ShutdownTimeout() time.Duration {
	return time.Duration(s.ShutdownTimeoutS) * time.Second
}

// ReloadInterval renvoie l'intervalle de rechargement du certificat.
func (t TLS) ReloadInterval() time.Duration { return time.Duration(t.ReloadIntervalS) * time.Second }

// BusyTimeout renvoie le délai d'attente des verrous SQLite.
func (d Database) BusyTimeout() time.Duration {
	return time.Duration(d.BusyTimeoutMs) * time.Millisecond
}

// LoadSecret lit APP_SECRET depuis app.secret_file. Le fichier ne doit pas être lisible
// par tous ; le secret n'est jamais journalisé.
func (c *Config) LoadSecret() ([]byte, error) {
	info, err := os.Stat(c.App.SecretFile)
	if err != nil {
		return nil, fmt.Errorf("secret applicatif %s : %w", c.App.SecretFile, err)
	}
	if info.Mode().Perm()&0o004 != 0 {
		return nil, fmt.Errorf("secret applicatif %s : lisible par tous (mode %o), attendu 0640 ou plus strict", c.App.SecretFile, info.Mode().Perm())
	}
	data, err := os.ReadFile(c.App.SecretFile)
	if err != nil {
		return nil, fmt.Errorf("secret applicatif %s : %w", c.App.SecretFile, err)
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return nil, fmt.Errorf("secret applicatif %s : fichier vide", c.App.SecretFile)
	}
	return []byte(secret), nil
}

// checkHTTPS : URL https absolue (obligatoire si required).
func checkHTTPS(add func(string, ...any), key, v string, required bool) {
	if v == "" {
		if required {
			add("%s est obligatoire", key)
		}
		return
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		add("%s %q : URL https attendue", key, v)
	}
}

// TemplatesDir : dossier des modèles de vhost système.
func (a App) TemplatesDir() string {
	if a.VhostTemplatesDir != "" {
		return a.VhostTemplatesDir
	}
	return strings.TrimRight(a.ResourcesDir, "/") + "/vhost-templates"
}

// Port : port d'écoute du panneau (server.listen, « :8443 » par défaut) ; 0 s'il est illisible.
func (s Server) Port() int {
	_, port, err := net.SplitHostPort(s.Listen)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return 0
	}
	return n
}
