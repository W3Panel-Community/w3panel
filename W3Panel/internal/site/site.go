// Package site : sites hébergés (table site et tables rattachées), en lecture seule, et
// contrôle d'accès. Les modifications sont faites par d'autres paquets (sitecreate,
// siteops…).
package site

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"strconv"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/sitelock"
	"w3panel/internal/store"
)

// Types de site (Site::TYPE_*).
const (
	TypePHP          = "php"
	TypeStatic       = "static"
	TypeNodejs       = "nodejs"
	TypePython       = "python"
	TypeReverseProxy = "reverse-proxy"
)

// Types de certificat (Certificate::TYPE_*, colonne texte contenant un entier).
const (
	CertSelfSigned  = 1
	CertLetsEncrypt = 2
	CertImported    = 3
)

// Site est une ligne de la table site.
type Site struct {
	ID              int64
	Type            string
	DomainName      string
	RootDirectory   string
	User            string
	VhostTemplate   string
	Application     string
	ReverseProxyURL string
	VarnishCache    bool
	CloudflareOnly  bool
	CertificateID   sql.NullInt64
	SSHKeys         string
	// NamesByAccount, FPMByAccount : fichiers du serveur nommés par le compte (G-358) ; voir
	// FileKey et FPMKey.
	NamesByAccount bool
	FPMByAccount   bool
	// Suspended : site suspendu par un administrateur (G-412) ; son vhost répond 503 à tout,
	// sauf au défi ACME.
	Suspended bool
}

// FileKey : nom des fichiers nginx du site (vhost, certificat, pare-feu applicatif, cache de
// pages, basic auth) : son compte, ou son domaine principal tant qu'il n'est pas migré
// (todo_identifiant-site.md, G-358). Un compte n'a jamais de point, un domaine toujours : les
// deux formes ne se confondent pas.
func (s *Site) FileKey() string {
	if s.NamesByAccount {
		return s.User
	}
	return s.DomainName
}

// FPMKey : nom du pool, du fichier principal et de l'unité PHP-FPM du site (compte, ou domaine
// jusqu'au prochain redémarrage de son PHP après la migration, décision 7).
func (s *Site) FPMKey() string {
	if s.FPMByAccount {
		return s.User
	}
	return s.DomainName
}

// Repo lit les sites.
type Repo struct{ DB *store.DB }

const siteColumns = `id, type, domain_name, root_directory, user, vhost_template, COALESCE(application, ''), COALESCE(reverse_proxy_url, ''),
	varnish_cache, allow_traffic_from_cloudflare_only, certificate_id, COALESCE(ssh_keys, ''), names_by_account, fpm_by_account,
	suspended_at IS NOT NULL`

// ByDomain renvoie le site du domaine (nil s'il n'existe pas).
func (r Repo) ByDomain(ctx context.Context, domain string) (*Site, error) {
	var s Site
	err := r.DB.QueryRowContext(ctx, `SELECT `+siteColumns+` FROM site WHERE domain_name = ?`, domain).
		Scan(&s.ID, &s.Type, &s.DomainName, &s.RootDirectory, &s.User, &s.VhostTemplate, &s.Application, &s.ReverseProxyURL,
			&s.VarnishCache, &s.CloudflareOnly, &s.CertificateID, &s.SSHKeys, &s.NamesByAccount, &s.FPMByAccount, &s.Suspended)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// ByID renvoie le site de cet identifiant (nil s'il n'existe pas).
func (r Repo) ByID(ctx context.Context, id int64) (*Site, error) {
	var s Site
	err := r.DB.QueryRowContext(ctx, `SELECT `+siteColumns+` FROM site WHERE id = ?`, id).
		Scan(&s.ID, &s.Type, &s.DomainName, &s.RootDirectory, &s.User, &s.VhostTemplate, &s.Application, &s.ReverseProxyURL,
			&s.VarnishCache, &s.CloudflareOnly, &s.CertificateID, &s.SSHKeys, &s.NamesByAccount, &s.FPMByAccount, &s.Suspended)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// CanAccess : SitesController::getSite — ROLE_USER seulement sur ses sites (user_sites),
// les autres rôles sur tous.
func (r Repo) CanAccess(ctx context.Context, u *account.User, s *Site) (bool, error) {
	if u == nil || s == nil {
		return false, nil
	}
	if u.SeesAllSites() {
		return true, nil
	}
	var one int
	err := r.DB.QueryRowContext(ctx, `SELECT 1 FROM user_sites WHERE user_id = ? AND site_id = ?`, u.ID, s.ID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// Summary : ligne d'une liste de sites.
type Summary struct {
	DomainName, Type, User, Application string
	CreatedAt                           time.Time
}

// Summaries liste les sites visibles par u, par domaine : tous pour un administrateur, un
// gestionnaire de sites ou sans utilisateur (u nil) ; ceux de user_sites pour un Utilisateur.
func (r Repo) Summaries(ctx context.Context, u *account.User) ([]Summary, error) {
	q, args := `SELECT s.domain_name, s.type, s.user, COALESCE(s.application, ''), s.created_at || '' FROM site s`, []any{}
	if u != nil && !u.SeesAllSites() {
		q += ` JOIN user_sites us ON us.site_id = s.id AND us.user_id = ?`
		args = append(args, u.ID)
	}
	rows, err := r.DB.QueryContext(ctx, q+` ORDER BY s.domain_name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Summary{}
	for rows.Next() {
		var s Summary
		var created string
		if err := rows.Scan(&s.DomainName, &s.Type, &s.User, &s.Application, &created); err != nil {
			return nil, err
		}
		s.CreatedAt, _ = store.ParseTime(created)
		out = append(out, s)
	}
	return out, rows.Err()
}

// Certificate est un certificat d'un site (sans la clé privée).
type Certificate struct {
	ID        int64
	UID       string
	Type      int
	Default   bool
	ExpiresAt time.Time
	PEM       string
	// ChallengeType : défi de l'émission Let's Encrypt (« dns-01 » pour le DNS-01 manuel,
	// G-078 ; vide : HTTP-01 ou sans objet).
	ChallengeType string
}

// Domains renvoie les noms alternatifs du certificat (Certificate::getDomains : DNS puis
// adresses IP ; liste vide si le PEM est illisible, comme le PHP).
func (c Certificate) Domains() []string {
	block, _ := pem.Decode([]byte(c.PEM))
	if block == nil {
		return []string{}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return []string{}
	}
	out := append([]string{}, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

// Certificates : certificats du site par date de création croissante (OrderBy de Site).
func (r Repo) Certificates(ctx context.Context, siteID int64) ([]Certificate, error) {
	rows, err := r.DB.QueryContext(ctx, `SELECT id, uid, type, default_certificate, expires_at, certificate, COALESCE(challenge_type, '') FROM certificate WHERE site_id = ? ORDER BY created_at ASC, id ASC`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Certificate
	for rows.Next() {
		var c Certificate
		var typ string
		if err := rows.Scan(&c.ID, &c.UID, &typ, &c.Default, &c.ExpiresAt, &c.PEM, &c.ChallengeType); err != nil {
			return nil, err
		}
		c.Type, _ = strconv.Atoi(typ)
		out = append(out, c)
	}
	return out, rows.Err()
}

// CronJob est une tâche cron d'un site.
type CronJob struct {
	ID                                int64
	Minute, Hour, Day, Month, Weekday string
	Command                           string
}

// Schedule : CronJob::getSchedule (« minute heure jour mois jour_semaine »).
func (c CronJob) Schedule() string {
	return c.Minute + " " + c.Hour + " " + c.Day + " " + c.Month + " " + c.Weekday
}

// CronJobs : tâches du site, les plus récentes d'abord (OrderBy createdAt DESC).
func (r Repo) CronJobs(ctx context.Context, siteID int64) ([]CronJob, error) {
	rows, err := r.DB.QueryContext(ctx, `SELECT id, minute, hour, day, month, weekday, command FROM cron_job WHERE site_id = ? ORDER BY created_at DESC, id DESC`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CronJob
	for rows.Next() {
		var c CronJob
		if err := rows.Scan(&c.ID, &c.Minute, &c.Hour, &c.Day, &c.Month, &c.Weekday, &c.Command); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SystemUser est un utilisateur FTP, SSH ou SFTP d'un site.
type SystemUser struct {
	UserName      string
	HomeDirectory string // FTP seulement
	HasKeys       bool   // SFTP seulement : au moins une clé
	PasswordSet   bool   // SFTP seulement : mot de passe posé
}

// FtpUsers : utilisateurs FTP par nom.
func (r Repo) FtpUsers(ctx context.Context, siteID int64) ([]SystemUser, error) {
	return r.systemUsers(ctx, `SELECT user_name, home_directory FROM ftp_user WHERE site_id = ? ORDER BY user_name ASC`, siteID)
}

// SshUsers : utilisateurs SSH par nom.
func (r Repo) SshUsers(ctx context.Context, siteID int64) ([]SystemUser, error) {
	return r.systemUsers(ctx, `SELECT user_name, '' FROM ssh_user WHERE site_id = ? ORDER BY user_name ASC`, siteID)
}

// SftpUsers : comptes SFTP par nom (G-130).
func (r Repo) SftpUsers(ctx context.Context, siteID int64) ([]SystemUser, error) {
	return r.systemUsers(ctx, `SELECT user_name, '', ssh_keys IS NOT NULL AND TRIM(ssh_keys) != '', password_set FROM w3panel_sftp_user WHERE site_id = ? ORDER BY user_name ASC`, siteID)
}

// systemUsers lit les comptes SSH, SFTP ou FTP du site (requête donnée).
func (r Repo) systemUsers(ctx context.Context, q string, siteID int64) ([]SystemUser, error) {
	rows, err := r.DB.QueryContext(ctx, q, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SystemUser
	for rows.Next() {
		var u SystemUser
		dest := []any{&u.UserName, &u.HomeDirectory}
		if cols, err := rows.Columns(); err == nil && len(cols) == 4 {
			dest = append(dest, &u.HasKeys, &u.PasswordSet)
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// Database est une base d'un site avec son serveur et ses utilisateurs.
type Database struct {
	ID     int64
	Name   string
	Engine string // moteur du serveur (MariaDB, MySQL, PostgreSQL)
	Host   string
	Port   int
	Users  []DatabaseUser
}

// DatabaseUser est un utilisateur SQL.
type DatabaseUser struct {
	UserName    string
	Permissions string
}

// Databases : bases du site par nom, sur tous les serveurs, avec leur serveur et leurs
// utilisateurs par nom. SitesController::getSiteDatabases ne gardait que le serveur actif :
// avec deux moteurs (G-052), les bases de l'autre serveur auraient disparu de la page.
func (r Repo) Databases(ctx context.Context, siteID int64) ([]Database, error) {
	rows, err := r.DB.QueryContext(ctx, `SELECT d.id, d.name, s.engine, s.host, s.port, du.user_name, du.permissions FROM "database" d
		JOIN database_server s ON s.id = d.database_server_id
		LEFT JOIN database_user du ON du.database_id = d.id
		WHERE d.site_id = ? ORDER BY d.name ASC, du.user_name ASC`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Database
	for rows.Next() {
		var d Database
		var user, perm sql.NullString
		if err := rows.Scan(&d.ID, &d.Name, &d.Engine, &d.Host, &d.Port, &user, &perm); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].ID != d.ID {
			d.Users = []DatabaseUser{}
			out = append(out, d)
		}
		if user.Valid {
			last := &out[len(out)-1]
			last.Users = append(last.Users, DatabaseUser{UserName: user.String, Permissions: perm.String})
		}
	}
	return out, rows.Err()
}

// ByName : site de ce nom, domaine principal ou domaine associé (désignation d'un site par un
// ancien domaine principal après un changement, décision 3 de todo_identifiant-site.md, G-361).
// nil s'il n'y en a pas.
func (r Repo) ByName(ctx context.Context, name string) (*Site, error) {
	s, err := r.ByDomain(ctx, name)
	if err != nil || s != nil {
		return s, err
	}
	var id int64
	err = r.DB.QueryRowContext(ctx, `SELECT site_id FROM w3panel_site_domain WHERE name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r.ByID(ctx, id)
}

// PHPSettings : réglages PHP-FPM d'un site PHP (table php_settings).
type PHPSettings struct {
	PHPVersion, MemoryLimit, MaxExecutionTime, MaxInputTime, MaxInputVars string
	PostMaxSize, UploadMaxFileSize, AdditionalConfiguration               string
	PoolPort                                                              int
	// NodejsVersion : Node.js installé par nvm pour les outils du site (G-387) ; vide : aucun.
	NodejsVersion string
}

// PHPSettingsOf renvoie les réglages PHP du site (nil s'il n'y en a pas).
func (r Repo) PHPSettingsOf(ctx context.Context, siteID int64) (*PHPSettings, error) {
	var p PHPSettings
	err := r.DB.QueryRowContext(ctx, `SELECT php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, COALESCE(additional_configuration, ''), nodejs_version
		FROM php_settings WHERE site_id = ?`, siteID).Scan(&p.PHPVersion, &p.PoolPort, &p.MemoryLimit, &p.MaxExecutionTime, &p.MaxInputTime, &p.MaxInputVars, &p.PostMaxSize, &p.UploadMaxFileSize, &p.AdditionalConfiguration, &p.NodejsVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

// HasClient : au moins un compte de rôle Client (ROLE_USER) est rattaché au site ; une ligne
// restée pour un compte passé administrateur ou gestionnaire de sites ne compte pas.
func (r Repo) HasClient(ctx context.Context, siteID int64) (bool, error) {
	var yes bool
	err := r.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user_sites us JOIN user u ON u.id = us.user_id WHERE us.site_id = ? AND u.role = ?)`,
		siteID, account.RoleUser).Scan(&yes)
	return yes, err
}

// ProxyConfigured : le vhost de ce reverse proxy est écrit par W3Panel, à partir de sa
// configuration enregistrée (table w3panel_site_proxy, internal/siteproxy, G-488). Il ne se
// modifie alors plus à la main, et l'adresse du site ne se règle plus seule.
func (r Repo) ProxyConfigured(ctx context.Context, siteID int64) (bool, error) {
	var yes bool
	err := r.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM w3panel_site_proxy WHERE site_id = ?)`, siteID).Scan(&yes)
	return yes, err
}

// PHPVersionOf : version PHP du site (« 8.3 »), vide pour un site sans réglages PHP.
func (r Repo) PHPVersionOf(ctx context.Context, siteID int64) (string, error) {
	p, err := r.PHPSettingsOf(ctx, siteID)
	if err != nil || p == nil {
		return "", err
	}
	return p.PHPVersion, nil
}

// AppSettings : réglages Node.js ou Python (version et port de l'application).
type AppSettings struct {
	Version string
	Port    int
	// Socket : l'application écoute sur le socket Unix AppSocketPath (G-214, AG-05) ; faux : sur
	// Port de 127.0.0.1 (mode port), derrière la porte de root depuis G-266 : un autre site qui
	// prend le port de l'application arrêtée ne reçoit rien.
	Socket bool
}

// AppRunDir : dossier du socket de l'application d'un site Node.js ou Python (770, compte du
// site) ; AppSocketPath : le socket, créé par l'application elle-même (G-214, AG-05). nginx,
// membre du groupe du site, s'y connecte ; un autre site ne peut rien créer dans ce dossier.
func AppRunDir(user string) string { return "/home/" + user + "/run" }

// AppSocketPath : voir AppRunDir.
func AppSocketPath(user string) string { return AppRunDir(user) + "/app.sock" }

// AppProxySocketPath : porte de l'application du site, seul socket que nginx joint (G-217,
// LP-AUDIT-002). Ouverte par systemd (AppProxyUnit) dans un dossier de root ; un relais lancé
// sous le compte du site transmet vers AppSocketPath. Le site ne peut pas la remplacer par un
// lien vers le socket d'un autre site.
func AppProxySocketPath(user string) string { return "/run/w3panel-app/" + user + ".sock" }

// AppProxyUnit : unité systemd de la porte (packaging/systemd/w3panel-app@.socket).
func AppProxyUnit(user string) string { return "w3panel-app@" + user + ".socket" }

// AppProxyServiceUnit : relais lancé par la porte du mode socket (w3panel-app@<compte>.service).
func AppProxyServiceUnit(user string) string { return "w3panel-app@" + user + ".service" }

// AppPortProxyUnit : porte d'un site en mode port (packaging/systemd/w3panel-app-port@.socket,
// G-266, LP-AUDIT-151) : même chemin que AppProxyUnit, relais vers 127.0.0.1:<port> qui
// contrôle le propriétaire de chaque connexion. Une seule des deux est active.
func AppPortProxyUnit(user string) string { return "w3panel-app-port@" + user + ".socket" }

// AppPortFile : port de l'application d'un site en mode port, lu par son relais
// (rootop.AppPortsDir).
func AppPortFile(user string) string { return "/etc/w3panel/app-ports/" + user }

// NodejsSettingsOf renvoie les réglages Node.js (nil s'il n'y en a pas).
func (r Repo) NodejsSettingsOf(ctx context.Context, siteID int64) (*AppSettings, error) {
	return r.appSettings(ctx, `SELECT nodejs_version, port, app_socket FROM nodejs_settings WHERE site_id = ?`, siteID)
}

// PythonSettingsOf renvoie les réglages Python (nil s'il n'y en a pas).
func (r Repo) PythonSettingsOf(ctx context.Context, siteID int64) (*AppSettings, error) {
	return r.appSettings(ctx, `SELECT python_version, port, app_socket FROM python_settings WHERE site_id = ?`, siteID)
}

// appSettings lit les réglages de l'application du site (requête donnée).
func (r Repo) appSettings(ctx context.Context, q string, siteID int64) (*AppSettings, error) {
	var a AppSettings
	err := r.DB.QueryRowContext(ctx, q, siteID).Scan(&a.Version, &a.Port, &a.Socket)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &a, err
}

// CreatedAt : date de création d'un site (heure zéro si elle est illisible).
func (r Repo) CreatedAt(ctx context.Context, siteID int64) (time.Time, error) {
	var created string
	if err := r.DB.QueryRowContext(ctx, `SELECT created_at || '' FROM site WHERE id = ?`, siteID).Scan(&created); err != nil {
		return time.Time{}, err
	}
	t, _ := store.ParseTime(created)
	return t, nil
}

// Lock prend le verrou du site s (sitelock.LockCtx, par son compte), puis recharge *s depuis la
// base (ARC2-042) : les appelants ont lu le site avant d'attendre, et l'opération qui les
// précédait a pu changer son modèle de vhost, son domaine ou ses protections. Sans cette
// relecture, l'opération suivante remettait l'ancien état sur disque. Un site qui n'existe plus
// (OPS-07, G-376) : rien n'est écrit pour lui (tâche cron, base, vhost orphelins).
// sitelock.ErrBusy si une autre opération le tient au-delà de sitelock.Wait ; sitelock.ErrGone si
// le site n'existe plus. Le contexte rendu porte le verrou : un appel imbriqué ne le reprend pas
// et laisse *s tel quel (l'appelant l'a déjà rechargé, ou travaille exprès sur une copie
// modifiée, comme la migration des noms). La fonction rendue le libère.
func (r Repo) Lock(ctx context.Context, s *Site) (context.Context, func(), error) {
	nested := sitelock.IsHeld(ctx, s.User)
	ctx, unlock, err := sitelock.LockCtx(ctx, s.User, sitelock.Wait)
	if err != nil {
		return ctx, nil, err
	}
	fresh, err := r.ByID(ctx, s.ID)
	if err == nil && fresh == nil {
		err = sitelock.ErrGone
	}
	if err != nil {
		unlock()
		return ctx, nil, err
	}
	if !nested {
		*s = *fresh
	}
	return ctx, unlock, nil
}
