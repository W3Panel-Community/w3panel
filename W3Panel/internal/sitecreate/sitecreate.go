// Package sitecreate crée les sites PHP, statiques, Node.js, Python et reverse proxy
// (page de création d'un site, commandes site:add:*). Les étapes déjà faites sont annulées
// si une étape échoue (utilisateur, fichiers, pool et vhost ne restent pas en place, I22) ;
// les fichiers du site sont créés sous l'identité de son utilisateur ; le mot de passe n'est
// pas enregistré en base.
package sitecreate

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/pagecache"
	"w3panel/internal/phpfpm"
	"w3panel/internal/phpversions"
	"w3panel/internal/psl"
	"w3panel/internal/rootop"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/sitedomain"
	"w3panel/internal/siteops"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/siteusers"
	"w3panel/internal/stagingname"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/validate"
	"w3panel/internal/vhost"
	"w3panel/internal/waf"
	"w3panel/internal/webaccess"
)

// Noms des modèles de vhost par type.
const (
	TemplateGeneric      = "Generic"
	TemplateStatic       = "Static"
	TemplateNodejs       = "Nodejs"
	TemplatePython       = "Python"
	TemplateReverseProxy = "ReverseProxy"
)

// Ports par défaut (NodejsSettings, PythonSettings).
const (
	DefaultNodejsPort = 3000
	DefaultPythonPort = 8090
)

// Contenus initiaux de la racine web (Creator\PhpSite et Creator\StaticSite du PHP).
const (
	IndexPHP  = "<?php\n\necho 'Hello World :-)';"
	IndexHTML = "<html>\n<head>\n  <title>Hello World :-)</title>  \n</head>  \n<body>\n  Hello World :-)\n</body>  \n</html>"
)

// Mode d'écoute d'une application Node.js ou Python (G-214, AG-05).
const (
	ListenSocket = "socket"
	ListenPort   = "port"
)

// AppListen : mode demandé à la création, la même règle pour le panneau, l'API et wpanelctl.
// listen vide : socket, sauf si un port est donné (scripts écrits avant G-214, qui donnent
// appPort et attendent le mode port) ; valeur inconnue : ok faux.
func AppListen(listen string, portGiven bool) (socket, ok bool) {
	switch strings.TrimSpace(listen) {
	case "":
		return !portGiven, true
	case ListenSocket:
		return true, true
	case ListenPort:
		return false, true
	}
	return false, false
}

// Request décrit le site à créer.
type Request struct {
	Type        string
	DomainName  string
	SiteUser    string
	Application string // modèle de vhost choisi (PHP) ; imposé pour les autres types
	PHPVersion  string
	AppVersion  string // Node.js ou Python
	AppPort     int    // mode port seulement (0 en mode socket)
	// AppSocket : l'application écoute sur le socket Unix site.AppSocketPath (G-214, AG-05,
	// défaut des trois entrées) ; faux : sur AppPort de 127.0.0.1 (mode port).
	AppSocket       bool
	ReverseProxyURL string
	// AnyTemplate : tout modèle existant est accepté pour un site PHP (site:add:php) ; le
	// formulaire web se limite à la liste « Application ».
	AnyTemplate bool
	// RootIsDomain : racine = domaine, sans le dossier du modèle (site WordPress).
	RootIsDomain bool
	// TemplatePHPVersion : version PHP imposée par le modèle (site WordPress) ; Validate ne
	// contrôle pas qu'elle est proposée à la création (L180), l'appelant vérifie qu'elle
	// est installée.
	TemplatePHPVersion bool
	// Login : clés publiques et mot de passe du compte du site (G-241). Le compte du site est
	// le seul à se connecter en SSH ou en SFTP ; le mot de passe n'est accepté que si
	// Paramètres > SSH / SFTP le permet. Vide : le site est créé, personne ne s'y connecte
	// tant qu'une clé n'est pas donnée dans la page du site.
	Login siteusers.LoginInput
	// staging : site de Staging (CreateStaging, G-451) : nom long et préfixe « staging- » permis,
	// racine reprise de la production. Champ privé : aucun formulaire ni requête ne le pose.
	staging *StagingRequest
}

// VhostTemplate est une ligne de la table vhost_template.
type VhostTemplate struct {
	Name, Template, RootDirectory, PHPVersion, VarnishSettings string
}

// Templates lit les modèles par nom croissant.
func Templates(ctx context.Context, db *store.DB) ([]VhostTemplate, error) {
	rows, err := db.QueryContext(ctx, `SELECT name, template, COALESCE(root_directory, ''), COALESCE(php_version, ''), COALESCE(varnish_cache_settings, '') FROM vhost_template ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VhostTemplate
	for rows.Next() {
		var t VhostTemplate
		if err := rows.Scan(&t.Name, &t.Template, &t.RootDirectory, &t.PHPVersion, &t.VarnishSettings); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ignoredTemplates : modèles réservés aux autres types (SiteNewPhpType::IGNORED_TEMPLATES,
// comparés en minuscules).
var ignoredTemplates = map[string]bool{"nodejs": true, "generic": true, "python": true, "reverseproxy": true, "static": true}

// Application : choix du champ « Application » d'un site PHP (data-php-version : version
// recommandée par le modèle).
type Application struct{ Name, PHPVersion string }

// Applications : « Generic » puis les modèles par nom croissant, hors modèles réservés.
func Applications(ctx context.Context, db *store.DB) ([]Application, error) {
	tpls, err := Templates(ctx, db)
	if err != nil {
		return nil, err
	}
	out := []Application{{Name: TemplateGeneric}}
	for _, t := range tpls {
		if t.Name != "" && !ignoredTemplates[strings.ToLower(t.Name)] {
			out = append(out, Application{Name: t.Name, PHPVersion: t.PHPVersion})
		}
	}
	return out, nil
}

// Creator regroupe les dépendances de la création des sites.
type Creator struct {
	Ops          *siteops.Ops
	ResourcesDir string // ressources du paquet (squelettes, logrotate, redirection, cache de pages)
	BinDir       string // interpréteurs Python (/usr/bin)
	HTTP3        bool   // APP_HTTP3 : modèle de redirection redirect-http3
	KeyBits      int    // 4096 (RsaKeyGenerator) ; moins dans les tests
	// LookupUser : présence d'un compte système (UniqueSystemUser) ; nil : os/user.
	LookupUser func(name string) bool
	// SystemFileDirs : dossiers où le compte d'un site donne son nom à un fichier (AM-16) ;
	// nil : /etc/cron.d et /etc/logrotate.d.
	SystemFileDirs []string
	// LockFile : verrou des créations de site, commun au panneau, à l'API et à wpanelctl
	// (AM-22) ; vide : pas de verrou.
	LockFile string
	// Modules : modules compilés, dont ceux permis d'office sur les nouveaux sites (G-477) ;
	// nil : module.Default.
	Modules *module.Registry
}

// LockFileName : nom du verrou des créations, dans le dossier de la base du panneau.
const LockFileName = "site-create.lock"

// CreateLockWait : attente maximale du verrou des créations (une création peut durer plusieurs
// minutes : installation de Node.js, WordPress).
const CreateLockWait = 15 * time.Minute

// ErrTaken : le domaine ou le compte demandé vient d'être pris par une autre création.
var ErrTaken = errors.New("the domain name or the site user has just been taken by another site")

// Violations : erreurs par champ du formulaire.
type Violations map[string][]string

// add ajoute des messages de validation au champ donné.
func (v Violations) add(field string, msgs ...string) {
	if len(msgs) > 0 {
		v[field] = append(v[field], msgs...)
	}
}

// domainRe : DomainNameValidator::PATTERN restreint aux caractères ASCII (les noms
// internationalisés devraient être convertis en punycode : non pris en charge, L35).
var domainRe = regexp.MustCompile(`(?i)^(?:[-a-z0-9]+\.)+[a-z]{2,14}$`)

var siteUserRe = regexp.MustCompile(`(?i)^[a-z][-a-z0-9_]+$`)

const msgExists = "This value already exists."

// checkSiteUser : compte libre (motif, nom réservé, compte Linux, site ou utilisateur de base de
// données du même nom : G-219, LP-AUDIT-001). Messages du champ siteUser. staging : compte d'un
// Staging, seul à pouvoir porter le préfixe réservé et dépasser MaxAccountName (G-451).
func (c *Creator) checkSiteUser(ctx context.Context, name string, staging bool) []string {
	limit := MaxAccountName
	if staging {
		limit = stagingname.MaxAccount
	}
	if stagingname.Reserved(name) != staging {
		return []string{stagingname.MsgReserved}
	}
	if msgs := validate.Check(validate.Of(name), validate.NotBlank, validate.Matches(siteUserRe), validate.MinLength(MinAccountName), validate.MaxLength(limit)); len(msgs) > 0 {
		return msgs
	}
	if c.reservedSiteUser(name) {
		return []string{MsgReserved}
	}
	if c.systemUserExists(name) {
		return []string{msgExists}
	}
	var one int
	if err := c.Ops.DB.QueryRowContext(ctx, `SELECT 1 FROM site WHERE user = ? UNION SELECT 1 FROM database_user WHERE lower(user_name) = lower(?)
		UNION SELECT 1 FROM w3panel_database_free_user WHERE lower(user_name) = lower(?)`, name, name, name).Scan(&one); err == nil {
		return []string{msgExists}
	}
	return nil
}

// MsgReserved : nom de compte réservé au système (AM-16).
const MsgReserved = "This name is reserved by the system."

// reservedSiteUsers : noms de compte refusés même sans compte Linux ni fichier de ce nom : ils
// désignent les fichiers cron et logrotate du paquet ou de services installés plus tard (AM-16).
var reservedSiteUsers = map[string]bool{
	"w3panel": true, "w3paneld": true, "w3panel-api": true, "wpanel": true, "wpanel-rclone": true,
	"nginx": true, "php": true, "mysql": true, "mysql-server": true, "mariadb": true,
	"postgresql": true, "postgresql-common": true, "redis": true, "redis-server": true, "varnish": true, "proftpd": true,
	"proftpd-core": true, "apt": true, "dpkg": true, "certbot": true, "rsyslog": true, "logrotate": true, "cron": true,
	"anacron": true, "sysstat": true, "ufw": true, "unattended-upgrades": true, "e2scrub_all": true, "alternatives": true,
	"btmp": true, "wtmp": true, "fail2ban": true, "modsecurity": true,
}

// reservedSiteUser : le compte d'un site nomme /etc/cron.d/<compte> et /etc/logrotate.d/<compte>,
// écrits à sa création ou à sa première tâche et retirés à sa suppression. Un nom réservé, ou
// dont le fichier existe déjà dans l'un de ces dossiers, écraserait puis effacerait le fichier
// d'un autre (celui du paquet pour « w3panel » : plus de sauvegardes ni de renouvellement
// des certificats) : refusé (AM-16).
func (c *Creator) reservedSiteUser(name string) bool {
	// rootop.PrivilegedName : un groupe à ce nom donnerait des droits au site (« admin »,
	// « sudo », « docker »…) ; w3panel-root refuse de créer le compte (AE-7).
	if reservedSiteUsers[name] || rootop.PrivilegedName(name) {
		return true
	}
	dirs := c.SystemFileDirs
	if dirs == nil {
		dirs = []string{"/etc/cron.d", "/etc/logrotate.d"}
	}
	for _, dir := range dirs {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

// systemUserExists indique si le compte système existe déjà.
func (c *Creator) systemUserExists(name string) bool {
	if c.LookupUser != nil {
		return c.LookupUser(name)
	}
	_, err := user.Lookup(name)
	return err == nil
}

// Validate applique les contraintes des formulaires SiteNew*Type et des entités.
func (c *Creator) Validate(ctx context.Context, r *Request) (Violations, error) {
	db := c.Ops.DB
	v := Violations{}
	r.DomainName = strings.ToLower(strings.TrimSpace(r.DomainName))
	r.SiteUser = strings.ToLower(strings.TrimSpace(r.SiteUser))

	switch msgs := validate.Check(validate.Of(r.DomainName), validate.NotBlank); {
	case len(msgs) > 0:
		v.add("domainName", msgs...)
	case !domainRe.MatchString(r.DomainName) || len(r.DomainName) > 128:
		v.add("domainName", validate.MsgNotValid)
	default:
		parts, err := psl.Resolve(r.DomainName)
		if err != nil || parts.RegistrableDomain == "" {
			v.add("domainName", validate.MsgNotValid)
			break
		}
		// UniqueDomainName : tous les noms que le site servirait (AM-20) : le domaine et sa forme
		// redirigée. Aucun ne doit être servi par un site (domaine, forme redirigée, alias, joker
		// qui le couvre), ni être le domaine du panneau : un site à ce nom recevrait, sur le port
		// 443, le cookie de session du panneau. Contrôle commun : sitedomain (G-343).
		conflict, err := sitedomain.CheckAll(ctx, db, sitedomain.Implicit(r.DomainName), sitedomain.Scope{})
		if err != nil {
			return nil, err
		}
		if conflict != nil {
			v.add("domainName", msgExists)
		}
	}
	// Compte Unix choisi librement, obligatoire, 6 à 12 caractères (G-341, G-357).
	for _, m := range c.checkSiteUser(ctx, r.SiteUser, r.staging != nil) {
		v.add("siteUser", m)
	}

	switch r.Type {
	case site.TypePHP:
		if !r.AnyTemplate {
			apps, err := Applications(ctx, db)
			if err != nil {
				return nil, err
			}
			found := false
			for _, a := range apps {
				found = found || a.Name == r.Application
			}
			if !found {
				v.add("application", validate.MsgChoice)
			}
		}
		// Versions installées et proposées par l'administration (Réglages > PHP, G-059),
		// sauf version imposée par le modèle (WordPress, L180).
		if !r.TemplatePHPVersion {
			offered, err := phpversions.Offered(ctx, c.Ops.DB, c.Ops.PHPRoot)
			if err != nil {
				return nil, err
			}
			if !contains(offered, r.PHPVersion) {
				v.add("phpVersion", validate.MsgChoice)
			}
		}
	case site.TypeNodejs, site.TypePython:
		field := "nodejsVersion"
		ok := false
		if r.staging != nil && r.Type == site.TypeNodejs {
			ok = nodeVersionRe.MatchString(r.AppVersion) // version de la production, même plus proposée
		} else if r.Type == site.TypeNodejs {
			for _, nv := range site.NodejsVersions {
				ok = ok || nv[0] == r.AppVersion
			}
		} else {
			field = "pythonVersion"
			ok = contains(site.PythonVersions(c.BinDir), r.AppVersion)
		}
		if !ok {
			v.add(field, validate.MsgChoice)
		}
		if r.AppSocket {
			r.AppPort = 0 // socket : aucun port réservé (G-214)
		} else if msg, err := c.validatePort(ctx, r.AppPort); err != nil {
			return nil, err
		} else if msg != "" {
			v.add("port", msg)
		}
	case site.TypeReverseProxy:
		if msg := siteops.ValidateReverseProxyURL(r.ReverseProxyURL); msg != "" {
			v.add("reverseProxyUrl", msg)
		}
	}
	// Connexion du compte du site (G-241, G-244) : clés, mot de passe SSH/SFTP (si les nouveaux
	// sites le permettent) et mot de passe FTPS (si leur FTP est ouvert), distincts.
	users := c.users()
	access, err := users.DefaultSiteAccess(ctx)
	if err != nil {
		return nil, err
	}
	access = siteusers.NewSiteAccess(access, r.Type)
	login, lv, err := users.ValidateLogin(ctx, r.Login, access, siteusers.SiteLogin{})
	if err != nil {
		return nil, err
	}
	r.Login = login
	for field, msgs := range lv {
		v.add(field, msgs...)
	}
	return v, nil
}

// users : service des connexions, sur la base et l'exécuteur de la création.
func (c *Creator) users() *siteusers.Service {
	return &siteusers.Service{DB: c.Ops.DB, Run: c.Ops.Run, Now: c.Ops.Now, LookupUser: c.LookupUser}
}

// validatePort vérifie qu'un port d'application est valide (1024 à 65535 : un compte de site ne
// peut pas écouter en dessous, et la porte du mode port n'accepte que cette plage, G-266),
// attribué à aucun site et pas en écoute ; renvoie le message d'erreur sinon.
func (c *Creator) validatePort(ctx context.Context, port int) (string, error) {
	if port < 1024 || port > 65535 {
		return validate.MsgNotValid, nil
	}
	var one int
	// Sites en mode port seulement : un site en socket garde son ancien port sans l'occuper (G-214).
	err := c.Ops.DB.QueryRowContext(ctx, `SELECT 1 FROM nodejs_settings WHERE port = ? AND app_socket = 0 UNION SELECT 1 FROM python_settings WHERE port = ? AND app_socket = 0`, port, port).Scan(&one)
	if err == nil {
		return msgExists, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	inUse := c.Ops.PortInUse
	if inUse == nil {
		inUse = siteops.PortInUse
	}
	if inUse(port) {
		return siteops.MsgPortInUse, nil
	}
	return "", nil
}

// contains indique si la valeur fait partie de la liste.
func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Certificate : certificat auto-signé initial (RsaKeyGenerator, CsrGenerator, Openssl).
type Certificate struct {
	UID, KeyPEM, CertPEM, CSRPEM string
	ExpiresAt                    time.Time
}

// selfSigned : clé RSA, CN = domaine, SAN = domaine + www.<domaine> (domaine nu) ou
// <apex> (domaine www.), 365 jours, SHA-256.
func (c *Creator) selfSigned(domain string, parts psl.Result, now time.Time) (*Certificate, error) {
	bits := c.KeyBits
	if bits == 0 {
		bits = 4096
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, err
	}
	names := []string{domain}
	if parts.Subdomain == "" {
		names = append(names, "www."+domain)
	} else if parts.Subdomain == "www" {
		names = append(names, parts.RegistrableDomain)
	}
	subject := pkix.Name{CommonName: domain}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject, DNSNames: names, SignatureAlgorithm: x509.SHA256WithRSA}, key)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: subject, Issuer: subject, DNSNames: names,
		NotBefore: now, NotAfter: now.AddDate(0, 0, 365), SignatureAlgorithm: x509.SHA256WithRSA,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	var uid [20]byte
	if _, err := rand.Read(uid[:]); err != nil {
		return nil, err
	}
	sum := sha1.Sum(uid[:])
	return &Certificate{
		UID:       hex.EncodeToString(sum[:]),
		KeyPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		CertPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})),
		CSRPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		ExpiresAt: tmpl.NotAfter,
	}, nil
}

// undoStack : opérations d'annulation, exécutées dans l'ordre inverse.
type undoStack []func() error

// push ajoute une étape d'annulation.
func (u *undoStack) push(f func() error) { *u = append(*u, f) }

// run exécute toutes les étapes dans l'ordre inverse, même après un échec, et renvoie
// leurs erreurs réunies (errors.Join).
func (u undoStack) run() error {
	var errs []error
	for i := len(u) - 1; i >= 0; i-- {
		if err := u[i](); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ErrTemplateNotFound : modèle de vhost absent de la table vhost_template.
type ErrTemplateNotFound struct{ Name string }

// Error signale le modèle de vhost introuvable.
func (e ErrTemplateNotFound) Error() string {
	return fmt.Sprintf("Vhost template \"%s\" not found.", e.Name)
}

// Template lit un modèle par son nom (ErrTemplateNotFound s'il n'existe pas).
func (c *Creator) Template(ctx context.Context, name string) (*VhostTemplate, error) {
	var t VhostTemplate
	err := c.Ops.DB.QueryRowContext(ctx, `SELECT name, template, COALESCE(root_directory, ''), COALESCE(php_version, ''), COALESCE(varnish_cache_settings, '') FROM vhost_template WHERE name = ?`, name).
		Scan(&t.Name, &t.Template, &t.RootDirectory, &t.PHPVersion, &t.VarnishSettings)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTemplateNotFound{name}
	}
	return &t, err
}

// Create exécute la création (à appeler après Validate sans violation). Renvoie l'id du site.
func (c *Creator) Create(ctx context.Context, r *Request) (int64, error) {
	if r.AppSocket {
		r.AppPort = 0 // socket : aucun port réservé (G-214), même sans passer par Validate
	}
	// AM-22 : une création à la fois, tous processus confondus, et unicité du domaine et du
	// compte recontrôlée sous le verrou. Deux créations simultanées du même domaine passaient
	// toutes deux la validation ; la perdante échouait à l'enregistrement et son annulation
	// retirait le vhost, le certificat et le pool de la gagnante (mêmes fichiers).
	unlock, err := system.LockFile(ctx, c.LockFile, true, CreateLockWait)
	if err != nil {
		return 0, err
	}
	defer unlock()
	if c.LockFile != "" {
		v, err := c.Validate(ctx, r)
		if err != nil {
			return 0, err
		}
		if len(v["domainName"])+len(v["siteUser"]) > 0 {
			return 0, ErrTaken
		}
	}
	ops, run := c.Ops, c.Ops.Run
	now := ops.Now()
	tplName := map[string]string{site.TypeStatic: TemplateStatic, site.TypeNodejs: TemplateNodejs, site.TypePython: TemplatePython, site.TypeReverseProxy: TemplateReverseProxy}[r.Type]
	if r.Type == site.TypePHP {
		tplName = r.Application
	}
	tpl, err := c.Template(ctx, tplName)
	if err != nil {
		return 0, err
	}
	parts, err := psl.Resolve(r.DomainName)
	if err != nil {
		return 0, err
	}
	u, home := r.SiteUser, "/home/"+r.SiteUser
	root := r.DomainName
	if r.Type == site.TypePHP && tpl.RootDirectory != "" && !r.RootIsDomain {
		root = root + "/" + strings.Trim(tpl.RootDirectory, "/")
	}
	if r.staging != nil && r.staging.RootSub != "" {
		root = r.DomainName + "/" + r.staging.RootSub
	}
	if _, msg := siteops.NormalizeRootDirectory(root); msg != "" {
		return 0, fmt.Errorf("racine du modèle %q invalide", tpl.Name)
	}
	vhostText := tpl.Template
	if parts.Subdomain == "" || parts.Subdomain == "www" {
		name := "redirect"
		if c.HTTP3 {
			name = "redirect-http3"
		}
		redirect, err := os.ReadFile(filepath.Join(c.ResourcesDir, "nginx", "vhost_template", name))
		if err != nil {
			return 0, fmt.Errorf("modèle de redirection : %w", err)
		}
		vhostText = string(redirect) + vhostText
	}
	if r.Type == site.TypeNodejs || r.Type == site.TypePython {
		vhostText = siteops.AppUpstream(vhostText, true) // porte de root dans les deux modes (G-214, G-266)
	}
	cert, err := c.selfSigned(r.DomainName, parts, now)
	if err != nil {
		return 0, err
	}
	sealedKey, err := secret.Seal(ops.Cipher, cert.KeyPEM) // avant de toucher au serveur
	if err != nil {
		return 0, fmt.Errorf("clé privée du certificat : %w", err)
	}

	var undo undoStack
	// runCtx : contexte des commandes ; le retour arrière passe sur un contexte non annulé
	// (system.UndoContext) : sinon, une création annulée ne se défaisait pas (audit AE-5).
	runCtx := ctx
	fail := func(err error) (int64, error) {
		undoCtx, cancel := system.UndoContext(ctx)
		defer cancel()
		runCtx = undoCtx
		if uerr := undo.run(); uerr != nil {
			return 0, errors.Join(err, fmt.Errorf("annulation incomplète : %w", uerr))
		}
		return 0, err
	}
	exec := func(cmd system.Cmd, err error) error {
		if err != nil {
			return err
		}
		_, err = run.Run(runCtx, cmd)
		return err
	}
	write := func(path, content, mode, as string) error {
		return system.WriteFile(ctx, run, system.File{Path: path, Content: system.EchoContent(content), Mode: mode, As: as})
	}
	rmRoot := func(path string) func() error {
		return func() error { return exec(system.Remove(path, false, system.AsRoot)) }
	}

	// 1. Utilisateur (squelette du site), mot de passe par l'entrée standard.
	if err := exec(system.UserAdd(u)); err != nil {
		return fail(err)
	}
	// Groupe supprimé après l'utilisateur : nginx en est membre, userdel le garderait.
	undo.push(func() error {
		if err := exec(system.UserDel(u, true)); err != nil {
			return err
		}
		return exec(system.GroupDel(u))
	})
	// Limites par défaut des nouveaux sites, posées dès la création (LP-AUDIT-184) : mémoire,
	// processeur et tâches sur la tranche utilisateur (avant, rien jusqu'à la mise à jour
	// suivante : sessions SSH et tâches cron sans borne) ; seuil de disque (G-301) s'il y en a
	// un, quotas inactifs : rien. Retirés à l'annulation, avant la suppression du compte.
	def, err := ops.DefaultLimits(ctx)
	if err != nil {
		return fail(err)
	}
	undo.push(func() error { return ops.ClearUserLimits(runCtx, u) })
	if err := ops.ApplyUserLimits(ctx, u, def); err != nil {
		return fail(err)
	}
	if def.DiskMiB > 0 {
		undo.push(func() error { return ops.ApplyDiskQuota(runCtx, u, 0) })
		if err := ops.ApplyDiskQuota(ctx, u, def.DiskMiB); err != nil {
			return fail(err)
		}
	}
	// Le compte naît sans mot de passe (useradd -p '!', G-216, LP-AUDIT-003) et refusé par sshd
	// (G-195) ; sa connexion est ouverte à l'étape 9 bis (G-241).
	// nginx n'entre plus dans le groupe du site : il lira la racine web par des ACL, posées à
	// l'étape 9 (docs/todo_compte-unique-par-site.md, lot 1).
	// Journaux nginx hors du dossier personnel (root:<site>, 0750 : audit AC-1), et lien
	// ~/logs/nginx pour les consulter (le lien appartient au site, qui ne peut que le casser).
	if err := exec(system.SiteNginxLogDirCreate(u)); err != nil {
		return fail(err)
	}
	undo.push(func() error { return exec(system.Remove(system.SiteNginxLogDir(u), true, system.AsRoot)) })
	for _, name := range system.SiteNginxLogFiles {
		if err := exec(system.SiteNginxLogFileCreate(u, name)); err != nil {
			return fail(err)
		}
	}
	if err := exec(system.Symlink(system.SiteNginxLogDir(u), home+"/logs/nginx", u)); err != nil {
		return fail(err)
	}
	// 2. Racine web, sous l'utilisateur.
	if err := exec(system.Mkdir(home+"/htdocs/"+root, "750", "", "", u)); err != nil {
		return fail(err)
	}
	// 3. logrotate.
	lr, err := os.ReadFile(filepath.Join(c.ResourcesDir, "etc", "logrotate", "template"))
	if err != nil {
		return fail(fmt.Errorf("gabarit logrotate : %w", err))
	}
	if err := system.WriteFile(ctx, run, system.File{Path: "/etc/logrotate.d/" + u, Content: system.EchoContent(strings.NewReplacer("{{user}}", u, "{{group}}", u).Replace(string(lr))),
		Mode: "644", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
		return fail(err)
	}
	undo.push(rmRoot("/etc/logrotate.d/" + u))
	// 4. Spécifique au type.
	switch r.Type {
	case site.TypePHP:
		err = write(home+"/htdocs/"+root+"/index.php", IndexPHP, "640", u)
	case site.TypeStatic:
		err = write(home+"/htdocs/"+root+"/index.html", IndexHTML, "640", u)
	case site.TypeNodejs:
		if err = exec(system.CopyTree(filepath.Join(c.ResourcesDir, "etc", "skel", "nvm"), home+"/.nvm", u)); err == nil {
			_, err = run.Run(ctx, system.Cmd{Name: "nvm install", Program: system.ProgBash, Args: []string{"-c", siteops.NvmScript, "w3panel-nvm", r.AppVersion}, As: u, Timeout: 180 * time.Second})
		}
	case site.TypePython:
		err = write(home+"/.python_version", fmt.Sprintf("alias python='/usr/bin/python%s'", r.AppVersion), "640", u)
	}
	if err == nil && (r.Type == site.TypeNodejs || r.Type == site.TypePython) {
		// Porte tenue par root et relais sous le compte du site, activés avant le vhost qui les
		// vise : mode socket, dossier du socket (G-214) puis porte (G-217) ; mode port, porte
		// du mode port (G-266, LP-AUDIT-151), qui contrôle le propriétaire de chaque connexion.
		undo.push(func() error { return ops.DisableAppProxy(runCtx, u) })
		if r.AppSocket {
			if err = exec(system.Mkdir(site.AppRunDir(u), "750", "", "", u)); err == nil {
				err = ops.EnableAppProxy(ctx, u)
			}
		} else {
			err = ops.EnableAppGate(ctx, u, site.AppSettings{Port: r.AppPort})
		}
	}
	if err != nil {
		return fail(err)
	}
	// 5. Certificat (clé en 600 : le PHP l'écrivait avec l'umask), au nom du compte (G-358).
	sslKey, sslCrt := fmt.Sprintf("/etc/nginx/ssl-certificates/%s.key", u), fmt.Sprintf("/etc/nginx/ssl-certificates/%s.crt", u)
	if err := system.WriteFile(ctx, run, system.File{Path: sslKey, Content: system.EchoContent(cert.KeyPEM), Mode: "600", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
		return fail(err)
	}
	undo.push(rmRoot(sslKey))
	if err := system.WriteFile(ctx, run, system.File{Path: sslCrt, Content: system.EchoContent(cert.CertPEM), Mode: "644", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
		return fail(err)
	}
	undo.push(rmRoot(sslCrt))

	newSite := &site.Site{Type: r.Type, DomainName: r.DomainName, RootDirectory: root, User: u, VhostTemplate: vhostText, ReverseProxyURL: r.ReverseProxyURL,
		NamesByAccount: true, FPMByAccount: true}
	vs := &vhost.Site{Type: r.Type, DomainName: r.DomainName, FileKey: newSite.FileKey(), RegistrableDomain: parts.RegistrableDomain, Subdomain: parts.Subdomain,
		User: u, RootDirectory: root, ReverseProxyURL: r.ReverseProxyURL, AppPort: r.AppPort}
	if r.Type == site.TypeNodejs || r.Type == site.TypePython {
		vs.AppSocket = site.AppProxySocketPath(u) // porte de root dans les deux modes (G-266)
	}
	if r.Type == site.TypeReverseProxy {
		vs.Resolvers = ops.NameServers() // nom d'hôte résolu à chaque requête (G-218)
	}
	// 6. Pool PHP-FPM et cache de pages (todo_cache-nginx.md : coupé à la création, contrôleur et
	// réglages écrits sous l'identité du site, ligne en base avec le site).
	var poolPort int
	var cacheSet *pagecache.Settings
	if r.Type == site.TypePHP {
		// Annulation enregistrée avant : un pool écrit mais non rechargé est aussi retiré.
		undo.push(func() error { return ops.RemovePool(runCtx, newSite.FPMKey(), r.PHPVersion) })
		if err = ops.CreatePool(ctx, newSite, r.PHPVersion, phpfpm.DefaultLimits); err != nil {
			return fail(err)
		}
		d := phpfpm.DefaultLimits
		vs.PHP = &vhost.PHPSettings{PoolPort: poolPort, PoolSocket: phpfpm.SocketPath(u, r.PHPVersion), MemoryLimit: d.MemoryLimit, MaxExecutionTime: d.MaxExecutionTime, MaxInputTime: d.MaxInputTime, MaxInputVars: d.MaxInputVars,
			PostMaxSize: "64M", UploadMaxFileSize: "64M", AdditionalConfiguration: "date.timezone=UTC;\ndisplay_errors=off;"}
		if tpl.VarnishSettings != "" {
			if cacheSet, err = pagecache.FromTemplate(tpl.VarnishSettings); err != nil {
				return fail(err)
			}
			if err = (&pagecache.Service{Ops: ops, ResourcesDir: c.ResourcesDir}).WriteFiles(ctx, newSite, cacheSet); err != nil {
				return fail(err)
			}
			newSite.VarnishCache, vs.VarnishCache = true, true
		}
	}
	// 7–8. Vhost (contrôle nginx -t, rechargement). Annulation enregistrée avant : un
	// vhost refusé par nginx -t reste sinon en place (aucun ancien fichier à restaurer).
	undo.push(func() error {
		if err := rmRoot(ops.VhostFile(newSite.FileKey()))(); err != nil {
			return err
		}
		return exec(system.ServiceReload("nginx"))
	})
	if err := ops.ApplyVhost(ctx, newSite, vs); err != nil {
		return fail(err)
	}
	// 9. Droits : 640 et 750 dans le dossier du site, .ssh en 700 et 600, appliqués par le
	// compte du site lui-même ; puis accès de nginx par ACL, sous le même compte.
	if err := c.resetPermissions(ctx, u, home); err != nil {
		return fail(err)
	}
	if err := c.webAccess(runCtx, newSite); err != nil {
		return fail(err)
	}
	// 9 bis. Connexion du compte du site (G-241, G-244) : c'est lui, et lui seul, qui se connecte
	// en SSH ou en SFTP ; le FTPS passe par le nom distinct <compte>.ftp. Modes d'après l'accès
	// par défaut des nouveaux sites ; clés écrites par root, mot de passe SSH/SFTP posé en
	// dernier ; le mot de passe FTPS est écrit après l'enregistrement (fichier de ProFTPD tiré
	// de la base). Sans clé ni mot de passe, personne ne peut se connecter.
	users := c.users()
	access, err := users.DefaultSiteAccess(ctx)
	if err != nil {
		return fail(err)
	}
	access = siteusers.NewSiteAccess(access, r.Type)
	// Hachages calculés avant toute commande (API N-02) ; persist les reprend.
	if r.Login, err = r.Login.HashPasswords(); err != nil {
		return fail(err)
	}
	undo.push(rmRoot(siteusers.SiteKeysFile(u)))
	if err := users.ApplyShell(runCtx, u, access); err != nil {
		return fail(err)
	}
	if err := users.OpenLogin(runCtx, u, access, r.Login); err != nil {
		return fail(err)
	}
	// 10. Enregistrement (texte du modèle avec noms rendus, Creator : rendu partiel).
	id, err := c.persist(ctx, r, newSite, vhost.RenderNames(vhostText, vs), tpl.Name, poolPort, cert, sealedKey, cacheSet, access, now)
	if err != nil {
		return fail(err)
	}
	// 10 bis. Compte FTPS du site (G-244) : fichier de ProFTPD réécrit depuis la base, à chaque
	// création, avec ou sans mot de passe FTPS (LP-AUDIT-156) : une entrée restée d'un site
	// supprimé, qui pointerait vers l'UID repris par ce compte, disparaît. Au mieux, comme le
	// pare-feu : un échec laisse le site sans FTPS, inscrit au journal ; le mot de passe se
	// redonne dans l'onglet SSH / FTP.
	if err := users.SyncFTPUsers(ctx); err != nil {
		slog.Default().Warn("comptes FTPS non réécrits à la création du site", "site", r.DomainName, "erreur", err)
	}
	// 11. Pare-feu applicatif (G-104) : mode des nouveaux sites, profil d'après le modèle.
	// Au mieux : un échec (module absent…) laisse le site coupé et ne fait pas échouer la
	// création ; il est inscrit au journal du panneau et gardé pour Protection › New Sites
	// (G-108, applyDefaultWAF).
	if err := c.applyDefaultWAF(ctx, r.DomainName, tpl.Name); err != nil {
		slog.Default().Warn("pare-feu applicatif du nouveau site non appliqué", "site", r.DomainName, "erreur", err)
	}
	// 12. Limite des tentatives de connexion (G-142) : activée sur un nouveau site WordPress.
	// Au mieux, comme le pare-feu : un échec laisse le site sans limite, inscrit au journal.
	if err := c.applyDefaultLoginLimit(ctx, r.DomainName, tpl.Name); err != nil {
		slog.Default().Warn("limite des tentatives de connexion du nouveau site non appliquée", "site", r.DomainName, "erreur", err)
	}
	// 13. Modules permis d'office sur les nouveaux sites (G-477) : jamais sur un reverse proxy ni
	// sur une copie de Staging. Au mieux : un échec laisse le module décoché pour ce site.
	if r.staging == nil {
		if err := module.AllowNewSite(ctx, ops.DB, c.Modules, id, r.Type, now); err != nil {
			slog.Default().Warn("modules des nouveaux sites non appliqués", "site", r.DomainName, "erreur", err)
		}
	}
	return id, nil
}

// applyDefaultLoginLimit active la limite des tentatives de connexion d'un nouveau site
// WordPress : /wp-login.php, nombre proposé (choix de l'utilisateur, 20 nov. 2026 ; WordPress
// n'a aucune limite d'origine). Autre application : rien, l'adresse de connexion n'est pas
// connue. Les sites existants ne sont jamais modifiés.
func (c *Creator) applyDefaultLoginLimit(ctx context.Context, domain, application string) error {
	if waf.ProfileFor(application) != waf.ProfileWordPress {
		return nil
	}
	ops := c.Ops
	s, err := site.Repo{DB: ops.DB}.ByDomain(ctx, domain)
	if err != nil || s == nil {
		return err
	}
	svc := &sitesecurity.Service{Ops: ops, Now: ops.Now}
	_, _, err = svc.SaveLoginLimit(ctx, s, sitesecurity.LoginLimit{Enabled: true, Path: sitesecurity.WordPressLoginPath, Attempts: sitesecurity.DefaultLoginAttempts})
	return err
}

// applyDefaultWAF applique le mode des nouveaux sites. Le résultat est gardé
// (waf.RecordDefaultMode) : dernier échec affiché dans Protection › New Sites, effacé à la
// prochaine réussite ; Off n'est ni un échec ni une réussite. Mode Off : le pare-feu reste
// coupé, mais le profil d'une application connue est enregistré (waf.RecordProfile, G-139).
func (c *Creator) applyDefaultWAF(ctx context.Context, domain, application string) error {
	ops := c.Ops
	g, err := waf.GetGlobal(ctx, ops.DB)
	if err != nil {
		return err
	}
	s, err := site.Repo{DB: ops.DB}.ByDomain(ctx, domain)
	if err != nil || s == nil {
		return err
	}
	svc := &waf.Service{DB: ops.DB, Run: ops.Run, Ops: ops, Now: ops.Now}
	if g.DefaultMode == waf.ModeOff {
		return svc.RecordProfile(ctx, s, application)
	}
	applyErr := svc.ApplyDefault(ctx, s, application)
	now := time.Now()
	if ops.Now != nil {
		now = ops.Now()
	}
	if rerr := waf.RecordDefaultMode(ctx, ops.DB, domain, applyErr, now); rerr != nil {
		slog.Default().Warn("échec du mode des nouveaux sites non gardé", "site", domain, "erreur", rerr)
	}
	return applyErr
}

// webAccess ouvre la racine web du nouveau site à nginx par des ACL, sans le mettre dans son
// groupe (internal/webaccess). Si le système de fichiers refuse les ACL (ZFS sans
// acltype=posixacl… : fichier témoin du script refusé), le site est créé quand même, dans
// l'ancien modèle : nginx entre dans son groupe, où il ne trouve que la lecture (640 et 750), et
// le fait est inscrit au journal. Toute autre erreur (délai dépassé, script en échec plus loin)
// fait échouer la création, qui se défait (G-260, LP-AUDIT-154) : un site dans l'ancien modèle
// n'est plus jamais le fruit d'un incident passager.
func (c *Creator) webAccess(ctx context.Context, s *site.Site) error {
	ops := c.Ops
	svc := &webaccess.Service{DB: ops.DB, Run: ops.Run}
	err := svc.Apply(ctx, s)
	if err == nil {
		return nil
	}
	if !webaccess.ACLUnsupported(err) {
		return fmt.Errorf("accès de nginx par ACL : %w", err)
	}
	slog.Default().Warn("accès de nginx par ACL impossible, nginx mis dans le groupe du site", "site", s.DomainName, "erreur", err)
	for _, cmd := range []func() (system.Cmd, error){
		func() (system.Cmd, error) { return system.AddWebServerToGroup(s.User) },
		func() (system.Cmd, error) { return system.ServiceReload("nginx") },
	} {
		cm, cerr := cmd()
		if cerr != nil {
			return cerr
		}
		if _, cerr := ops.Run.Run(ctx, cm); cerr != nil {
			return errors.Join(err, cerr)
		}
	}
	return nil
}

// resetPermissions remet les modes du dossier du site sous son identité : fichiers en 640
// (750 pour ceux qui sont exécutables : binaires de nvm), dossiers en 750, .ssh en 700 et ses
// fichiers du squelette en 600. Les propriétaires ne changent pas.
func (c *Creator) resetPermissions(ctx context.Context, u, home string) error {
	run := c.Ops.Run
	if err := system.CheckPath(home); err != nil {
		return err
	}
	for _, cmd := range []func() (system.Cmd, error){
		func() (system.Cmd, error) {
			return system.Cmd{Name: "chmod", Program: system.ProgChmod, Args: []string{"-R", system.SiteModes, "--", home}, As: u, Timeout: system.LongTimeout}, nil
		},
		func() (system.Cmd, error) { return system.Chmod(home+"/.ssh", "700", false, u) },
	} {
		cm, err := cmd()
		if err != nil {
			return err
		}
		if _, err := run.Run(ctx, cm); err != nil {
			return err
		}
	}
	entries, _ := os.ReadDir(filepath.Join(c.ResourcesDir, "etc", "skel", "site-user", ".ssh"))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		cm, err := system.Chmod(home+"/.ssh/"+e.Name(), "600", false, u)
		if err != nil {
			return err
		}
		if _, err := run.Run(ctx, cm); err != nil {
			return err
		}
	}
	return nil
}

// runUnlessFailed lance la commande, sauf si sa construction a échoué (err non nulle).
func runUnlessFailed(ctx context.Context, run system.Runner, cm system.Cmd, err error) error {
	if err != nil {
		return err
	}
	_, err = run.Run(ctx, cm)
	return err
}

// persist enregistre le site créé en base (site, réglages, certificat, application) ; sealedKey :
// clé du certificat chiffrée (secret.Seal).
func (c *Creator) persist(ctx context.Context, r *Request, s *site.Site, vhostText, application string, poolPort int, cert *Certificate, sealedKey string, cacheSet *pagecache.Settings, access siteusers.Access, now time.Time) (int64, error) {
	ts := store.FormatTime(now)
	var id int64
	err := c.Ops.DB.InTx(ctx, func(tx *sql.Tx) error {
		// Noms contrôlés de nouveau dans la transaction d'écriture (sérialisée) : un alias ou un
		// site ajouté pendant la création ne peut pas prendre le même nom (G-343).
		conflict, err := sitedomain.CheckAll(ctx, tx, sitedomain.Implicit(r.DomainName), sitedomain.Scope{})
		if err != nil {
			return err
		}
		if conflict != nil {
			return fmt.Errorf("le nom %s est déjà servi", conflict.Name)
		}
		var proxy any
		if r.Type == site.TypeReverseProxy {
			proxy = r.ReverseProxyURL
		}
		// Fichiers du serveur nommés par le compte dès la création (G-358).
		res, err := tx.ExecContext(ctx, `INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, user_password, page_speed_enabled, vhost_template, application, allow_traffic_from_cloudflare_only, varnish_cache, reverse_proxy_url, names_by_account, fpm_by_account)
			VALUES (?, ?, ?, ?, ?, ?, NULL, 0, ?, ?, 0, ?, ?, 1, 1)`, ts, ts, r.Type, r.DomainName, s.RootDirectory, r.SiteUser, vhostText, application, s.VarnishCache, proxy)
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		switch r.Type {
		case site.TypePHP:
			res, err = tx.ExecContext(ctx, `INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
				VALUES (?, ?, ?, ?, ?, '512M', '60', '60', '10000', '64M', '64M', ?)`, id, ts, ts, r.PHPVersion, poolPort, "date.timezone=UTC;\ndisplay_errors=off;")
			if err == nil {
				sid, _ := res.LastInsertId()
				_, err = tx.ExecContext(ctx, `UPDATE site SET php_settings_id = ? WHERE id = ?`, sid, id)
			}
		case site.TypeNodejs:
			res, err = tx.ExecContext(ctx, `INSERT INTO nodejs_settings (site_id, created_at, updated_at, nodejs_version, port, app_socket) VALUES (?, ?, ?, ?, ?, ?)`, id, ts, ts, r.AppVersion, r.AppPort, r.AppSocket)
			if err == nil {
				sid, _ := res.LastInsertId()
				_, err = tx.ExecContext(ctx, `UPDATE site SET nodejs_settings_id = ? WHERE id = ?`, sid, id)
			}
		case site.TypePython:
			res, err = tx.ExecContext(ctx, `INSERT INTO python_settings (site_id, created_at, updated_at, python_version, port, app_socket) VALUES (?, ?, ?, ?, ?, ?)`, id, ts, ts, r.AppVersion, r.AppPort, r.AppSocket)
			if err == nil {
				sid, _ := res.LastInsertId()
				_, err = tx.ExecContext(ctx, `UPDATE site SET python_settings_id = ? WHERE id = ?`, sid, id)
			}
		}
		if err == nil && cacheSet != nil {
			err = pagecache.Insert(ctx, tx, id, cacheSet, now)
		}
		if err != nil {
			return err
		}
		res, err = tx.ExecContext(ctx, `INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, csr, private_key, certificate)
			VALUES (?, ?, ?, ?, ?, 1, '1', ?, ?, ?)`, id, cert.UID, ts, ts, store.FormatTime(cert.ExpiresAt), cert.CSRPEM, sealedKey, cert.CertPEM)
		if err != nil {
			return err
		}
		cid, _ := res.LastInsertId()
		if _, err = tx.ExecContext(ctx, `UPDATE site SET certificate_id = ? WHERE id = ?`, cid, id); err != nil {
			return err
		}
		// Connexion du compte du site (G-241). Ses accès restent ceux par défaut tant qu'ils ne
		// sont pas réglés ; un changement du défaut les fige d'abord (SaveDefaultSiteAccess).
		// Reverse proxy : FTP fermé, quel que soit le défaut (G-478).
		if r.Type == site.TypeReverseProxy {
			if err := siteusers.RecordAccess(ctx, tx, id, access); err != nil {
				return err
			}
		}
		return siteusers.RecordLogin(ctx, tx, id, r.Login, ts)
	})
	return id, err
}
