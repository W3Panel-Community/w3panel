package sitecreate

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"w3panel/internal/databases"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/system"
	"w3panel/internal/validate"
	"w3panel/internal/webaccess"
)

// TemplateWordPress : modèle des sites WordPress (WORDPRESS_VHOST_TEMPLATE_NAME).
const TemplateWordPress = "WordPress"

// WordPressLatest : archive téléchargée (WordPressInstaller::LATEST_VERSION).
const WordPressLatest = "https://wordpress.org/latest.tar.gz"

// WordPressRequest : SiteNewWordPressType.
type WordPressRequest struct {
	Request
	Title, AdminUser, AdminPassword, AdminEmail string
	MultiSite                                   bool
}

// Databases : opérations sur les bases utilisées par la création WordPress.
type Databases interface {
	ActiveServer(ctx context.Context) (*databases.Server, error)
	UniqueNames(ctx context.Context) (string, string, error)
	AddDatabase(ctx context.Context, siteID int64, name, user, password string) (databases.Violations, error)
	DeleteSiteDatabases(ctx context.Context, siteID int64) error
}

// Credentials : identifiants affichés une fois après la création (page wpanel_site_wordpress_installed).
type Credentials struct {
	Application                                    string // WordPress, Dolibarr
	IP, DomainName, SiteUser                       string
	DBHost                                         string
	DBPort                                         int
	DBName, DBUser, DBPassword                     string
	AdminEmail, AdminUser, AdminPassword, AdminURL string
}

// wpConfig : constantes de wp-config.php (wordPressDefaultConfigValues, puis
// wordPressMultiSiteConfigValues), dans l'ordre du PHP.
type wpConfig struct {
	key, value string
	raw        bool
}

// FS_CHMOD_FILE et FS_CHMOD_DIR : WordPress pose lui-même un mode sur ce qu'il installe et met à
// jour (644 et 755 par défaut, vu sur VM au lot 0 de todo_compte-unique-par-site.md) ; il lui
// est dit de poser 640 et 750.
var wpDefaults = []wpConfig{{"FS_METHOD", "direct", false}, {"WP_DEBUG_DISPLAY", "false", true}, {"WP_DEBUG_LOG", "true", true},
	{"CONCATENATE_SCRIPTS", "false", true}, {"AUTOSAVE_INTERVAL", "600", true}, {"WP_POST_REVISIONS", "5", true}, {"EMPTY_TRASH_DAYS", "21", true},
	{"FS_CHMOD_FILE", "0640", true}, {"FS_CHMOD_DIR", "0750", true}}

// wpDebugLog : chemin du journal de débogage de WordPress, hors de la racine web.
func wpDebugLog(user string) string { return "/home/" + user + "/logs/php/wordpress-debug.log" }

// wpMultiSite renvoie les constantes WordPress du mode multisite pour le domaine.
func wpMultiSite(domain string) []wpConfig {
	return []wpConfig{{"WP_ALLOW_MULTISITE", "true", true}, {"MULTISITE", "true", true}, {"SUBDOMAIN_INSTALL", "false", true},
		{"DOMAIN_CURRENT_SITE", domain, false}, {"PATH_CURRENT_SITE", "/", false}, {"SITE_ID_CURRENT_SITE", "1", true}, {"BLOG_ID_CURRENT_SITE", "1", true}}
}

// WordPressDomain : écouteur PRE_SUBMIT (minuscules, sans « http:// » ni « https:// »).
func WordPressDomain(s string) string {
	return strings.NewReplacer("https://", "", "http://", "").Replace(strings.ToLower(s))
}

// ValidateWordPress : contraintes du formulaire, plus les préalables que le PHP ne
// vérifiait qu'en cours de création (modèle, version PHP installée, serveur SQL actif).
// La version PHP est celle du modèle, admise même si elle n'est pas proposée à la
// création des sites (L180).
func (c *Creator) ValidateWordPress(ctx context.Context, r *WordPressRequest, dbs Databases) (Violations, error) {
	r.Type, r.Application, r.AnyTemplate, r.RootIsDomain = site.TypePHP, TemplateWordPress, true, true
	tpl, err := c.Template(ctx, TemplateWordPress)
	if err != nil {
		return nil, err
	}
	r.PHPVersion, r.TemplatePHPVersion = tpl.PHPVersion, true
	if !contains(site.PHPVersions(c.Ops.PHPRoot), r.PHPVersion) {
		return nil, fmt.Errorf("PHP %q (modèle %s) n'est pas installé.", r.PHPVersion, TemplateWordPress)
	}
	if _, err := dbs.ActiveServer(ctx); err != nil {
		return nil, err
	}
	v, err := c.Validate(ctx, &r.Request)
	if err != nil {
		return nil, err
	}
	r.Title, r.AdminUser, r.AdminEmail = strings.TrimSpace(r.Title), strings.TrimSpace(r.AdminUser), strings.TrimSpace(r.AdminEmail)
	v.add("siteTitle", validate.Check(validate.Of(r.Title), validate.NotBlank)...)
	v.add("adminUserName", validate.Check(validate.Of(r.AdminUser), validate.NotBlank, validate.MinLength(3))...)
	v.add("adminEmail", validate.Check(validate.Of(r.AdminEmail), validate.NotBlank, validate.Email)...)
	pw := validate.Check(validate.Of(r.AdminPassword), validate.NotBlank)
	// Valeurs transmises à WP-CLI : pas de caractère de contrôle (le mot de passe passe
	// par l'entrée standard, une seule ligne).
	for field, val := range map[string]string{"siteTitle": r.Title, "adminUserName": r.AdminUser, "adminPassword": r.AdminPassword} {
		if strings.IndexFunc(val, func(ch rune) bool { return ch < 0x20 || ch == 0x7f }) >= 0 {
			if field == "adminPassword" {
				pw = append(pw, validate.MsgNotValid)
			} else {
				v.add(field, validate.MsgNotValid)
			}
		}
	}
	v.add("adminPassword", pw...)
	return v, nil
}

// GeneratePassword : PasswordGenerator::generate (lettres et chiffres), tirage cryptographique.
func GeneratePassword(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			panic(err)
		}
		b[i] = chars[k.Int64()]
	}
	return string(b)
}

// CreateWordPress : site PHP (modèle WordPress), base et utilisateur SQL, téléchargement
// et installation de WordPress. Si une étape après la création du site échoue, le site est
// entièrement supprimé (bases comprises) ; le PHP laissait tout en place.
func (c *Creator) CreateWordPress(ctx context.Context, r *WordPressRequest, dbs Databases, ip string) (*Credentials, error) {
	sv, err := dbs.ActiveServer(ctx)
	if err != nil {
		return nil, err
	}
	var cred *Credentials
	err = c.createWithApplication(ctx, &r.Request, "WordPress", dbs.DeleteSiteDatabases, func(ctx context.Context, id int64) error {
		var err error
		cred, err = c.installWordPress(ctx, id, r, dbs, sv)
		return err
	})
	if err != nil {
		return nil, err
	}
	cred.IP = ip
	return cred, nil
}

// createWithApplication crée le site de r puis y installe une application (install), sous le
// verrou du site pendant toute l'installation, suppression de rattrapage comprise (OPS-08,
// G-376) : rien d'autre ne s'applique au site pendant ces minutes, puis n'est défait par la
// suppression. La base et la suppression, appelées avec ce contexte, ne le reprennent pas. Si
// install échoue, le site est entièrement supprimé, bases comprises (deleteDBs).
func (c *Creator) createWithApplication(ctx context.Context, r *Request, app string, deleteDBs func(context.Context, int64) error, install func(context.Context, int64) error) error {
	id, err := c.Create(ctx, r)
	if err != nil {
		return err
	}
	repo := site.Repo{DB: c.Ops.DB}
	created, err := repo.ByID(ctx, id)
	if err == nil && created == nil {
		err = sitelock.ErrGone
	}
	unlock := func() {}
	if err == nil {
		ctx, unlock, err = repo.Lock(ctx, created)
	}
	if err != nil {
		return fmt.Errorf("site created, %s not installed: %w", app, err)
	}
	defer unlock()
	err = install(ctx, id)
	if err == nil {
		return nil
	}
	undoCtx, cancel := system.UndoContext(ctx) // annulation même si la requête l'est (AE-5)
	defer cancel()
	s, lerr := site.Repo{DB: c.Ops.DB}.ByDomain(undoCtx, r.DomainName)
	if lerr != nil || s == nil {
		return errors.Join(err, fmt.Errorf("annulation : site introuvable : %v", lerr))
	}
	if derr := c.Ops.DeleteSite(undoCtx, s, func(ctx context.Context) error { return deleteDBs(ctx, id) }); derr != nil {
		return errors.Join(err, fmt.Errorf("annulation incomplète : %w", derr))
	}
	return err
}

// applyWebAccess repose l'accès de nginx au site après l'arrivée des fichiers d'une application
// (extraction ou déplacement, sans l'entrée de nginx). Un échec n'est toléré que sur un site que
// nginx lit par son groupe (système de fichiers sans ACL, repli de la création).
func (c *Creator) applyWebAccess(ctx context.Context, siteID int64) error {
	st, err := site.Repo{DB: c.Ops.DB}.ByID(ctx, siteID)
	if err != nil || st == nil {
		return err
	}
	svc := &webaccess.Service{DB: c.Ops.DB, Run: c.Ops.Run}
	if err := svc.Apply(ctx, st); err != nil {
		if byACL, gerr := svc.ByACL(st); gerr != nil || byACL {
			return fmt.Errorf("accès de nginx : %w", err)
		}
	}
	return nil
}

// installWordPress télécharge, configure et installe WordPress (wp-cli) dans le site.
func (c *Creator) installWordPress(ctx context.Context, siteID int64, r *WordPressRequest, dbs Databases, sv *databases.Server) (*Credentials, error) {
	dbName, dbUser, err := dbs.UniqueNames(ctx) // wp1/wu1… (G-341)
	if err != nil {
		return nil, err
	}
	dbPass := GeneratePassword(20)
	v, err := dbs.AddDatabase(ctx, siteID, dbName, dbUser, dbPass)
	if err != nil {
		return nil, err
	}
	if len(v) > 0 {
		return nil, fmt.Errorf("base WordPress refusée : %v", v)
	}
	u := r.SiteUser
	htdocs := "/home/" + u + "/htdocs"
	root := htdocs + "/" + r.DomainName
	run := func(cmd system.Cmd, err error) error {
		if err != nil {
			return err
		}
		_, err = c.Ops.Run.Run(ctx, cmd)
		return err
	}
	wp := func(name string, stdin string, timeout time.Duration, args ...string) error {
		cmd := system.Cmd{Name: name, Program: system.ProgWp, Args: append([]string{"--path=" + root}, args...), As: u, Timeout: timeout}
		if stdin != "" {
			cmd.Stdin = []byte(stdin + "\n")
		}
		_, err := c.Ops.Run.Run(ctx, cmd)
		return err
	}
	// 1. Téléchargement et extraction (WordPressInstaller::downloadAndExtractLatestVersion).
	tmp := fmt.Sprintf("/home/%s/tmp/wordpress-%s.tar.gz", u, strings.ToLower(GeneratePassword(12)))
	err = run(system.Download(WordPressLatest, tmp, u, 120*time.Second))
	if err == nil {
		err = run(system.Remove(root, true, u))
	}
	if err == nil {
		err = run(system.ExtractTarGz(tmp, htdocs, u))
	}
	if err == nil {
		err = run(system.Move(htdocs+"/wordpress", root, u))
	}
	if rmErr := run(system.Remove(tmp, false, u)); err == nil {
		err = rmErr
	}
	if err != nil {
		return nil, err
	}
	// 2. wp-config.php, installation, constantes (mots de passe sur l'entrée standard).
	dbHost := fmt.Sprintf("%s:%d", sv.Host, sv.Port)
	if err := wp("wp config create", dbPass, 30*time.Second, "config", "create", "--dbhost="+dbHost, "--dbname="+dbName, "--dbuser="+dbUser, "--locale=en_US", "--prompt=dbpass"); err != nil {
		return nil, err
	}
	install := "install"
	if r.MultiSite {
		install = "multisite-install"
	}
	url := "https://" + r.DomainName
	if err := wp("wp core "+install, r.AdminPassword, 90*time.Second, "core", install, "--url="+url, "--title="+r.Title, "--admin_user="+r.AdminUser,
		"--admin_email="+r.AdminEmail, "--prompt=admin_password"); err != nil {
		return nil, err
	}
	cfg := wpDefaults
	if r.MultiSite {
		cfg = append(append([]wpConfig{}, wpDefaults...), wpMultiSite(r.DomainName)...)
	}
	for _, k := range cfg {
		if k.key == "WP_DEBUG_LOG" {
			// Journal de débogage hors de la racine web (G-279, LP-AUDIT-167) : avec « true »,
			// WordPress l'écrivait dans wp-content/debug.log, servi par nginx. logs/php est dans
			// l'open_basedir du pool du site.
			k = wpConfig{k.key, wpDebugLog(u), false}
		}
		args := []string{"config", "set", k.key, k.value}
		if k.raw {
			args = append(args, "--raw")
		}
		if err := wp("wp config set "+k.key, "", 30*time.Second, args...); err != nil {
			return nil, err
		}
	}
	// 3. Droits dans htdocs : dossiers en 750, fichiers en 640 (750 s'ils étaient exécutables),
	// et wp-config.php, qui porte le mot de passe de la base, en 600 : PHP le lit comme
	// propriétaire, nginx ne le lit pas (prouvé sur VM au lot 0).
	if err := run(system.Cmd{Name: "chmod htdocs", Program: system.ProgChmod, Args: []string{"-R", "u=rwX,g=rX,o=", "--", htdocs}, As: u, Timeout: 300 * time.Second}, nil); err != nil {
		return nil, err
	}
	if err := run(system.Chmod(root+"/wp-config.php", "600", false, u)); err != nil {
		return nil, err
	}
	// 4. Accès de nginx : WordPress a été extrait dans htdocs puis déplacé à la racine web ; il y
	// est arrivé avec l'ACL de htdocs, sans entrée pour nginx.
	if err := c.applyWebAccess(ctx, siteID); err != nil {
		return nil, err
	}
	return &Credentials{Application: "WordPress", DomainName: url, SiteUser: u, DBHost: sv.Host, DBPort: sv.Port, DBName: dbName, DBUser: dbUser, DBPassword: dbPass,
		AdminEmail: r.AdminEmail, AdminUser: r.AdminUser, AdminPassword: r.AdminPassword, AdminURL: url + "/wp-admin/"}, nil
}
