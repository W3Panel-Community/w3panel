package sitecreate

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/system"
	"w3panel/internal/validate"
)

// Site de Staging (G-451, todo_deploiement-git-staging.md, §3 et §6) : site ordinaire créé à
// l'image de la production, sous des noms calculés (internal/stagingname) que les autres
// créations refusent.

// StagingRequest : site de Staging à créer.
type StagingRequest struct {
	Request
	// RootSub : racine web, relative au dossier du site (« public ») ; vide : ce dossier.
	RootSub string
}

// nodeVersionRe : version de Node.js donnée à nvm.
var nodeVersionRe = regexp.MustCompile(`^\d{1,3}(\.\d{1,4}){0,2}$`)

// request : demande de création, marquée Staging. Le modèle et la version de PHP sont ceux de la
// production, même s'ils ne sont plus proposés à la création d'un site.
func (r *StagingRequest) request() *Request {
	r.AnyTemplate, r.TemplatePHPVersion, r.RootIsDomain = true, true, true
	r.staging = r
	return &r.Request
}

// ValidateStaging : contrôles de Validate, avec les noms réservés aux Staging.
func (c *Creator) ValidateStaging(ctx context.Context, r *StagingRequest) (Violations, error) {
	if r.Type == site.TypeReverseProxy {
		return Violations{"type": {validate.MsgChoice}}, nil
	}
	v, err := c.Validate(ctx, r.request())
	if err != nil {
		return nil, err
	}
	if r.Type == site.TypePHP && !contains(site.PHPVersions(c.Ops.PHPRoot), r.PHPVersion) {
		v.add("phpVersion", validate.MsgChoice)
	}
	if r.RootSub != "" {
		if _, msg := siteops.NormalizeRootDirectory(r.DomainName + "/" + r.RootSub); msg != "" {
			v.add("rootDirectory", msg)
		}
	}
	return v, nil
}

// CreateStaging crée le site (à appeler après ValidateStaging sans violation), puis appelle fill
// sous le verrou du site ; un échec de fill supprime le site en entier, bases comprises.
func (c *Creator) CreateStaging(ctx context.Context, r *StagingRequest, deleteDBs func(context.Context, int64) error, fill func(context.Context, int64) error) error {
	return c.createWithApplication(ctx, r.request(), "staging copy", deleteDBs, fill)
}

// maxPortTries : ports essayés par FreeAppPort.
const maxPortTries = 2000

// FreeAppPort : premier port d'application libre après after (mode port d'une application
// Node.js ou Python).
func (c *Creator) FreeAppPort(ctx context.Context, after int) (int, error) {
	for p := max(after+1, 1024); p <= 65535 && p <= after+maxPortTries; p++ {
		msg, err := c.validatePort(ctx, p)
		if err != nil {
			return 0, err
		}
		if msg == "" {
			return p, nil
		}
	}
	return 0, fmt.Errorf("no free application port after %d", after)
}

// WordPressConfig : wp-config.php d'un WordPress copié. MultiSite : domaine enregistré en base pour
// un réseau de sites en sous-dossiers, vide sinon.
type WordPressConfig struct {
	User, Root                         string
	DBHost, DBName, DBUser, DBPassword string
	TablePrefix, MultiSite             string
}

// stagingConfig : constantes propres à un Staging. WP_ENVIRONMENT_TYPE prévient les extensions
// (paiement, abonnements) ; WP_REDIS_DISABLED : sans lui, le cache d'objets copié avec les fichiers
// chercherait le Redis de la production et mêlerait les données des deux sites.
var stagingConfig = []wpConfig{{"WP_ENVIRONMENT_TYPE", "staging", false}, {"WP_REDIS_DISABLED", "true", true}}

// WriteWordPressConfig écrit le wp-config.php d'un Staging : celui de la production n'est jamais
// copié. Mot de passe SQL par l'entrée standard, clés de sécurité neuves, mêmes constantes qu'à
// l'installation.
func (c *Creator) WriteWordPressConfig(ctx context.Context, w WordPressConfig) error {
	run := func(name, stdin string, args ...string) error {
		cmd := system.Cmd{Name: name, Program: system.ProgWp, Args: append([]string{"--path=" + w.Root, "--skip-plugins", "--skip-themes"}, args...), As: w.User, Timeout: time.Minute}
		if stdin != "" {
			cmd.Stdin = []byte(stdin + "\n")
		}
		_, err := c.Ops.Run.Run(ctx, cmd)
		return err
	}
	if err := run("wp config create", w.DBPassword, "config", "create", "--dbhost="+w.DBHost, "--dbname="+w.DBName, "--dbuser="+w.DBUser,
		"--dbprefix="+w.TablePrefix, "--locale=en_US", "--prompt=dbpass"); err != nil {
		return err
	}
	cfg := append(append([]wpConfig{}, wpDefaults...), stagingConfig...)
	if w.MultiSite != "" {
		cfg = append(cfg, wpMultiSite(w.MultiSite)...)
	}
	for _, k := range cfg {
		if k.key == "WP_DEBUG_LOG" {
			k = wpConfig{k.key, wpDebugLog(w.User), false} // hors de la racine web (G-279)
		}
		args := []string{"config", "set", k.key, k.value}
		if k.raw {
			args = append(args, "--raw")
		}
		if err := run("wp config set "+k.key, "", args...); err != nil {
			return err
		}
	}
	cmd, err := system.Chmod(w.Root+"/wp-config.php", "600", false, w.User)
	return runUnlessFailed(ctx, c.Ops.Run, cmd, err)
}
