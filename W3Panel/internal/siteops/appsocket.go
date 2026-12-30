package siteops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
)

// Applications Node.js et Python derrière un socket Unix (G-214, AG-05). Sur un port de
// 127.0.0.1, commun à tous les comptes, le site A pouvait prendre le port de l'application
// arrêtée du site B et recevoir tout le trafic HTTPS de B (cookies, mots de passe).
// L'application crée elle-même /home/<compte>/run/app.sock, dans un dossier du site (770) ; le
// shell du compte fixe umask 007.
//
// Porte et relais (G-217, LP-AUDIT-002) : nginx ne joint pas ce socket lui-même. Membre du
// groupe de chaque site, il suivait un lien posé par le site A vers le socket du site B et
// servait l'application de B sous le domaine de A, sans les protections du vhost de B (essai
// V39). nginx joint donc /run/w3panel-app/<compte>.sock, ouvert par systemd dans un dossier
// de root (site.AppProxyUnit), et un relais lancé sous le compte du site transmet vers le
// socket de l'application : un lien vers un autre site est suivi avec les droits du site, donc
// refusé.

// ErrAppNeedsSocket : vhost d'un site Node.js ou Python qui vise encore 127.0.0.1:{{app_port}}
// au lieu de la porte de root (les deux modes passent par elle depuis G-266).
var ErrAppNeedsSocket = errors.New("the vhost must send the traffic of the application to {{app_socket}}, the gate of the site (both modes go through it)")

// appUpstreamRe : cible de proxy_pass de l'application, dans l'un ou l'autre mode ; groupe 1
// ou 2 : chemin facultatif.
var appUpstreamRe = regexp.MustCompile(`http://127\.0\.0\.1:\{\{app_port\}\}(/[^\s;{}]*)?|http://unix:\{\{app_socket\}\}(?::(/[^\s;{}]*))?`)

// AppUpstream réécrit les cibles proxy_pass de l'application dans le modèle de vhost pour le
// mode voulu (socket : http://unix:{{app_socket}}[:/chemin] ; port :
// http://127.0.0.1:{{app_port}}[/chemin]). Le reste du modèle est inchangé.
func AppUpstream(tpl string, socket bool) string {
	return appUpstreamRe.ReplaceAllStringFunc(tpl, func(m string) string {
		sub := appUpstreamRe.FindStringSubmatch(m)
		path := sub[1] + sub[2]
		if !socket {
			return "http://127.0.0.1:{{app_port}}" + path
		}
		if path == "" {
			return "http://unix:{{app_socket}}"
		}
		return "http://unix:{{app_socket}}:" + path
	})
}

// checkAppUpstream : le vhost d'un site Node.js ou Python vise la porte de root
// ({{app_socket}}), dans les deux modes depuis G-266 (LP-AUDIT-151) : jamais 127.0.0.1:<port>
// en direct.
func checkAppUpstream(s *site.Site, vs *vhost.Site) error {
	if s.Type != site.TypeNodejs && s.Type != site.TypePython {
		return nil
	}
	if strings.Contains(s.VhostTemplate, "{{app_port}}") {
		return ErrAppNeedsSocket
	}
	return nil
}

// EnsureAppRunDir crée le dossier du socket (770, sous le compte du site ; sans effet s'il existe).
func (o *Ops) EnsureAppRunDir(ctx context.Context, user string) error {
	c, err := system.Mkdir(site.AppRunDir(user), "770", "", "", user)
	if err != nil {
		return err
	}
	_, err = o.Run.Run(ctx, c)
	return err
}

// unit lance « systemctl enable --now » ou « disable --now » sur une unité, par w3panel-root.
func (o *Ops) unit(ctx context.Context, enable bool, name string) error {
	build := system.ServiceDisableNow
	if enable {
		build = system.ServiceEnableNow
	}
	c, err := build(name)
	if err != nil {
		return err
	}
	_, err = o.Run.Run(ctx, c)
	return err
}

// EnableAppGate ouvre la porte de l'application du site pour son mode (sans effet si elle l'est
// déjà) : mode socket, w3panel-app@ (relais vers /home/<compte>/run/app.sock, G-217) ; mode
// port, fichier du port puis w3panel-app-port@ (relais vers 127.0.0.1:<port> qui contrôle le
// propriétaire de chaque connexion, G-266). L'autre porte, sur le même chemin, est d'abord
// arrêtée et retirée du démarrage. En mode port, la porte est relancée : son relais lit le port
// à son démarrage.
func (o *Ops) EnableAppGate(ctx context.Context, user string, a site.AppSettings) error {
	if a.Socket {
		if err := o.unit(ctx, false, site.AppPortProxyUnit(user)); err != nil {
			return err
		}
		if err := o.removeAppPortFile(ctx, user); err != nil {
			return err
		}
		if err := o.EnsureAppRunDir(ctx, user); err != nil {
			return err
		}
		return o.EnableAppProxy(ctx, user)
	}
	// Dossier des ports (root, 0755) : absent avant le premier site en mode port (essai VM du
	// 26 nov. 2026 : l'écriture échouait).
	mk, err := system.Mkdir(filepath.Dir(site.AppPortFile(user)), "755", "", "", system.AsRoot)
	if err != nil {
		return err
	}
	if _, err := o.Run.Run(ctx, mk); err != nil {
		return err
	}
	if err := system.WriteFile(ctx, o.Run, system.File{Path: site.AppPortFile(user), Content: []byte(fmt.Sprintf("APP_PORT=%d\n", a.Port)),
		Mode: "644", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
		return err
	}
	if err := o.unit(ctx, false, site.AppProxyUnit(user)); err != nil {
		return err
	}
	if err := o.removeAppProxyUnits(ctx, user); err != nil {
		return err
	}
	if err := o.unit(ctx, false, site.AppPortProxyUnit(user)); err != nil {
		return err
	}
	return o.unit(ctx, true, site.AppPortProxyUnit(user))
}

// removeAppPortFile retire le fichier du port d'un site (absent : rien).
func (o *Ops) removeAppPortFile(ctx context.Context, user string) error {
	c, err := system.Remove(site.AppPortFile(user), false, system.AsRoot)
	if err != nil {
		return err
	}
	_, err = o.Run.Run(ctx, c)
	return err
}

// EnableAppProxy active la porte du mode socket (sans effet si elle l'est déjà ; dossier du
// socket créé par l'appelant).
func (o *Ops) EnableAppProxy(ctx context.Context, user string) error {
	if err := o.writeAppProxyUnits(ctx, user); err != nil {
		return err
	}
	return o.unit(ctx, true, site.AppProxyUnit(user))
}

// writeAppProxyUnits écrit la porte et le relais du mode socket propres au site
// (todo_sites-autonomes.md) : ils restent en place si W3Panel est retiré. Rejouable.
func (o *Ops) writeAppProxyUnits(ctx context.Context, user string) error {
	for _, u := range []string{site.AppProxyUnit(user), site.AppProxyServiceUnit(user)} {
		c, err := system.SiteUnitWrite(u)
		if err != nil {
			return err
		}
		if _, err := o.Run.Run(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

// removeAppProxyUnits retire la porte et le relais du mode socket propres au site (rejouable).
func (o *Ops) removeAppProxyUnits(ctx context.Context, user string) error {
	for _, u := range []string{site.AppProxyUnit(user), site.AppProxyServiceUnit(user)} {
		c, err := system.SiteUnitRemove(u)
		if err != nil {
			return err
		}
		if _, err := o.Run.Run(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

// DisableAppProxy arrête les deux portes de l'application du site, les retire du démarrage et
// retire le fichier du port (rejouable, même après la suppression du compte).
func (o *Ops) DisableAppProxy(ctx context.Context, user string) error {
	if err := o.unit(ctx, false, site.AppProxyUnit(user)); err != nil {
		return err
	}
	if err := o.unit(ctx, false, site.AppPortProxyUnit(user)); err != nil {
		return err
	}
	if err := o.removeAppProxyUnits(ctx, user); err != nil {
		return err
	}
	return o.removeAppPortFile(ctx, user)
}

// applyAppMode applique le vhost pour les réglages next : porte du mode ouverte avant le vhost
// qui la vise (l'autre arrêtée), cibles proxy_pass réécrites vers la porte (les deux modes
// passent par elle depuis G-266), vhost appliqué puis modèle enregistré s'il a changé.
func (o *Ops) applyAppMode(ctx context.Context, s *site.Site, vs *vhost.Site, next site.AppSettings) error {
	vs.AppPort, vs.AppSocket = next.Port, site.AppProxySocketPath(s.User)
	if err := o.EnableAppGate(ctx, s.User, next); err != nil {
		return err
	}
	tpl := AppUpstream(s.VhostTemplate, true)
	cp := *s
	cp.VhostTemplate = tpl
	if err := o.ApplyVhost(ctx, &cp, vs); err != nil {
		return err
	}
	if tpl == s.VhostTemplate {
		return nil
	}
	if _, err := o.DB.ExecContext(ctx, `UPDATE site SET vhost_template = ?, updated_at = ? WHERE id = ?`, tpl, store.FormatTime(o.Now()), s.ID); err != nil {
		return err
	}
	s.VhostTemplate = tpl
	return nil
}

// AppSocketSync : résultat de SyncAppSockets.
type AppSocketSync struct {
	Converted []string // domaines dont le vhost vise maintenant la porte
	Failed    []string // domaines laissés tels quels (erreur jointe au retour)
}

// SyncAppSockets met derrière leur porte tous les sites Node.js et Python, à chaque mise à jour
// (w3panel-setup, wpanelctl site:app:socket:sync) :
//   - sites d'avant la migration 0023, dont le vhost vise encore leur port (bascule d'office,
//     choix de l'utilisateur) : cible réécrite ;
//   - sites de la 0.6.5, dont le vhost vise /home/<compte>/run/app.sock (G-214) : vhost rendu
//     vers la porte (G-217) ;
//   - sites en mode port (G-266, LP-AUDIT-151) : porte du mode port ouverte, vhost rendu vers
//     elle au lieu de 127.0.0.1:<port>.
//
// Porte du mode assurée pour chacun ; le vhost n'est réappliqué que s'il change. Sans effet sur
// un site à jour. Un échec (vhost refusé par nginx) laisse ce site tel quel et n'arrête pas les
// autres.
func (o *Ops) SyncAppSockets(ctx context.Context) (AppSocketSync, error) {
	var res AppSocketSync
	domains, err := queryColumn(ctx, o.DB, `SELECT s.domain_name FROM site s JOIN nodejs_settings a ON a.site_id = s.id
		UNION SELECT s.domain_name FROM site s JOIN python_settings a ON a.site_id = s.id ORDER BY 1`)
	if err != nil {
		return res, err
	}
	var errs []error
	repo := site.Repo{DB: o.DB}
	for _, d := range domains {
		s, err := repo.ByDomain(ctx, d)
		if err != nil || s == nil {
			if err != nil {
				errs = append(errs, err)
			}
			continue
		}
		changed, err := o.syncAppSocket(ctx, s)
		if errors.Is(err, sitelock.ErrGone) {
			continue // supprimé entre-temps
		}
		if err != nil {
			res.Failed = append(res.Failed, d)
			errs = append(errs, fmt.Errorf("%s : %w", d, err))
			continue
		}
		if changed {
			res.Converted = append(res.Converted, d)
		}
	}
	return res, errors.Join(errs...)
}

// appSettingsOf : réglages de l'application d'un site Node.js ou Python.
func (o *Ops) appSettingsOf(ctx context.Context, s *site.Site) (site.AppSettings, error) {
	repo := site.Repo{DB: o.DB}
	var a *site.AppSettings
	var err error
	if s.Type == site.TypeNodejs {
		a, err = repo.NodejsSettingsOf(ctx, s.ID)
	} else {
		a, err = repo.PythonSettingsOf(ctx, s.ID)
	}
	if err != nil {
		return site.AppSettings{}, err
	}
	if a == nil {
		return site.AppSettings{}, fmt.Errorf("site %s : réglages de l'application absents", s.DomainName)
	}
	return *a, nil
}

// syncAppSocket : un site de SyncAppSockets ; changed : son vhost a été réappliqué.
func (o *Ops) syncAppSocket(ctx context.Context, s *site.Site) (changed bool, err error) {
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return false, err
	}
	defer unlock()
	a, err := o.appSettingsOf(ctx, s)
	if err != nil {
		return false, err
	}
	vs, err := o.VhostSite(ctx, s)
	if err != nil {
		return false, err
	}
	tpl := AppUpstream(s.VhostTemplate, true)
	current, _ := os.ReadFile(o.VhostFile(s.FileKey())) // absent ou illisible : réappliqué
	// Le vhost est écrit avec un saut de ligne final (system.EchoContent) : comparé sans lui.
	if tpl == s.VhostTemplate && strings.TrimRight(string(current), "\n") == strings.TrimRight(vhost.Render(tpl, vs), "\n") {
		// Vhost à jour : la porte du mode est seulement assurée (unité désactivée à la main…).
		return false, o.EnableAppGate(ctx, s.User, a)
	}
	return true, o.applyAppMode(ctx, s, vs, a)
}
