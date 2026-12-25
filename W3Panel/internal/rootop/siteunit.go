package rootop

// Unités propres à chaque site (todo_sites-autonomes.md, lot S1). Le paquet livre des unités
// modèles (w3panel-php-fpm@.service, w3panel-redis@.service, w3panel-app@.socket et
// .service) ; jusque-là, chaque site tournait sur ces modèles, et le PHP-FPM d'un site passait
// par un script du paquet. « apt remove w3panel » arrêtait donc les sites.
//
// « w3panel-root unit write <unité> » écrit dans /etc/systemd/system une unité au nom du
// site, que systemd préfère au modèle du même nom et que dpkg ne retire jamais. Son contenu est
// calculé ici, à partir du nom seul, jamais reçu du panneau : un panneau compromis ne peut pas y
// glisser une autre commande. Pour PHP-FPM, le fichier principal (section [global]) est écrit
// sur disque avec elle, et l'unité lance php-fpm directement, sans programme de W3Panel.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"w3panel/internal/phpfpm"
	systemdunits "w3panel/packaging/systemd"
)

// SiteUnitDir : unités propres aux sites.
const SiteUnitDir = "/etc/systemd/system"

// siteControlDir : réglages écrits par « systemctl set-property » (service limits, G-268).
const siteControlDir = "/etc/systemd/system.control"

// siteUnitHeader : en-tête des unités écrites ici (remplace celui du modèle).
const siteUnitHeader = "# Écrit par w3panel-root pour ce site : ne pas modifier, retiré avec le site.\n" +
	"# Unité propre au site (todo_sites-autonomes.md) : systemd la préfère au modèle du paquet du\n" +
	"# même nom, et elle reste en place si W3Panel est retiré : le site continue de tourner.\n"

// unitBody : modèle sans son en-tête de commentaires (lignes « # » avant la première section).
func unitBody(template string) string {
	lines := strings.Split(template, "\n")
	for len(lines) > 0 && strings.HasPrefix(lines[0], "#") {
		lines = lines[1:]
	}
	return strings.Join(lines, "\n")
}

// replaceLine remplace une ligne entière du modèle, présente exactement une fois.
func replaceLine(body, old, repl string) (string, error) {
	lines := strings.Split(body, "\n")
	at := -1
	for i, l := range lines {
		if l == old {
			if at >= 0 {
				at = -2
				break
			}
			at = i
		}
	}
	if at < 0 {
		return "", fmt.Errorf("modèle d'unité : ligne %q absente ou en double", old)
	}
	lines[at] = repl
	return strings.Join(lines, "\n"), nil
}

// PHPFPMSiteUnit : unité PHP-FPM propre à un site : le modèle du paquet, lancé directement par
// php-fpm de la distribution sur le fichier principal écrit sur disque (phpfpm.MainFile), au lieu
// du script w3panel-php-fpm qui le réécrivait dans /run.
func PHPFPMSiteUnit(version, domain string) (string, error) {
	main := phpfpm.MainFile(version, domain)
	body, err := replaceLine(unitBody(systemdunits.PHPFPM),
		"ExecStart=/usr/lib/w3panel/libexec/w3panel-php-fpm %i",
		"ExecStart="+phpfpm.Binary(version)+" --nodaemonize --fpm-config "+main)
	if err != nil {
		return "", err
	}
	// Contrôle du pool avant le signal (G-280) : php-fpm -t, refusé → rechargement en échec.
	body, err = replaceLine(body,
		"ExecReload=/usr/lib/w3panel/libexec/w3panel-php-fpm check %i",
		"ExecReload="+phpfpm.Binary(version)+" -t --fpm-config "+main)
	if err != nil {
		return "", err
	}
	return siteUnitHeader + body, nil
}

// siteUnit : unité d'un site reconnue par son nom.
type siteUnit struct {
	name    string
	account string // compte du site (Redis, application) ; vide pour PHP-FPM (pris du pool)
	version string // PHP-FPM seulement
	domain  string // PHP-FPM seulement
	content func() (string, error)
	// wants : cible qui l'active (lien dans <cible>.wants) ; vide : unité lancée par une autre.
	wants string
}

// parseSiteUnit reconnaît le nom d'une unité de site (rien d'autre n'est écrit).
func parseSiteUnit(unit string) (*siteUnit, error) {
	if m := PHPFPMSiteUnitRe.FindStringSubmatch(unit); m != nil {
		return &siteUnit{name: unit, version: m[1], domain: m[2], wants: "multi-user.target",
			content: func() (string, error) { return PHPFPMSiteUnit(m[1], m[2]) }}, nil
	}
	if acc, ok := strings.CutPrefix(unit, RedisUnitPrefix); ok {
		if acc, ok = strings.CutSuffix(acc, ".service"); ok && checkName(acc) == nil {
			return &siteUnit{name: unit, account: acc, wants: "multi-user.target",
				content: func() (string, error) { return siteUnitHeader + unitBody(systemdunits.Redis), nil }}, nil
		}
	}
	if acc, ok := strings.CutPrefix(unit, AppProxyUnitPrefix); ok {
		if a, ok := strings.CutSuffix(acc, AppProxyUnitSuffix); ok && checkName(a) == nil {
			return &siteUnit{name: unit, account: a, wants: "sockets.target",
				content: func() (string, error) { return siteUnitHeader + unitBody(systemdunits.AppSocket), nil }}, nil
		}
		if a, ok := strings.CutSuffix(acc, ".service"); ok && checkName(a) == nil {
			return &siteUnit{name: unit, account: a,
				content: func() (string, error) { return siteUnitHeader + unitBody(systemdunits.AppService), nil }}, nil
		}
	}
	return nil, refuse("unit : %q n'est pas une unité de site", unit)
}

// Unit exécute « unit write|remove <unité> » : args est la ligne reçue après « unit ».
//
//	write  : écrit l'unité propre au site (et, pour PHP-FPM, son fichier principal), recharge
//	         systemd si un fichier a changé, et repointe vers elle le lien d'activation d'une unité
//	         active (« systemctl reenable » : ni arrêt ni démarrage). Rejouable : rien ne change
//	         si tout est déjà en place.
//	remove : retire ces fichiers et, pour PHP-FPM, les limites posées par « service limits »,
//	         puis recharge systemd (rejouable).
//
// Les services qui tournent ne sont jamais arrêtés ni relancés : la nouvelle définition vaut au
// prochain démarrage.
func (h *Host) Unit(args []string) (int, error) {
	if err := cleanArgs(args); err != nil {
		return CodeRefused, err
	}
	if len(args) != 2 || (args[0] != "write" && args[0] != "remove") {
		return CodeRefused, refuse("unit : « write|remove <unité> » attendu")
	}
	u, err := parseSiteUnit(args[1])
	if err != nil {
		return CodeRefused, err
	}
	if args[0] == "remove" {
		return h.removeSiteUnit(u)
	}
	// Écriture : unité d'un site existant seulement (PHP-FPM : pool présent, d'un compte de site).
	if u.account == "" {
		if _, err := h.sitePoolUnit("enable-now", u.name); err != nil {
			return CodeRefused, err
		}
	} else {
		acc, err := h.load()
		if err != nil {
			return 1, err
		}
		if _, err := acc.site(u.account); err != nil {
			return CodeRefused, err
		}
	}
	content, err := u.content()
	if err != nil {
		return 1, err
	}
	changed := false
	if u.version != "" {
		if err := h.makeDir(&accounts{}, &target{path: phpfpm.MainDir, mode: 0o755}); err != nil {
			return 1, err
		}
		c, err := h.writeIfChanged(phpfpm.MainFile(u.version, u.domain), phpfpm.MainConf(u.version, u.domain))
		if err != nil {
			return 1, err
		}
		changed = changed || c
	}
	c, err := h.writeIfChanged(SiteUnitDir+"/"+u.name, content)
	if err != nil {
		return 1, err
	}
	changed = changed || c
	if changed {
		if code, err := h.Run(progSystemctl, []string{"daemon-reload"}, nil); err != nil || code != 0 {
			return code, err
		}
	}
	// Lien d'activation encore tourné vers le modèle du paquet : repointé vers l'unité du site.
	if u.wants != "" && h.linkStale(u) {
		return h.Run(progSystemctl, []string{"reenable", "--", u.name}, nil)
	}
	return 0, nil
}

// removeSiteUnit retire l'unité d'un site (et son fichier principal). Toujours permis pour un
// nom d'unité de site : au pire, un site existant retombe sur le modèle du paquet.
func (h *Host) removeSiteUnit(u *siteUnit) (int, error) {
	paths := []string{SiteUnitDir + "/" + u.name}
	if u.version != "" {
		paths = append(paths, phpfpm.MainFile(u.version, u.domain))
	}
	removed := false
	for _, p := range paths {
		err := os.Remove(h.fs(p))
		if err == nil {
			removed = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return 1, err
		}
	}
	// Limites du service (G-444) : systemd les garde après le retrait de l'unité. Son pool est
	// déjà supprimé ; un site recréé sous le même nom reçoit les siennes à sa création.
	if u.version != "" {
		limits := h.fs(siteControlDir + "/" + u.name + ".d")
		if _, err := os.Lstat(limits); err == nil {
			if err := os.RemoveAll(limits); err != nil {
				return 1, err
			}
			removed = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return 1, err
		}
	}
	if !removed {
		return 0, nil
	}
	return h.Run(progSystemctl, []string{"daemon-reload"}, nil)
}

// writeIfChanged écrit un fichier root 0644 (écriture atomique de writeFile) s'il diffère.
// Un lien ou autre chose qu'un fichier ordinaire à cet endroit est remplacé, jamais suivi.
func (h *Host) writeIfChanged(path, content string) (bool, error) {
	if st, err := os.Lstat(h.fs(path)); err == nil && st.Mode().IsRegular() {
		if old, err := os.ReadFile(h.fs(path)); err == nil && string(old) == content {
			return false, nil
		}
	}
	return true, h.writeFile(&accounts{}, &target{path: path, mode: 0o644}, []byte(content))
}

// linkStale : l'unité est activée (lien dans <cible>.wants) mais le lien ne mène pas à l'unité
// propre au site.
func (h *Host) linkStale(u *siteUnit) bool {
	link := filepath.Join(SiteUnitDir, u.wants+".wants", u.name)
	dest, err := os.Readlink(h.fs(link))
	if err != nil {
		return false // pas activée (ou pas un lien) : rien à repointer
	}
	return dest != SiteUnitDir+"/"+u.name
}
