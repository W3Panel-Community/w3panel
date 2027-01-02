package rootop

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Fichiers du système écrits par le panneau (audit AE-7, lot 3).
//
// Le sudoers autorisait install, mv, rm, chmod et ln en root avec n'importe quels arguments :
// « install fichier /etc/sudoers.d/x » donnait root à un compte wpanel compromis. Ces cinq
// programmes sont remplacés par « w3panel-root file » :
//
//	file write <chemin>     contenu sur l'entrée standard
//	file check <chemin>     même contrôle, sans rien écrire
//	file remove <chemin>
//	file mkdir <chemin>
//	file perm <chemin>      mode et groupe de la règle reposés, contenu inchangé (SEC-07)
//	file rename <source> <cible>
//	file proftpd-masquerade <adresse IPv4>
//
// Deux règles :
//   - le chemin doit être l'un de ceux que le panneau gère (table fileRules) ; le mode, le
//     propriétaire et le groupe sont fixés ici, jamais reçus ;
//   - le contenu d'un fichier que root ou un service en root relit est contrôlé ici : rendu de
//     nouveau et comparé (pool PHP-FPM, logrotate), ou vérifié ligne à ligne (vhost, tâches
//     cron, fichiers du pare-feu applicatif, plages de Cloudflare, configuration de rclone…).
//
// Les dossiers visés appartiennent à root : aucun compte ne peut y poser de lien. L'écriture se
// fait dans un fichier temporaire du même dossier, renommé ensuite.

// MaxFileSize : taille maximale d'un fichier écrit.
const MaxFileSize = 2 << 20

// Dossiers et fichiers gérés.
const (
	vhostDir            = "/etc/nginx/sites-enabled"
	panelVhost          = vhostDir + "/w3panel-panel-domain.conf"
	legacyPanelVhost    = vhostDir + "/custom-domain.conf"
	cronDir             = "/etc/cron.d"
	backupCron          = cronDir + "/wpanel-rclone"
	logrotateDir        = "/etc/logrotate.d"
	logrotateTemplate   = "/usr/share/w3panel/resources/etc/logrotate/template"
	wafDir              = "/etc/nginx/modsecurity"
	wafSettings         = wafDir + "/settings.conf"
	wafSitesDir         = wafDir + "/sites"
	wafAuditDir         = "/var/log/w3panel/modsecurity"
	basicAuthDir        = "/etc/nginx/basic-auth"
	cloudflareDir       = "/etc/nginx/cloudflare"
	redisConfDir        = "/etc/w3panel/redis"
	phpForbiddenFile    = "/etc/w3panel/php-forbidden-extensions"
	panelDomainFile     = "/etc/.wpanel_custom_domain"
	rcloneDir           = "/root/.config/rclone"
	rcloneConf          = rcloneDir + "/rclone.conf"
	rcloneKnownHosts    = rcloneDir + "/known_hosts"
	rcloneKnownHostsTmp = rcloneDir + "/known_hosts.candidate"
	// PHPFPMSiteDir : pools des sites, un dossier par version, chacun lancé par son service
	// w3panel-php-fpm@ (G-268) ; phpfpm.SiteDir.
	PHPFPMSiteDir = "/etc/w3panel/php-fpm"
	// AppPortsDir : port de l'application de chaque site en mode port (G-266).
	AppPortsDir = "/etc/w3panel/app-ports"
	// RcloneKeysDir : clés privées des sauvegardes SFTP (G-265, LP-AUDIT-142), seul dossier
	// permis pour key_file (root, 0700). rclone tourne en root : un key_file libre laissait un
	// wpanel compromis se servir de /root/.ssh/id_ed25519 vers un autre serveur.
	RcloneKeysDir = rcloneDir + "/keys"
	acmeDir       = "/var/lib/w3panel/acme/.well-known/acme-challenge"
	proftpdConf   = "/etc/proftpd/proftpd.conf"
)

// target : fichier ou dossier géré, tel que le décrit la règle qui a reconnu le chemin.
type target struct {
	path  string
	mode  os.FileMode
	group string // groupe du fichier (vide : root) ; le propriétaire est toujours root
	dir   bool   // dossier (mkdir, remove récursif)
	// check contrôle le contenu avant l'écriture. nil : le chemin ne s'écrit pas.
	check func(h *Host, a *accounts, content []byte) error
	// removable contrôle une suppression. nil : le chemin ne se supprime pas.
	removable func(h *Host, a *accounts) error
	// parents : dossiers parents créés avec le dossier (0755).
	parents bool
}

// always : suppression permise sans condition.
func always(*Host, *accounts) error { return nil }

// siteKey : retrait d'un fichier nommé par la clé d'un site (G-358) : un domaine, comme avant ;
// un nom sans point, seulement s'il est le compte d'un site (jamais un fichier quelconque du
// dossier).
func siteKey(key string) func(*Host, *accounts) error {
	return func(_ *Host, a *accounts) error {
		if strings.Contains(key, ".") || a.isSite(key) {
			return nil
		}
		return refuse("%q n'est ni un domaine ni le compte d'un site", key)
	}
}

// orphanKey : comme siteKey, et en plus le nom d'un compte qui n'existe plus du tout (pool
// orphelin d'un site supprimé, L368, G-366). Pour la suppression seulement : un fichier n'est
// jamais écrit au nom d'un compte absent, et un compte présent qui n'est pas celui d'un site
// reste refusé.
func orphanKey(key string) func(*Host, *accounts) error {
	return func(h *Host, a *accounts) error {
		if a.absent(key) {
			return nil
		}
		return siteKey(key)(h, a)
	}
}

// fileRule : forme de chemin reconnue.
type fileRule struct {
	re    *regexp.Regexp
	build func(m []string) *target
}

const (
	domainPat  = `([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)`
	accountPat = `([a-z_][a-z0-9_-]{0,31})`
	// keyPat : nom des fichiers d'un site, son compte ou son domaine tant qu'il n'est pas migré
	// (site.Site.FileKey, G-358). Un compte n'a jamais de point, un domaine toujours : les deux
	// formes ne se confondent pas.
	keyPat = `([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+|[a-z_][a-z0-9_-]{0,31})`
)

// rule compile une forme de chemin (ancrée).
func rule(pattern string, build func(m []string) *target) fileRule {
	return fileRule{regexp.MustCompile(`^` + pattern + `$`), build}
}

// q protège un chemin littéral dans une expression régulière.
var q = regexp.QuoteMeta

// fileRules : tout ce que « w3panel-root file » accepte de toucher. L'ordre compte : les
// fichiers nommés passent avant les formes générales du même dossier.
var fileRules = []fileRule{
	// nginx : vhost du domaine du panneau, ancien vhost (retrait seulement), vhosts des sites.
	// Vhosts et pools en 0640 root:wpanel (SEC-07 de l'audit du 3 déc. 2026) : ils étaient
	// lisibles par tout compte (domaines hébergés, cibles des proxys, exclusions du pare-feu,
	// réglages PHP des autres sites). nginx et le maître PHP-FPM les lisent en root ; le panneau
	// (wpanel) les relit pour ses comparaisons et pour remettre l'ancien contenu en cas d'échec.
	rule(q(panelVhost), func([]string) *target {
		return &target{mode: 0o640, group: PanelGroup, removable: always, check: func(h *Host, a *accounts, c []byte) error {
			return checkVhost(c, vhostRules{panelCert: true, siteAccount: a.isSite})
		}}
	}),
	rule(q(legacyPanelVhost), func([]string) *target { return &target{removable: always} }),
	rule(q(vhostDir)+`/`+keyPat+`\.conf`, func(m []string) *target {
		return &target{mode: 0o640, group: PanelGroup, removable: siteKey(m[1]), check: func(h *Host, a *accounts, c []byte) error {
			// Vhost au nom d'un compte : celui d'un site (G-358).
			if !strings.Contains(m[1], ".") && !a.isSite(m[1]) {
				return refuse("vhost %s.conf : %q n'est pas le compte d'un site", m[1], m[1])
			}
			return checkVhost(c, vhostRules{domain: m[1], siteAccount: a.isSite})
		}}
	}),
	// Pool PHP-FPM d'un site : rendu ici, comparé au contenu reçu.
	// Pools des sites : depuis G-268 dans PHPFPMSiteDir (un service PHP-FPM par site) ;
	// l'ancien emplacement, chargé par le PHP-FPM de la distribution, ne se retire plus que.
	rule(q(PHPFPMSiteDir), func([]string) *target { return &target{mode: 0o755, dir: true} }),
	rule(q(PHPFPMSiteDir)+`/(5\.6|7\.[0-4]|8\.[0-5])`, func([]string) *target { return &target{mode: 0o755, dir: true, parents: true} }),
	rule(q(PHPFPMSiteDir)+`/(5\.6|7\.[0-4]|8\.[0-5])/`+keyPat+`\.conf`, func(m []string) *target {
		return &target{mode: 0o640, group: PanelGroup, removable: orphanKey(m[2]), check: func(h *Host, a *accounts, c []byte) error { return checkPool(a, m[1], m[2], c) }}
	}),
	rule(`/etc/php/(5\.6|7\.[0-4]|8\.[0-5])/fpm/pool\.d/`+domainPat+`\.conf`, func([]string) *target {
		return &target{removable: always}
	}),
	// Tâches cron : sauvegarde distante (ligne fixe), puis tâches d'un site.
	rule(q(backupCron), func([]string) *target {
		return &target{mode: 0o644, removable: always, check: func(_ *Host, _ *accounts, c []byte) error { return checkBackupCron(c) }}
	}),
	rule(q(cronDir)+`/`+accountPat, func(m []string) *target {
		// 0640 root:wpanel (SEC2-06) : un site ne lit pas les commandes des autres, souvent
		// porteuses d'une clé ; cron lit en root, le panneau relit pour cron:files:sync.
		return &target{mode: 0o640, group: PanelGroup,
			check: func(_ *Host, a *accounts, c []byte) error {
				if _, err := a.site(m[1]); err != nil {
					return err
				}
				return checkSiteCron(m[1], c)
			},
			removable: func(h *Host, a *accounts) error {
				return h.ownedFile(a, m[1], cronDir+"/"+m[1], func(c []byte) error { return checkSiteCron(m[1], c) })
			}}
	}),
	rule(q(logrotateDir)+`/`+accountPat, func(m []string) *target {
		return &target{mode: 0o644,
			check: func(h *Host, a *accounts, c []byte) error {
				if _, err := a.site(m[1]); err != nil {
					return err
				}
				return h.checkLogrotate(m[1], c)
			},
			removable: func(h *Host, a *accounts) error {
				return h.ownedFile(a, m[1], logrotateDir+"/"+m[1], func(c []byte) error { return logrotateSignature(m[1], c) })
			}}
	}),
	// Certificats des sites : fichier en place et copie provisoire (.new, mise en place par rename).
	rule(q(sslDir)+`/`+keyPat+`\.key(\.new)?`, func(m []string) *target {
		return &target{mode: 0o600, removable: siteKey(m[1]), check: func(h *Host, a *accounts, c []byte) error {
			if err := siteKey(m[1])(h, a); err != nil {
				return err
			}
			return checkPEM(c, "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY")
		}}
	}),
	rule(q(sslDir)+`/`+keyPat+`\.crt(\.new)?`, func(m []string) *target {
		return &target{mode: 0o644, removable: siteKey(m[1]), check: func(h *Host, a *accounts, c []byte) error {
			if err := siteKey(m[1])(h, a); err != nil {
				return err
			}
			return checkPEM(c, "CERTIFICATE")
		}}
	}),
	// Pare-feu applicatif : dossier, réglages du serveur, fichier d'un site, copie incluse et
	// journal d'audit (retrait seulement : écrits par w3panel-nginx-modules et par nginx).
	rule(q(wafDir), func([]string) *target { return &target{mode: 0o755, dir: true} }),
	rule(q(wafSettings), func([]string) *target {
		return &target{mode: 0o644, check: func(_ *Host, _ *accounts, c []byte) error { return checkWAFSettings(c) }}
	}),
	rule(q(wafSitesDir)+`/`+keyPat+`\.conf`, func(m []string) *target {
		return &target{mode: 0o644, removable: siteKey(m[1]), check: func(h *Host, a *accounts, c []byte) error {
			if err := siteKey(m[1])(h, a); err != nil {
				return err
			}
			return checkWAFSite(m[1], c)
		}}
	}),
	rule(q(wafActiveDir)+`/`+keyPat+`\.conf`, func(m []string) *target { return &target{removable: siteKey(m[1])} }),
	rule(q(wafAuditDir)+`/`+keyPat+`\.log`, func(m []string) *target { return &target{removable: siteKey(m[1])} }),
	// Authentification de base d'un site (lue par nginx seulement).
	rule(q(basicAuthDir)+`/`+keyPat, func(m []string) *target {
		return &target{mode: 0o640, group: WebServerUser, removable: siteKey(m[1]), check: func(h *Host, a *accounts, c []byte) error {
			if err := siteKey(m[1])(h, a); err != nil {
				return err
			}
			return checkHtpasswd(c)
		}}
	}),
	// Plages de Cloudflare, incluses par nginx.
	rule(q(cloudflareDir)+`/ips`, func([]string) *target {
		return &target{mode: 0o644, removable: always, check: func(_ *Host, _ *accounts, c []byte) error {
			return checkRanges(c, "allow ", ";", "deny all;")
		}}
	}),
	rule(q(cloudflareDir)+`/realip\.conf`, func([]string) *target {
		return &target{mode: 0o644, removable: always, check: func(_ *Host, _ *accounts, c []byte) error {
			return checkRanges(c, "set_real_ip_from ", ";", "real_ip_header CF-Connecting-IP;")
		}}
	}),
	rule(q(cloudflareDir)+`/geo-ranges`, func([]string) *target {
		return &target{mode: 0o644, removable: always, check: func(_ *Host, _ *accounts, c []byte) error { return checkRanges(c, "", " 1;", "") }}
	}),
	// Redis d'un site : limite de mémoire lue par l'unité w3panel-redis@<compte>.
	rule(q(redisConfDir)+`/`+accountPat+`\.conf`, func(m []string) *target {
		return &target{mode: 0o644, removable: always, check: func(_ *Host, a *accounts, c []byte) error {
			if _, err := a.site(m[1]); err != nil {
				return err
			}
			return matchContent(c, redisConfRe, "limite de mémoire attendue (MAXMEMORY=<n>mb)")
		}}
	}),
	rule(q(phpForbiddenFile), func([]string) *target {
		return &target{mode: 0o644, check: func(_ *Host, _ *accounts, c []byte) error { return checkPHPForbidden(c) }}
	}),
	rule(q(panelDomainFile), func([]string) *target {
		return &target{mode: 0o644, removable: always, check: func(_ *Host, _ *accounts, c []byte) error {
			return matchContent(c, panelDomainRe, "nom de domaine attendu")
		}}
	}),
	// Sauvegarde distante : configuration de rclone et clés des serveurs SFTP.
	rule(q(rcloneDir), func([]string) *target { return &target{mode: 0o700, dir: true, parents: true} }),
	rule(q(rcloneConf), func([]string) *target {
		return &target{mode: 0o600, removable: always, check: func(_ *Host, _ *accounts, c []byte) error { return CheckRcloneConf(c) }}
	}),
	rule(q(rcloneKnownHosts)+`(\.candidate)?`, func([]string) *target {
		return &target{mode: 0o600, removable: always, check: func(_ *Host, _ *accounts, c []byte) error { return checkKnownHosts(c) }}
	}),
	// Défis Let's Encrypt du domaine du panneau, servis par nginx.
	rule(q(acmeDir), func([]string) *target { return &target{mode: 0o755, dir: true, parents: true, removable: always} }),
	rule(q(acmeDir)+`/([A-Za-z0-9_-]{1,128})`, func([]string) *target {
		return &target{mode: 0o644, removable: always, check: func(_ *Host, _ *accounts, c []byte) error {
			return matchContent(c, acmeContentRe, "jeton de défi attendu")
		}}
	}),
	// Comptes SFTP (G-130) : bloc Match de sshd (écrit par « sshd config » depuis le modèle du
	// paquet, jamais par « file write » ; retrait seulement), dossier des clés et clés d'un
	// compte SFTP (lues par sshd en root, jamais par le compte).
	rule(q(SFTPConfigFile), func([]string) *target { return &target{removable: always} }),
	rule(q(SFTPKeysDir), func([]string) *target { return &target{mode: 0o755, dir: true} }),
	rule(q(SFTPKeysDir)+`/`+accountPat, func(m []string) *target {
		return &target{mode: 0o644, removable: func(_ *Host, _ *accounts) error { return checkName(m[1]) },
			check: func(_ *Host, a *accounts, c []byte) error {
				// Compte SFTP d'un site (G-130), ou compte d'un site lui-même (G-241).
				if _, err := a.sftp(m[1]); err != nil {
					if _, serr := a.site(m[1]); serr != nil {
						return err
					}
				}
				return CheckAuthorizedKeys(c)
			}}
	}),
	// Port de l'application d'un site en mode port (G-266, LP-AUDIT-151), lu par
	// w3panel-app-port@<compte>.service (EnvironmentFile) : compte d'un site, une seule ligne
	// « APP_PORT=<1024..65535> ».
	rule(q(AppPortsDir), func([]string) *target { return &target{mode: 0o755, dir: true} }),
	rule(q(AppPortsDir)+`/`+accountPat, func(m []string) *target {
		return &target{mode: 0o644, removable: func(_ *Host, _ *accounts) error { return checkName(m[1]) },
			check: func(_ *Host, a *accounts, c []byte) error {
				if _, err := a.site(m[1]); err != nil {
					return err
				}
				return checkAppPort(c)
			}}
	}),
	// Journaux nginx d'un site : dossier root:<site> 0750, fichiers vides root:<site> 0640.
	rule(q(nginxLogRoot)+`/`+accountPat, func(m []string) *target {
		return &target{mode: 0o750, group: m[1], dir: true, removable: func(_ *Host, _ *accounts) error { return checkName(m[1]) }}
	}),
	rule(q(nginxLogRoot)+`/`+accountPat+`/(?:access|error)\.log`, func(m []string) *target {
		return &target{mode: 0o640, group: m[1], check: func(_ *Host, a *accounts, c []byte) error {
			if _, err := a.site(m[1]); err != nil {
				return err
			}
			if len(c) != 0 {
				return refuse("un journal se crée vide")
			}
			return nil
		}}
	}),
}

// resolve reconnaît un chemin géré. Refus : chemin relatif, non canonique ou hors de la table.
func resolve(path string) (*target, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.Contains(path, "..") || strings.ContainsAny(path, "\x00\n\r") {
		return nil, refuse("chemin %q", path)
	}
	for _, r := range fileRules {
		if m := r.re.FindStringSubmatch(path); m != nil {
			t := r.build(m)
			t.path = path
			return t, nil
		}
	}
	return nil, refuse("chemin %q : pas un fichier géré par W3Panel", path)
}

// isSite dit si name est le compte d'un site.
func (a *accounts) isSite(name string) bool {
	_, err := a.site(name)
	return err == nil
}

// absent : nom de compte valide qui n'est ni dans /etc/passwd ni dans /etc/group (compte
// supprimé, ou jamais créé).
func (a *accounts) absent(name string) bool {
	if checkName(name) != nil {
		return false
	}
	_, user := a.users[name]
	_, group := a.groups[name]
	return !user && !group
}

// fs rend le chemin réel (préfixé par FSRoot dans les tests).
func (h *Host) fs(path string) string { return h.FSRoot + path }

// File exécute une opération sur un fichier géré : args est la ligne reçue après « file ».
// Renvoie le code de sortie ; une erreur ErrRefused signifie que rien n'a été modifié.
func (h *Host) File(args []string, stdin io.Reader) (int, error) {
	if err := cleanArgs(args); err != nil {
		return CodeRefused, err
	}
	if len(args) == 0 {
		return CodeRefused, refuse("file : opération attendue")
	}
	op, rest := args[0], args[1:]
	want := map[string]int{"write": 1, "check": 1, "remove": 1, "mkdir": 1, "rename": 2, "proftpd-masquerade": 1, "perm": 1}
	n, ok := want[op]
	if !ok {
		return CodeRefused, refuse("file : opération %q inconnue", op)
	}
	if len(rest) != n {
		return CodeRefused, refuse("file %s : %d argument(s) attendu(s)", op, n)
	}
	if op == "proftpd-masquerade" {
		return h.proftpdMasquerade(rest[0])
	}
	a, err := h.load()
	if err != nil {
		return 1, err
	}
	t, err := resolve(rest[0])
	if err != nil {
		return CodeRefused, err
	}
	switch op {
	case "write", "check":
		if t.check == nil || t.dir {
			return CodeRefused, refuse("chemin %q : écriture non permise", t.path)
		}
		content, err := io.ReadAll(io.LimitReader(stdin, MaxFileSize+1))
		if err != nil {
			return 1, err
		}
		if len(content) > MaxFileSize {
			return CodeRefused, refuse("contenu de plus de %d octets", MaxFileSize)
		}
		if err := t.check(h, a, content); err != nil {
			return CodeRefused, fmt.Errorf("%s : %w", filepath.Base(t.path), err)
		}
		if op == "check" {
			return 0, nil
		}
		return done(h.writeFile(a, t, content))
	case "remove":
		if t.removable == nil {
			return CodeRefused, refuse("chemin %q : suppression non permise", t.path)
		}
		if err := t.removable(h, a); err != nil {
			return CodeRefused, err
		}
		if t.dir {
			return done(os.RemoveAll(h.fs(t.path)))
		}
		if err := os.Remove(h.fs(t.path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return 1, err
		}
		return 0, nil
	case "mkdir":
		if !t.dir {
			return CodeRefused, refuse("chemin %q : pas un dossier géré", t.path)
		}
		return done(h.makeDir(a, t))
	case "perm":
		// Mode et groupe de la règle reposés sur un fichier existant, contenu inchangé (SEC-07 :
		// vhosts et pools écrits en 0644 avant la version qui les a passés en 0640).
		if t.check == nil || t.dir {
			return CodeRefused, refuse("chemin %q : droits non gérés", t.path)
		}
		return h.applyMode(a, t)
	default: // rename
		return h.renameFile(t, rest[1])
	}
}

// applyMode repose le mode et le groupe d'un fichier géré existant. Ouvert sans suivre de lien
// (O_NOFOLLOW), contrôlé sur le descripteur : un lien ou un fichier spécial posé à la place est
// refusé. Fichier absent : CodeNothing.
func (h *Host) applyMode(a *accounts, t *target) (int, error) {
	gid, err := t.gid(a)
	if err != nil {
		return CodeRefused, refuse("%v", err)
	}
	f, err := os.OpenFile(h.fs(t.path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return CodeNothing, nil
	}
	if err != nil {
		return CodeRefused, refuse("%s : %v", t.path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 1, err
	}
	if !st.Mode().IsRegular() {
		return CodeRefused, refuse("%s : pas un fichier ordinaire", t.path)
	}
	if err := f.Chmod(t.mode); err != nil {
		return 1, err
	}
	if h.Chown != nil {
		return done(h.Chown(h.fs(t.path), 0, gid))
	}
	return done(f.Chown(0, gid))
}

// done : code de sortie d'une opération faite ici (0, ou 1 avec l'erreur).
func done(err error) (int, error) {
	if err != nil {
		return 1, err
	}
	return 0, nil
}

// gid renvoie le GID du groupe d'une cible (root si vide). Le groupe est celui de nginx ou le
// groupe du compte d'un site.
func (t *target) gid(a *accounts) (int, error) {
	if t.group == "" {
		return 0, nil
	}
	if t.group != WebServerUser && t.group != PanelGroup {
		u, err := a.site(t.group)
		if err != nil {
			return 0, err
		}
		return u.GID, nil
	}
	g, ok := a.groups[t.group]
	if !ok {
		return 0, fmt.Errorf("groupe %q absent", t.group)
	}
	return g.GID, nil
}

// chown donne le fichier à root et au groupe voulu (Chown remplaçable dans les tests).
func (h *Host) chown(path string, gid int) error {
	if h.Chown != nil {
		return h.Chown(path, 0, gid)
	}
	return os.Lchown(path, 0, gid)
}

// writeFile écrit le contenu dans un fichier temporaire du même dossier (mode et propriétaire
// posés avant le contenu), puis le renomme : jamais de fichier à moitié écrit, et un lien posé
// à la place de la cible est remplacé, pas suivi.
func (h *Host) writeFile(a *accounts, t *target, content []byte) error {
	gid, err := t.gid(a)
	if err != nil {
		return err
	}
	final := h.fs(t.path)
	f, err := os.CreateTemp(filepath.Dir(final), ".w3panel-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Chmod(t.mode); err != nil {
		return fail(err)
	}
	if err := h.chown(tmp, gid); err != nil {
		return fail(err)
	}
	if _, err := f.Write(content); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// makeDir crée un dossier géré (mode et groupe fixés ; mode remis s'il existe déjà).
func (h *Host) makeDir(a *accounts, t *target) error {
	gid, err := t.gid(a)
	if err != nil {
		return refuse("%v", err)
	}
	dir := h.fs(t.path)
	if t.parents {
		if err := makeParents(filepath.Dir(dir)); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, t.mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		return fmt.Errorf("%s : pas un dossier", t.path)
	}
	if err := os.Chmod(dir, t.mode); err != nil {
		return err
	}
	return h.chown(dir, gid)
}

// makeParents crée les dossiers manquants jusqu'à dir, en 0755 quel que soit le masque du
// processus : lancé par le panneau (UMask=0027), MkdirAll seul les laissait en 0750, et nginx ne
// traversait pas « .well-known » (défis du domaine du panneau en 404). Un dossier déjà présent
// garde son mode.
func makeParents(dir string) error {
	var missing []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Lstat(d); err == nil {
			break
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		missing = append(missing, d)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, d := range missing {
		if err := os.Chmod(d, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// wafAuditRenameRe : journal d'audit du pare-feu applicatif au nom d'un domaine, renommé au nom du
// compte du site à la migration de ses noms (G-359, décision 5 : l'historique continue).
var (
	wafAuditDomainRe  = regexp.MustCompile(`^` + regexp.QuoteMeta(wafAuditDir) + `/` + domainPat + `\.log$`)
	wafAuditAccountRe = regexp.MustCompile(`^` + regexp.QuoteMeta(wafAuditDir) + `/` + accountPat + `\.log$`)
)

// renameFile met en place un certificat ou une clé écrits sous un nom provisoire
// (<fichier>.new devient <fichier>), ou renomme le journal d'audit du pare-feu applicatif d'un
// site, du domaine vers le compte d'un site, sans écraser un journal existant. Rien d'autre.
func (h *Host) renameFile(src *target, dst string) (int, error) {
	if _, err := resolve(dst); err != nil {
		return CodeRefused, err
	}
	if m := wafAuditAccountRe.FindStringSubmatch(dst); m != nil && wafAuditDomainRe.MatchString(src.path) {
		a, err := h.load()
		if err != nil {
			return 1, err
		}
		if !a.isSite(m[1]) {
			return CodeRefused, refuse("rename : %q n'est pas le compte d'un site", m[1])
		}
		if st, err := os.Lstat(h.fs(src.path)); err != nil || !st.Mode().IsRegular() {
			return CodeRefused, refuse("rename : %s absent ou pas un fichier", src.path)
		}
		if _, err := os.Lstat(h.fs(dst)); !errors.Is(err, fs.ErrNotExist) {
			return CodeRefused, refuse("rename : %s existe déjà", dst)
		}
		return done(os.Rename(h.fs(src.path), h.fs(dst)))
	}
	if !strings.HasPrefix(src.path, sslDir+"/") || src.path != dst+".new" {
		return CodeRefused, refuse("rename : seul <certificat>.new se renomme en <certificat>, ou le journal d'audit d'un site vers son compte")
	}
	return done(os.Rename(h.fs(src.path), h.fs(dst)))
}

// ownedFile autorise la suppression d'un fichier nommé d'après un compte (cron.d, logrotate.d),
// dossiers que le système et d'autres paquets remplissent aussi : le compte est celui d'un
// site, ou bien (compte déjà supprimé : la suppression d'un site reste rejouable) le fichier a
// la forme de ceux que W3Panel écrit. Un fichier d'un autre paquet n'est jamais retiré.
func (h *Host) ownedFile(a *accounts, name, path string, signature func([]byte) error) error {
	if err := checkName(name); err != nil {
		return err
	}
	if a.isSite(name) {
		return nil
	}
	content, err := os.ReadFile(h.fs(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := signature(content); err != nil {
		return refuse("%s : pas un fichier écrit par W3Panel", path)
	}
	return nil
}

// masqueradeRe : ligne de directive « MasqueradeAddress » active de proftpd.conf, indentée ou
// non (bloc <VirtualHost>), sans tenir compte de la casse comme ProFTPD. Un commentaire n'est
// pas une directive : remplacer « MasqueradeAddress… » partout réécrivait les commentaires
// du fichier livré par Ubuntu et Debian (« # MasqueradeAddress 1.2.3.4 ») sans jamais poser
// la directive (G-129).
var masqueradeRe = regexp.MustCompile(`(?im)^([ \t]*)MasqueradeAddress(?:[ \t][^\n]*)?$`)

// proftpdMasquerade écrit « MasqueradeAddress <adresse> » dans proftpd.conf : chaque directive
// active est remplacée (indentation gardée), une directive absente est ajoutée en fin de
// fichier ; les commentaires ne sont pas touchés. Le panneau ne
// donne que l'adresse : le fichier, lu par ProFTPD en root, n'est jamais reçu de lui.
func (h *Host) proftpdMasquerade(addr string) (int, error) {
	ip, err := netip.ParseAddr(addr)
	if err != nil || !ip.Is4() || ip.String() != addr {
		return CodeRefused, refuse("adresse IPv4 attendue : %q", addr)
	}
	path := h.fs(proftpdConf)
	content, err := os.ReadFile(path)
	if err != nil {
		return 1, err
	}
	line := []byte("MasqueradeAddress " + addr)
	// Adresse contrôlée ci-dessus (chiffres et points) : sans « $ », le modèle reste littéral.
	updated := masqueradeRe.ReplaceAll(content, append([]byte("${1}"), line...))
	if !masqueradeRe.Match(content) {
		if len(updated) > 0 && updated[len(updated)-1] != '\n' {
			updated = append(updated, '\n')
		}
		updated = append(append(updated, line...), '\n')
	}
	if bytes.Equal(updated, content) {
		return 0, nil
	}
	return done(h.writeFile(&accounts{}, &target{path: proftpdConf, mode: 0o644}, updated))
}
