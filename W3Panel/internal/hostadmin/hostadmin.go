// Package hostadmin : administration de la machine (Admin\InstanceController) et protection
// du panneau par HTTP Basic Auth (Admin\BasicAuthController, Security\Admin\BasicAuth).
package hostadmin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"

	"w3panel/internal/htpasswd"
	"w3panel/internal/site"
	"w3panel/internal/system"
	"w3panel/internal/validate"
)

// Événements d'audit (EventQueue::EVENT_*).
const (
	EventServiceRestart = "SERVICE_RESTART"
	EventMasquerade     = "MASQUERADE_ADDRESS_UPDATE"
	EventTimezone       = "INSTANCE_TIMEZONE_UPDATE"
	EventReboot         = "INSTANCE_REBOOT"
)

// Chemins par défaut.
const (
	DefaultBasicAuthFile = "/opt/w3panel/services/nginx/basic-auth/credentials" // Security\Admin\BasicAuth::CREDENTIALS_FILE
	RebootDelay          = 5 * time.Second                                      // Instance::reboot($delay = 5)
)

// Service : dépendances.
type Service struct {
	Run    system.Runner
	PHPDir string // /etc/php
	// PostgreSQLDir : configuration de PostgreSQL (/etc/postgresql) ; le service n'est listé
	// que si ce dossier existe (installé par --with-postgresql, G-052). Vide : jamais listé.
	PostgreSQLDir string
	BasicAuthFile string
	// BcryptCost : coût du hachage des identifiants (0 : 12) ; réduit dans les tests.
	BcryptCost int
	// After : planification différée (time.AfterFunc ; remplacé dans les tests).
	After func(d time.Duration, f func())
	// LocaltimeFile : lien du fuseau de la machine (vide : /etc/localtime) ; TimezoneFile :
	// nom du fuseau écrit par Debian et Ubuntu (vide : /etc/timezone). Lus par SystemTimezone.
	LocaltimeFile, TimezoneFile string
}

// Unit : service de la machine (Instance::getServices).
type Unit struct {
	Name, ServiceName string
	Running           bool
}

// Units : NGINX, MariaDB, ProFTPD (G-084 : absent jusque-là, son état n'était visible nulle
// part), Redis, PHP-FPM des versions installées et PostgreSQL s'il est installé, triés par
// nom (Varnish retiré avec le cache de pages par nginx, todo_cache-nginx.md). Le PHP affichait « MySQL » (unité mysql) ; W3Panel n'installe que MariaDB 11.8
// (décision G-039), dont l'unité est mariadb (l'alias mysql n'existe qu'une fois activé).
func (s *Service) Units() []Unit {
	list := []Unit{{Name: "NGINX", ServiceName: "nginx"}, {Name: "MariaDB", ServiceName: "mariadb"}, {Name: "ProFTPD", ServiceName: "proftpd"}, {Name: "Redis Server", ServiceName: "redis-server"}}
	for _, v := range site.PHPVersions(s.PHPDir) {
		list = append(list, Unit{Name: "PHP-FPM " + v, ServiceName: "php" + v + "-fpm"})
	}
	if s.PostgreSQLDir != "" {
		if st, err := os.Stat(s.PostgreSQLDir); err == nil && st.IsDir() {
			list = append(list, Unit{Name: "PostgreSQL", ServiceName: "postgresql"})
		}
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list
}

// LogUnits : services dont le journal systemd peut être lu (API GET /system/logs) : ceux du
// panneau, puis ceux de Units (ProFTPD compris). Sous-ensemble de la liste du script
// w3panel-journal.
func (s *Service) LogUnits() []string {
	out := []string{"w3panel", "w3panel-api", "w3paneld", "w3panel-adminer"}
	for _, u := range s.Units() {
		out = append(out, u.ServiceName)
	}
	return out
}

// Journal lit les dernières lignes du journal d'un service de LogUnits ; false si le nom
// n'en fait pas partie. truncated : sortie coupée à system.JournalMaxBytes.
func (s *Service) Journal(ctx context.Context, unit string, lines int) (out []string, truncated, ok bool, err error) {
	if !slices.Contains(s.LogUnits(), unit) {
		return nil, false, false, nil
	}
	c, err := system.Journal(unit, lines)
	if err != nil {
		return nil, false, true, err
	}
	res, err := s.Run.Run(ctx, c)
	if err != nil {
		return nil, false, true, err
	}
	text := strings.TrimRight(string(res.Stdout), "\n")
	out = []string{}
	if text != "" {
		out = strings.Split(text, "\n")
	}
	return out, res.Truncated, true, nil
}

// Status : état de chaque service (systemctl is-active) ; un service dont la commande
// échoue est marqué arrêté.
func (s *Service) Status(ctx context.Context) []Unit {
	units := s.Units()
	for i := range units {
		c, err := system.ServiceIsActive(units[i].ServiceName)
		if err != nil {
			continue
		}
		res, err := s.Run.Run(ctx, c)
		units[i].Running = err == nil && strings.TrimSpace(string(res.Stdout)) == "active"
	}
	return units
}

// RestartService redémarre un service de la liste ; false si le nom n'en fait pas partie.
// Le redémarrage est attendu (le PHP le lançait en arrière-plan avec « & »).
func (s *Service) RestartService(ctx context.Context, name string) (bool, error) {
	for _, u := range s.Units() {
		if u.ServiceName == name {
			c, err := system.ServiceRestart(name)
			if err != nil {
				return false, err
			}
			_, err = s.Run.Run(ctx, c)
			return true, err
		}
	}
	return false, nil
}

// ValidMasquerade : adresse IPv4 seulement.
func ValidMasquerade(v string) bool {
	a, err := netip.ParseAddr(v)
	return err == nil && a.Is4()
}

// SetMasquerade écrit « MasqueradeAddress <addr> » dans proftpd.conf puis redémarre ProFTPD.
// Le PHP lançait sed ; ici w3panel-root relit le fichier, remplace chaque directive
// « MasqueradeAddress » active, sans toucher aux commentaires (G-129 : le sed les réécrivait
// sans poser la directive), en ajoute une si aucune n'existe et le réécrit atomiquement. Le panneau ne donne que
// l'adresse : proftpd.conf, lu par ProFTPD en root, n'est plus écrit en entier par lui (AE-7).
// Adresse non IPv4 : erreur validate.MsgNotValid.
func (s *Service) SetMasquerade(ctx context.Context, addr string) error {
	if !ValidMasquerade(addr) {
		return errors.New(validate.MsgNotValid)
	}
	for _, build := range []func() (system.Cmd, error){
		func() (system.Cmd, error) { return system.ProftpdMasquerade(addr) },
		func() (system.Cmd, error) { return system.ServiceRestart("proftpd") },
	} {
		c, err := build()
		if err != nil {
			return err
		}
		if _, err := s.Run.Run(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

// SystemTimezone renvoie le fuseau de la machine (« Europe/Paris », « UTC »), lu sur la cible
// du lien /etc/localtime puis dans /etc/timezone ; vide s'il est inconnu. Les alias de UTC
// (Etc/UTC, Etc/Universal, Zulu…) deviennent « UTC », le nom de la table timezone. Sert de
// présélection tant que le réglage n'a jamais été enregistré (L182).
func (s *Service) SystemTimezone() string {
	localtime, tzFile := s.LocaltimeFile, s.TimezoneFile
	if localtime == "" {
		localtime = "/etc/localtime"
	}
	if tzFile == "" {
		tzFile = "/etc/timezone"
	}
	name := ""
	if target, err := os.Readlink(localtime); err == nil {
		if i := strings.LastIndex(target, "zoneinfo/"); i >= 0 {
			name = target[i+len("zoneinfo/"):]
		}
	}
	if name == "" {
		if b, err := os.ReadFile(tzFile); err == nil {
			name = strings.TrimSpace(string(b))
		}
	}
	switch name {
	case "Etc/UTC", "Etc/Universal", "Etc/Zulu", "Etc/UCT", "UCT", "Universal", "Zulu":
		return "UTC"
	}
	return name
}

// SetTimezone : fuseau de la machine (timedatectl). tz doit venir de la table timezone.
func (s *Service) SetTimezone(ctx context.Context, tz string) error {
	c, err := system.SetTimezone(tz)
	if err != nil {
		return err
	}
	_, err = s.Run.Run(ctx, c)
	return err
}

// Reboot planifie le redémarrage de la machine dans RebootDelay (la réponse HTTP part
// avant) ; le PHP lançait « (sleep 5 && sudo reboot) & » par un shell.
func (s *Service) Reboot(log func(error)) {
	after := s.After
	if after == nil {
		after = func(d time.Duration, f func()) { time.AfterFunc(d, f) }
	}
	after(RebootDelay, func() {
		ctx, cancel := context.WithTimeout(context.Background(), system.DefaultTimeout)
		defer cancel()
		if _, err := s.Run.Run(ctx, system.Reboot()); err != nil && log != nil {
			log(err)
		}
	})
}

// --- Basic auth du panneau ----------------------------------------------------------------

// basicAuthFile renvoie le chemin du fichier d'identifiants de l'authentification de base.
func (s *Service) basicAuthFile() string {
	if s.BasicAuthFile == "" {
		return DefaultBasicAuthFile
	}
	return s.BasicAuthFile
}

// BasicAuthEnabled : le fichier d'identifiants existe (BasicAuth::isEnabled).
func (s *Service) BasicAuthEnabled() bool {
	_, err := os.Stat(s.basicAuthFile())
	return err == nil
}

// ValidateBasicAuth : identifiant non vide, sans « : » ni caractère de contrôle (il
// casserait la ligne du fichier) ; mot de passe non vide.
func ValidateBasicAuth(user, password string) map[string][]string {
	v := map[string][]string{}
	if user == "" {
		v["userName"] = append(v["userName"], validate.MsgNotBlank)
	} else if strings.ContainsRune(user, ':') || strings.IndexFunc(user, unicode.IsControl) >= 0 {
		v["userName"] = append(v["userName"], validate.MsgNotValid)
	}
	if password == "" {
		v["password"] = append(v["password"], validate.MsgNotBlank)
	}
	return v
}

// EnableBasicAuth écrit « utilisateur:hachage bcrypt » (coût BcryptCost) dans un fichier 640 appartenant à wpanel, vérifié
// ensuite par VerifyLine. Écrit sous l'identité du panneau, dans son propre dossier : plus en
// root (AE-7, lot 3).
func (s *Service) EnableBasicAuth(ctx context.Context, user, password string) error {
	cost := s.BcryptCost
	if cost == 0 {
		cost = 12
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		return err
	}
	return system.WriteFile(ctx, s.Run, system.File{Path: s.basicAuthFile(), Content: []byte(user + ":" + string(hash)), Mode: "640", As: system.AsPanel})
}

// DisableBasicAuth supprime le fichier d'identifiants s'il existe.
func (s *Service) DisableBasicAuth(ctx context.Context) error {
	if !s.BasicAuthEnabled() {
		return nil
	}
	c, err := system.Remove(s.basicAuthFile(), false, system.AsPanel)
	if err != nil {
		return err
	}
	_, err = s.Run.Run(ctx, c)
	return err
}

// VerifyLine indique si la ligne « utilisateur:hachage » d'un fichier d'identifiants
// correspond à user et password (hachage bcrypt $2y$/$2a$/$2b$ ou SHA-512 crypt $6$) ;
// identifiant comparé en temps constant. Tout autre format est refusé.
func VerifyLine(line, user, password string) bool {
	u, hash, ok := strings.Cut(strings.TrimSpace(line), ":")
	if !ok || subtle.ConstantTimeCompare([]byte(u), []byte(user)) != 1 {
		return false
	}
	switch {
	case strings.HasPrefix(hash, "$2y$"), strings.HasPrefix(hash, "$2a$"), strings.HasPrefix(hash, "$2b$"):
		return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
	case htpasswd.IsHash(hash):
		got, err := htpasswd.Crypt(password, hash)
		return err == nil && subtle.ConstantTimeCompare([]byte(got), []byte(hash)) == 1
	}
	return false
}

// HeaderDigest : empreinte d'un en-tête Authorization (cache des en-têtes déjà vérifiés).
func HeaderDigest(h string) [32]byte { return sha256.Sum256([]byte(h)) }

// ErrReloadUnsupported : le service ne se recharge pas (seuls nginx et PHP-FPM relisent leur
// configuration sans coupure ; w3panel-root refuse reload pour les autres).
var ErrReloadUnsupported = errors.New("ce service ne se recharge pas : le redémarrer")

// reloadableRe : PHP-FPM d'une version (« php8.4-fpm »), comme nginx.
var reloadableRe = regexp.MustCompile(`^php[5-9]\.[0-9]-fpm$`)

// Actions : opérations permises sur un service de Units (restart pour tous, reload pour nginx
// et PHP-FPM, comme la liste de w3panel-root) ; nil si le nom n'en fait pas partie.
func (s *Service) Actions(name string) []string {
	for _, u := range s.Units() {
		if u.ServiceName == name {
			if name == "nginx" || reloadableRe.MatchString(name) {
				return []string{"restart", "reload"}
			}
			return []string{"restart"}
		}
	}
	return nil
}

// ReloadService recharge un service de la liste (systemctl reload, attendu) ; false si le nom
// n'en fait pas partie, ErrReloadUnsupported s'il ne se recharge pas.
func (s *Service) ReloadService(ctx context.Context, name string) (bool, error) {
	actions := s.Actions(name)
	if actions == nil {
		return false, nil
	}
	if !slices.Contains(actions, "reload") {
		return true, ErrReloadUnsupported
	}
	c, err := system.ServiceReload(name)
	if err != nil {
		return false, err
	}
	_, err = s.Run.Run(ctx, c)
	return true, err
}

// UnitStatus : état d'un seul service de la liste (systemctl is-active) ; false si le nom n'en
// fait pas partie.
func (s *Service) UnitStatus(ctx context.Context, name string) (Unit, bool) {
	for _, u := range s.Units() {
		if u.ServiceName != name {
			continue
		}
		if c, err := system.ServiceIsActive(name); err == nil {
			res, err := s.Run.Run(ctx, c)
			u.Running = err == nil && strings.TrimSpace(string(res.Stdout)) == "active"
		}
		return u, true
	}
	return Unit{}, false
}
