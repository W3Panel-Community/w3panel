package siteops

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/validate"
)

// MsgPortInUse : message du contrôle de port.
const MsgPortInUse = "Port is already in use."

// reverseProxyURLRe : URL http(s) sans espace, point-virgule ni accolade. Le PHP
// n'imposait rien : l'URL, insérée dans « proxy_pass {{reverse_proxy_url}}; », permettait
// d'ajouter des directives nginx (C47).
var reverseProxyURLRe = regexp.MustCompile(`^https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~\-/%?=&+]*)?$|^https?://\[[0-9A-Fa-f:]+\](:[0-9]{1,5})?(/[A-Za-z0-9._~\-/%?=&+]*)?$`)

// MsgProxyTargetRefused : cible du proxy inverse refusée (LP-AUDIT-200).
const MsgProxyTargetRefused = "This address cannot be the target of a reverse proxy."

// MsgProxyAddressForm : adresse incomplète ou mal écrite. Le protocole oublié est l'erreur courante.
const MsgProxyAddressForm = "Give the full address, starting with http:// or https://, for example http://10.0.0.5:3000."

// MsgProxyHostnameRefused : nom d'hôte refusé comme cible du proxy inverse d'un Client (SEC-01).
const MsgProxyHostnameRefused = "Enter a public IP address: a host name cannot be the target of a reverse proxy."

// localServicePorts : ports des services de la machine qu'un proxy inverse ne vise jamais sur
// l'adresse de bouclage (nginx, relais interne 8080, Varnish, panneau, API) : un site pointé vers
// l'API la rendait joignable depuis Internet comme une requête locale (LP-AUDIT-200).
var localServicePorts = map[string]bool{"80": true, "443": true, "8080": true, "6081": true, "8443": true, "8444": true}

// ValidateReverseProxyURL renvoie le message de validation ou "". Toujours refusés : adresses
// lien-local (169.254.0.0/16, dont les métadonnées des hébergeurs ; fe80::/10), multidiffusion,
// non spécifiées, et les ports des services de la machine sur l'adresse de bouclage.
func ValidateReverseProxyURL(raw string) string {
	return validateReverseProxyURL(raw, false)
}

// ValidateReverseProxyURLForClient : comme ValidateReverseProxyURL, et en plus toute adresse de
// bouclage, privée ou « localhost » refusée : un Client ne vise que des adresses publiques
// (LP-AUDIT-200 ; les administrateurs et gestionnaires gardent les applications locales).
// Nom d'hôte refusé aussi (SEC-01 de l'audit du 3 déc. 2026) : nginx le résout à chaque requête,
// et « 169.254.169.254.nip.io » menait aux métadonnées de l'hébergeur malgré le filtre.
func ValidateReverseProxyURLForClient(raw string) string {
	return validateReverseProxyURL(raw, true)
}

func validateReverseProxyURL(raw string, client bool) string {
	if raw == "" {
		return validate.MsgNotBlank
	}
	if !reverseProxyURLRe.MatchString(raw) {
		return MsgProxyAddressForm
	}
	u, err := url.Parse(raw)
	if err != nil {
		return MsgProxyAddressForm
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		host = "127.0.0.1"
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		if client {
			return MsgProxyHostnameRefused
		}
		return "" // nom d'hôte : résolu par nginx à chaque requête (G-218)
	}
	a = a.Unmap()
	switch {
	case a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(), a.IsMulticast(), a.IsUnspecified():
		return MsgProxyTargetRefused
	case a.IsLoopback() && localServicePorts[port]:
		return MsgProxyTargetRefused
	case client && (a.IsLoopback() || a.IsPrivate()):
		return MsgProxyTargetRefused
	}
	return ""
}

// UpdateReverseProxyURL : handleReverseProxySettingsForm. Vhost appliqué (ancien remis en
// cas d'échec, voir ApplyVhost), base ensuite.
func (o *Ops) UpdateReverseProxyURL(ctx context.Context, s *site.Site, url string) error {
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return err
	}
	defer unlock()
	// Reverse proxy configuré (G-488) : son vhost ne lit plus cette adresse.
	if configured, err := (site.Repo{DB: o.DB}).ProxyConfigured(ctx, s.ID); err != nil {
		return err
	} else if configured {
		return ErrProxyManaged
	}
	vs, err := o.VhostSite(ctx, s)
	if err != nil {
		return err
	}
	vs.ReverseProxyURL = url
	if err := o.ApplyVhost(ctx, s, vs); err != nil {
		return err
	}
	if _, err = o.DB.ExecContext(ctx, `UPDATE site SET reverse_proxy_url = ?, updated_at = ? WHERE id = ?`, url, store.FormatTime(o.Now()), s.ID); err != nil {
		return err
	}
	s.ReverseProxyURL = url
	return nil
}

// ErrInvalidVhost : nginx -t a refusé la configuration (message de nginx joint par
// UpdateVhostTemplate).
var ErrInvalidVhost = errors.New("configuration nginx refusée")

// PortInUse indique si un port TCP est en écoute (lecture de /proc/net/tcp et tcp6, à la
// place de « netstat | grep -w », sujet aux faux positifs).
func PortInUse(port int) bool {
	hex := fmt.Sprintf(":%04X", port)
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		file, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(file)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) > 3 && strings.HasSuffix(fields[1], hex) && fields[3] == "0A" { // LISTEN
				file.Close()
				return true
			}
		}
		file.Close()
	}
	return false
}

// ValidateAppPort contrôle un port d'application Node.js ou Python modifié : entier de 1024
// à 65535 (porte du mode port, G-266), ni attribué à un autre site, ni en écoute. Un port inchangé n'est pas contrôlé
// (le PHP le déclarait « déjà utilisé » puisque l'application l'occupe) : un site qui passe
// du socket au port passe current = 0, son ancien port pouvant avoir été pris (G-214).
func (o *Ops) ValidateAppPort(ctx context.Context, s *site.Site, raw string, current int) (int, string, error) {
	if raw == "" {
		return 0, validate.MsgNotBlank, nil
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1024 || port > 65535 {
		return 0, validate.MsgNotValid, nil
	}
	if port == current {
		return port, "", nil
	}
	// Sites en mode port seulement : un site en socket garde son ancien port sans l'occuper (G-214).
	var one int
	err = o.DB.QueryRowContext(ctx, `SELECT 1 FROM nodejs_settings WHERE port = ? AND app_socket = 0 AND site_id != ? UNION SELECT 1 FROM python_settings WHERE port = ? AND app_socket = 0 AND site_id != ?`,
		port, s.ID, port, s.ID).Scan(&one)
	if err == nil {
		return 0, MsgPortInUse, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, "", err
	}
	inUse := o.PortInUse
	if inUse == nil {
		inUse = PortInUse
	}
	if inUse(port) {
		return 0, MsgPortInUse, nil
	}
	return port, "", nil
}

// NvmScript : script fixe ; la version est passée en argument ($1), jamais insérée dans
// le texte (le PHP construisait la ligne bash par concaténation).
const NvmScript = `. "$HOME/.nvm/nvm.sh" && cd "$HOME" && nvm install "$1" && nvm alias default "$1"`

// UpdateNodejs : handleNodejsSettingsForm. Nouvelle version installée par nvm (180 s,
// sous l'utilisateur du site) si elle change, vhost appliqué (nouveau port), base ensuite. La
// version en service est lue sous le verrou du site.
func (o *Ops) UpdateNodejs(ctx context.Context, s *site.Site, next site.AppSettings) error {
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return err
	}
	defer unlock()
	cur, err := o.appSettingsOf(ctx, s)
	if err != nil {
		return err
	}
	if cur.Version != next.Version {
		if _, err := o.Run.Run(ctx, system.Cmd{Name: "nvm install", Program: system.ProgBash, Args: []string{"-c", NvmScript, "w3panel-nvm", next.Version},
			As: s.User, Timeout: 180 * time.Second}); err != nil {
			return err
		}
	}
	vs, err := o.VhostSite(ctx, s)
	if err != nil {
		return err
	}
	if err := o.applyAppMode(ctx, s, vs, next); err != nil {
		return err
	}
	_, err = o.DB.ExecContext(ctx, `UPDATE nodejs_settings SET nodejs_version = ?, port = ?, app_socket = ?, updated_at = ? WHERE site_id = ?`,
		next.Version, next.Port, next.Socket, store.FormatTime(o.Now()), s.ID)
	return err
}

// UpdatePython : handlePythonSettingsForm. ~/.python_version réécrit sous l'utilisateur du
// site (le PHP l'écrivait en root), vhost appliqué, base ensuite.
func (o *Ops) UpdatePython(ctx context.Context, s *site.Site, next site.AppSettings) error {
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // ARC2-043
	if err != nil {
		return err
	}
	defer unlock()
	content := fmt.Sprintf("alias python='/usr/bin/python%s'", next.Version)
	if err := system.WriteFile(ctx, o.Run, system.File{Path: fmt.Sprintf("/home/%s/.python_version", s.User),
		Content: system.EchoContent(content), Mode: "644", As: s.User}); err != nil {
		return err
	}
	vs, err := o.VhostSite(ctx, s)
	if err != nil {
		return err
	}
	if err := o.applyAppMode(ctx, s, vs, next); err != nil {
		return err
	}
	_, err = o.DB.ExecContext(ctx, `UPDATE python_settings SET python_version = ?, port = ?, app_socket = ?, updated_at = ? WHERE site_id = ?`,
		next.Version, next.Port, next.Socket, store.FormatTime(o.Now()), s.ID)
	return err
}
