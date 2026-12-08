package customdomain

// Certificat Let's Encrypt du domaine personnalisé (G-088, demande de l'utilisateur du
// 17 nov. 2026). Le panneau reste seul à servir son port (8443) : le certificat est présenté
// par SNI pour https://<domaine>:8443, et https://<IP>:8443 garde le certificat auto-signé du
// panneau, jamais modifié. nginx n'intervient que sur le port 80, pour ce domaine seulement :
// défis HTTP-01 servis depuis un dossier dédié (ChallengeRoot, lisible par nginx : en G-079,
// le dossier des défis sous /home/wpanel (aujourd'hui /opt/w3panel, G-313) était illisible et la validation échouait) et
// redirection du reste vers https://<domaine>:<port>. nginx arrêté ou absent : le panneau reste
// joignable par ses deux adresses, seul le renouvellement échoue (notifié).

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/acmedns"
	"w3panel/internal/certs"
	"w3panel/internal/notify"
	"w3panel/internal/system"
)

// SourceLetsEncrypt : certificat émis par Let's Encrypt (défi HTTP-01), renouvelé par la tâche
// quotidienne lets-encrypt:renew:certificates.
const SourceLetsEncrypt = "letsencrypt"

// SourceLetsEncryptDNS : certificat émis par Let's Encrypt par DNS-01 automatique (G-193) :
// TXT publiés sur le serveur ACME-DNS de la machine, vers lequel « _acme-challenge.<domaine> »
// est délégué par CNAME ; ni le port 80 ni nginx ne servent à la validation. Renouvelé par la
// même tâche quotidienne.
const SourceLetsEncryptDNS = "letsencrypt-dns"

// isLetsEncrypt : source émise et renouvelée par W3Panel (vhost de redirection gardé).
func isLetsEncrypt(source string) bool {
	return source == SourceLetsEncrypt || source == SourceLetsEncryptDNS
}

// Chemins par défaut.
const (
	// DefaultVhost : vhost nginx du port 80 du domaine (défis et redirection). Nom distinct de
	// DefaultLegacyVhost, que w3panel-setup retire à chaque mise à jour.
	DefaultVhost = "/etc/nginx/sites-enabled/w3panel-panel-domain.conf"
	// DefaultChallengeRoot : racine servie par nginx pour /.well-known/acme-challenge/ (créée par
	// w3panel-setup, root 0755) ; les défis y sont écrits en root, en 0644.
	DefaultChallengeRoot = "/var/lib/w3panel/acme"
	// DefaultPanelPort : port du panneau (redirection et vérification).
	DefaultPanelPort = 8443
)

// RenewDays : le certificat est renouvelé quand il lui reste ce nombre de jours ou moins.
const RenewDays = 30

// Erreurs de la mise en service Let's Encrypt (messages affichés tels quels, en anglais).
var (
	ErrNoACME        = errors.New("Let's Encrypt is not available on this panel.")
	ErrDNS           = errors.New("The domain does not resolve: create its A or AAAA record pointing to this server, then try again.")
	ErrNotThisServer = errors.New("The domain does not reach this server over HTTP (port 80): check its DNS records (A or AAAA) and the firewall, then try again.")
	ErrNginx         = errors.New("nginx refused the configuration of the domain")
	ErrNotServedYet  = errors.New("The certificate is installed, but the panel does not serve it yet: it is reloaded within a minute.")
	// ErrNginxNotServing : le nginx de cette machine ne sert pas les fichiers de validation du
	// domaine (contrôle local, avant celui par Internet).
	ErrNginxNotServing = errors.New("nginx on this server does not serve the validation files of the domain on port 80")
	errSelfCheckBlind  = errors.New("contrôle par jeton impossible (réseau)")
)

func (s *Service) vhostPath() string {
	if s.Vhost != "" {
		return s.Vhost
	}
	return DefaultVhost
}

func (s *Service) challengeRoot() string {
	if s.ChallengeRoot != "" {
		return s.ChallengeRoot
	}
	return DefaultChallengeRoot
}

// Port : port du panneau (adresse https://<domaine>:<port>).
func (s *Service) Port() int { return s.panelPort() }

func (s *Service) panelPort() int {
	if s.PanelPort > 0 {
		return s.PanelPort
	}
	return DefaultPanelPort
}

// challengeTarget : dossier des défis HTTP-01 (sous ChallengeRoot), écrit en root.
func (s *Service) challengeTarget() certs.ChallengeTarget {
	return certs.ChallengeTarget{Dir: path.Join(s.challengeRoot(), ".well-known", "acme-challenge"), As: system.AsRoot}
}

// lookup, get, served : dépendances réseau (champs du service, sinon réseau réel).
func (s *Service) lookup(ctx context.Context, host string) ([]string, error) {
	if s.LookupHost != nil {
		return s.LookupHost(ctx, host)
	}
	return net.DefaultResolver.LookupHost(ctx, host)
}

func (s *Service) get(ctx context.Context, url string) (int, string, error) {
	if s.HTTPGet != nil {
		return s.HTTPGet(ctx, url)
	}
	return httpGet(ctx, url)
}

func (s *Service) localGet(ctx context.Context, host, path string) (int, string, error) {
	if s.LocalGet != nil {
		return s.LocalGet(ctx, host, path)
	}
	return httpGetHost(ctx, "http://127.0.0.1"+path, host)
}

func (s *Service) served(ctx context.Context, addr, domain string) ([]byte, error) {
	if s.ServedLeaf != nil {
		return s.ServedLeaf(ctx, addr, domain)
	}
	return servedLeaf(ctx, addr, domain)
}

// VhostConfig : vhost nginx du domaine : port 80, défis HTTP-01 depuis root et tout le reste
// redirigé vers https://<domaine>:<port> ; avec certFile (certificat du domaine déjà en place),
// aussi le port 443, qui redirige de même (https://<domaine> → https://<domaine>:<port>, G-092).
// Le panneau n'est jamais servi par nginx : seulement des redirections. Options de « listen »
// identiques à celles du serveur par défaut (packaging/system/nginx-w3panel.conf). domain
// est déjà validé (Validate : nom DNS simple).
func VhostConfig(domain, root string, port int, certFile, keyFile string) string {
	conf := fmt.Sprintf(`# Écrit par W3Panel (G-088, G-092) : domaine personnalisé du panneau %[1]s. Le panneau est
# servi par W3Panel lui-même sur le port %[3]d ; ce vhost ne sert que les défis Let's Encrypt
# (HTTP-01) et redirige le reste. Ne pas modifier : réécrit par le panneau.
server {
  listen 80;
  listen [::]:80;
  server_name %[1]s;
  location ^~ /.well-known/acme-challenge/ {
    root %[2]s;
    default_type text/plain;
    try_files $uri =404;
  }
  location / {
    return 301 https://%[1]s:%[3]d$request_uri;
  }
}
`, domain, root, port)
	if certFile != "" && keyFile != "" {
		conf += fmt.Sprintf(`
server {
  listen 443 ssl http2;
  listen [::]:443 ssl http2;
  server_name %[1]s;
  ssl_certificate %[3]s;
  ssl_certificate_key %[4]s;
  return 301 https://%[1]s:%[2]d$request_uri;
}
`, domain, port, certFile, keyFile)
	}
	return conf
}

// EnableLetsEncrypt publie le panneau sur domain (déjà validé) avec un certificat
// Let's Encrypt : résolution DNS, vhost du port 80 (nginx -t, conflit de nom refusé),
// contrôle par jeton (le domaine aboutit-il à ce serveur ?), émission (défi HTTP-01),
// installation comme certificat du domaine (SNI, rechargé à chaud) puis vérification du
// certificat servi par le panneau. Un échec avant l'installation remet le vhost précédent ;
// le certificat auto-signé de l'adresse IP n'est jamais touché. ErrNotServedYet : installé,
// mais pas encore servi (panneau rechargé dans la minute).
func (s *Service) EnableLetsEncrypt(ctx context.Context, domain string) error {
	if err := s.available(); err != nil {
		return err
	}
	if s.Certs == nil {
		return ErrNoACME
	}
	c, err := s.issue(ctx, domain)
	if err != nil {
		return err
	}
	if err := s.publish(ctx, domain, c, SourceLetsEncrypt); err != nil {
		return err
	}
	s.enableRedirect(ctx, domain)
	return s.verifyServed(ctx, domain, c)
}

// EnableLetsEncryptDNS publie le panneau sur domain (déjà validé) avec un certificat
// Let's Encrypt validé par DNS-01 automatique (G-193) : le compte ACME-DNS du domaine
// (acmedns.PanelOwner) et son CNAME sont en place (préparés et contrôlés par l'appelant).
// Émission, installation comme certificat du domaine (SNI, rechargé à chaud), vhost de
// redirection des ports 80 et 443 comme pour HTTP-01 (refus de nginx journalisé seulement :
// la validation n'en dépend pas), puis vérification du certificat servi. Un échec de
// l'émission ne touche à rien. ErrNotServedYet : installé, pas encore servi.
func (s *Service) EnableLetsEncryptDNS(ctx context.Context, domain string) error {
	if err := s.available(); err != nil {
		return err
	}
	if s.Certs == nil {
		return ErrNoACME
	}
	c, err := s.issueDNS(ctx, domain)
	if err != nil {
		return err
	}
	if err := s.publish(ctx, domain, c, SourceLetsEncryptDNS); err != nil {
		return err
	}
	s.enableRedirect(ctx, domain)
	return s.verifyServed(ctx, domain, c)
}

// issueDNS : émission par DNS-01 automatique (comptes du domaine du panneau).
func (s *Service) issueDNS(ctx context.Context, domain string) (certs.Cert, error) {
	c, err := s.Certs.ObtainAutoDNS(ctx, "custom-domain:"+domain, acmedns.PanelOwner, []string{domain})
	if err != nil {
		if errors.Is(err, certs.ErrNoAutoDNS) {
			return certs.Cert{}, err
		}
		return certs.Cert{}, fmt.Errorf("Let's Encrypt could not issue the certificate: %w", err)
	}
	return c, nil
}

// enableRedirect réécrit le vhost avec la redirection du port 443 (certificat du domaine en
// place), ce qui fait aussi relire le certificat à nginx (renouvellement). Refus de nginx :
// vhost précédent (port 80 seul) gardé, avertissement journalisé ; le panneau n'en dépend pas.
func (s *Service) enableRedirect(ctx context.Context, domain string) {
	if _, err := s.writeVhost(ctx, domain, true); err != nil {
		slog.Default().Warn("domaine personnalisé : redirection du port 443 non installée", "domaine", domain, "erreur", err)
	}
}

// certCovers : le certificat du domaine en place couvre-t-il domain, sans être expiré ?
func (s *Service) certCovers(domain string) bool {
	leaf := s.leaf()
	return leaf != nil && leaf.VerifyHostname(domain) == nil && leaf.NotAfter.After(s.now())
}

// issue : contrôles, vhost, jeton et émission ; vhost précédent remis en cas d'échec.
func (s *Service) issue(ctx context.Context, domain string) (certs.Cert, error) {
	lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	addrs, err := s.lookup(lctx, domain)
	cancel()
	if err != nil || len(addrs) == 0 {
		return certs.Cert{}, ErrDNS
	}
	// Renouvellement : la redirection du port 443 est gardée pendant la nouvelle émission.
	restore, err := s.writeVhost(ctx, domain, s.certCovers(domain))
	if err != nil {
		return certs.Cert{}, err
	}
	if err := s.selfCheck(ctx, domain); err != nil && !errors.Is(err, errSelfCheckBlind) {
		restore()
		return certs.Cert{}, err
	}
	c, err := s.Certs.Obtain(ctx, "custom-domain:"+domain, s.challengeTarget(), []string{domain}, false)
	if err != nil {
		restore()
		return certs.Cert{}, fmt.Errorf("Let's Encrypt could not issue the certificate: %w", err)
	}
	return c, nil
}

// writeVhost écrit le vhost du port 80 et recharge nginx. Refus de nginx -t (dont un nom
// déjà servi par un autre vhost, « conflicting server name ») : contenu précédent remis.
// Renvoie la fonction qui remet l'état précédent (vhost précédent ou aucun, nginx rechargé).
func (s *Service) writeVhost(ctx context.Context, domain string, withTLS bool) (func(), error) {
	// AM-22 : une seule séquence « écrire, nginx -t, recharger » à la fois, tous processus confondus.
	ctx, unlock, err := system.LockNginx(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	file := s.vhostPath()
	prev, hadPrev := []byte(nil), false
	if b, err := os.ReadFile(file); err == nil {
		prev, hadPrev = b, true
	}
	restore := func() {
		rctx := context.WithoutCancel(ctx)
		if hadPrev {
			_ = system.WriteFile(rctx, s.Run, system.File{Path: file, Content: prev, Mode: "644", Owner: "root", Group: "root", As: system.AsRoot})
		} else if rm, err := system.Remove(file, false, system.AsRoot); err == nil {
			_, _ = s.Run.Run(rctx, rm)
		}
		if c, err := system.ServiceReload("nginx"); err == nil {
			_, _ = s.Run.Run(rctx, c)
		}
	}
	root := s.challengeRoot()
	mk, err := system.Mkdir(path.Join(root, ".well-known", "acme-challenge"), "755", "", "", system.AsRoot)
	if err != nil {
		return nil, err
	}
	if _, err := s.Run.Run(ctx, mk); err != nil {
		return nil, err
	}
	if err := system.WriteFile(ctx, s.Run, system.File{Path: file, Content: []byte(s.vhostContent(domain, root, withTLS)), Mode: "644", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
		return nil, err
	}
	res, err := s.Run.Run(ctx, system.NginxTest())
	out := string(res.Stderr) + string(res.Stdout)
	if err != nil || strings.Contains(out, `conflicting server name "`+domain+`"`) {
		restore()
		if msg := strings.TrimSpace(out); msg != "" {
			return nil, fmt.Errorf("%w: %s", ErrNginx, firstLine(msg))
		}
		return nil, ErrNginx
	}
	reload, err := system.ServiceReload("nginx")
	if err != nil {
		return nil, err
	}
	if _, err := s.Run.Run(ctx, reload); err != nil {
		restore()
		return nil, fmt.Errorf("%w: nginx reload failed", ErrNginx)
	}
	return restore, nil
}

// vhostContent : vhost du domaine, avec le port 443 si withTLS.
func (s *Service) vhostContent(domain, root string, withTLS bool) string {
	if withTLS {
		return VhostConfig(domain, root, s.panelPort(), s.CertFile, s.KeyFile)
	}
	return VhostConfig(domain, root, s.panelPort(), "", "")
}

// selfCheck : un jeton déposé dans le dossier des défis est-il servi par
// http://<domaine>/.well-known/acme-challenge/<jeton> ? Oui : le domaine aboutit à ce serveur
// (proxy de Cloudflare compris). Autre réponse : ErrNotThisServer (on n'use pas les essais de
// Let's Encrypt). Erreur réseau (serveur qui ne joint pas sa propre adresse publique, NAT) :
// errSelfCheckBlind, la demande à Let's Encrypt est tentée quand même.
func (s *Service) selfCheck(ctx context.Context, domain string) error {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	token := "w3panel-check-" + hex.EncodeToString(raw)
	file := path.Join(s.challengeTarget().Dir, token)
	if err := system.WriteFile(ctx, s.Run, system.File{Path: file, Content: []byte(token), Mode: "644", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
		return err
	}
	defer func() {
		if rm, err := system.Remove(file, false, system.AsRoot); err == nil {
			_, _ = s.Run.Run(context.WithoutCancel(ctx), rm)
		}
	}()
	// D'abord en local : nginx sert-il le jeton pour ce nom ? « systemctl reload nginx » rend la
	// main avant que les nouveaux processus soient prêts : sans cette attente, le contrôle partait
	// vers un ancien processus sans le vhost (444, vu sur la VM derrière Cloudflare : 520).
	if err := s.waitLocal(ctx, domain, token); err != nil {
		return err
	}
	// Le contrôle local réussi prouve qu'un nouveau processus de nginx sert le vhost, pas que les
	// anciens ont cessé d'accepter des connexions : pendant un instant les deux écoutent, et la
	// requête venue d'Internet peut tomber sur un ancien (444, donc 520 derrière Cloudflare : vu
	// à l'installation sur une Ubuntu 26.04 le 20 nov. 2026, réussi en relançant). Une mauvaise
	// réponse est donc redemandée, selfCheckAttempts fois au plus.
	pause := s.selfCheckPause()
	for attempt := 1; ; attempt++ {
		gctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		status, body, err := s.get(gctx, "http://"+domain+"/.well-known/acme-challenge/"+token)
		cancel()
		switch {
		case err != nil:
			return errSelfCheckBlind
		case status == http.StatusOK && strings.TrimSpace(body) == token:
			return nil
		case attempt >= selfCheckAttempts:
			return fmt.Errorf("%w (HTTP %d)", ErrNotThisServer, status)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (HTTP %d)", ErrNotThisServer, status)
		case <-time.After(pause):
		}
	}
}

// selfCheckAttempts : demandes du jeton par Internet avant de conclure que le domaine n'aboutit
// pas à ce serveur ; selfCheckPause : attente entre deux (1 s, moins si LocalWait est plus court).
const selfCheckAttempts = 4

func (s *Service) selfCheckPause() time.Duration {
	if s.LocalWait > 0 && s.LocalWait/2 < time.Second {
		return s.LocalWait / 2
	}
	return time.Second
}

// waitLocal : le jeton est-il servi par le nginx de cette machine pour ce nom
// (http://127.0.0.1 avec l'en-tête Host) ? Réessaie LocalWait au plus (rechargement de nginx).
func (s *Service) waitLocal(ctx context.Context, domain, token string) error {
	wait := s.LocalWait
	if wait == 0 {
		wait = 10 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		gctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		status, body, err := s.localGet(gctx, domain, "/.well-known/acme-challenge/"+token)
		cancel()
		if err == nil && status == http.StatusOK && strings.TrimSpace(body) == token {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			if err != nil {
				return fmt.Errorf("%w: %v", ErrNginxNotServing, err)
			}
			return fmt.Errorf("%w (HTTP %d)", ErrNginxNotServing, status)
		}
		select {
		case <-ctx.Done():
			return ErrNginxNotServing
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// verifyServed : le panneau présente-t-il le nouveau certificat pour ce nom (SNI) sur son
// port ? Recharge d'abord le panneau (Reload, dans le processus du panneau) ; sinon (wpanelctl)
// attend son rechargement périodique, ServedWait au plus.
func (s *Service) verifyServed(ctx context.Context, domain string, c certs.Cert) error {
	leaf, err := certs.ParseCertificate(c.CertPEM)
	if err != nil {
		return err
	}
	if s.Reload != nil {
		s.Reload()
	}
	wait := s.ServedWait
	if wait == 0 {
		wait = 75 * time.Second
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(s.panelPort()))
	deadline := time.Now().Add(wait)
	for {
		if got, err := s.served(ctx, addr, domain); err == nil && string(got) == string(leaf.Raw) {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return ErrNotServedYet
		}
		select {
		case <-ctx.Done():
			return ErrNotServedYet
		case <-time.After(3 * time.Second):
		}
	}
}

// removeVhost retire le vhost du port 80 du domaine s'il existe, puis recharge nginx (sans
// effet sur le panneau : un échec est ignoré).
func (s *Service) removeVhost(ctx context.Context) {
	file := s.vhostPath()
	if _, err := os.Stat(file); err != nil {
		return
	}
	if rm, err := system.Remove(file, false, system.AsRoot); err == nil {
		if _, err := s.Run.Run(ctx, rm); err != nil {
			return
		}
	}
	if c, err := system.ServiceReload("nginx"); err == nil {
		_, _ = s.Run.Run(ctx, c)
	}
}

// Renew : tâche quotidienne. Certificat Let's Encrypt du domaine à RenewDays jours ou moins :
// renouvelé (HTTP-01 : vhost réécrit puis émission ; DNS-01 automatique : TXT publiés sur le
// serveur ACME-DNS ; puis installation, rechargement à chaud). Échec :
// notification (avertissement, critique à ExpiryCriticalDays jours ou moins). Renvoie true si
// un renouvellement a été fait. Rien pour les autres sources ni sans domaine.
func (s *Service) Renew(ctx context.Context) (bool, error) {
	src, err := s.Source(ctx)
	if err != nil || !isLetsEncrypt(src) || s.Certs == nil {
		return false, err
	}
	domain, err := s.Current(ctx)
	if err != nil {
		return false, err
	}
	if leaf := s.leaf(); leaf != nil && certs.DaysToExpire(leaf.NotAfter, s.now()) > RenewDays {
		return false, nil
	}
	issue := s.issue
	if src == SourceLetsEncryptDNS {
		issue = s.issueDNS
	}
	c, ierr := issue(ctx, domain)
	if ierr == nil {
		ierr = s.publish(ctx, domain, c, src)
	}
	if ierr == nil {
		s.enableRedirect(ctx, domain) // nginx relit le nouveau certificat (port 443)
		if s.Reload != nil {
			s.Reload()
		}
		return true, nil
	}
	severity, days := notify.SeverityWarning, -1
	if leaf := s.leaf(); leaf != nil {
		days = certs.DaysToExpire(leaf.NotAfter, s.now())
	}
	if days >= 0 && days <= ExpiryCriticalDays {
		severity = notify.SeverityCritical
	}
	subject := fmt.Sprintf("The Let's Encrypt certificate of the W3Panel custom domain %s could not be renewed.", domain)
	if _, err := notify.Add(ctx, s.DB, severity, subject, ierr.Error(), s.now()); err != nil {
		return false, errors.Join(ierr, err)
	}
	return false, ierr
}

// httpGet : GET sans suivre les redirections ; renvoie le code et le début du corps.
func httpGet(ctx context.Context, url string) (int, string, error) { return httpGetHost(ctx, url, "") }

// httpGetHost : httpGet avec l'en-tête Host donné (vide : celui de l'adresse).
func httpGetHost(ctx context.Context, url, host string) (int, string, error) {
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, "", err
	}
	if host != "" {
		req.Host = host
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(body), nil
}

// servedLeaf : certificat présenté par addr pour le nom domain (SNI). Pas de vérification de
// la chaîne : seul l'appariement avec le certificat émis compte ici (émis par Let's Encrypt).
func servedLeaf(ctx context.Context, addr, domain string) ([]byte, error) {
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: domain, InsecureSkipVerify: true}} //nolint:gosec // appariement seulement
	conn, err := d.DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return nil, errors.New("aucun certificat présenté")
	}
	return st.PeerCertificates[0].Raw, nil
}

// firstLine : première ligne non vide d'un message.
func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return s
}
