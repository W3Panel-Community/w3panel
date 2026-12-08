package rootop

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// FTPS des comptes FTP des sites (demande de l'utilisateur du 22 nov. 2026 : FTPS explicite
// exigé par défaut, sans FTPS implicite). w3panel-root écrit la configuration TLS de ProFTPD
// et la copie du certificat, les contrôle par « proftpd -t » (anciens fichiers remis en cas de
// refus), puis redémarre ProFTPD (G-399 : plus de rechargement). Le certificat est celui du
// domaine du panneau s'il est valable, sinon celui du panneau ; ProFTPD en a sa propre copie,
// lisible par root seulement.
const (
	// FTPSConfigFile : configuration TLS de ProFTPD écrite ici (distincte de w3panel.conf, que
	// w3panel-setup remet à chaque mise à jour).
	FTPSConfigFile = "/etc/proftpd/conf.d/w3panel-tls.conf"
	// FTPSDir : copie du certificat pour ProFTPD.
	FTPSDir = "/etc/proftpd/w3panel-tls"
	// FTPSConfigTemplate : modèle de FTPSConfigFile, livré par le paquet (chemin fixe côté root,
	// comme SFTPConfigTemplate).
	FTPSConfigTemplate = "/usr/share/w3panel/resources/etc/proftpd/w3panel-tls.conf"
	// FTPSModule : module TLS de ProFTPD (paquet proftpd-mod-crypto).
	FTPSModule = "/usr/lib/proftpd/mod_tls.so"

	// Certificats du panneau (chemins de config.toml livré) : domaine du panneau, puis certificat
	// du panneau.
	panelCustomCert = PanelDataDir + "/services/nginx/ssl-certificates/custom-domain.crt"
	panelCustomKey  = PanelDataDir + "/services/nginx/ssl-certificates/custom-domain.key"
	panelCert       = PanelDataDir + "/services/nginx/ssl-certificates/cert.crt"
	panelKey        = PanelDataDir + "/services/nginx/ssl-certificates/private.key"

	// maxPEM : taille lue au plus pour un certificat ou une clé.
	maxPEM = 256 << 10
)

// ErrFTPSModule : module TLS de ProFTPD absent.
var ErrFTPSModule = errors.New("module TLS de ProFTPD absent : installer le paquet proftpd-mod-crypto")

// tlsRequiredRe : réglage lu dans la configuration en place (« ensure » le garde).
var tlsRequiredRe = regexp.MustCompile(`(?m)^\s*TLSRequired\s+(on|off)\s*$`)

// plainServerRe : serveur virtuel du FTP en clair présent dans la configuration en place.
var plainServerRe = regexp.MustCompile(`(?m)^<VirtualHost [^>]*>\s*\n\s*Port ` + FTPPlainPort + `\s*$`)

// Proftpd exécute une opération sur ProFTPD : args est la ligne reçue après « proftpd ».
//
//	tls on|off   FTPS exigé sur le port 21 ; off : FTP en clair en plus, sur FTPPlainPort, pour les
//	             comptes du groupe FTPPlainGroup seulement (G-201)
//	tls ensure   configuration écrite si elle manque (exigé), certificat recopié s'il a changé
//	users        comptes FTPS des sites, liste sur l'entrée standard (G-244) ; comptes non écrits
//	             sur la sortie standard
//	kick <nom>   sessions ouvertes d'un seul compte FTPS coupées ; nombre sur la sortie standard
//	limits …, bans, permit <ip>   protection des connexions (ftplimits.go)
func (h *Host) Proftpd(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	if err := cleanArgs(args); err != nil {
		return CodeRefused, err
	}
	if len(args) >= 1 && args[0] == "limits" {
		return h.ftpLimits(args[1:])
	}
	if len(args) == 1 && args[0] == "bans" {
		return h.ftpBans(stdout)
	}
	if len(args) == 2 && args[0] == "permit" {
		return h.ftpPermit(args[1])
	}
	if len(args) == 1 && args[0] == "users" {
		return h.ftpUsers(stdin, stdout)
	}
	if len(args) == 2 && args[0] == "kick" {
		return h.ftpKick(args[1], stdout)
	}
	if len(args) != 2 || args[0] != "tls" {
		return CodeRefused, refuse("proftpd : « tls on|off|ensure », « users », « kick <nom> », « limits … », « bans » ou « permit <adresse> » attendu")
	}
	if _, err := os.Stat(h.fs(FTPSModule)); err != nil {
		if args[1] == "ensure" {
			return 0, nil // rien à faire sans le module : FTP en clair, signalé par le panneau
		}
		return CodeRefused, refuse("%v", ErrFTPSModule)
	}
	var required bool
	switch args[1] {
	case "on", "off":
		required = args[1] == "on"
	case "ensure":
		cur, err := os.ReadFile(h.fs(FTPSConfigFile))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			required = true
		case err != nil:
			return 1, err
		default:
			// Réglage en place : serveur du FTP en clair présent (G-201), ou ancien mode mixte
			// (« TLSRequired off », avant G-201), réécrit dans la forme actuelle.
			m := tlsRequiredRe.FindSubmatch(cur)
			required = !plainServerRe.Match(cur) && (m == nil || string(m[1]) == "on")
		}
	default:
		return CodeRefused, refuse("proftpd tls : « on », « off » ou « ensure » attendu")
	}
	// Idempotent : rien n'est écrit ni redémarré si la configuration et le certificat sont déjà à
	// jour (la tâche quotidienne et w3panel-setup l'appellent).
	return done(h.applyFTPS(required, true))
}

// ftpsCert : certificat choisi pour ProFTPD.
type ftpsCert struct {
	leaf, chain, key []byte
	ec               bool // clé ECDSA (sinon RSA)
}

// readPEM lit un fichier de certificat ou de clé sans suivre de lien (le dossier appartient au
// compte du panneau) et en borne la taille.
func (h *Host) readPEM(path string) ([]byte, error) {
	f, err := os.OpenFile(h.fs(path), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s : fichier ordinaire attendu", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxPEM+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPEM {
		return nil, fmt.Errorf("%s : fichier trop grand", path)
	}
	return b, nil
}

// pickFTPSCert : paire du domaine du panneau si elle existe, se lit et n'est pas expirée ; sinon
// paire du panneau. La paire est contrôlée (certificat et clé assortis) avant toute écriture.
func (h *Host) pickFTPSCert(now time.Time) (*ftpsCert, error) {
	var last error
	for _, p := range [][2]string{{panelCustomCert, panelCustomKey}, {panelCert, panelKey}} {
		c, err := h.loadFTPSCert(p[0], p[1], now)
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, fmt.Errorf("aucun certificat utilisable pour ProFTPD : %w", last)
}

// loadFTPSCert lit et contrôle une paire.
func (h *Host) loadFTPSCert(certPath, keyPath string, now time.Time) (*ftpsCert, error) {
	certPEM, err := h.readPEM(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := h.readPEM(keyPath)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("%s : %w", certPath, err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("%s : certificat expiré", certPath)
	}
	out := &ftpsCert{leaf: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})}
	for _, c := range pair.Certificate[1:] {
		out.chain = append(out.chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	switch k := pair.PrivateKey.(type) {
	case *rsa.PrivateKey:
		b := x509.MarshalPKCS1PrivateKey(k)
		out.key = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: b})
	case *ecdsa.PrivateKey:
		b, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, err
		}
		out.key, out.ec = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b}), true
	default:
		return nil, fmt.Errorf("%s : clé RSA ou ECDSA attendue", keyPath)
	}
	return out, nil
}

// FTPPlainPort : port du FTP en clair (G-201, AG-06). Le port 21 exige toujours FTPS ; tant
// qu'un site au moins est en FTP en clair, un serveur virtuel de ProFTPD écoute sur ce port,
// réservé aux comptes de FTPPlainGroup. Jusqu'à G-201, un mode mixte sur le port 21
// (« TLSRequired off » et <IfGroup !FTPPlainGroup> « TLSRequired on ») devait garder le
// chiffrement obligatoire pour les autres comptes ; il était sans effet (essai du 23 nov. 2026 sur
// la VM : un compte FTPS d'un autre site se connectait sans TLS).
const FTPPlainPort = "2121"

// plainFTPServer : serveur virtuel du FTP en clair. Un <VirtualHost> n'hérite pas de la
// configuration principale : les réglages de packaging/system/proftpd-w3panel.conf (dossier
// d'arrivée enfermé, shell non exigé, commandes SITE diverses coupées, SITE CHMOD des bits
// spéciaux refusé, ports passifs) et ceux de Debian qui comptent (masque, réécriture, filtre) y
// sont repris (TestPlainFTPServerMatchesMainConfig). Sans mod_tls activé dans ce serveur : FTP en
// clair seulement. Un compte qui n'est pas de FTPPlainGroup y est refusé après le mot de passe
// (« Limit LOGIN » ne joue qu'à ce moment).
var plainFTPServer = `# FTP en clair des sites réglés ainsi (G-201) : port ` + FTPPlainPort + `, comptes du groupe ` + FTPPlainGroup + ` seulement.
<VirtualHost 0.0.0.0>
  Port ` + FTPPlainPort + `
  ServerName "W3Panel"
  ServerIdent off
  DefaultRoot ~
  AllowChrootSymlinks off
  RequireValidShell off
  Umask 022 022
  AllowOverwrite on
  DenyFilter \*.*/
  PassivePorts 49152 65534
  TransferLog /var/log/proftpd/xferlog
  AuthUserFile ` + FTPUsersFile + `
  AuthGroupFile ` + FTPGroupsFile + `
  AuthOrder mod_auth_file.c mod_auth_unix.c
  <Limit LOGIN>
    AllowGroup ` + FTPPlainGroup + `
    AllowGroup ` + FTPVirtualPlainGroup + `
    DenyAll
  </Limit>
  <IfModule mod_ifsession.c>
    <IfGroup ` + FTPVirtualPlainGroup + `>
      Umask 027 027
    </IfGroup>
  </IfModule>
  <IfModule mod_site_misc.c>
    SiteMiscEngine off
  </IfModule>
  <IfModule mod_rewrite.c>
    RewriteEngine on
    RewriteCondition %m "^SITE CHMOD$" [NC]
    RewriteRule "^[[:space:]]*0*([1-7][0-7][0-7][0-7])([[:space:]].*)$" "forbidden-mode$2"
  </IfModule>
</VirtualHost>
`

// RenderFTPSConfig remplit le modèle de la configuration TLS de ProFTPD (FTPSConfigTemplate,
// livré par le paquet). Deux variables seules sur leur ligne, remplacées par des lignes ou
// retirées : {{certificate}} (directives RSA ou EC, chaîne) et {{plain_ftp_server}} (serveur
// virtuel du FTP en clair, quand required est faux : un site au moins en FTP en clair ; vide
// sinon). Le port 21 exige toujours FTPS. Chaque variable doit y figurer une fois, et aucune
// autre : un modèle abîmé n'est jamais posé à moitié rempli.
func RenderFTPSConfig(tpl []byte, required, ec, chain bool) ([]byte, error) {
	certDir, keyDir := "TLSRSACertificateFile", "TLSRSACertificateKeyFile"
	if ec {
		certDir, keyDir = "TLSECCertificateFile", "TLSECCertificateKeyFile"
	}
	cert := fmt.Sprintf("  %s %s/cert.pem\n  %s %s/key.pem\n", certDir, FTPSDir, keyDir, FTPSDir)
	if chain {
		cert += fmt.Sprintf("  TLSCertificateChainFile %s/chain.pem\n", FTPSDir)
	}
	plain := ""
	if !required {
		plain = plainFTPServer
	}
	out := string(tpl)
	// Variables seules sur leur ligne : la ligne entière est remplacée (vide : retirée).
	for _, v := range []struct{ name, value string }{{"{{plain_ftp_server}}\n", plain}, {"{{certificate}}\n", cert}} {
		if strings.Count(out, v.name) != 1 || !strings.Contains("\n"+out, "\n"+v.name) {
			return nil, fmt.Errorf("modèle %s : %s absent, en double ou pas seul sur sa ligne", FTPSConfigTemplate, strings.TrimSpace(v.name))
		}
		out = strings.Replace(out, v.name, v.value, 1)
	}
	if strings.Contains(out, "{{") {
		return nil, fmt.Errorf("modèle %s : variable inconnue", FTPSConfigTemplate)
	}
	return []byte(out), nil
}

// applyFTPS écrit certificat et configuration, contrôle, redémarre. onlyIfChanged : rien n'est
// écrit ni redémarré si les fichiers sont déjà à jour (« ensure »).
func (h *Host) applyFTPS(required, onlyIfChanged bool) error {
	c, err := h.pickFTPSCert(time.Now())
	if err != nil {
		return err
	}
	tpl, err := os.ReadFile(h.fs(FTPSConfigTemplate))
	if err != nil {
		return err
	}
	conf, err := RenderFTPSConfig(tpl, required, c.ec, len(c.chain) > 0)
	if err != nil {
		return err
	}
	files := []struct {
		path    string
		mode    os.FileMode
		content []byte
	}{
		{FTPSDir + "/cert.pem", 0o600, c.leaf},
		{FTPSDir + "/key.pem", 0o600, c.key},
		{FTPSDir + "/chain.pem", 0o600, c.chain},
		{FTPSConfigFile, 0o644, conf},
	}
	if onlyIfChanged {
		same := true
		for _, f := range files {
			cur, err := os.ReadFile(h.fs(f.path))
			same = same && err == nil && bytes.Equal(cur, f.content)
		}
		if same {
			return nil
		}
	}
	if err := os.MkdirAll(h.fs(FTPSDir), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(h.fs(FTPSDir), 0o700); err != nil {
		return err
	}
	// État d'avant, remis si proftpd -t refuse la nouvelle configuration.
	type saved struct {
		content []byte
		existed bool
	}
	olds := make([]saved, len(files))
	for i, f := range files {
		b, err := os.ReadFile(h.fs(f.path))
		olds[i] = saved{b, err == nil}
	}
	restore := func(cause error) error {
		for i, f := range files {
			var err error
			if olds[i].existed {
				err = h.writeFile(&accounts{}, &target{path: f.path, mode: f.mode}, olds[i].content)
			} else {
				err = os.Remove(h.fs(f.path))
				if errors.Is(err, fs.ErrNotExist) {
					err = nil
				}
			}
			if err != nil {
				cause = errors.Join(cause, err)
			}
		}
		return cause
	}
	for i, f := range files {
		if err := h.writeFile(&accounts{}, &target{path: f.path, mode: f.mode}, f.content); err != nil {
			return restore(fmt.Errorf("%s : %w", filepath.Base(files[i].path), err))
		}
	}
	if h.Capture == nil {
		return restore(errors.New("proftpd : contrôle de la configuration indisponible"))
	}
	if out, code, err := h.Capture(progProftpd, []string{"-t"}); err != nil || code != 0 {
		return restore(fmt.Errorf("configuration refusée par proftpd -t (anciens fichiers remis) : code %d %v %s", code, err, strings.TrimSpace(string(out))))
	}
	// Redémarré, pas rechargé (G-399) : ProFTPD 1.3.8c plante au rechargement avec mod_ban.
	return h.proftpdRestart()
}
