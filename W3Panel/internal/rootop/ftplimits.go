package rootop

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Protection des connexions FTP et FTPS (Sécurité > Login Protection, lot K3, G-399) : mod_ban
// de ProFTPD. Il n'a pas d'événement « mot de passe raté » : chaque connexion n'a qu'un essai
// (MaxLoginAttempts 1) et les connexions qui l'épuisent sont comptées. La règle est commune au
// FTPS (port 21) et au FTP en clair (FTPPlainPort) : ProFTPD refuse BanOnEvent dans un
// <VirtualHost> (essai sur VM du 4 déc. 2026) ; compteurs et bannissements restent propres à
// chaque serveur. Adresses exemptées = exceptions de Login Protection (classe + <IfClass>).
//
//	proftpd limits on|off <échecs> <fenêtre s> <durée s> [<adresse>,<réseau>,…]
//	proftpd bans          bannissements en cours (« ftpdctl ban info -v ») ; « absent » sans ProFTPD
//	proftpd permit <ip>   bannissement d'une adresse levé (FTP et FTPS)
//
// ProFTPD est redémarré, jamais rechargé : la 1.3.8c de Debian 13 plante (signal 11) à chaque
// rechargement dès que mod_ban est actif. Un redémarrage coupe les sessions ouvertes et efface
// les bannissements.
const (
	// FTPLimitsFile : réglages écrits par le panneau.
	FTPLimitsFile = "/etc/proftpd/conf.d/w3panel-limits.conf"
	// FTPRunDir : table des bannissements et socket de contrôle (dossier créé à chaque
	// démarrage par la surcharge systemd du paquet, RuntimeDirectory).
	FTPRunDir        = "/run/proftpd"
	FTPControlSocket = FTPRunDir + "/proftpd.sock"
	FTPBanTable      = FTPRunDir + "/ban.tab"
	FTPBanLog        = "/var/log/proftpd/ban.log"
	// FTPExemptClass : classe ProFTPD des adresses exemptées.
	FTPExemptClass = "w3panel-exempt"
	// Bornes, refaites ici quoi que le panneau ait contrôlé. Durées en secondes ; 24 h au plus
	// (mod_ban lit « hh:mm:ss », deux chiffres par champ).
	FTPAttemptsMin = 3
	FTPAttemptsMax = 20
	FTPWindowMin   = 60
	FTPWindowMax   = 86400
	FTPBanMin      = 60
	FTPBanMax      = 86400
)

const progFtpdctl = "/usr/bin/ftpdctl"

// FTPLimits : réglages de la protection des connexions FTP et FTPS.
type FTPLimits struct {
	Enabled          bool
	Attempts         int
	Window, Duration int // secondes
	Exempt           []netip.Prefix
}

// ParseFTPLimits lit les arguments de « proftpd limits » (après « limits »).
func ParseFTPLimits(args []string) (FTPLimits, error) {
	if len(args) != 4 && len(args) != 5 {
		return FTPLimits{}, refuse("proftpd limits on|off <échecs> <fenêtre> <durée> [exceptions] attendu")
	}
	var l FTPLimits
	switch args[0] {
	case "on":
		l.Enabled = true
	case "off":
	default:
		return FTPLimits{}, refuse("proftpd limits : on ou off attendu")
	}
	nums := []*int{&l.Attempts, &l.Window, &l.Duration}
	bounds := [][2]int{{FTPAttemptsMin, FTPAttemptsMax}, {FTPWindowMin, FTPWindowMax}, {FTPBanMin, FTPBanMax}}
	for i, a := range args[1:4] {
		n, err := strconv.Atoi(a)
		if err != nil || strconv.Itoa(n) != a || n < bounds[i][0] || n > bounds[i][1] {
			return FTPLimits{}, refuse("proftpd limits : valeur hors bornes : %q", a)
		}
		*nums[i] = n
	}
	if len(args) == 5 {
		ex, err := ParseExemptList(args[4])
		if err != nil {
			return FTPLimits{}, err
		}
		l.Exempt = ex
	}
	return l, nil
}

// banTime : durée en « hh:mm:ss » (forme lue par mod_ban).
func banTime(seconds int) string {
	return fmt.Sprintf("%02d:%02d:%02d", seconds/3600, seconds%3600/60, seconds%60)
}

// RenderFTPLimits rend le fichier de conf.d. Désactivée : en-tête seul (ProFTPD garde ses
// trois essais par connexion, sans bannissement). Tout est sous <IfModule mod_ban.c> : sans le
// module, rien ne change. <Global> : le serveur du FTP en clair, un <VirtualHost>, n'hérite pas
// du reste.
func RenderFTPLimits(l FTPLimits) []byte {
	var b bytes.Buffer
	b.WriteString("# Écrit par W3Panel (Sécurité > Login Protection), ne pas modifier : réécrit à chaque\n")
	b.WriteString("# enregistrement et à chaque mise à jour. Mots de passe ratés du FTPS et du FTP : un essai\n")
	b.WriteString("# par connexion ; les connexions ratées d'une adresse sont comptées par mod_ban.\n")
	if !l.Enabled {
		b.WriteString("# Protection désactivée.\n")
		return b.Bytes()
	}
	b.WriteString("<IfModule mod_ban.c>\n")
	b.WriteString("  <IfModule mod_ctrls.c>\n")
	b.WriteString("    ControlsEngine on\n")
	// Une seconde : ProFTPD ne lit son socket de contrôle qu'à cet intervalle (5 s dans le
	// proftpd.conf de Debian et d'Ubuntu : chaque lecture des bannissements attendait jusqu'à
	// 5 s, et la page Services avec elle).
	b.WriteString("    ControlsInterval 1\n")
	fmt.Fprintf(&b, "    ControlsSocket %s\n", FTPControlSocket)
	b.WriteString("    ControlsACLs all allow user root\n")
	b.WriteString("    ControlsSocketACL allow user root\n")
	b.WriteString("  </IfModule>\n")
	b.WriteString("  BanEngine on\n")
	fmt.Fprintf(&b, "  BanLog %s\n", FTPBanLog)
	fmt.Fprintf(&b, "  BanTable %s\n", FTPBanTable)
	b.WriteString("  BanControlsACLs all allow user root\n")
	fmt.Fprintf(&b, "  BanOnEvent MaxLoginAttempts %d/%s %s\n", l.Attempts, banTime(l.Window), banTime(l.Duration))
	if len(l.Exempt) > 0 {
		fmt.Fprintf(&b, "  <Class %s>\n", FTPExemptClass)
		for _, p := range l.Exempt {
			if p.IsSingleIP() {
				fmt.Fprintf(&b, "    From %s\n", p.Addr())
			} else {
				fmt.Fprintf(&b, "    From %s\n", p)
			}
		}
		b.WriteString("  </Class>\n")
	}
	b.WriteString("  <Global>\n")
	b.WriteString("    MaxLoginAttempts 1\n")
	if len(l.Exempt) > 0 {
		b.WriteString("    <IfModule mod_ifsession.c>\n")
		fmt.Fprintf(&b, "      <IfClass %s>\n", FTPExemptClass)
		b.WriteString("        BanEngine off\n")
		b.WriteString("      </IfClass>\n")
		b.WriteString("    </IfModule>\n")
	}
	b.WriteString("  </Global>\n")
	b.WriteString("</IfModule>\n")
	return b.Bytes()
}

// proftpdAbsent : ProFTPD n'est pas installé (dossier de sa configuration absent).
func (h *Host) proftpdAbsent() bool {
	_, err := os.Stat(h.fs("/etc/proftpd/conf.d"))
	return errors.Is(err, fs.ErrNotExist)
}

// proftpdRestart redémarre ProFTPD s'il tourne (try-restart : un service arrêté le reste).
// Le dossier de la table des bannissements est créé s'il manque (surcharge systemd retirée).
func (h *Host) proftpdRestart() error {
	if h.Capture == nil {
		return errors.New("proftpd : redémarrage indisponible")
	}
	if err := os.MkdirAll(h.fs(FTPRunDir), 0o755); err != nil {
		return err
	}
	if out, code, err := h.Capture(progSystemctl, []string{"try-restart", "--", "proftpd.service"}); err != nil || code != 0 {
		return fmt.Errorf("redémarrage de ProFTPD : code %d %v %s", code, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ftpLimits écrit le fichier, le fait vérifier par proftpd -t, puis redémarre ProFTPD.
// Refusé, ou ProFTPD ne repart pas : ancien fichier remis (ou nouveau retiré) et ProFTPD
// relancé avec lui. Fichier déjà identique : rien n'est écrit ni redémarré. Sans ProFTPD : rien.
func (h *Host) ftpLimits(args []string) (int, error) {
	l, err := ParseFTPLimits(args)
	if err != nil {
		return CodeRefused, err
	}
	if h.proftpdAbsent() {
		return 0, nil
	}
	content := RenderFTPLimits(l)
	old, oerr := os.ReadFile(h.fs(FTPLimitsFile))
	if oerr == nil && bytes.Equal(old, content) {
		return 0, nil
	}
	if h.Capture == nil {
		return 1, errors.New("proftpd : contrôle de la configuration indisponible")
	}
	t := &target{path: FTPLimitsFile, mode: 0o644}
	restore := func() error {
		if oerr == nil {
			return h.writeFile(&accounts{}, t, old)
		}
		if err := os.Remove(h.fs(FTPLimitsFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := h.writeFile(&accounts{}, t, content); err != nil {
		return 1, err
	}
	if out, code, err := h.Capture(progProftpd, []string{"-t"}); err != nil || code != 0 {
		cause := fmt.Errorf("réglages refusés par proftpd -t (ancien fichier remis) : code %d %v %s", code, err, strings.TrimSpace(string(out)))
		return 1, errors.Join(cause, restore())
	}
	if err := h.proftpdRestart(); err != nil {
		cause := fmt.Errorf("ProFTPD n'a pas redémarré avec les nouveaux réglages (ancien fichier remis) : %w", err)
		if rerr := restore(); rerr != nil {
			return 1, errors.Join(cause, rerr)
		}
		return 1, errors.Join(cause, h.proftpdRestart())
	}
	return 0, nil
}

// ftpBans écrit la liste des bannissements en cours telle que la rend « ftpdctl ban info -v » ;
// « absent » sans ProFTPD.
func (h *Host) ftpBans(out io.Writer) (int, error) {
	if h.proftpdAbsent() {
		_, err := fmt.Fprintln(out, "absent")
		return 0, err
	}
	if h.Capture == nil {
		return 1, errors.New("lecture indisponible")
	}
	b, code, err := h.Capture(progFtpdctl, []string{"-s", FTPControlSocket, "ban", "info", "-v"})
	if err != nil || code != 0 {
		return 1, fmt.Errorf("ftpdctl ban info : code %d : %v", code, err)
	}
	_, err = out.Write(b)
	return 0, err
}

// ftpBanned indique si addr figure dans la sortie de « ftpdctl ban info ». Les adresses sont
// comparées lues, pas en texte : une IPv4 que ProFTPD écrirait sous forme IPv6
// (« ::ffff:203.0.113.7 ») est bien celle que le panneau affiche en IPv4.
func ftpBanned(list []byte, addr string) bool {
	want, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(list), "\n") {
		if a, err := netip.ParseAddr(strings.TrimSpace(strings.TrimPrefix(line, "ftpdctl:"))); err == nil && a.Unmap() == want.Unmap() {
			return true
		}
	}
	return false
}

// ftpPermit lève le bannissement d'une adresse sur tous les serveurs de ProFTPD. Adresse non
// bannie : rien, code 0 (ftpdctl rend alors un code non nul : la liste fait foi).
func (h *Host) ftpPermit(addr string) (int, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil || a.Zone() != "" || a.Is4In6() || a.String() != addr {
		return CodeRefused, refuse("proftpd permit : adresse invalide : %q", addr)
	}
	if h.proftpdAbsent() {
		return 0, nil
	}
	if h.Capture == nil {
		return 1, errors.New("proftpd : commande indisponible")
	}
	_, code, err := h.Capture(progFtpdctl, []string{"-s", FTPControlSocket, "permit", "host", addr})
	if err != nil {
		return 1, fmt.Errorf("ftpdctl permit : %v", err)
	}
	if code == 0 {
		return 0, nil
	}
	list, lcode, lerr := h.Capture(progFtpdctl, []string{"-s", FTPControlSocket, "ban", "info"})
	if lerr != nil || lcode != 0 || ftpBanned(list, addr) {
		return 1, fmt.Errorf("ftpdctl permit : code %d", code)
	}
	return 0, nil
}
