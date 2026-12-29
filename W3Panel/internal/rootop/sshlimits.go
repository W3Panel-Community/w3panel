package rootop

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Protection des connexions SSH (Sécurité > Login Protection, lot K2, G-398) : pénalités
// d'OpenSSH (PerSourcePenalties, OpenSSH 9.8 et plus) et nombre d'essais par connexion,
// écrits dans un fichier à part de sshd_config.d, lu avant celui des comptes SFTP (ordre
// alphabétique) ; adresses exemptées = exceptions de Login Protection.
//
//	sshd limits on|off <essais> <pénalité s> <maximum s> [<adresse>,<réseau>,…]
//	sshd effective        valeurs en vigueur (sshd -T : essais, pénalités, exemptions)
//	sshd penalties        lignes du journal de ssh.service utiles aux blocages (25 h)
//	sshd clear-penalties  sshd relu : toutes les pénalités en cours effacées
const (
	// SSHLimitsFile : réglages écrits par le panneau.
	SSHLimitsFile = "/etc/ssh/sshd_config.d/w3panel-limits.conf"
	// Bornes, refaites ici quoi que le panneau ait contrôlé. 3 essais au moins : chaque clé
	// proposée par le client en est un (G-401).
	SSHMaxAuthTriesMin = 3
	SSHMaxAuthTriesMax = 10
	SSHPenaltyMin      = 1
	SSHPenaltyMax      = 3600
	SSHPenaltyCapMin   = 60
	SSHPenaltyCapMax   = 86400
	// SSHExemptMax : adresses exemptées au plus (exceptions de Login Protection).
	SSHExemptMax = 100
	// sshPenaltyLogSince : profondeur du journal lu (durée maximale d'une pénalité + 1 h).
	sshPenaltyLogSince = "-25h"
	sshPenaltyLogLines = "20000"
	// sshPenaltyLogGrep : connexions ratées ou ouvertes (sshd-session), relectures et
	// démarrages de sshd (qui effacent les pénalités). Ancré au début du message (le champ
	// MESSAGE de journald, sans « sshd[pid]: ») : sshd recopie du texte choisi par le client
	// dans d'autres lignes, qui ne doivent pas passer pour celles-ci (G-401).
	sshPenaltyLogGrep = "^(Failed (password|keyboard-interactive/pam) for |Accepted |Received SIGHUP|Server listening on)"
)

const progJournalctl = "/usr/bin/journalctl"

// SSHLimits : réglages de la protection des connexions SSH.
type SSHLimits struct {
	Enabled      bool
	MaxAuthTries int
	Penalty, Max int // secondes
	Exempt       []netip.Prefix
}

// ParseExemptList lit « a,b,c » (vide : aucune) : adresses ou réseaux canoniques, IPv4 au
// moins /8, IPv6 au moins /32, hors boucle locale, sans doublon, SSHExemptMax au plus.
func ParseExemptList(s string) ([]netip.Prefix, error) {
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	if len(parts) > SSHExemptMax {
		return nil, refuse("exceptions : %d au plus", SSHExemptMax)
	}
	seen := map[netip.Prefix]bool{}
	out := make([]netip.Prefix, 0, len(parts))
	for _, p := range parts {
		var pfx netip.Prefix
		if strings.Contains(p, "/") {
			x, err := netip.ParsePrefix(p)
			if err != nil || x != x.Masked() || x.Addr().Is4In6() {
				return nil, refuse("exception invalide : %q", p)
			}
			pfx = x
		} else {
			a, err := netip.ParseAddr(p)
			if err != nil || a.Zone() != "" || a.Is4In6() {
				return nil, refuse("exception invalide : %q", p)
			}
			pfx = netip.PrefixFrom(a, a.BitLen())
		}
		if (pfx.Addr().Is4() && pfx.Bits() < 8) || (pfx.Addr().Is6() && pfx.Bits() < 32) || seen[pfx] {
			return nil, refuse("exception refusée : %q", p)
		}
		// Boucle locale et adresse indéterminée : tous les sites du serveur les partagent (ARC2-072).
		if a := pfx.Addr(); a.IsLoopback() || a.IsUnspecified() || pfx.Contains(netip.IPv6Loopback()) {
			return nil, refuse("exception refusée : %q", p)
		}
		seen[pfx] = true
		out = append(out, pfx)
	}
	return out, nil
}

// ParseSSHLimits lit les arguments de « sshd limits » (après « limits »).
func ParseSSHLimits(args []string) (SSHLimits, error) {
	if len(args) != 4 && len(args) != 5 {
		return SSHLimits{}, refuse("sshd limits on|off <essais> <pénalité> <maximum> [exceptions] attendu")
	}
	var l SSHLimits
	switch args[0] {
	case "on":
		l.Enabled = true
	case "off":
	default:
		return SSHLimits{}, refuse("sshd limits : on ou off attendu")
	}
	nums := []*int{&l.MaxAuthTries, &l.Penalty, &l.Max}
	bounds := [][2]int{{SSHMaxAuthTriesMin, SSHMaxAuthTriesMax}, {SSHPenaltyMin, SSHPenaltyMax}, {SSHPenaltyCapMin, SSHPenaltyCapMax}}
	for i, a := range args[1:4] {
		n, err := strconv.Atoi(a)
		if err != nil || strconv.Itoa(n) != a || n < bounds[i][0] || n > bounds[i][1] {
			return SSHLimits{}, refuse("sshd limits : valeur hors bornes : %q", a)
		}
		*nums[i] = n
	}
	if l.Max < l.Penalty {
		return SSHLimits{}, refuse("sshd limits : maximum inférieur à la pénalité")
	}
	if len(args) == 5 {
		ex, err := ParseExemptList(args[4])
		if err != nil {
			return SSHLimits{}, err
		}
		l.Exempt = ex
	}
	return l, nil
}

// exemptString : forme de PerSourcePenaltyExemptList (adresse seule sans « /32 »).
func exemptString(list []netip.Prefix) string {
	parts := make([]string, len(list))
	for i, p := range list {
		if p.IsSingleIP() {
			parts[i] = p.Addr().String()
		} else {
			parts[i] = p.String()
		}
	}
	return strings.Join(parts, ",")
}

// RenderSSHLimits rend le fichier de sshd_config.d.
func RenderSSHLimits(l SSHLimits) []byte {
	var b bytes.Buffer
	b.WriteString("# Écrit par W3Panel (Sécurité > Login Protection), ne pas modifier : réécrit à chaque\n")
	b.WriteString("# enregistrement et à chaque mise à jour. Pénalités d'OpenSSH (9.8 et plus) par adresse.\n")
	fmt.Fprintf(&b, "MaxAuthTries %d\n", l.MaxAuthTries)
	if !l.Enabled {
		b.WriteString("PerSourcePenalties no\n")
		return b.Bytes()
	}
	fmt.Fprintf(&b, "PerSourcePenalties authfail:%d max:%d\n", l.Penalty, l.Max)
	if len(l.Exempt) > 0 {
		fmt.Fprintf(&b, "PerSourcePenaltyExemptList %s\n", exemptString(l.Exempt))
	}
	return b.Bytes()
}

// sshdLimits écrit le fichier, le fait vérifier par sshd -t (ancien fichier remis, ou nouveau
// retiré, s'il est refusé), puis fait relire sshd s'il tourne (sessions ouvertes gardées ; les
// pénalités en cours sont effacées). Fichier déjà identique : rien n'est écrit ni relu. Si sshd
// n'a pas pu être relu, l'ancien fichier est remis de même : sinon le fichier resterait en
// avance sur sshd, et un second essai, le trouvant identique, ne relirait rien (G-401).
func (h *Host) sshdLimits(args []string) (int, error) {
	l, err := ParseSSHLimits(args)
	if err != nil {
		return CodeRefused, err
	}
	content := RenderSSHLimits(l)
	old, oerr := os.ReadFile(h.fs(SSHLimitsFile))
	if oerr == nil && bytes.Equal(old, content) {
		return 0, nil
	}
	t := &target{path: SSHLimitsFile, mode: 0o644}
	if err := h.writeFile(&accounts{}, t, content); err != nil {
		return 1, err
	}
	// restore remet l'état d'avant : ancien fichier, ou aucun s'il n'y en avait pas.
	restore := func(why string) error {
		if oerr == nil {
			if werr := h.writeFile(&accounts{}, t, old); werr != nil {
				return fmt.Errorf("%s ; ancien fichier non remis : %w", why, werr)
			}
		} else if rerr := os.Remove(h.fs(SSHLimitsFile)); rerr != nil {
			return fmt.Errorf("%s ; nouveau fichier non retiré : %w", why, rerr)
		}
		return errors.New(why + " : ancien fichier gardé")
	}
	if code, err := h.Run(progSshd, []string{"-t"}, nil); code != 0 || err != nil {
		return 1, restore("réglages refusés par sshd -t")
	}
	if code, err := h.sshdReload(); code != 0 || err != nil {
		return 1, restore(fmt.Sprintf("sshd n'a pas pu être relu (code %d, %v)", code, err))
	}
	return 0, nil
}

// sshdReload fait relire sa configuration à sshd s'il tourne (try-reload-or-restart de
// ssh.service, comme « service ssh try-reload »).
func (h *Host) sshdReload() (int, error) {
	return h.Run(progSystemctl, []string{"try-reload-or-restart", "--", "ssh.service"}, nil)
}

// sshdEffective écrit les valeurs en vigueur lues par « sshd -T » : essais par connexion,
// pénalités et adresses exemptées.
func (h *Host) sshdEffective(out io.Writer) (int, error) {
	if h.Capture == nil {
		return 1, errors.New("lecture indisponible")
	}
	b, code, err := h.Capture(progSshd, []string{"-T"})
	if err != nil || code != 0 {
		return 1, fmt.Errorf("sshd -T : code %d : %v", code, err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, _, _ := strings.Cut(line, " ")
		switch k {
		case "maxauthtries", "persourcepenalties", "persourcepenaltyexemptlist":
			fmt.Fprintln(out, line)
		}
	}
	return 0, nil
}

// sshdPenalties écrit les lignes du journal de ssh.service des 25 dernières heures utiles aux
// pénalités (mots de passe ratés, connexions ouvertes, relectures de sshd qui les effacent),
// les plus récentes d'abord : la sortie gardée (1 Mio) est la plus récente.
func (h *Host) sshdPenalties(out io.Writer) (int, error) {
	if h.Capture == nil {
		return 1, errors.New("lecture indisponible")
	}
	b, code, err := h.Capture(progJournalctl, []string{"--no-pager", "--quiet", "--output=short-iso", "--reverse",
		"--unit=ssh.service", "--since=" + sshPenaltyLogSince, "--lines=" + sshPenaltyLogLines,
		"--grep=" + sshPenaltyLogGrep})
	// journalctl rend 1 quand --grep ne trouve rien.
	if err != nil || (code != 0 && code != 1) {
		return 1, fmt.Errorf("journalctl : code %d : %v", code, err)
	}
	_, err = out.Write(b)
	return 0, err
}
