package loginprotection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/store"
	"w3panel/internal/system"
)

// SSH / SFTP (lot K2, G-398) : pénalités d'OpenSSH par adresse (PerSourcePenalties, OpenSSH 9.8
// et plus, actives par défaut) et nombre d'essais par connexion, écrits par w3panel-root dans
// sshd_config.d/w3panel-limits.conf. Seuls les mots de passe ratés pénalisent (une clé
// refusée ne compte pas, essai sur VM du 4 déc. 2026). sshd ne publie pas la liste de ses
// pénalités : elles sont reconstruites depuis son journal (connexions ratées ; la fin affichée
// est estimée).

// SSHKey : clé de la table config.
const SSHKey = "loginprotection.ssh"

// SSH : réglages de la protection SSH. Durées en minutes.
type SSH struct {
	Enabled        bool `json:"enabled"`
	MaxAuthTries   int  `json:"maxAuthTries"`   // essais de mot de passe par connexion
	PenaltyMinutes int  `json:"penaltyMinutes"` // blocage d'une adresse après une connexion ratée
	MaxMinutes     int  `json:"maxMinutes"`     // blocage cumulé maximal
}

// DefaultSSH : valeurs durcies (OpenSSH : 6 essais, 5 s par connexion ratée, 10 min au plus).
var DefaultSSH = SSH{Enabled: true, MaxAuthTries: 4, PenaltyMinutes: 5, MaxMinutes: 60}

// Bornes des réglages SSH. Essais par connexion : 3 au moins, car OpenSSH compte chaque clé
// que le client propose comme un essai (MaxAuthTries) : à 1 ou 2, un agent SSH qui présente
// une autre clé avant la bonne est refusé (« Too many authentication failures », constaté sur
// aubuntu le 5 déc. 2026 ; décision du même jour, G-401).
const (
	SSHTriesMin   = 3
	SSHTriesMax   = 10
	SSHPenaltyMax = 60 // minutes (w3panel-root : 3600 s)
)

// Messages d'erreur des réglages SSH.
var (
	ErrSSHTries   = fmt.Errorf("The number of attempts per connection must be between %d and %d.", SSHTriesMin, SSHTriesMax)
	ErrSSHPenalty = fmt.Errorf("The penalty per failed connection must be between %d and %d minutes.", MinutesMin, SSHPenaltyMax)
	ErrSSHMax     = errors.New("The maximum block must be between the penalty per failed connection and 1440 minutes.")
)

// Validate contrôle les bornes.
func (s SSH) Validate() error {
	switch {
	case s.MaxAuthTries < SSHTriesMin || s.MaxAuthTries > SSHTriesMax:
		return ErrSSHTries
	case s.PenaltyMinutes < MinutesMin || s.PenaltyMinutes > SSHPenaltyMax:
		return ErrSSHPenalty
	case s.MaxMinutes < s.PenaltyMinutes || s.MaxMinutes > MinutesMax:
		return ErrSSHMax
	}
	return nil
}

// LoadSSH lit les réglages SSH (clé absente : DefaultSSH ; illisibles ou hors bornes :
// DefaultSSH et une erreur).
func LoadSSH(ctx context.Context, db *store.DB) (SSH, error) {
	raw, err := store.ConfigValue(ctx, db, SSHKey)
	if err != nil || raw == "" {
		return DefaultSSH, err
	}
	var s SSH
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return DefaultSSH, fmt.Errorf("réglages SSH de Login Protection illisibles : %w", err)
	}
	if err := s.Validate(); err != nil {
		return DefaultSSH, fmt.Errorf("réglages SSH de Login Protection hors bornes : %w", err)
	}
	return s, nil
}

// SaveSSH enregistre des réglages valides.
func SaveSSH(ctx context.Context, db *store.DB, s SSH) error {
	if err := s.Validate(); err != nil {
		return err
	}
	return saveJSON(ctx, db, SSHKey, s)
}

// exemptList : exceptions sous la forme de PerSourcePenaltyExemptList.
func exemptList(list []Exception) string {
	parts := make([]string, len(list))
	for i, e := range list {
		parts[i] = e.Address()
	}
	return strings.Join(parts, ",")
}

// Cmd : commande qui pose ces réglages et ces exceptions.
func (s SSH) Cmd(list []Exception) system.Cmd {
	return system.SSHDLimits(s.Enabled, s.MaxAuthTries, s.PenaltyMinutes*60, s.MaxMinutes*60, exemptList(list))
}

// ApplySSH écrit les réglages et les exceptions pour sshd (vérifiés par sshd -t, sshd relu :
// les pénalités en cours sont effacées).
func ApplySSH(ctx context.Context, run system.Runner, s SSH, list []Exception) error {
	if run == nil {
		return errors.New("exécuteur de commandes absent")
	}
	_, err := run.Run(ctx, s.Cmd(list))
	return err
}

// ClearSSHPenalties efface toutes les pénalités en cours (sshd relu).
func ClearSSHPenalties(ctx context.Context, run system.Runner) error {
	if run == nil {
		return errors.New("exécuteur de commandes absent")
	}
	_, err := run.Run(ctx, system.SSHDClearPenalties())
	return err
}

// SSHEffective : valeurs en vigueur lues par « sshd -T ».
type SSHEffective struct {
	MaxAuthTries int
	Enabled      bool
	Penalty, Max int // secondes
	Exempt       []netip.Prefix
}

// ParseSSHEffective lit la sortie de « w3panel-root sshd effective ».
func ParseSSHEffective(out []byte) (SSHEffective, error) {
	var e SSHEffective
	seen := 0
	for _, line := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch k {
		case "maxauthtries":
			n, err := strconv.Atoi(v)
			if err != nil {
				return e, fmt.Errorf("maxauthtries illisible : %q", v)
			}
			e.MaxAuthTries = n
			seen++
		case "persourcepenalties":
			seen++
			if v == "no" {
				continue
			}
			e.Enabled = true
			for _, f := range strings.Fields(v) {
				name, val, _ := strings.Cut(f, ":")
				n, err := strconv.Atoi(val)
				if err != nil {
					continue
				}
				switch name {
				case "authfail":
					e.Penalty = n
				case "max":
					e.Max = n
				}
			}
		case "persourcepenaltyexemptlist":
			if v == "none" || v == "" {
				continue
			}
			for _, p := range strings.Split(v, ",") {
				pfx, err := ParseAddress(p)
				if err != nil {
					return e, fmt.Errorf("exemption illisible : %q", p)
				}
				e.Exempt = append(e.Exempt, pfx)
			}
		}
	}
	if seen < 2 {
		return e, errors.New("sortie de sshd -T incomplète")
	}
	return e, nil
}

// ReadSSHEffective lance la lecture des valeurs en vigueur.
func ReadSSHEffective(ctx context.Context, run system.Runner) (SSHEffective, error) {
	if run == nil {
		return SSHEffective{}, errors.New("exécuteur de commandes absent")
	}
	res, err := run.Run(ctx, system.SSHDEffective())
	if err != nil {
		return SSHEffective{}, err
	}
	return ParseSSHEffective(res.Stdout)
}

// Matches indique si les valeurs en vigueur sont celles des réglages et des exceptions
// (faux : un fichier lu avant celui du panneau, ou sshd_config, en impose d'autres).
func (s SSH) Matches(e SSHEffective, list []Exception) bool {
	if e.MaxAuthTries != s.MaxAuthTries || e.Enabled != s.Enabled {
		return false
	}
	if !s.Enabled {
		return true
	}
	if e.Penalty != s.PenaltyMinutes*60 || e.Max != s.MaxMinutes*60 || len(e.Exempt) != len(list) {
		return false
	}
	for i, x := range list {
		if e.Exempt[i] != x.Prefix {
			return false
		}
	}
	return true
}

// SSHBlock : adresse bloquée par sshd, début du blocage et fin estimée.
type SSHBlock struct {
	Address      string
	Since, Until time.Time
}

// Lignes du journal de ssh.service (OpenSSH 10, relevées sur les VM le 4 déc. 2026). Les
// pénalités elles-mêmes (« srclimit_penalise ») ne sont écrites au niveau INFO que par la 10.2
// d'Ubuntu, pas par la 10.0 de Debian : les blocages sont reconstruits depuis les connexions
// ratées, comme sshd les compte. Adresse prise en fin de ligne (« from <ip> port <n> ssh2 ») :
// un nom de compte choisi par le client ne peut pas la fausser.
//
// Chaque motif part du début du message (« <hôte> sshd[pid]: … », l'horodatage étant déjà
// retiré) : sshd recopie dans son journal du texte choisi par le client (la première ligne
// qu'il envoie, « client sent invalid protocol identifier "…" »). Sans ancrage, une connexion
// anonyme qui envoyait « sshd[1]: Received SIGHUP » vidait la liste des blocages affichée, et
// « sshd-session[n]: Accepted » cachait les échecs d'une connexion (G-401). Le filtre de
// w3panel-root (sshPenaltyLogGrep) est ancré de même sur le message.
var (
	sshFailedRe   = regexp.MustCompile(`^\S+ sshd(?:-session)?\[(\d+)\]: Failed (?:password|keyboard-interactive/pam) for .* from (\S+) port \d+ ssh2$`)
	sshAcceptedRe = regexp.MustCompile(`^\S+ sshd(?:-session)?\[(\d+)\]: Accepted `)
	sshResetRe    = regexp.MustCompile(`^\S+ sshd\[\d+\]: (?:Received SIGHUP|Server listening on)`)
)

// sshStampLayouts : horodatages de « journalctl -o short-iso », avec ou sans deux-points dans
// le décalage (« +01:00 », « +0100 » selon la version de systemd).
var sshStampLayouts = []string{"2006-01-02T15:04:05-07:00", "2006-01-02T15:04:05-0700"}

// sshStamp lit l'horodatage d'une ligne du journal.
func sshStamp(s string) (time.Time, bool) {
	for _, layout := range sshStampLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// ParseSSHPenalties reconstruit les blocages en cours à now depuis les lignes de
// « w3panel-root sshd penalties » (les plus récentes d'abord, horodatage ISO 8601 en
// tête), comme OpenSSH les pose : une connexion qui a raté un mot de passe et ne s'est pas
// ouverte bloque son adresse pour la pénalité ; une connexion ratée déjà ouverte pendant un
// blocage le prolonge, dans la limite de max ; une relecture ou un redémarrage de sshd efface
// tout ; une adresse exemptée n'est jamais bloquée. Les plus récents d'abord.
func ParseSSHPenalties(out []byte, now time.Time, penalty, max time.Duration, exempt func(netip.Addr) bool) []SSHBlock {
	type entry struct {
		t   time.Time
		msg string
	}
	var lines []entry
	accepted := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		stamp, msg, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		t, ok := sshStamp(stamp)
		if !ok {
			continue
		}
		if m := sshAcceptedRe.FindStringSubmatch(msg); m != nil {
			accepted[m[1]] = true
			continue
		}
		lines = append(lines, entry{t, msg})
	}
	slices.Reverse(lines)
	active := map[netip.Addr]*SSHBlock{}
	counted := map[string]bool{}
	for _, l := range lines {
		if sshResetRe.MatchString(l.msg) {
			clear(active)
			continue
		}
		m := sshFailedRe.FindStringSubmatch(l.msg)
		if m == nil || accepted[m[1]] || counted[m[1]] {
			continue
		}
		a, err := netip.ParseAddr(m[2])
		if err != nil {
			continue
		}
		a = a.Unmap().WithZone("")
		counted[m[1]] = true
		if exempt != nil && exempt(a) {
			continue
		}
		if b := active[a]; b != nil && l.t.Before(b.Until) {
			b.Until = minTime(b.Until.Add(penalty), l.t.Add(max))
			continue
		}
		active[a] = &SSHBlock{Address: a.String(), Since: l.t, Until: l.t.Add(min(penalty, max))}
	}
	var res []SSHBlock
	for _, b := range active {
		if now.Before(b.Until) {
			res = append(res, *b)
		}
	}
	slices.SortFunc(res, func(a, b SSHBlock) int {
		if c := b.Since.Compare(a.Since); c != 0 {
			return c
		}
		return strings.Compare(a.Address, b.Address)
	})
	return res
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// ReadSSHBlocks lit le journal de sshd et rend les blocages en cours (aucun quand la
// protection est désactivée).
func ReadSSHBlocks(ctx context.Context, run system.Runner, now time.Time, s SSH, list []Exception) ([]SSHBlock, error) {
	if !s.Enabled {
		return nil, nil
	}
	if run == nil {
		return nil, errors.New("exécuteur de commandes absent")
	}
	res, err := run.Run(ctx, system.SSHDPenalties())
	if err != nil {
		return nil, err
	}
	exempt := func(a netip.Addr) bool { return Covers(list, a.String()) }
	return ParseSSHPenalties(res.Stdout, now, time.Duration(s.PenaltyMinutes)*time.Minute, time.Duration(s.MaxMinutes)*time.Minute, exempt), nil
}
