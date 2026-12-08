package loginprotection

import (
	"bytes"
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

// FTP et FTPS (lot K3, G-399) : mod_ban de ProFTPD, réglé par w3panel-root dans
// conf.d/w3panel-limits.conf. Chaque connexion n'a qu'un essai de mot de passe ; une adresse
// qui en rate Attempts en WindowMinutes est bannie BlockMinutes du service visé. ProFTPD n'a
// qu'une règle pour ses deux serveurs (FTPS sur le port 21, FTP en clair sur le port 2121) :
// les réglages sont communs, les bannissements propres à chaque service. Enregistrer redémarre
// ProFTPD (sessions ouvertes coupées, bannissements en cours effacés).

// FTPKey : clé de la table config.
const FTPKey = "loginprotection.ftp"

// Ports des deux serveurs de ProFTPD (rootop.FTPPlainPort pour le second).
const (
	FTPSPort     = 21
	FTPPlainPort = 2121
)

// FTP : réglages de la protection FTP et FTPS. Durées en minutes.
type FTP struct {
	Enabled       bool `json:"enabled"`
	Attempts      int  `json:"attempts"`      // mots de passe ratés avant bannissement
	WindowMinutes int  `json:"windowMinutes"` // période où ils sont comptés
	BlockMinutes  int  `json:"blockMinutes"`  // durée du bannissement
}

// DefaultFTP : 5 mots de passe ratés en 10 min bannissent 1 h (ProFTPD seul : 3 essais par
// connexion, sans bannissement).
var DefaultFTP = FTP{Enabled: true, Attempts: 5, WindowMinutes: 10, BlockMinutes: 60}

// Validate contrôle les bornes (celles du limiteur du panneau).
func (f FTP) Validate() error {
	if f.Attempts < PanelAttemptsMin || f.Attempts > PanelAttemptsMax {
		return ErrPanelAttempts
	}
	for _, m := range []int{f.WindowMinutes, f.BlockMinutes} {
		if m < MinutesMin || m > MinutesMax {
			return ErrMinutes
		}
	}
	return nil
}

// LoadFTP lit les réglages FTP (clé absente : DefaultFTP ; illisibles ou hors bornes :
// DefaultFTP et une erreur).
func LoadFTP(ctx context.Context, db *store.DB) (FTP, error) {
	raw, err := store.ConfigValue(ctx, db, FTPKey)
	if err != nil || raw == "" {
		return DefaultFTP, err
	}
	var f FTP
	if err := json.Unmarshal([]byte(raw), &f); err != nil {
		return DefaultFTP, fmt.Errorf("réglages FTP de Login Protection illisibles : %w", err)
	}
	if err := f.Validate(); err != nil {
		return DefaultFTP, fmt.Errorf("réglages FTP de Login Protection hors bornes : %w", err)
	}
	return f, nil
}

// SaveFTP enregistre des réglages valides.
func SaveFTP(ctx context.Context, db *store.DB, f FTP) error {
	if err := f.Validate(); err != nil {
		return err
	}
	return saveJSON(ctx, db, FTPKey, f)
}

// Cmd : commande qui pose ces réglages et ces exceptions.
func (f FTP) Cmd(list []Exception) system.Cmd {
	return system.ProftpdLimits(f.Enabled, f.Attempts, f.WindowMinutes*60, f.BlockMinutes*60, exemptList(list))
}

// ApplyFTP écrit les réglages et les exceptions pour ProFTPD (vérifiés par proftpd -t ;
// ProFTPD redémarré si le fichier change). Sans ProFTPD : rien.
func ApplyFTP(ctx context.Context, run system.Runner, f FTP, list []Exception) error {
	if run == nil {
		return errors.New("exécuteur de commandes absent")
	}
	_, err := run.Run(ctx, f.Cmd(list))
	return err
}

// FTPBan : adresse bannie par ProFTPD. Port : serveur visé (FTPSPort, FTPPlainPort ; 0 : tous).
// Since et Until nuls : inconnus (bannissement posé à la main, sans fin).
type FTPBan struct {
	Address      string
	Port         int
	Since, Until time.Time
}

// Lignes de « ftpdctl ban info -v » (ProFTPD 1.3.8c et 1.3.9, relevées sur les VM le 4 déc.
// 2026), sans le préfixe « ftpdctl: » :
//
//	Banned Hosts:
//	  162.19.181.174
//	    Reason: MaxLoginAttempts autoban at Fri Dec 04 23:38:58 2026
//	    Expires: Sat Dec 05 00:08:58 2026 (in 1793 seconds)
//	    <VirtualHost>: W3Panel (0.0.0.0#2121)
var (
	ftpBanAtRe      = regexp.MustCompile(`^Reason: .* at (\w{3} \w{3} [ \d]\d \d{2}:\d{2}:\d{2} \d{4})$`)
	ftpBanExpiresRe = regexp.MustCompile(`^Expires: (\w{3} \w{3} [ \d]\d \d{2}:\d{2}:\d{2} \d{4}) \(in (\d+) seconds\)$`)
	ftpBanServerRe  = regexp.MustCompile(`^<VirtualHost>: .*#(\d+)\)$`)
)

// ftpBanTime lit une date de ftpdctl. Elle est à l'heure locale du serveur, sans fuseau : seule
// la différence entre deux de ces dates est utilisée.
func ftpBanTime(s string) (time.Time, bool) {
	for _, layout := range []string{"Mon Jan 02 15:04:05 2006", "Mon Jan _2 15:04:05 2006"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// ParseFTPBans lit la sortie de « w3panel-root proftpd bans » : adresses bannies à now, les
// plus récentes d'abord. installed faux : ProFTPD absent. La fin est now + le délai restant
// donné par ProFTPD ; le début s'en déduit par la durée du bannissement (écart entre ses deux
// dates). Utilisateurs et classes bannis (posés à la main) ne sont pas repris.
func ParseFTPBans(out []byte, now time.Time) (bans []FTPBan, installed bool) {
	if string(bytes.TrimSpace(out)) == "absent" {
		return nil, false
	}
	type raw struct {
		ban         FTPBan
		at, expires time.Time
		atOK, expOK bool
		left        time.Duration
	}
	var (
		list    []*raw
		cur     *raw
		inHosts bool
	)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimPrefix(strings.TrimPrefix(line, "ftpdctl:"), " ")
		text := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		switch {
		case text == "":
		case indent == 0:
			inHosts, cur = text == "Banned Hosts:", nil
		case !inHosts:
		case indent == 2:
			cur = nil
			a, err := netip.ParseAddr(text)
			if err != nil {
				continue
			}
			cur = &raw{ban: FTPBan{Address: a.Unmap().WithZone("").String()}}
			list = append(list, cur)
		case cur == nil:
		default:
			if m := ftpBanAtRe.FindStringSubmatch(text); m != nil {
				cur.at, cur.atOK = ftpBanTime(m[1])
			} else if m := ftpBanExpiresRe.FindStringSubmatch(text); m != nil {
				cur.expires, cur.expOK = ftpBanTime(m[1])
				if n, err := strconv.Atoi(m[2]); err == nil {
					cur.left = time.Duration(n) * time.Second
					cur.ban.Until = now.Add(cur.left)
				}
			} else if m := ftpBanServerRe.FindStringSubmatch(text); m != nil {
				cur.ban.Port, _ = strconv.Atoi(m[1])
			}
		}
	}
	for _, e := range list {
		if !e.ban.Until.IsZero() && e.atOK && e.expOK && e.expires.After(e.at) {
			e.ban.Since = e.ban.Until.Add(-e.expires.Sub(e.at))
		}
		bans = append(bans, e.ban)
	}
	slices.SortStableFunc(bans, func(a, b FTPBan) int {
		if c := b.Since.Compare(a.Since); c != 0 {
			return c
		}
		return strings.Compare(a.Address, b.Address)
	})
	return bans, true
}

// ReadFTPBans lit les adresses bannies par ProFTPD (installed faux : ProFTPD absent).
func ReadFTPBans(ctx context.Context, run system.Runner, now time.Time) (bans []FTPBan, installed bool, err error) {
	if run == nil {
		return nil, false, errors.New("exécuteur de commandes absent")
	}
	res, err := run.Run(ctx, system.ProftpdBans())
	if err != nil {
		return nil, true, err
	}
	bans, installed = ParseFTPBans(res.Stdout, now)
	return bans, installed, nil
}

// PermitFTP lève le bannissement d'une adresse (FTP et FTPS à la fois : ProFTPD ne sait pas
// le lever pour un seul serveur). addr : adresse sous forme canonique.
func PermitFTP(ctx context.Context, run system.Runner, addr string) error {
	if run == nil {
		return errors.New("exécuteur de commandes absent")
	}
	c, err := system.ProftpdPermit(addr)
	if err != nil {
		return err
	}
	_, err = run.Run(ctx, c)
	return err
}
