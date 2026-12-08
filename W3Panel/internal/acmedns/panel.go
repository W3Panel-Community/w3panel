package acmedns

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"w3panel/internal/certs"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/store"
)

// Usage du serveur ACME-DNS par le panneau : réglages (table config), comptes des sites
// (table w3panel_acmedns_account) et du domaine du panneau (G-193, table
// w3panel_acmedns_panel_account, propriétaire PanelOwner), publication des TXT pour
// certs.Manager, contrôles DNS (délégation de la zone, CNAME, TXT servis).

// PanelOwner : propriétaire des comptes du domaine personnalisé du panneau, à la place de
// l'identifiant d'un site (les sites commencent à 1).
const PanelOwner int64 = 0

// accountTable : table des comptes du propriétaire.
func accountTable(owner int64) string {
	if owner == PanelOwner {
		return "w3panel_acmedns_panel_account"
	}
	return "w3panel_acmedns_account"
}

// Clés de la table config.
const (
	ConfigEnabled   = "acmedns_enabled"
	ConfigZone      = "acmedns_zone"
	ConfigNS        = "acmedns_ns"
	ConfigAddresses = "acmedns_addresses"
)

// Unit : service systemd du serveur.
const Unit = "w3panel-acmedns"

// Settings : réglages enregistrés par le panneau.
type Settings struct {
	Enabled bool
	Config
}

// LoadSettings lit les réglages (absents : désactivé, rien de configuré).
func LoadSettings(ctx context.Context, db *store.DB) (Settings, error) {
	var st Settings
	rows, err := db.QueryContext(ctx, `SELECT "key", value FROM config WHERE "key" IN (?, ?, ?, ?)`, ConfigEnabled, ConfigZone, ConfigNS, ConfigAddresses)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var v sql.NullString
		if err := rows.Scan(&k, &v); err != nil {
			return st, err
		}
		switch k {
		case ConfigEnabled:
			st.Enabled = v.String == "1"
		case ConfigZone:
			st.Zone = v.String
		case ConfigNS:
			st.NS = v.String
		case ConfigAddresses:
			if v.String != "" {
				st.Addresses = strings.Split(v.String, ",")
			}
		}
	}
	return st, rows.Err()
}

// SaveSettings enregistre les réglages (configuration déjà passée par NormalizeConfig).
func SaveSettings(ctx context.Context, db *store.DB, st Settings) error {
	en := "0"
	if st.Enabled {
		en = "1"
	}
	return db.InTx(ctx, func(tx *sql.Tx) error {
		for k, v := range map[string]string{ConfigEnabled: en, ConfigZone: st.Zone, ConfigNS: st.NS, ConfigAddresses: strings.Join(st.Addresses, ",")} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT ("key") DO UPDATE SET value = excluded.value`, k, v); err != nil {
				return err
			}
		}
		return nil
	})
}

// Service : comptes ACME-DNS des sites et contrôles.
type Service struct {
	DB     *store.DB
	Cipher *secret.Cipher
	Client *Client
	Now    func() time.Time
	// Interrogations DNS, remplaçables dans les tests (nil : DNS réel).
	Query       func(ctx context.Context, server, name string, t dnsmessage.Type) (*Answer, error)
	NameServers func(ctx context.Context, fqdn string) ([]string, error) // serveurs faisant autorité de la zone du nom
	LookupNS    func(ctx context.Context, name string) ([]string, error)
	LookupHost  func(ctx context.Context, host string) ([]string, error)
}

// NewService : service sur la base, avec le client du socket par défaut.
func NewService(db *store.DB, c *secret.Cipher) *Service {
	return &Service{DB: db, Cipher: c, Client: NewClient(""), Now: time.Now}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) query(ctx context.Context, server, name string, t dnsmessage.Type) (*Answer, error) {
	if s.Query != nil {
		return s.Query(ctx, server, name, t)
	}
	return Query(ctx, server, name, t)
}

func (s *Service) nameServers(ctx context.Context, fqdn string) ([]string, error) {
	if s.NameServers != nil {
		return s.NameServers(ctx, fqdn)
	}
	return certs.AuthoritativeServers(ctx, fqdn)
}

func (s *Service) lookupNS(ctx context.Context, name string) ([]string, error) {
	if s.LookupNS != nil {
		return s.LookupNS(ctx, name)
	}
	ns, err := net.DefaultResolver.LookupNS(ctx, name+".")
	var out []string
	for _, n := range ns {
		out = append(out, strings.TrimSuffix(strings.ToLower(n.Host), "."))
	}
	return out, err
}

func (s *Service) lookupHost(ctx context.Context, host string) ([]string, error) {
	if s.LookupHost != nil {
		return s.LookupHost(ctx, host)
	}
	return net.DefaultResolver.LookupHost(ctx, host)
}

// Erreurs du panneau.
var (
	ErrDisabled   = errors.New("ACME-DNS is not enabled on this server (Settings > ACME-DNS).")
	ErrNoAccount  = errors.New("no ACME-DNS account for this DNS name: prepare the certificate again")
	ErrNotVisible = errors.New("the TXT records are not served by the ACME-DNS server yet")
)

// SiteAccount : compte d'un enregistrement délégué d'un site (ou du domaine du panneau).
type SiteAccount struct {
	ID         int64
	SiteID     int64  // PanelOwner : domaine du panneau
	Record     string // « _acme-challenge.exemple.fr »
	Username   string
	Subdomain  string
	FullDomain string // cible du CNAME
	CNAMEOK    bool
	CheckedAt  time.Time // zéro : jamais contrôlé
	password   string    // chiffré
}

// Accounts : comptes du site (PanelOwner : du domaine du panneau), par nom d'enregistrement.
func (s *Service) Accounts(ctx context.Context, siteID int64) ([]SiteAccount, error) {
	q := `SELECT id, site_id, record_name, username, password, subdomain, fulldomain, cname_ok, cname_checked_at
		FROM w3panel_acmedns_account WHERE site_id = ? ORDER BY record_name`
	args := []any{siteID}
	if siteID == PanelOwner {
		q, args = `SELECT id, 0, record_name, username, password, subdomain, fulldomain, cname_ok, cname_checked_at
		FROM w3panel_acmedns_panel_account ORDER BY record_name`, nil
	}
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteAccount
	for rows.Next() {
		var a SiteAccount
		var checked sql.NullTime
		if err := rows.Scan(&a.ID, &a.SiteID, &a.Record, &a.Username, &a.password, &a.Subdomain, &a.FullDomain, &a.CNAMEOK, &checked); err != nil {
			return nil, err
		}
		a.CheckedAt = checked.Time
		out = append(out, a)
	}
	return out, rows.Err()
}

// Records : enregistrements délégués des noms d'un certificat (un par nom, joker retiré).
func Records(domains []string) []string {
	var out []string
	for _, d := range domains {
		if r := certs.DNSRecordName(d); !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

// MaxSiteAccounts : comptes ACME-DNS au plus par site (G-206, AG-08 ; un certificat Let's
// Encrypt porte au plus 100 noms). Sans plafond, un site qui préparait des noms quelconques
// remplissait la table du serveur (MaxAccounts) pour tous.
const MaxSiteAccounts = 100

// UnconfirmedAfter : compte d'un site dont le CNAME n'a jamais été vu, retiré passé ce délai
// (jamais confirmé, il n'a servi à aucune émission).
const UnconfirmedAfter = 30 * 24 * time.Hour

// ErrSiteAccountLimit : plafond de comptes du site atteint.
var ErrSiteAccountLimit = fmt.Errorf("too many ACME-DNS records for this site (%d at most): remove names, or wait for the unconfirmed ones to expire", MaxSiteAccounts)

// ForgetUnconfirmed retire de la base les comptes de site dont le CNAME n'est pas vu, créés
// depuis plus de UnconfirmedAfter et dont l'enregistrement n'est couvert par aucun certificat
// ACME-DNS du site (siteID 0 : tous les sites) ; Prune les retire ensuite du serveur. Un compte
// qui a servi à une émission est gardé même si son CNAME a disparu depuis (renouvellement à
// rétablir). Rend le nombre de comptes retirés.
func (s *Service) ForgetUnconfirmed(ctx context.Context, siteID int64) (int64, error) {
	q := `SELECT a.id, a.site_id, a.record_name FROM w3panel_acmedns_account a WHERE a.cname_ok = 0 AND a.created_at < ?`
	args := []any{store.FormatTime(s.now().Add(-UnconfirmedAfter))}
	if siteID != 0 {
		q += ` AND a.site_id = ?`
		args = append(args, siteID)
	}
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	type cand struct {
		id, site int64
		record   string
	}
	var cands []cand
	for rows.Next() {
		var c cand
		if err := rows.Scan(&c.id, &c.site, &c.record); err != nil {
			rows.Close()
			return 0, err
		}
		cands = append(cands, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	used := map[int64]map[string]bool{} // enregistrements couverts par un certificat ACME-DNS, par site
	var n int64
	for _, c := range cands {
		if used[c.site] == nil {
			used[c.site] = map[string]bool{}
			crows, err := s.DB.QueryContext(ctx, `SELECT certificate FROM certificate WHERE site_id = ? AND challenge_type = ?`, c.site, certs.ChallengeACMEDNS)
			if err != nil {
				return n, err
			}
			for crows.Next() {
				var pem string
				if err := crows.Scan(&pem); err != nil {
					crows.Close()
					return n, err
				}
				for _, r := range Records(certs.Domains(pem)) {
					used[c.site][r] = true
				}
			}
			crows.Close()
		}
		if used[c.site][c.record] {
			continue
		}
		if _, err := s.DB.ExecContext(ctx, `DELETE FROM w3panel_acmedns_account WHERE id = ?`, c.id); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Ensure crée sur le serveur les comptes qui manquent pour les noms donnés et les
// enregistre ; renvoie les comptes de ces noms. Serveur désactivé ou injoignable : erreur.
// Plafond par site (MaxSiteAccounts), contrôlé avant toute création ; les comptes jamais
// confirmés et anciens du site sont retirés d'abord (G-206).
func (s *Service) Ensure(ctx context.Context, siteID int64, domains []string) ([]SiteAccount, error) {
	st, err := LoadSettings(ctx, s.DB)
	if err != nil {
		return nil, err
	}
	if !st.Enabled || st.Zone == "" {
		return nil, ErrDisabled
	}
	if siteID != PanelOwner {
		if n, err := s.ForgetUnconfirmed(ctx, siteID); err != nil {
			return nil, err
		} else if n > 0 {
			_, _ = s.Prune(ctx) // retirés du serveur ; sinon au renouvellement quotidien
		}
	}
	have, err := s.Accounts(ctx, siteID)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, a := range have {
		known[a.Record] = true
	}
	missing := 0
	for _, r := range Records(domains) {
		if !known[r] {
			missing++
		}
	}
	if siteID != PanelOwner && len(have)+missing > MaxSiteAccounts {
		return nil, ErrSiteAccountLimit
	}
	for _, r := range Records(domains) {
		if known[r] {
			continue
		}
		reg, err := s.Client.Register(ctx)
		if err != nil {
			return nil, err
		}
		pw, err := s.Cipher.Encrypt(reg.Password)
		if err != nil {
			return nil, err
		}
		now, full := store.FormatTime(s.now()), reg.Subdomain+"."+st.Zone
		if siteID == PanelOwner {
			_, err = s.DB.ExecContext(ctx, `INSERT INTO w3panel_acmedns_panel_account (created_at, record_name, username, password, subdomain, fulldomain)
				VALUES (?, ?, ?, ?, ?, ?)`, now, r, reg.Username, pw, reg.Subdomain, full)
		} else {
			_, err = s.DB.ExecContext(ctx, `INSERT INTO w3panel_acmedns_account (site_id, created_at, record_name, username, password, subdomain, fulldomain)
				VALUES (?, ?, ?, ?, ?, ?, ?)`, siteID, now, r, reg.Username, pw, reg.Subdomain, full)
		}
		if err != nil {
			return nil, err
		}
	}
	all, err := s.Accounts(ctx, siteID)
	if err != nil {
		return nil, err
	}
	wanted := Records(domains)
	var out []SiteAccount
	for _, a := range all {
		if slices.Contains(wanted, a.Record) {
			out = append(out, a)
		}
	}
	return out, nil
}

func (s *Service) account(ctx context.Context, siteID int64, record string) (*SiteAccount, error) {
	accts, err := s.Accounts(ctx, siteID)
	if err != nil {
		return nil, err
	}
	for i := range accts {
		if accts[i].Record == record {
			return &accts[i], nil
		}
	}
	return nil, fmt.Errorf("%s : %w", record, ErrNoAccount)
}

// Publish publie une valeur TXT pour l'enregistrement du site (certs.AutoDNS).
func (s *Service) Publish(ctx context.Context, siteID int64, record, value string) error {
	a, err := s.account(ctx, siteID, record)
	if err != nil {
		return err
	}
	pw, err := s.Cipher.Decrypt(a.password)
	if err != nil {
		return fmt.Errorf("mot de passe ACME-DNS illisible : %w", err)
	}
	return s.Client.Update(ctx, a.Username, pw, a.Subdomain, value)
}

// Visible : le serveur (interrogé directement, sur une adresse configurée) sert ces valeurs
// (certs.AutoDNS).
func (s *Service) Visible(ctx context.Context, siteID int64, record string, values []string) error {
	a, err := s.account(ctx, siteID, record)
	if err != nil {
		return err
	}
	st, err := LoadSettings(ctx, s.DB)
	if err != nil {
		return err
	}
	if len(st.Addresses) == 0 {
		return ErrDisabled
	}
	ans, _, err := s.queryAny(ctx, st.Addresses, a.FullDomain, dnsmessage.TypeTXT)
	if err != nil {
		return err
	}
	for _, v := range values {
		if !slices.Contains(ans.TXT, v) {
			return ErrNotVisible
		}
	}
	return nil
}

func (s *Service) queryAny(ctx context.Context, servers []string, name string, t dnsmessage.Type) (*Answer, string, error) {
	var last error = fmt.Errorf("aucun serveur à interroger pour %s", name)
	for _, srv := range servers {
		a, err := s.query(ctx, srv, name, t)
		if err == nil {
			return a, srv, nil
		}
		last = err
	}
	return nil, "", last
}

// CNAMEStatus : contrôle du CNAME d'un enregistrement.
type CNAMEStatus struct {
	Record, Target string
	OK             bool
	Detail         string // ce qui a été vu, pour l'affichage
}

// CheckCNAME interroge les serveurs faisant autorité de la zone de l'enregistrement : le
// CNAME vers la cible du compte doit y être vu sur chacun. Le résultat est enregistré.
func (s *Service) CheckCNAME(ctx context.Context, a SiteAccount) CNAMEStatus {
	st := CNAMEStatus{Record: a.Record, Target: a.FullDomain}
	servers, err := s.nameServers(ctx, a.Record)
	if err != nil {
		st.Detail = err.Error()
	} else {
		st.OK = true
		for _, srv := range servers {
			ans, err := s.query(ctx, srv, a.Record, dnsmessage.TypeCNAME)
			switch {
			case err != nil:
				st.OK, st.Detail = false, fmt.Sprintf("%s: %v", srv, err)
			case len(ans.CNAME) == 0:
				st.OK, st.Detail = false, fmt.Sprintf("%s: no CNAME", srv)
			case !slices.Contains(ans.CNAME, a.FullDomain):
				st.OK, st.Detail = false, fmt.Sprintf("%s: CNAME to %s", srv, strings.Join(ans.CNAME, ", "))
			}
			if !st.OK {
				break
			}
		}
	}
	s.DB.ExecContext(ctx, `UPDATE `+accountTable(a.SiteID)+` SET cname_ok = ?, cname_checked_at = ? WHERE id = ?`, st.OK, store.FormatTime(s.now()), a.ID)
	return st
}

// Delegation : contrôle de la délégation de la zone au serveur.
type Delegation struct {
	NS         []string // serveurs de noms de la zone vus par le résolveur de la machine
	NSOK       bool     // le serveur de noms configuré en fait partie
	NSAddrs    []string // adresses du serveur de noms configuré
	AddrOK     bool     // elles comprennent une adresse configurée
	ServerOK   []string // adresses configurées qui répondent en faisant autorité
	ServerFail []string // adresses configurées qui ne répondent pas, avec la raison
}

// OK : délégation en place et serveur joignable sur au moins une adresse.
func (d Delegation) OK() bool { return d.NSOK && d.AddrOK && len(d.ServerOK) > 0 }

// CheckDelegation contrôle la zone configurée.
func (s *Service) CheckDelegation(ctx context.Context, cfg Config) Delegation {
	var d Delegation
	d.NS, _ = s.lookupNS(ctx, cfg.Zone)
	d.NSOK = slices.Contains(d.NS, cfg.NS)
	d.NSAddrs, _ = s.lookupHost(ctx, cfg.NS)
	for _, a := range d.NSAddrs {
		if slices.Contains(cfg.Addresses, a) {
			d.AddrOK = true
		}
	}
	for _, addr := range cfg.Addresses {
		ans, err := s.query(ctx, addr, cfg.Zone, dnsmessage.TypeSOA)
		switch {
		case err != nil:
			d.ServerFail = append(d.ServerFail, addr+": "+err.Error())
		case !ans.Authority || ans.RCode != dnsmessage.RCodeSuccess:
			d.ServerFail = append(d.ServerFail, addr+": "+ans.RCode.String())
		default:
			d.ServerOK = append(d.ServerOK, addr)
		}
	}
	return d
}

// SiteDeleted (G-202, AG-30) : crochet de siteops.Ops.OnDelete. Les comptes ACME-DNS du site
// partent de la base avec lui (clé étrangère) ; ceux du serveur ACME-DNS sont retirés tout de
// suite (Prune), au lieu d'attendre le renouvellement quotidien. Serveur désactivé : rien.
// Échec : rendu, signalé à côté de la suppression du site.
func (s *Service) SiteDeleted(ctx context.Context, _ *site.Site) error {
	st, err := LoadSettings(ctx, s.DB)
	if err != nil || !st.Enabled {
		return err
	}
	// Sans délai de grâce : les comptes du site supprimé partent tout de suite, même tout juste
	// créés.
	_, err = s.prune(ctx, 0)
	return err
}

// PruneGrace : âge minimal d'un compte retiré par Prune.
const PruneGrace = 10 * time.Minute

// Prune retire du serveur les comptes qui ne sont plus dans la base (site supprimé, domaine
// du panneau changé ou retiré).
func (s *Service) Prune(ctx context.Context) (int, error) {
	return s.prune(ctx, PruneGrace)
}

// prune : Prune avec un âge minimal des comptes retirés (0 : tous).
func (s *Service) prune(ctx context.Context, grace time.Duration) (int, error) {
	accts, err := s.Client.Accounts(ctx)
	if err != nil {
		return 0, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT username FROM w3panel_acmedns_account UNION SELECT username FROM w3panel_acmedns_panel_account`)
	if err != nil {
		return 0, err
	}
	known := map[string]bool{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			rows.Close()
			return 0, err
		}
		known[u] = true
	}
	rows.Close()
	n := 0
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	for _, a := range accts {
		// Compte créé depuis moins de PruneGrace (LP-AUDIT-225) : Ensure l'enregistre sur le
		// serveur avant d'écrire sa ligne en base ; un Prune lancé entre les deux le supprimait,
		// et la ligne restée en base recevait 401 à chaque mise à jour, pour toujours.
		if grace > 0 && !a.Created.IsZero() && now().Sub(a.Created) < grace {
			continue
		}
		if !known[a.Username] {
			if err := s.Client.Delete(ctx, a.Username); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// ForgetPanelAccounts retire de la base les comptes du domaine du panneau autres que celui de
// l'enregistrement keep (vide : tous), puis du serveur s'il répond (sinon Prune le fera).
// Le compte du domaine en place est gardé quelle que soit la source du certificat : revenir au
// DNS-01 ne demande pas de nouveau CNAME.
func (s *Service) ForgetPanelAccounts(ctx context.Context, keep string) error {
	accts, err := s.Accounts(ctx, PanelOwner)
	if err != nil {
		return err
	}
	for _, a := range accts {
		if a.Record == keep {
			continue
		}
		if _, err := s.DB.ExecContext(ctx, `DELETE FROM w3panel_acmedns_panel_account WHERE id = ?`, a.ID); err != nil {
			return err
		}
		if s.Client != nil {
			_ = s.Client.Delete(ctx, a.Username)
		}
	}
	return nil
}

// PublicAddresses : adresses IP publiques des interfaces de la machine (proposées par défaut).
func PublicAddresses() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipn.IP
		if ip.IsGlobalUnicast() && !ip.IsPrivate() {
			out = append(out, ip.String())
		}
	}
	return out
}
