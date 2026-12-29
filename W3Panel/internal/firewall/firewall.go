// Package firewall : règles du pare-feu UFW de l'administration (Admin\FirewallController,
// App\Ufw\*). La table firewall_rule est la source de vérité. Chaque modification est
// appliquée à UFW par différence (G-082) : règles de la nouvelle liste ajoutées (celles déjà
// présentes sont ignorées par UFW, ce qui répare aussi un UFW en retard sur la base), UDP 443
// pour HTTP/3, puis règles retirées supprimées, UFW activé s'il ne l'était pas ; sans aucune
// règle, UFW est désactivé. Ajouter avant de retirer : à aucun moment l'accès n'est plus
// fermé que dans l'état de départ ou d'arrivée. L'ancien « ufw --force reset » suivi de la
// réactivation laissait la machine sans aucun filtrage entre les deux (VM de test).
// Conséquence : une règle ajoutée à la main dans UFW n'est plus effacée par le panneau.
//
// Garde-fou (G-082) : une modification qui fermerait le port SSH (sshd_config) ou celui du
// panneau à toute adresse, ou le port du panneau à l'adresse de l'administrateur qui la fait,
// est refusée (LockoutError). Seulement si ce port était ouvert avant : un état déjà fermé
// n'empêche pas les autres modifications.
//
// Écarts avec le PHP : sources et ports contrôlés strictement (la source était insérée sans
// échappement dans une commande shell lancée en root : « 1.2.3.4/24;commande » passait le
// contrôle) ; la base n'est modifiée qu'après une application réussie, sinon UFW est remis
// dans l'état des règles précédentes ; une fois commencée, une modification va au bout même si
// le navigateur est fermé (ARC2-069) ; règle en double refusée ; supprimer une règle FTP
// supprime aussi sa règle de ports passifs (même source), si aucune autre règle FTP de cette
// source ne reste.
package firewall

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/validate"
)

// Événements d'audit (EventQueue::EVENT_FIREWALL_RULE_*).
const (
	EventCreate = "FIREWALL_RULE_CREATE"
	EventUpdate = "FIREWALL_RULE_UPDATE"
	EventDelete = "FIREWALL_RULE_DELETE"
)

// Type : préréglage (FirewallRule::TYPES), dans l'ordre du PHP.
type Type struct{ PortRange, Name string }

// Types : préréglages proposés par le formulaire.
var Types = []Type{
	{"22", "SSH/SFTP"}, {"20-21", "FTP"}, {"49152-65534", "ProFTPD Passive Ports"}, {"9200", "Elasticsearch"},
	{"3306", "MYSQL"}, {"80", "HTTP"}, {"443", "HTTPS"}, {"8443", "W3Panel"}, {"53", "DNS (ACME-DNS)"}, {"2121", "FTP (unencrypted)"}, {"custom", "Custom"},
}

// PlainFTPPort : port du FTP en clair des sites réglés ainsi (G-201, rootop.FTPPlainPort) ; le
// port 21 exige FTPS.
const PlainFTPPort = "2121"

// DNSPort : port du serveur ACME-DNS (G-191) ; une règle de ce port est posée en TCP et en
// UDP (les questions DNS arrivent surtout en UDP).
const DNSPort = "53"

const proftpdPassivePorts = "49152-65534"

// Rule : ligne de firewall_rule.
type Rule struct {
	ID          int64
	PortRange   string
	Source      string
	Description string
}

// TypeName : nom du préréglage de la plage (Custom sinon).
func (r Rule) TypeName() string {
	for _, t := range Types {
		if t.PortRange == r.PortRange {
			return t.Name
		}
	}
	return "Custom"
}

// IPVersion : « ipv6 » si la source contient « : », sinon « ipv4 » (getIpVersion).
func (r Rule) IPVersion() string {
	if strings.Contains(r.Source, ":") {
		return "ipv6"
	}
	return "ipv4"
}

// NormalizePortRange : espaces autour des bornes retirés, bornes numériques écrites sans
// zéro de tête. Le reste est gardé tel quel, pour que ValidPortRange le refuse : la conversion
// (int) du PHP ramenait « 22,23 » à « 22 » et « abc » à « 0 » sans le dire (G-082).
func NormalizePortRange(v string) string {
	parts := strings.Split(v, "-")
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if n, err := strconv.ParseUint(p, 10, 32); err == nil && strings.Trim(p, "0123456789") == "" {
			p = strconv.FormatUint(n, 10)
		}
		parts[i] = p
	}
	return strings.Join(parts, "-")
}

// ValidPortRange : contrainte PortRange (bornes non nulles), plus : bornes de 1 à 65535 en
// ordre croissant (ufw refusait les autres à l'essai à blanc).
func ValidPortRange(v string) bool {
	parts := strings.Split(v, "-")
	if len(parts) > 2 {
		return false
	}
	var n [2]uint64
	for i, p := range parts {
		x, err := strconv.ParseUint(p, 10, 32)
		if err != nil || x < 1 || x > 65535 {
			return false
		}
		n[i] = x
	}
	return len(parts) == 1 || n[0] <= n[1]
}

// NormalizeSource : adresse ou réseau IPv4/IPv6 littéral, forme canonique (réseau masqué) ;
// faux si la valeur n'en est pas un (contrainte Ip, appliquée strictement).
func NormalizeSource(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if p, err := netip.ParsePrefix(v); err == nil {
		if p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return "", false
		}
		return p.Masked().String(), true
	}
	a, err := netip.ParseAddr(v)
	if err != nil || a.Zone() != "" || a.Is4In6() {
		return "", false
	}
	return a.String(), true
}

// Service : règles et application à UFW (un seul changement à la fois).
type Service struct {
	DB  *store.DB
	Run system.Runner
	Now func() time.Time
	// PanelPort : port du panneau, protégé par le garde-fou (0 : 8443).
	PanelPort int
	// SSHConfig : configuration de sshd, lue à chaque modification pour connaître le port SSH
	// protégé ("" : /etc/ssh/sshd_config ; voir SSHPorts).
	SSHConfig string
	// CloudflareRanges : plages de Cloudflare connues de nginx (sitesecurity.Cloudflare.Ranges),
	// pour le filtrage « HTTP et HTTPS depuis Cloudflare seulement » (G-107) ; nil : aucune.
	CloudflareRanges func() []netip.Prefix
	mu               sync.Mutex
}

// List : règles triées par plage (tri de chaînes, comme le PHP), puis par identifiant.
func (s *Service) List(ctx context.Context) ([]Rule, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, port_range, source, COALESCE(description, '') FROM firewall_rule ORDER BY port_range ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.PortRange, &r.Source, &r.Description); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Get renvoie une règle ou nil.
func (s *Service) Get(ctx context.Context, id int64) (*Rule, error) {
	var r Rule
	err := s.DB.QueryRowContext(ctx, `SELECT id, port_range, source, COALESCE(description, '') FROM firewall_rule WHERE id = ?`, id).
		Scan(&r.ID, &r.PortRange, &r.Source, &r.Description)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &r, err
}

// Violations : erreurs par champ.
type Violations map[string][]string

// Validate normalise et contrôle une règle saisie.
func Validate(r *Rule) Violations {
	v := Violations{}
	r.PortRange = strings.TrimSpace(r.PortRange)
	if r.PortRange == "" {
		v["portRange"] = append(v["portRange"], validate.MsgNotBlank)
	} else if !ValidPortRange(r.PortRange) {
		v["portRange"] = append(v["portRange"], validate.MsgNotValid)
	}
	if strings.TrimSpace(r.Source) == "" {
		v["source"] = append(v["source"], validate.MsgNotBlank)
	} else if src, ok := NormalizeSource(r.Source); ok {
		r.Source = src
	} else {
		v["source"] = append(v["source"], validate.MsgNotValid)
	}
	r.Description = strings.TrimSpace(r.Description)
	if len(r.Description) > 255 || strings.IndexFunc(r.Description, unicode.IsControl) >= 0 {
		v["description"] = append(v["description"], validate.MsgNotValid)
	}
	return v
}

// ufwPorts convertit une plage de ports au format d'UFW (« 80-90 » → « 80:90 »).
func ufwPorts(r string) string { return strings.ReplaceAll(r, "-", ":") }

// exec : s.exec(ctx)(system.X(…)) lance une commande construite (erreur de construction comprise).
func (s *Service) exec(ctx context.Context) func(system.Cmd, error) error {
	return func(c system.Cmd, err error) error {
		if err != nil {
			return err
		}
		return s.run(ctx, c)
	}
}

// run lance une commande du pare-feu.
func (s *Service) run(ctx context.Context, c system.Cmd) error {
	res, err := s.Run.Run(ctx, c)
	if err != nil {
		if msg := strings.TrimSpace(string(res.Stderr) + " " + string(res.Stdout)); msg != "" {
			return fmt.Errorf("%s : %s", c.Name, msg)
		}
		return err
	}
	return nil
}

// ruleKey : règle telle qu'UFW la voit (plage et source) ; deux lignes de même clé sont la
// même règle UFW.
type ruleKey struct{ ports, source string }

func keysOf(rules []Rule) map[ruleKey]bool {
	out := make(map[ruleKey]bool, len(rules))
	for _, r := range rules {
		out[ruleKey{r.PortRange, r.Source}] = true
	}
	return out
}

// state : ce qui est posé dans UFW : règles TCP, et sources d'UDP 443 (HTTP/3).
type state struct {
	rules []Rule
	udp   []string
}

// anywhere : sources « toute adresse » d'UDP 443.
var anywhere = []string{"0.0.0.0/0", "::/0"}

// stateOf : règles de la base posées dans UFW. Filtrage Cloudflare (cf non nil) : règles HTTP
// et HTTPS ouvertes à tous restreintes aux plages (Effective), et UDP 443 fermé : Cloudflare
// joint les sites en TCP, un client QUIC direct contournerait le filtrage. Sinon : UDP 443
// ouvert à tous, comme avant.
func stateOf(rules []Rule, cf []netip.Prefix) state {
	if cf != nil {
		return state{rules: Effective(rules, cf)}
	}
	return state{rules: rules, udp: anywhere}
}

// apply fait passer UFW de from à to, sans reset (voir le commentaire du paquet) : ajout de
// toutes les règles de to et de ses sources UDP 443, puis suppression de celles qui ne sont
// plus dans to, puis activation si UFW est inactif ; to sans règle : UFW désactivé.
// S'arrête à la première erreur.
func (s *Service) apply(ctx context.Context, fromState, toState state) error {
	run := s.exec(ctx)
	from, to := fromState.rules, toState.rules
	if len(to) == 0 {
		// Désactivé d'abord : les règles retirées ensuite ne ferment plus rien.
		if err := run(system.Ufw("disable")); err != nil {
			return err
		}
		for _, r := range from {
			if err := run(system.UfwDeleteAllow("tcp", r.Source, ufwPorts(r.PortRange))); err != nil {
				return err
			}
			if r.PortRange == DNSPort {
				if err := run(system.UfwDeleteAllow("udp", r.Source, DNSPort)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	keep := keysOf(to)
	for _, r := range to {
		if err := run(system.UfwAllow("tcp", r.Source, ufwPorts(r.PortRange), false)); err != nil {
			return err
		}
		if r.PortRange == DNSPort {
			if err := run(system.UfwAllow("udp", r.Source, DNSPort, false)); err != nil {
				return err
			}
		}
	}
	keepUDP := map[string]bool{}
	for _, src := range toState.udp {
		keepUDP[src] = true
		if err := run(system.UfwAllow("udp", src, "443", false)); err != nil {
			return err
		}
	}
	for _, src := range fromState.udp {
		if !keepUDP[src] {
			keepUDP[src] = true
			if err := run(system.UfwDeleteAllow("udp", src, "443")); err != nil {
				return err
			}
		}
	}
	for _, r := range from {
		k := ruleKey{r.PortRange, r.Source}
		if keep[k] {
			continue
		}
		keep[k] = true // une seule suppression par règle UFW, même en double dans from
		if err := run(system.UfwDeleteAllow("tcp", r.Source, ufwPorts(r.PortRange))); err != nil {
			return err
		}
		if r.PortRange == DNSPort {
			if err := run(system.UfwDeleteAllow("udp", r.Source, DNSPort)); err != nil {
				return err
			}
		}
	}
	res, err := s.Run.Run(ctx, system.UfwStatus())
	if err != nil {
		return err
	}
	if !strings.Contains(string(res.Stdout), "Status: active") {
		return run(system.Ufw("enable"))
	}
	return nil
}

// change applique la liste de règles qui résulterait de la modification, puis écrit la base.
// Liste refusée par le garde-fou : rien n'est lancé (LockoutError). Si UFW refuse, UFW est
// remis dans l'état des règles actuelles et la base n'est pas modifiée. Filtrage Cloudflare
// actif : les règles HTTP et HTTPS ouvertes à tous sont posées dans UFW sur les plages de
// Cloudflare (Effective). write écrit la base avec le contexte qui lui est donné, pas celui de
// la requête (transition).
func (s *Service) change(ctx context.Context, from netip.Addr, next func([]Rule) []Rule, write func(ctx context.Context, tx *sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, err := s.List(ctx)
	if err != nil {
		return err
	}
	cf, err := s.cloudflareFilter(ctx)
	if err != nil {
		return err
	}
	planned := next(append([]Rule(nil), current...))
	return s.transition(ctx, from, stateOf(current, cf), stateOf(planned, cf), write)
}

// transition : garde-fou sur les règles posées dans UFW, application, puis écriture de la base
// (si write) ; retour à before si UFW ou la base refuse.
//
// Passé le garde-fou, rien ne dépend plus de la requête : navigateur fermé ou délai de la
// requête dépassé au milieu d'une vingtaine de commandes, la modification et son retour arrière
// s'arrêtaient ensemble, et UFW restait entre deux listes, en désaccord avec la base (ARC2-069).
func (s *Service) transition(ctx context.Context, from netip.Addr, before, after state, write func(ctx context.Context, tx *sql.Tx) error) error {
	if err := s.guard(before.rules, after.rules, from); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	work, cancel := system.UndoContext(ctx)
	defer cancel()
	err := s.apply(work, before, after)
	if err == nil && write != nil {
		err = s.DB.InTx(work, func(tx *sql.Tx) error { return write(work, tx) })
	}
	if err == nil {
		return nil
	}
	// La base n'a pas changé : UFW est remis en accord avec elle, dans un délai neuf.
	undo, cancelUndo := system.UndoContext(ctx)
	defer cancelUndo()
	if rerr := s.apply(undo, after, before); rerr != nil {
		return fmt.Errorf("%w (retour aux règles précédentes impossible : %v)", err, rerr)
	}
	return err
}

// dryRun vérifie une règle avec UFW sans l'appliquer.
func (s *Service) dryRun(ctx context.Context, r Rule) error {
	return s.exec(ctx)(system.UfwAllow("tcp", r.Source, ufwPorts(r.PortRange), true))
}

// nullable convertit une chaîne vide en NULL SQL.
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// ErrDuplicate : une règle de même plage et de même source existe déjà.
var ErrDuplicate = errors.New("règle en double")

// duplicate : vrai si rules contient une autre règle (identifiant différent) de même clé que r.
func duplicate(rules []Rule, r Rule) bool {
	for _, c := range rules {
		if c.ID != r.ID && c.PortRange == r.PortRange && c.Source == r.Source {
			return true
		}
	}
	return false
}

// Add ajoute une règle (déjà validée) ; une plage commençant par « 20- » ajoute aussi les
// ports passifs de ProFTPD avec la même source (sauf s'ils y sont déjà). from : adresse de
// l'administrateur (garde-fou ; invalide : non contrôlée).
func (s *Service) Add(ctx context.Context, r Rule, from netip.Addr) error {
	if err := s.dryRun(ctx, r); err != nil {
		return err
	}
	current, err := s.List(ctx)
	if err != nil {
		return err
	}
	if duplicate(current, r) {
		return ErrDuplicate
	}
	added := []Rule{r}
	if passive := (Rule{PortRange: proftpdPassivePorts, Source: r.Source, Description: r.Description}); isFTP(r) && !duplicate(current, passive) {
		added = append(added, passive)
	}
	now := store.FormatTime(s.now())
	return s.change(ctx, from, func(cur []Rule) []Rule { return sortedRules(append(cur, added...)) }, func(ctx context.Context, tx *sql.Tx) error {
		for _, a := range added {
			if _, err := tx.ExecContext(ctx, `INSERT INTO firewall_rule (created_at, updated_at, port_range, source, description) VALUES (?, ?, ?, ?, ?)`,
				now, now, a.PortRange, a.Source, nullable(a.Description)); err != nil {
				return err
			}
		}
		return nil
	})
}

// isFTP : règle FTP (plage commençant par « 20- », celle qui ajoute les ports passifs).
func isFTP(r Rule) bool { return strings.HasPrefix(r.PortRange, "20-") }

// Update modifie une règle existante (déjà validée).
func (s *Service) Update(ctx context.Context, r Rule, from netip.Addr) error {
	if err := s.dryRun(ctx, r); err != nil {
		return err
	}
	current, err := s.List(ctx)
	if err != nil {
		return err
	}
	if duplicate(current, r) {
		return ErrDuplicate
	}
	return s.change(ctx, from, func(cur []Rule) []Rule {
		for i := range cur {
			if cur[i].ID == r.ID {
				cur[i] = r
			}
		}
		return sortedRules(cur)
	}, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE firewall_rule SET port_range = ?, source = ?, description = ?, updated_at = ? WHERE id = ?`,
			r.PortRange, r.Source, nullable(r.Description), store.FormatTime(s.now()), r.ID)
		return err
	})
}

// Delete supprime une règle. Une règle FTP emporte la règle de ports passifs de même source,
// si aucune autre règle FTP de cette source ne reste : sinon, cette règle restait ouverte
// seule (vu sur la VM de test : ports passifs ouverts à tous, port 21 fermé).
func (s *Service) Delete(ctx context.Context, id int64, from netip.Addr) error {
	current, err := s.List(ctx)
	if err != nil {
		return err
	}
	ids := map[int64]bool{id: true}
	for _, r := range current {
		if r.ID == id && isFTP(r) && !otherFTP(current, r) {
			for _, p := range current {
				if p.PortRange == proftpdPassivePorts && p.Source == r.Source {
					ids[p.ID] = true
				}
			}
		}
	}
	return s.change(ctx, from, func(cur []Rule) []Rule {
		out := cur[:0]
		for _, r := range cur {
			if !ids[r.ID] {
				out = append(out, r)
			}
		}
		return out
	}, func(ctx context.Context, tx *sql.Tx) error {
		for d := range ids {
			if _, err := tx.ExecContext(ctx, `DELETE FROM firewall_rule WHERE id = ?`, d); err != nil {
				return err
			}
		}
		return nil
	})
}

// otherFTP : vrai si rules contient une autre règle FTP de même source que r.
func otherFTP(rules []Rule, r Rule) bool {
	for _, o := range rules {
		if o.ID != r.ID && isFTP(o) && o.Source == r.Source {
			return true
		}
	}
	return false
}

// sortedRules trie les règles par plage de ports (tri de chaînes stable, comme List).
func sortedRules(rules []Rule) []Rule {
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].PortRange < rules[j].PortRange })
	return rules
}

// now renvoie l'heure courante (horloge du test si fournie).
func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Filtrage « HTTP et HTTPS depuis Cloudflare seulement » (G-107, L237). Option du serveur
// entier : les règles des ports 80 et 443 ouvertes à toute adresse (0.0.0.0/0, ::/0) sont
// posées dans UFW sur chaque plage de Cloudflare de la même famille ; la base garde les règles
// telles que l'administrateur les a saisies. Les autres règles (ports, sources précises) ne
// changent pas. Les plages viennent du fichier tenu par cloudflare:update:ips ; quand elles
// changent, SyncCloudflare fait passer UFW des anciennes aux nouvelles (ajout avant retrait).

// ConfigCloudflareOnly : clé de la table config (« 1 » : filtrage actif).
const ConfigCloudflareOnly = "firewall_cloudflare_only"

// EventCloudflareOnly : événement d'audit du changement de l'option.
const EventCloudflareOnly = "FIREWALL_CLOUDFLARE_ONLY_UPDATE"

// ErrCloudflareRangesMissing : filtrage demandé sans plages de Cloudflare connues (tout le web
// serait fermé).
var ErrCloudflareRangesMissing = errors.New("the Cloudflare IP ranges are not known yet: update them before enabling this option")

// CloudflarePorts : ports filtrés (règles d'une seule valeur, pas les plages qui les
// contiennent).
var CloudflarePorts = []string{"80", "443"}

// Restricted : la règle est posée sur les plages de Cloudflare quand le filtrage est actif.
func (r Rule) Restricted() bool {
	return (r.Source == "0.0.0.0/0" || r.Source == "::/0") && (r.PortRange == CloudflarePorts[0] || r.PortRange == CloudflarePorts[1])
}

// Effective : règles posées dans UFW pour ces règles de la base ; cf nil : filtrage coupé, les
// règles telles quelles. Règle restreinte sans plage de sa famille : retirée (la famille n'a
// plus d'accès web). Doublons retirés.
func Effective(rules []Rule, cf []netip.Prefix) []Rule {
	if cf == nil {
		return rules
	}
	out := make([]Rule, 0, len(rules))
	seen := map[ruleKey]bool{}
	add := func(r Rule) {
		if k := (ruleKey{r.PortRange, r.Source}); !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	for _, r := range rules {
		if !r.Restricted() {
			add(r)
			continue
		}
		v6 := r.Source == "::/0"
		for _, p := range cf {
			if p.Addr().Is6() == v6 {
				add(Rule{ID: r.ID, PortRange: r.PortRange, Source: p.Masked().String(), Description: r.Description})
			}
		}
	}
	return out
}

// CloudflareOnly : état de l'option.
func (s *Service) CloudflareOnly(ctx context.Context) (bool, error) {
	var v string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, ConfigCloudflareOnly).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return v == "1", err
}

// ranges : plages de Cloudflare connues (aucune sans CloudflareRanges).
func (s *Service) ranges() []netip.Prefix {
	if s.CloudflareRanges == nil {
		return nil
	}
	return s.CloudflareRanges()
}

// cloudflareFilter : plages à appliquer (nil : option coupée). Option active sans plage
// connue (fichier perdu) : erreur, plutôt que de rouvrir ou de fermer tout le web sans le dire.
func (s *Service) cloudflareFilter(ctx context.Context) ([]netip.Prefix, error) {
	on, err := s.CloudflareOnly(ctx)
	if err != nil || !on {
		return nil, err
	}
	cf := s.ranges()
	if len(cf) == 0 {
		return nil, ErrCloudflareRangesMissing
	}
	return cf, nil
}

// SetCloudflareOnly active ou coupe le filtrage (règles de la base inchangées). Garde-fou
// appliqué aux règles posées : le port du panneau ou de SSH ne peut pas être fermé par cette
// option. from : adresse de l'administrateur.
func (s *Service) SetCloudflareOnly(ctx context.Context, on bool, from netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, err := s.List(ctx)
	if err != nil {
		return err
	}
	was, err := s.CloudflareOnly(ctx)
	if err != nil {
		return err
	}
	cf := s.ranges()
	if on && len(cf) == 0 {
		return ErrCloudflareRangesMissing
	}
	before, after := stateOf(current, nil), stateOf(current, nil)
	if was && len(cf) > 0 {
		before = stateOf(current, cf)
	}
	if on {
		after = stateOf(current, cf)
	}
	value := "0"
	if on {
		value = "1"
	}
	write := func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, ConfigCloudflareOnly, value)
		return err
	}
	if len(current) == 0 {
		// UFW désactivé (aucune règle) : rien à poser, l'option vaudra pour les règles à venir.
		return s.DB.InTx(ctx, func(tx *sql.Tx) error { return write(ctx, tx) })
	}
	return s.transition(ctx, from, before, after, write)
}

// SyncCloudflare : les plages de Cloudflare ont changé (previous : celles d'avant) ; UFW passe
// des règles posées sur les anciennes à celles des nouvelles. Option coupée ou aucune règle :
// rien. Branché sur sitesecurity.Cloudflare.AfterUpdate.
func (s *Service) SyncCloudflare(ctx context.Context, previous []netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cf, err := s.cloudflareFilter(ctx)
	if err != nil || cf == nil {
		return err
	}
	current, err := s.List(ctx)
	if err != nil || len(current) == 0 {
		return err
	}
	before := stateOf(current, nil)
	if len(previous) > 0 {
		before = stateOf(current, previous)
	}
	return s.transition(ctx, netip.Addr{}, before, stateOf(current, cf), nil)
}
