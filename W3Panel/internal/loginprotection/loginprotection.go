// Package loginprotection : réglages de Sécurité > Login Protection (G-397,
// docs/todo_connexions.md). Protections natives des services contre les essais de mots de passe
// répétés, réglées depuis le panneau, sans Fail2ban : limiteur de connexion du panneau (lot K1),
// pénalités d'OpenSSH (K2), bannissement de ProFTPD (K3). La limite de connexion de nginx (K4)
// n'en fait pas partie : lot mis de côté (décision du 5 déc. 2026), elle reste réglée site par
// site et ne connaît pas les exceptions.
//
// Les réglages sont gardés dans la table config (clés loginprotection.*), sans migration ; une
// clé absente vaut les valeurs par défaut, durcies par rapport aux anciennes valeurs fixes
// (décision de l'utilisateur du 4 déc. 2026). La liste des exceptions est commune à tous les
// services : une adresse qui y figure n'est jamais bloquée.
package loginprotection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"w3panel/internal/auth"
	"w3panel/internal/store"
)

// Clés de la table config.
const (
	PanelKey      = "loginprotection.panel"
	ExceptionsKey = "loginprotection.exceptions"
)

// Panel : limiteur de connexion du panneau (connexion, code de double authentification,
// mot de passe actuel redemandé). Durées en minutes.
type Panel struct {
	Attempts      int `json:"attempts"`      // échecs avant blocage, par compte+adresse et par adresse
	WindowMinutes int `json:"windowMinutes"` // fenêtre où les échecs sont comptés
	BlockMinutes  int `json:"blockMinutes"`  // durée du blocage
}

// DefaultPanel : 5 échecs en 15 minutes bloquent 1 heure (15 minutes avant G-397).
var DefaultPanel = Panel{Attempts: 5, WindowMinutes: 15, BlockMinutes: 60}

// Bornes des réglages du panneau.
const (
	PanelAttemptsMin = 3
	PanelAttemptsMax = 20
	MinutesMin       = 1
	MinutesMax       = 24 * 60
)

// Messages d'erreur (anglais, traduits par le catalogue).
var (
	ErrPanelAttempts = fmt.Errorf("The number of attempts must be between %d and %d.", PanelAttemptsMin, PanelAttemptsMax)
	ErrMinutes       = fmt.Errorf("The duration must be between %d and %d minutes.", MinutesMin, MinutesMax)
	ErrAddress       = errors.New("Enter an IPv4 or IPv6 address, or a network (for example 203.0.113.0/24).")
	ErrNetworkWide   = errors.New("This network is too wide: at least /8 for IPv4 and /32 for IPv6.")
	ErrLocal         = errors.New("The local address of the server cannot be an exception: every site of the server shares it.")
	ErrNote          = errors.New("The note is limited to 100 characters, without line breaks.")
	ErrDuplicate     = errors.New("This address is already in the exceptions.")
	ErrTooMany       = fmt.Errorf("The exceptions are limited to %d addresses.", MaxExceptions)
)

// Validate contrôle les bornes ; nil si tout est bon.
func (p Panel) Validate() error {
	if p.Attempts < PanelAttemptsMin || p.Attempts > PanelAttemptsMax {
		return ErrPanelAttempts
	}
	for _, m := range []int{p.WindowMinutes, p.BlockMinutes} {
		if m < MinutesMin || m > MinutesMax {
			return ErrMinutes
		}
	}
	return nil
}

// Window et Block : durées du limiteur.
func (p Panel) Window() time.Duration { return time.Duration(p.WindowMinutes) * time.Minute }
func (p Panel) Block() time.Duration  { return time.Duration(p.BlockMinutes) * time.Minute }

// Apply règle le limiteur sur ces valeurs.
func (p Panel) Apply(l *auth.Limiter) {
	if l != nil {
		l.SetPolicy(p.Attempts, p.Window(), p.Block())
	}
}

// LoadPanel lit les réglages du panneau. Clé absente : DefaultPanel. Valeur illisible ou hors
// bornes (base modifiée à la main) : DefaultPanel et une erreur, pour que l'appelant la signale
// sans laisser le panneau sans limite.
func LoadPanel(ctx context.Context, db *store.DB) (Panel, error) {
	raw, err := store.ConfigValue(ctx, db, PanelKey)
	if err != nil || raw == "" {
		return DefaultPanel, err
	}
	var p Panel
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return DefaultPanel, fmt.Errorf("réglages du limiteur du panneau illisibles : %w", err)
	}
	if err := p.Validate(); err != nil {
		return DefaultPanel, fmt.Errorf("réglages du limiteur du panneau hors bornes : %w", err)
	}
	return p, nil
}

// SavePanel enregistre des réglages déjà validés.
func SavePanel(ctx context.Context, db *store.DB, p Panel) error {
	if err := p.Validate(); err != nil {
		return err
	}
	return saveJSON(ctx, db, PanelKey, p)
}

// MaxExceptions : nombre maximal d'exceptions.
const MaxExceptions = 100

// maxNote : longueur maximale de la note d'une exception (caractères).
const maxNote = 100

// Exception : adresse ou réseau jamais bloqué, avec une note facultative.
type Exception struct {
	Prefix netip.Prefix
	Note   string
}

// exceptionJSON : forme enregistrée d'une exception.
type exceptionJSON struct {
	Address string `json:"address"`
	Note    string `json:"note,omitempty"`
}

// Address : forme affichée, sans « /32 » ni « /128 » pour une adresse seule.
func (e Exception) Address() string { return FormatPrefix(e.Prefix) }

// FormatPrefix écrit p sans longueur de préfixe pour une adresse seule.
func FormatPrefix(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// ParseAddress lit une adresse IPv4 ou IPv6, ou un réseau, sous forme canonique : adresse
// IPv4 dans IPv6 ramenée à IPv4, réseau ramené à son adresse de début (« 203.0.113.7/24 » →
// « 203.0.113.0/24 »). Refusés : zone IPv6 (« fe80::1%eth0 »), noms d'hôte, espaces internes,
// réseaux plus larges que /8 (IPv4) ou /32 (IPv6), qui feraient d'un coup échapper des pans
// entiers d'Internet à la protection ; boucle locale et adresse indéterminée (127.0.0.0/8,
// ::1, 0.0.0.0, ::) : tous les processus du serveur, ceux des sites compris, partagent
// 127.0.0.1, et l'exempter ôtait toute limite aux essais faits depuis un site (G-401).
func ParseAddress(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsFunc(s, unicode.IsSpace) {
		return netip.Prefix{}, ErrAddress
	}
	var p netip.Prefix
	if strings.Contains(s, "/") {
		pp, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, ErrAddress
		}
		a, bits := pp.Addr(), pp.Bits()
		if a.Is4In6() {
			if bits < 96 {
				return netip.Prefix{}, ErrAddress
			}
			a, bits = a.Unmap(), bits-96
		}
		p = netip.PrefixFrom(a, bits).Masked()
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, ErrAddress
		}
		a = a.Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) {
		return netip.Prefix{}, ErrNetworkWide
	}
	if a := p.Addr(); a.IsLoopback() || a.IsUnspecified() || p.Contains(netip.IPv6Loopback()) {
		return netip.Prefix{}, ErrLocal
	}
	return p, nil
}

// IsLocal indique si ip est une adresse de la boucle locale (jamais proposée comme exception).
func IsLocal(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Unmap().IsLoopback()
}

// ParseNote contrôle la note : 100 caractères au plus, sans caractère de contrôle.
func ParseNote(s string) (string, error) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > maxNote || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return "", ErrNote
	}
	return s, nil
}

// LoadExceptions lit la liste des exceptions (vide si la clé est absente). Une entrée
// illisible est ignorée et signalée par l'erreur renvoyée avec le reste de la liste.
func LoadExceptions(ctx context.Context, db *store.DB) ([]Exception, error) {
	raw, err := store.ConfigValue(ctx, db, ExceptionsKey)
	if err != nil || raw == "" {
		return nil, err
	}
	var items []exceptionJSON
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return nil, fmt.Errorf("exceptions de Login Protection illisibles : %w", err)
	}
	out := make([]Exception, 0, len(items))
	var bad error
	for _, it := range items {
		p, perr := ParseAddress(it.Address)
		note, nerr := ParseNote(it.Note)
		if perr != nil || nerr != nil {
			bad = fmt.Errorf("exception de Login Protection ignorée : %q", it.Address)
			continue
		}
		out = append(out, Exception{Prefix: p, Note: note})
	}
	return out, bad
}

// CheckException refuse un préfixe que ParseAddress refuserait (boucle locale, réseau trop
// large), d'où qu'il vienne : la page Adresses bloquées ne passe pas par une saisie (ARC2-072).
func CheckException(p netip.Prefix) error {
	if !p.IsValid() {
		return ErrAddress
	}
	_, err := ParseAddress(p.String())
	return err
}

// CanExempt indique si l'adresse ou le réseau s peut devenir une exception.
func CanExempt(s string) bool {
	_, err := ParseAddress(s)
	return err == nil
}

// AddException ajoute e à la liste (copie) : refus d'une adresse interdite (CheckException),
// d'un doublon exact et au-delà de MaxExceptions.
func AddException(list []Exception, e Exception) ([]Exception, error) {
	if err := CheckException(e.Prefix); err != nil {
		return list, err
	}
	for _, x := range list {
		if x.Prefix == e.Prefix {
			return list, ErrDuplicate
		}
	}
	if len(list) >= MaxExceptions {
		return list, ErrTooMany
	}
	return append(append([]Exception(nil), list...), e), nil
}

// RemoveException retire l'exception p de la liste (copie) ; false si elle n'y était pas.
func RemoveException(list []Exception, p netip.Prefix) ([]Exception, bool) {
	out := make([]Exception, 0, len(list))
	found := false
	for _, x := range list {
		if x.Prefix == p {
			found = true
			continue
		}
		out = append(out, x)
	}
	return out, found
}

// SaveExceptions enregistre la liste entière.
func SaveExceptions(ctx context.Context, db *store.DB, list []Exception) error {
	if len(list) > MaxExceptions {
		return ErrTooMany
	}
	items := make([]exceptionJSON, len(list))
	for i, e := range list {
		items[i] = exceptionJSON{Address: e.Prefix.String(), Note: e.Note}
	}
	return saveJSON(ctx, db, ExceptionsKey, items)
}

// Covers indique si l'adresse ip est couverte par l'une des exceptions.
func Covers(list []Exception, ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	for _, e := range list {
		if e.Prefix.Contains(a) {
			return true
		}
	}
	return false
}

// Set : exceptions en vigueur dans le processus du panneau, lues à chaque tentative de
// connexion (account.Service.Exempt).
type Set struct {
	mu   sync.RWMutex
	list []Exception
}

// Replace remplace la liste en vigueur.
func (s *Set) Replace(list []Exception) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append([]Exception(nil), list...)
}

// Contains indique si ip est une exception.
func (s *Set) Contains(ip string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Covers(s.list, ip)
}

// Load lit les réglages et les applique au limiteur et aux exceptions du panneau (démarrage).
// En cas d'erreur, les valeurs par défaut (et les exceptions lisibles) sont appliquées quand
// même : l'erreur sert seulement à le signaler.
func Load(ctx context.Context, db *store.DB, l *auth.Limiter, set *Set) error {
	p, perr := LoadPanel(ctx, db)
	p.Apply(l)
	list, eerr := LoadExceptions(ctx, db)
	if set != nil {
		set.Replace(list)
	}
	return errors.Join(perr, eerr)
}

// saveJSON écrit la valeur v en JSON sous la clé key.
func saveJSON(ctx context.Context, db *store.DB, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, key, string(b))
	return err
}

// editMu : une seule modification de la liste des exceptions à la fois dans le processus
// (lecture, changement, écriture).
var editMu sync.Mutex

// UpdateExceptions lit la liste, la passe à change, enregistre le résultat et le renvoie.
// Une erreur de change annule l'écriture.
func UpdateExceptions(ctx context.Context, db *store.DB, change func([]Exception) ([]Exception, error)) ([]Exception, error) {
	editMu.Lock()
	defer editMu.Unlock()
	list, err := LoadExceptions(ctx, db)
	if err != nil && list == nil {
		return nil, err
	}
	next, err := change(list)
	if err != nil {
		return list, err
	}
	if err := SaveExceptions(ctx, db, next); err != nil {
		return list, err
	}
	return next, nil
}
