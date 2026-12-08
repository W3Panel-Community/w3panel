// Package acmedns : serveur ACME-DNS de W3Panel et son usage par le panneau (G-191).
//
// Délégation CNAME du défi DNS-01 de Let's Encrypt (demande de l'utilisateur du 22 nov. 2026) :
// chaque nom d'un certificat délègue une fois pour toutes son enregistrement
// « _acme-challenge.<nom> » par un CNAME vers « <identifiant>.<zone> » ; la zone
// (« auth.goldron.fr ») est déléguée au serveur par NS chez le registrar. Le serveur
// (cmd/w3panel-acmedns) répond aux questions DNS de cette zone seulement, et publie les
// TXT reçus par son API, compatible avec acme-dns (/register, /update, en-têtes X-Api-User et
// X-Api-Key). L'API n'écoute que sur un socket Unix ouvert au panneau. Aucune API de
// fournisseur DNS n'est utilisée.
package acmedns

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// MaxTXT : valeurs gardées par compte. Un certificat « exemple.fr » et « *.exemple.fr »
// demande deux TXT au même nom « _acme-challenge.exemple.fr » (comme acme-dns).
const MaxTXT = 2

// MaxAccounts : comptes au plus (un par nom délégué).
const MaxAccounts = 10000

// Config : zone servie. Vide : le serveur n'écoute pas en DNS.
type Config struct {
	Zone      string   `json:"zone"`      // « auth.goldron.fr », sans point final
	NS        string   `json:"ns"`        // serveur de noms de la zone, dans la zone : « ns.auth.goldron.fr »
	Addresses []string `json:"addresses"` // adresses annoncées pour NS et écoutées sur le port 53
}

// Record : valeur TXT publiée.
type Record struct {
	Value   string    `json:"value"`
	Updated time.Time `json:"updated"`
}

// Account : compte d'un nom délégué.
type Account struct {
	Username     string    `json:"username"`
	PasswordHash []byte    `json:"passwordHash"` // bcrypt
	Subdomain    string    `json:"subdomain"`
	TXT          []Record  `json:"txt"` // MaxTXT au plus, la plus récente en dernier
	Created      time.Time `json:"created"`
}

type state struct {
	Config   Config              `json:"config"`
	Accounts map[string]*Account `json:"accounts"` // par nom d'utilisateur
	Serial   uint32              `json:"serial"`   // numéro de série de la zone (SOA)
}

// Store : état du serveur, gardé dans un fichier JSON (0600) réécrit en entier à chaque
// changement (fichier temporaire puis renommage) : rien n'est perdu au redémarrage.
type Store struct {
	mu    sync.RWMutex
	path  string
	st    state
	bySub map[string]*Account
	now   func() time.Time
}

// Erreurs de l'API.
var (
	ErrBadConfig      = errors.New("configuration refusée")
	ErrUnauthorized   = errors.New("identifiants refusés")
	ErrBadTXT         = errors.New("valeur TXT refusée")
	ErrBadSubdomain   = errors.New("sous-domaine refusé")
	ErrTooManyAccount = errors.New("trop de comptes")
)

// Open lit l'état (fichier absent : état vide).
func Open(path string) (*Store, error) {
	s := &Store{path: path, now: time.Now, st: state{Accounts: map[string]*Account{}}}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &s.st); err != nil {
			return nil, fmt.Errorf("%s : %w", path, err)
		}
		if s.st.Accounts == nil {
			s.st.Accounts = map[string]*Account{}
		}
	}
	s.index()
	return s, nil
}

func (s *Store) index() {
	s.bySub = make(map[string]*Account, len(s.st.Accounts))
	for _, a := range s.st.Accounts {
		s.bySub[a.Subdomain] = a
	}
}

// save écrit l'état (verrou tenu par l'appelant).
func (s *Store) save() error {
	b, err := json.MarshalIndent(s.st, "", " ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

// bumpSerial avance le numéro de série de la zone (AAAAMMJJnn ou +1).
func (s *Store) bumpSerial() {
	t := s.now().UTC()
	day := uint32(t.Year()*1000000 + int(t.Month())*10000 + t.Day()*100)
	if s.st.Serial < day {
		s.st.Serial = day
	} else {
		s.st.Serial++
	}
}

var labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidZone : nom de domaine d'au moins deux étiquettes, en minuscules.
func ValidZone(z string) bool {
	parts := strings.Split(z, ".")
	if len(z) > 200 || len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if !labelRe.MatchString(p) {
			return false
		}
	}
	return true
}

// NormalizeConfig nettoie la configuration (minuscules, adresses triées et dédoublonnées) et
// la contrôle : zone valable, serveur de noms dans la zone, au moins une adresse IP publique.
// Zone vide : configuration vide (DNS arrêté).
func NormalizeConfig(c Config) (Config, error) {
	c.Zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.Zone)), ".")
	c.NS = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.NS)), ".")
	if c.Zone == "" {
		return Config{}, nil
	}
	if !ValidZone(c.Zone) {
		return c, fmt.Errorf("%w : zone %q", ErrBadConfig, c.Zone)
	}
	if c.NS == "" {
		c.NS = "ns." + c.Zone
	}
	if !ValidZone(c.NS) || !strings.HasSuffix(c.NS, "."+c.Zone) {
		return c, fmt.Errorf("%w : serveur de noms %q hors de la zone", ErrBadConfig, c.NS)
	}
	seen := map[string]bool{}
	var addrs []string
	for _, a := range c.Addresses {
		ip, err := netip.ParseAddr(strings.TrimSpace(a))
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return c, fmt.Errorf("%w : adresse %q (adresse IP publique attendue)", ErrBadConfig, a)
		}
		if s := ip.Unmap().String(); !seen[s] {
			seen[s] = true
			addrs = append(addrs, s)
		}
	}
	if len(addrs) == 0 {
		return c, fmt.Errorf("%w : au moins une adresse IP publique", ErrBadConfig)
	}
	sort.Strings(addrs)
	c.Addresses = addrs
	return c, nil
}

// Config renvoie la configuration.
func (s *Store) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := s.st.Config
	c.Addresses = append([]string(nil), c.Addresses...)
	return c
}

// SetConfig enregistre la configuration (NormalizeConfig) ; renvoie vrai si elle a changé.
func (s *Store) SetConfig(c Config) (bool, error) {
	c, err := NormalizeConfig(c)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.st.Config
	if cur.Zone == c.Zone && cur.NS == c.NS && strings.Join(cur.Addresses, ",") == strings.Join(c.Addresses, ",") {
		return false, nil
	}
	s.st.Config = c
	s.bumpSerial()
	return true, s.save()
}

func randomUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

// Registration : compte créé ; le mot de passe n'est rendu qu'ici.
type Registration struct {
	Username   string   `json:"username"`
	Password   string   `json:"password"`
	Subdomain  string   `json:"subdomain"`
	FullDomain string   `json:"fulldomain"`
	AllowFrom  []string `json:"allowfrom"`
}

// Register crée un compte : identifiant et sous-domaine aléatoires (UUID), mot de passe de
// 40 caractères gardé haché.
func (s *Store) Register() (Registration, error) {
	user, err := randomUUID()
	if err != nil {
		return Registration{}, err
	}
	sub, err := randomUUID()
	if err != nil {
		return Registration{}, err
	}
	pw := make([]byte, 30)
	if _, err := rand.Read(pw); err != nil {
		return Registration{}, err
	}
	password := base64.RawURLEncoding.EncodeToString(pw)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return Registration{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.st.Accounts) >= MaxAccounts {
		return Registration{}, ErrTooManyAccount
	}
	a := &Account{Username: user, PasswordHash: hash, Subdomain: sub, Created: s.now().UTC()}
	s.st.Accounts[user] = a
	s.bySub[sub] = a
	if err := s.save(); err != nil {
		delete(s.st.Accounts, user)
		delete(s.bySub, sub)
		return Registration{}, err
	}
	full := sub
	if s.st.Config.Zone != "" {
		full = sub + "." + s.st.Config.Zone
	}
	return Registration{Username: user, Password: password, Subdomain: sub, FullDomain: full, AllowFrom: []string{}}, nil
}

// txtRe : valeur d'un défi DNS-01 (empreinte SHA-256 en base64url, 43 caractères).
var txtRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// Update publie une valeur TXT pour le compte : les MaxTXT plus récentes sont gardées.
func (s *Store) Update(user, password, subdomain, txt string) error {
	if !txtRe.MatchString(txt) {
		return ErrBadTXT
	}
	s.mu.RLock()
	a := s.st.Accounts[user]
	var hash []byte
	if a != nil {
		hash = a.PasswordHash
	}
	s.mu.RUnlock()
	if a == nil {
		// Même durée qu'un mot de passe faux : rien n'indique si le compte existe.
		bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return ErrUnauthorized
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil {
		return ErrUnauthorized
	}
	if subdomain != a.Subdomain {
		return ErrBadSubdomain
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a = s.st.Accounts[user]
	if a == nil {
		return ErrUnauthorized
	}
	a.TXT = append(a.TXT, Record{Value: txt, Updated: s.now().UTC()})
	if len(a.TXT) > MaxTXT {
		a.TXT = a.TXT[len(a.TXT)-MaxTXT:]
	}
	s.bumpSerial()
	return s.save()
}

var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("w3panel-acmedns"), bcrypt.DefaultCost)

// TXT renvoie les valeurs publiées pour un sous-domaine (nil s'il est inconnu) et s'il existe.
func (s *Store) TXT(subdomain string) ([]string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a := s.bySub[subdomain]
	if a == nil {
		return nil, false
	}
	out := make([]string, 0, len(a.TXT))
	for _, r := range a.TXT {
		out = append(out, r.Value)
	}
	return out, true
}

// Serial : numéro de série de la zone.
func (s *Store) Serial() uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.Serial
}

// AccountInfo : compte vu par le panneau (sans secret).
type AccountInfo struct {
	Username  string    `json:"username"`
	Subdomain string    `json:"subdomain"`
	TXTCount  int       `json:"txtCount"`
	Updated   time.Time `json:"updated"`
	// Created : création du compte (LP-AUDIT-225 : Prune ne retire pas un compte tout juste
	// créé, dont la ligne n'est peut-être pas encore en base).
	Created time.Time `json:"created"`
}

// Accounts liste les comptes.
func (s *Store) Accounts() []AccountInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]AccountInfo, 0, len(s.st.Accounts))
	for _, a := range s.st.Accounts {
		i := AccountInfo{Username: a.Username, Subdomain: a.Subdomain, TXTCount: len(a.TXT), Created: a.Created}
		if n := len(a.TXT); n > 0 {
			i.Updated = a.TXT[n-1].Updated
		}
		out = append(out, i)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

// Delete retire un compte (site supprimé) ; inconnu : rien.
func (s *Store) Delete(user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Accounts[user]
	if a == nil {
		return nil
	}
	delete(s.st.Accounts, user)
	delete(s.bySub, a.Subdomain)
	s.bumpSerial()
	return s.save()
}
