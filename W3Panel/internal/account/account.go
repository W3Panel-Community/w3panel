// Package account : comptes du panneau (table user), connexion, MFA et journal d'audit.
// Cas d'usage partagés par le web et la CLI.
package account

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"w3panel/internal/addrkey"
	"w3panel/internal/auth"
	"w3panel/internal/secret"
	"w3panel/internal/store"
)

// Rôles, un seul par utilisateur.
const (
	RoleAdmin       = "ROLE_ADMIN"
	RoleSiteManager = "ROLE_SITE_MANAGER"
	RoleUser        = "ROLE_USER"
)

// User est une ligne de la table user.
type User struct {
	ID         int64
	UserName   string
	FirstName  string
	LastName   string
	Email      string
	Password   string // hachage
	Role       string
	MFA        bool
	MFASecret  string // tel qu'enregistré : chiffré (secret.Seal), ou en clair avant ; ouvert par VerifyMFA seulement
	Active     bool
	TimezoneID sql.NullInt64
}

// IsAdmin indique ROLE_ADMIN.
func (u *User) IsAdmin() bool { return u.Role == RoleAdmin }

// SeesAllSites : ROLE_ADMIN et ROLE_SITE_MANAGER voient tous les sites ; ROLE_USER
// seulement ceux de user_sites.
func (u *User) SeesAllSites() bool { return u.Role == RoleAdmin || u.Role == RoleSiteManager }

// CanDeleteSites : supprimer un site est réservé aux administrateurs et aux gestionnaires de
// sites, ceux qui peuvent aussi en créer (G-213, AG-31 : choix de l'utilisateur du 23 nov.
// 2026). Le rôle Utilisateur gère ses sites sans pouvoir les supprimer, dans le panneau comme
// dans l'API.
func (u *User) CanDeleteSites() bool {
	return u != nil && (u.Role == RoleAdmin || u.Role == RoleSiteManager)
}

const userColumns = `id, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status, timezone_id`

// scanUser lit un utilisateur depuis une ligne de résultat.
func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.UserName, &u.FirstName, &u.LastName, &u.Email, &u.Password, &u.Role, &u.MFA, &u.MFASecret, &u.Active, &u.TimezoneID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &u, err
}

// Repo accède aux comptes.
type Repo struct{ DB *store.DB }

// ByUserName renvoie l'utilisateur (comparaison exacte, casse comprise) ou nil.
func (r Repo) ByUserName(ctx context.Context, name string) (*User, error) {
	return scanUser(r.DB.QueryRowContext(ctx, `SELECT `+userColumns+` FROM user WHERE user_name = ?`, name))
}

// ByID renvoie l'utilisateur ou nil.
func (r Repo) ByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(r.DB.QueryRowContext(ctx, `SELECT `+userColumns+` FROM user WHERE id = ?`, id))
}

// Count renvoie le nombre d'utilisateurs (table vide → création du premier admin).
func (r Repo) Count(ctx context.Context) (int, error) {
	var n int
	err := r.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user`).Scan(&n)
	return n, err
}

// SetPasswordHash remplace le hachage du mot de passe.
func (r Repo) SetPasswordHash(ctx context.Context, id int64, hash string, now time.Time) error {
	_, err := r.DB.ExecContext(ctx, `UPDATE user SET password = ?, updated_at = ? WHERE id = ?`, hash, store.FormatTime(now), id)
	return err
}

// Event est une entrée du journal d'audit (table event).
type Event struct {
	Name      string // nom d'événement (LOGIN, ADMIN_USER_ADD…)
	UserName  string
	UserRole  string
	Data      map[string]any
	IP        string
	UserAgent string
	Time      time.Time
}

// EventLogin : connexion réussie.
const EventLogin = "LOGIN"

// Actions d'un utilisateur sur son propre compte (G-271, LP-AUDIT-162). Les mêmes actions
// faites par un administrateur, la CLI ou l'API sur un autre compte s'inscrivent en
// ADMIN_USER_UPDATE (« password »: « changed », « mfa »: 0).
const (
	EventUserPasswordChange = "USER_PASSWORD_CHANGE"
	EventUserEmailChange    = "USER_EMAIL_CHANGE"
	EventUserMFAEnable      = "USER_MFA_ENABLE"
	EventUserMFADisable     = "USER_MFA_DISABLE"
)

// RecordEvent écrit l'événement : event_data en JSON, NULL si vide ;
// IP et User-Agent NULL si absents. L'écriture ne suit pas l'annulation du contexte (G-271,
// LP-AUDIT-162) : un client qui coupe après l'action ne doit pas effacer sa trace. Elle est
// bornée à 10 s (base verrouillée).
func RecordEvent(ctx context.Context, db *store.DB, e Event) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	var data, ip, ua any
	if len(e.Data) > 0 {
		raw, err := json.Marshal(e.Data)
		if err != nil {
			return err
		}
		data = string(raw)
	}
	if e.IP != "" {
		ip = e.IP
	}
	if e.UserAgent != "" {
		ua = e.UserAgent
	}
	_, err := db.ExecContext(ctx, `INSERT INTO event (created_at, user_name, user_role, event_name, event_data, source_ip_address, user_agent)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, store.FormatTime(e.Time), e.UserName, e.UserRole, e.Name, data, ip, ua)
	if err != nil {
		return fmt.Errorf("journal d'audit : %w", err)
	}
	return nil
}

// Erreurs de connexion. ErrBadCredentials ne distingue pas compte inconnu, désactivé ou
// mauvais mot de passe (comme UserProvider du PHP).
var (
	ErrBadCredentials = errors.New("Invalid credentials.")
	ErrThrottled      = errors.New("Too many failed login attempts, please try again in 15 minutes.")
	ErrBadMFACode     = errors.New("This value is not valid.")
)

// Empreinte comparée quand le compte n'existe pas ou est désactivé : même durée de calcul
// qu'un vrai compte, pour ne pas révéler les comptes par le temps de réponse. Argon2id avec
// les paramètres de auth.HashPassword (audit AF-20 : l'ancienne empreinte bcrypt de coût 13
// prenait 0,70 s contre 0,26 s pour un vrai compte en Argon2id). Mot de passe aléatoire,
// jamais conservé. TestDummyHashMatchesPasswordParameters vérifie que les paramètres
// suivent ceux de HashPassword ; une empreinte mal formée échouerait immédiatement.
const dummyHash = "$argon2id$v=19$m=65536,t=4,p=1$ib0IFh1Med81cdIzWd4YEg$0/vz63+mEELAeTzHs4WWV9gWc6gUCFzFhitdwu6oDT4"

// Service regroupe les cas d'usage de connexion.
type Service struct {
	DB      *store.DB
	Limiter *auth.Limiter
	Now     func() time.Time
	// Cipher : secret TOTP des comptes chiffré en base par le secret applicatif ; nil : seul un
	// secret encore en clair est lu, et la double authentification ne peut pas être activée.
	Cipher *secret.Cipher
	// Exempt : adresses jamais limitées (exceptions de Sécurité > Login Protection, G-397) ;
	// nil : aucune.
	Exempt func(ip string) bool
}

// exemptMax : échecs sur un même compte, depuis des adresses en exception, qui bloquent ce
// compte pour elles (décision du 5 déc. 2026, G-401).
const exemptMax = loginUserMax

// limitedKeys renvoie keys, ou, si l'adresse du client est une exception, la seule clé
// exempt (propre au compte visé, seuil exemptMax). Une exception n'est donc comptée ni par
// adresse ni avec les autres adresses, et aucun blocage posé depuis d'autres adresses ne
// l'arrête. Mais elle n'est pas sans limite : sans ce plafond, un code de double
// authentification se devinait depuis un réseau en exception (200 000 essais en moyenne,
// 5 par quart d'heure avant G-397).
func (s *Service) limitedKeys(c Client, keys []auth.Key, exempt string) []auth.Key {
	if s.Exempt != nil && s.Exempt(c.IP) {
		return []auth.Key{{Name: exempt, Max: exemptMax}}
	}
	return keys
}

// Client décrit l'origine d'une requête (audit, limitation).
type Client struct {
	IP        string
	UserAgent string
}

// Seuils de la limitation des connexions (audit AM-2) : 5 échecs par couple (compte,
// adresse) et par adresse bloquent 15 minutes ; un compte seul n'est bloqué qu'après
// loginUserMax échecs, toutes adresses confondues. Bloquer le compte dès 5 échecs laissait
// n'importe qui empêcher un administrateur de se connecter.
const loginUserMax = 50

// loginKeys renvoie les clés limitées d'une connexion. Le nom est haché : sa longueur
// n'est pas bornée (audit AF-2).
//
// Boucle locale (APP-5, G-375) : tous les processus de la machine, comptes des sites compris, y
// partagent 127.0.0.1 ; la clé par adresse laissait un site bloquer 15 minutes toute connexion
// locale (celle d'un administrateur qui passe par un tunnel SSH) en 5 essais. Ses échecs ne sont
// comptés que par couple (compte, adresse), et par compte toutes adresses confondues. Reconnue sur
// l'adresse réelle, avant sa réduction au /64 (addrkey.Of).
func loginKeys(userName, ip string) []auth.Key {
	user, addr := userKey(userName), addrkey.Of(ip)
	pair := auth.Key{Name: "login-user-ip:" + user + "|" + addr}
	all := auth.Key{Name: "login-user:" + user, Max: loginUserMax}
	if a, err := netip.ParseAddr(ip); err == nil && a.Unmap().IsLoopback() {
		return []auth.Key{pair, all}
	}
	return []auth.Key{pair, {Name: "login-ip:" + addr}, all}
}

// userKey : nom de compte tel qu'il entre dans une clé du limiteur (haché, de longueur fixe).
func userKey(userName string) string {
	sum := sha256.Sum256([]byte(userName))
	return hex.EncodeToString(sum[:])
}

// keyNames renvoie les noms des clés (Succeed).
func keyNames(keys []auth.Key) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = k.Name
	}
	return out
}

// Login vérifie identifiant et mot de passe. En cas de succès, l'appelant ouvre la
// session (rotation de l'identifiant) et exige le code MFA si u.MFA.
func (s *Service) Login(ctx context.Context, userName, password string, c Client) (*User, error) {
	now := s.Now()
	keys := s.limitedKeys(c, loginKeys(userName, c.IP), "exempt-login-user:"+userKey(userName))
	if !s.Limiter.Reserve(now, keys...) { // tentative comptée avant la vérification (AM-1)
		return nil, ErrThrottled
	}
	u, err := Repo{s.DB}.ByUserName(ctx, userName)
	if err != nil {
		return nil, err
	}
	hash := dummyHash
	if u != nil && u.Active {
		hash = u.Password
	}
	ok, rehash, verr := auth.VerifyPassword(hash, password)
	if u == nil || !u.Active || !ok || verr != nil {
		return nil, ErrBadCredentials // échec déjà compté par Reserve
	}
	s.Limiter.Succeed(keyNames(keys)...)
	if rehash {
		if h, err := auth.HashPassword(password); err == nil {
			if err := (Repo{s.DB}).SetPasswordHash(ctx, u.ID, h, now); err != nil {
				return nil, err
			}
		}
	}
	if err := RecordEvent(ctx, s.DB, Event{Name: EventLogin, UserName: u.UserName, UserRole: u.Role, IP: c.IP, UserAgent: c.UserAgent, Time: now}); err != nil {
		return nil, err
	}
	return u, nil
}

// VerifyMFA contrôle le code TOTP de l'utilisateur. Un code déjà utilisé est refusé
// (anti-rejeu) ; les échecs sont limités comme la connexion.
func (s *Service) VerifyMFA(ctx context.Context, userID int64, code string, c Client) error {
	now := s.Now()
	keys := s.limitedKeys(c, []auth.Key{{Name: fmt.Sprintf("mfa-user:%d", userID)}, {Name: "mfa-ip:" + addrkey.Of(c.IP)}}, fmt.Sprintf("exempt-mfa-user:%d", userID))
	if !s.Limiter.Reserve(now, keys...) { // tentative comptée avant la vérification (AM-1)
		return ErrThrottled
	}
	u, err := Repo{s.DB}.ByID(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil || !u.Active {
		return ErrBadCredentials
	}
	var last int64
	err = s.DB.QueryRowContext(ctx, `SELECT last_time_slice FROM w3panel_mfa_state WHERE user_id = ?`, userID).Scan(&last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// Secret illisible (secret applicatif changé ou absent) : connexion refusée, jamais admise
	// sans code ; « wpanelctl user:disable:mfa » en root rend l'accès.
	totp, err := secret.Open(s.Cipher, u.MFASecret)
	if err != nil {
		return fmt.Errorf("secret de double authentification du compte %q : %w", u.UserName, err)
	}
	slice, ok := auth.VerifyTOTP(totp, code, now, last)
	if !ok {
		return ErrBadMFACode // échec déjà compté par Reserve
	}
	// Enregistrement conditionnel : deux requêtes simultanées avec le même code ne
	// peuvent pas réussir toutes les deux.
	res, err := s.DB.ExecContext(ctx, `INSERT INTO w3panel_mfa_state (user_id, last_time_slice) VALUES (?, ?)
		ON CONFLICT(user_id) DO UPDATE SET last_time_slice = excluded.last_time_slice
		WHERE excluded.last_time_slice > w3panel_mfa_state.last_time_slice`, userID, slice)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrBadMFACode // code rejoué : échec déjà compté par Reserve
	}
	s.Limiter.Succeed(keyNames(keys)...)
	return nil
}

// ErrBadCurrentPassword : mot de passe actuel faux.
var ErrBadCurrentPassword = errors.New("This value should be the user's current password.")

// VerifyCurrentPassword redemande le mot de passe du compte connecté avant une action
// sensible : changement de mot de passe, désactivation de la double authentification
// (audit AF-24 : une session volée suffisait à prendre le compte). Les échecs sont limités
// comme la connexion (5 par compte et par adresse, blocage de 15 minutes).
func (s *Service) VerifyCurrentPassword(ctx context.Context, userID int64, password string, c Client) error {
	now := s.Now()
	keys := s.limitedKeys(c, []auth.Key{{Name: fmt.Sprintf("reauth-user:%d", userID)}, {Name: "reauth-ip:" + addrkey.Of(c.IP)}}, fmt.Sprintf("exempt-reauth-user:%d", userID))
	if !s.Limiter.Reserve(now, keys...) { // tentative comptée avant la vérification (AM-1)
		return ErrThrottled
	}
	u, err := Repo{s.DB}.ByID(ctx, userID)
	if err != nil {
		return err
	}
	hash := dummyHash // même durée de calcul si le compte a disparu entre-temps
	if u != nil && u.Active {
		hash = u.Password
	}
	ok, _, verr := auth.VerifyPassword(hash, password)
	if u == nil || !u.Active || !ok || verr != nil {
		return ErrBadCurrentPassword // échec déjà compté par Reserve
	}
	s.Limiter.Succeed(keyNames(keys)...)
	return nil
}

// LoggedEvent : événement du journal d'audit du panneau (table event), tel qu'il est enregistré.
type LoggedEvent struct {
	ID        int64
	Time      time.Time
	UserName  string
	Name      string
	Data      string // JSON de l'événement (vide si aucun)
	IP        string
	UserAgent string
}

// EventFilter : période (bornes comprises) et filtres facultatifs par auteur et par nom.
type EventFilter struct {
	From, To time.Time
	UserName string
	Name     string
	// Limit : nombre d'événements au plus, les plus récents (0 : aucun).
	Limit int
}

// Events lit le journal d'audit du panneau, du plus récent au plus ancien.
func Events(ctx context.Context, db *store.DB, f EventFilter) ([]LoggedEvent, error) {
	q, args := `SELECT id, created_at || '', user_name, event_name, COALESCE(event_data, ''), COALESCE(source_ip_address, ''), COALESCE(user_agent, '')
		FROM event WHERE created_at >= ? AND created_at <= ?`, []any{store.FormatTime(f.From), store.FormatTime(f.To)}
	if f.UserName != "" {
		q, args = q+` AND user_name = ?`, append(args, f.UserName)
	}
	if f.Name != "" {
		q, args = q+` AND event_name = ?`, append(args, f.Name)
	}
	rows, err := db.QueryContext(ctx, q+` ORDER BY created_at DESC, id DESC LIMIT ?`, append(args, f.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LoggedEvent{}
	for rows.Next() {
		var e LoggedEvent
		var created string
		if err := rows.Scan(&e.ID, &created, &e.UserName, &e.Name, &e.Data, &e.IP, &e.UserAgent); err != nil {
			return nil, err
		}
		e.Time, _ = store.ParseTime(created)
		out = append(out, e)
	}
	return out, rows.Err()
}
