// Package session gère les sessions web côté serveur (table w3panel_session) et les
// jetons CSRF qui en dépendent.
//
// Différences avec le PHP (sessions fichiers, cookie « wpanel ») : identifiant de
// 256 bits stocké haché, expiration d'inactivité (24 h, durée effective du ramasse-miettes
// PHP) et expiration absolue (7 jours, absente du PHP), rotation de l'identifiant à la
// connexion et à la validation MFA. Les sessions ne sont plus partagées avec un autre
// programme (le PHP les partageait avec phpMyAdmin et le gestionnaire de fichiers).
//
// Session anonyme (aucun utilisateur, audit AM-11) : rien n'est écrit en base. Son contenu
// (clé CSRF du formulaire de connexion, adresse de retour, messages) est scellé dans le
// cookie (AES-256-GCM, clé dérivée de APP_SECRET) ; il passe en base, sous un nouvel
// identifiant, dès qu'un utilisateur s'y rattache. Avant, chaque visite anonyme de /login
// écrivait une ligne : environ 4 millions par jour depuis un seul client, gardées 2 jours.
package session

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"w3panel/internal/store"
)

// CookieName est le nom du cookie de session en HTTP (développement local) et le nom d'avant
// G-205 (le PHP utilisait « wpanel ») ; il reste la donnée associée du scellement des sessions
// anonymes, pour que leur contenu ne dépende pas du nom du cookie.
const CookieName = "w3panel_session"

// HostCookieName : nom du cookie en HTTPS (G-205, AG-11). Le préfixe __Host- oblige le
// navigateur à n'accepter qu'un cookie Secure, sans Domain, de chemin « / », posé par le panneau
// lui-même : un site voisin du même domaine ne peut plus imposer sa session au panneau
// (« cookie tossing »).
const HostCookieName = "__Host-" + CookieName

// Name : nom du cookie de session ; avec le préfixe __Host- en HTTPS.
func Name(secure bool) string {
	if secure {
		return HostCookieName
	}
	return CookieName
}

// Durées par défaut.
const (
	DefaultIdle     = 24 * time.Hour
	DefaultAbsolute = 7 * 24 * time.Hour
	// Intervalle minimal entre deux mises à jour de last_seen_at (limite les écritures).
	touchInterval = time.Minute
)

// Flash est un message affiché une fois (lu puis effacé).
type Flash struct {
	Type    string `json:"type"` // success, danger, warning, info
	Message string `json:"message"`
}

// Data est le contenu sérialisé d'une session.
type Data struct {
	UserID int64 `json:"uid,omitempty"`
	// MFAPending : mot de passe vérifié, code TOTP attendu ; aucun accès hors /login/mfa.
	MFAPending bool              `json:"mfa_pending,omitempty"`
	CSRFKey    string            `json:"csrf"`
	Locale     string            `json:"locale,omitempty"`
	Flashes    []Flash           `json:"flashes,omitempty"`
	Values     map[string]string `json:"values,omitempty"`
}

// Session est une session chargée.
type Session struct {
	Data
	id       string // valeur du cookie (jamais stockée en clair)
	created  time.Time
	lastSeen time.Time
	dirty    bool
	isNew    bool
	// fromCookie : session anonyme relue depuis son cookie scellé (absente de la base).
	fromCookie bool
}

// Authenticated indique un utilisateur connecté, MFA validée le cas échéant.
func (s *Session) Authenticated() bool { return s.UserID != 0 && !s.MFAPending }

// MarkDirty signale une modification à enregistrer.
func (s *Session) MarkDirty() { s.dirty = true }

// AddFlash ajoute un message à afficher à la prochaine page.
func (s *Session) AddFlash(typ, msg string) {
	s.Flashes = append(s.Flashes, Flash{typ, msg})
	s.dirty = true
}

// TakeFlashes renvoie et efface les messages.
func (s *Session) TakeFlashes() []Flash {
	f := s.Flashes
	if len(f) > 0 {
		s.Flashes = nil
		s.dirty = true
	}
	return f
}

// CSRFToken renvoie le jeton CSRF de l'identifiant id (nom du formulaire,
// « authenticate », etc.) : HMAC-SHA256 de id sous la clé CSRF de la session.
func (s *Session) CSRFToken(id string) string {
	// Un jeton affiché doit pouvoir être vérifié à la requête suivante : la session
	// neuve est donc enregistrée.
	if s.isNew {
		s.dirty = true
	}
	key, _ := base64.RawURLEncoding.DecodeString(s.CSRFKey)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// ValidCSRF compare un jeton reçu (temps constant).
func (s *Session) ValidCSRF(id, token string) bool {
	if token == "" || s.CSRFKey == "" {
		return false
	}
	return hmac.Equal([]byte(s.CSRFToken(id)), []byte(token))
}

// randomToken tire un jeton aléatoire (32 octets, base64 URL).
func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// hashID renvoie l'empreinte SHA-256 de l'identifiant de session (seule stockée en base).
func hashID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// Store persiste les sessions dans SQLite (sessions d'un utilisateur) ou dans un cookie
// scellé (sessions anonymes).
type Store struct {
	DB       *store.DB
	Idle     time.Duration
	Absolute time.Duration
	Now      func() time.Time

	// anonKey : clé AES-256 des cookies de session anonyme (SetSecret) ; tirée au hasard au
	// premier usage si elle n'est pas fixée (tests, outils), les cookies anonymes ne
	// survivent alors pas à un redémarrage.
	anonKey  []byte
	anonOnce sync.Once
}

// SetSecret dérive la clé des cookies de session anonyme du secret applicatif : les
// formulaires de connexion ouverts restent valides après un redémarrage du panneau.
func (st *Store) SetSecret(appSecret []byte) {
	sum := sha256.Sum256(append([]byte("w3panel/session/anonyme/v1\x00"), appSecret...))
	st.anonKey = sum[:]
}

// sealer renvoie le chiffrement authentifié des cookies anonymes.
func (st *Store) sealer() (cipher.AEAD, error) {
	st.anonOnce.Do(func() {
		if st.anonKey == nil {
			k := make([]byte, 32)
			if _, err := rand.Read(k); err == nil {
				st.anonKey = k
			}
		}
	})
	if len(st.anonKey) != 32 {
		return nil, errors.New("clé des sessions anonymes indisponible")
	}
	block, err := aes.NewCipher(st.anonKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Cookie de session anonyme : « a. » + base64url(nonce || contenu chiffré). Les
// identifiants de session en base (43 caractères base64url) ne contiennent jamais de point.
const (
	anonPrefix = "a."
	// maxAnonCookie : taille maximale d'un cookie anonyme (les navigateurs refusent au-delà
	// de 4 096 octets, nom et attributs compris).
	maxAnonCookie = 3800
)

// anonPayload : contenu scellé d'une session anonyme.
type anonPayload struct {
	Data     Data  `json:"d"`
	Created  int64 `json:"c"`
	LastSeen int64 `json:"s"`
}

// seal produit la valeur du cookie d'une session anonyme. Si elle dépasse maxAnonCookie,
// les valeurs (adresse de retour…) puis les messages sont abandonnés.
func (st *Store) seal(s *Session) (string, error) {
	aead, err := st.sealer()
	if err != nil {
		return "", err
	}
	data := s.Data
	for attempt := 0; ; attempt++ {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false) // « & » des adresses gardé tel quel : cookie plus court
		if err := enc.Encode(anonPayload{Data: data, Created: s.created.Unix(), LastSeen: s.lastSeen.Unix()}); err != nil {
			return "", err
		}
		nonce := make([]byte, aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return "", err
		}
		sealed := aead.Seal(nonce, nonce, buf.Bytes(), []byte(CookieName))
		value := anonPrefix + base64.RawURLEncoding.EncodeToString(sealed)
		switch {
		case len(value) <= maxAnonCookie:
			return value, nil
		case attempt == 0:
			data.Values = nil
		case attempt == 1:
			data.Flashes = nil
		default:
			return "", errors.New("session anonyme trop volumineuse")
		}
	}
}

// openAnonymous relit un cookie de session anonyme ; nil s'il est altéré, illisible ou
// expiré.
func (st *Store) openAnonymous(value string) *Session {
	if len(value) > maxAnonCookie {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, anonPrefix))
	if err != nil {
		return nil
	}
	aead, err := st.sealer()
	if err != nil || len(raw) < aead.NonceSize() {
		return nil
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(CookieName))
	if err != nil {
		return nil
	}
	var p anonPayload
	if json.Unmarshal(plain, &p) != nil || p.Data.UserID != 0 || p.Data.CSRFKey == "" {
		return nil
	}
	now := st.Now()
	s := &Session{Data: p.Data, created: time.Unix(p.Created, 0), lastSeen: time.Unix(p.LastSeen, 0), fromCookie: true}
	if now.Sub(s.lastSeen) > st.Idle || now.Sub(s.created) > st.Absolute {
		return nil
	}
	// Identifiant jamais enregistré : seulement pour Rotate et Commit.
	if s.id, err = randomToken(); err != nil {
		return nil
	}
	if now.Sub(s.lastSeen) >= touchInterval {
		s.lastSeen = now
		s.dirty = true
	}
	return s
}

// Commit enregistre la session à la fin d'une requête et renvoie le cookie à poser (nil :
// cookie inchangé). Session anonyme : contenu scellé dans le cookie, aucune écriture en base
// (une ancienne ligne anonyme est supprimée). Session d'un utilisateur : en base ; une
// session anonyme qui reçoit un utilisateur sans passer par Rotate en reçoit un nouvel
// identifiant (jamais celui du cookie anonyme).
func (st *Store) Commit(ctx context.Context, s *Session, secure bool) (*http.Cookie, error) {
	if !s.dirty {
		return nil, nil
	}
	if s.UserID == 0 {
		if !s.isNew && !s.fromCookie {
			// Ligne anonyme écrite par une version antérieure : remplacée par le cookie.
			if _, err := st.DB.ExecContext(ctx, `DELETE FROM w3panel_session WHERE id_hash = ?`, hashID(s.id)); err != nil {
				return nil, fmt.Errorf("écriture de session : %w", err)
			}
		}
		value, err := st.seal(s)
		if err != nil {
			return nil, fmt.Errorf("écriture de session : %w", err)
		}
		s.dirty, s.isNew, s.fromCookie = false, false, true
		return &http.Cookie{Name: Name(secure), Value: value, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode}, nil
	}
	if s.fromCookie {
		if err := st.Rotate(ctx, s); err != nil {
			return nil, err
		}
	}
	wasNew := s.isNew
	if err := st.Save(ctx, s); err != nil {
		return nil, err
	}
	if wasNew {
		return s.Cookie(secure), nil
	}
	return nil, nil
}

// NewStore renvoie un Store aux durées par défaut.
func NewStore(db *store.DB) *Store {
	return &Store{DB: db, Idle: DefaultIdle, Absolute: DefaultAbsolute, Now: time.Now}
}

// New crée une session vide (non enregistrée tant qu'elle n'est pas modifiée).
func (st *Store) New() (*Session, error) {
	id, err := randomToken()
	if err != nil {
		return nil, err
	}
	key, err := randomToken()
	if err != nil {
		return nil, err
	}
	now := st.Now()
	return &Session{Data: Data{CSRFKey: key}, id: id, created: now, lastSeen: now, isNew: true}, nil
}

// Load renvoie la session du cookie, ou nil si elle est inconnue ou expirée (une session
// expirée est supprimée).
func (st *Store) Load(ctx context.Context, id string) (*Session, error) {
	if strings.HasPrefix(id, anonPrefix) {
		return st.openAnonymous(id), nil
	}
	if len(id) != 43 { // 32 octets en base64url sans remplissage
		return nil, nil
	}
	var raw string
	var created, seen int64
	err := st.DB.QueryRowContext(ctx, `SELECT data, created_at, last_seen_at FROM w3panel_session WHERE id_hash = ?`, hashID(id)).
		Scan(&raw, &created, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("lecture de session : %w", err)
	}
	now := st.Now()
	s := &Session{id: id, created: time.Unix(created, 0), lastSeen: time.Unix(seen, 0)}
	if now.Sub(s.lastSeen) > st.Idle || now.Sub(s.created) > st.Absolute {
		_, _ = st.DB.ExecContext(ctx, `DELETE FROM w3panel_session WHERE id_hash = ?`, hashID(id))
		return nil, nil
	}
	if err := json.Unmarshal([]byte(raw), &s.Data); err != nil {
		return nil, nil // contenu illisible : session abandonnée
	}
	if now.Sub(s.lastSeen) >= touchInterval {
		s.lastSeen = now
		s.dirty = true
	}
	return s, nil
}

// Save enregistre la session si elle a changé.
func (st *Store) Save(ctx context.Context, s *Session) error {
	if !s.dirty {
		return nil
	}
	raw, err := json.Marshal(s.Data)
	if err != nil {
		return err
	}
	if s.isNew {
		_, err = st.DB.ExecContext(ctx, `INSERT INTO w3panel_session (id_hash, data, created_at, last_seen_at) VALUES (?, ?, ?, ?)`,
			hashID(s.id), string(raw), s.created.Unix(), s.lastSeen.Unix())
		if err != nil {
			return fmt.Errorf("écriture de session : %w", err)
		}
		s.dirty, s.isNew = false, false
		return nil
	}
	// Session chargée : mise à jour seulement. Si elle a été supprimée entre-temps
	// (déconnexion, changement de mot de passe, DestroyOthers), elle n'est pas recréée :
	// l'ancienne requête INSERT … ON CONFLICT la faisait revenir (audit AM-3).
	if _, err = st.DB.ExecContext(ctx, `UPDATE w3panel_session SET data = ?, last_seen_at = ? WHERE id_hash = ?`,
		string(raw), s.lastSeen.Unix(), hashID(s.id)); err != nil {
		return fmt.Errorf("écriture de session : %w", err)
	}
	s.dirty = false
	return nil
}

// Rotate change l'identifiant (connexion, validation MFA) en gardant le contenu ; la
// clé CSRF est renouvelée. Protège contre la fixation de session.
func (st *Store) Rotate(ctx context.Context, s *Session) error {
	if !s.isNew && !s.fromCookie {
		if _, err := st.DB.ExecContext(ctx, `DELETE FROM w3panel_session WHERE id_hash = ?`, hashID(s.id)); err != nil {
			return fmt.Errorf("rotation de session : %w", err)
		}
	}
	id, err := randomToken()
	if err != nil {
		return err
	}
	key, err := randomToken()
	if err != nil {
		return err
	}
	s.id, s.CSRFKey, s.isNew, s.dirty, s.fromCookie = id, key, true, true, false
	s.created, s.lastSeen = st.Now(), st.Now()
	return nil
}

// Destroy supprime la session (déconnexion).
func (st *Store) Destroy(ctx context.Context, s *Session) error {
	_, err := st.DB.ExecContext(ctx, `DELETE FROM w3panel_session WHERE id_hash = ?`, hashID(s.id))
	s.Data = Data{}
	s.dirty = false
	return err
}

// DestroyOthers supprime les autres sessions de l'utilisateur (changement de mot de passe,
// activation de la double authentification) : une session volée ne survit pas à la reprise
// en main du compte. keep (la session courante) est conservée.
func (st *Store) DestroyOthers(ctx context.Context, userID int64, keep *Session) (int64, error) {
	res, err := st.DB.ExecContext(ctx, `DELETE FROM w3panel_session WHERE json_extract(data, '$.uid') = ? AND id_hash <> ?`, userID, hashID(keep.id))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DestroyAll supprime toutes les sessions de l'utilisateur (mot de passe changé ou compte
// désactivé par l'API REST, qui n'a pas de session à garder).
func (st *Store) DestroyAll(ctx context.Context, userID int64) (int64, error) {
	res, err := st.DB.ExecContext(ctx, `DELETE FROM w3panel_session WHERE json_extract(data, '$.uid') = ?`, userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CleanUp supprime les sessions inactives depuis plus de olderThan (commande
// app:clean-up:sessions, 2 jours dans le PHP) et celles qui ont dépassé l'expiration
// absolue ; renvoie le nombre de sessions supprimées.
func (st *Store) CleanUp(ctx context.Context, olderThan time.Duration) (int64, error) {
	res, err := st.DB.ExecContext(ctx, `DELETE FROM w3panel_session WHERE last_seen_at < ? OR created_at < ?`,
		st.Now().Add(-olderThan).Unix(), st.Now().Add(-st.Absolute).Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Cookie renvoie le cookie à poser pour s. secure : HTTPS (natif ou derrière un proxy TLS).
func (s *Session) Cookie(secure bool) *http.Cookie {
	return &http.Cookie{Name: Name(secure), Value: s.id, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode}
}

// ExpiredCookie efface le cookie côté navigateur.
func ExpiredCookie(secure bool) *http.Cookie {
	return &http.Cookie{Name: Name(secure), Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode}
}

// legacyCookie : cookie d'avant G-205 (« w3panel_session ») en HTTPS : value vide l'efface.
func legacyCookie(value string) *http.Cookie {
	c := &http.Cookie{Name: CookieName, Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
	if value == "" {
		c.MaxAge = -1
	}
	return c
}

// IDForTest expose l'identifiant (tests uniquement).
func (s *Session) IDForTest() string { return s.id }
