// Package apikey gère les clés de l'API REST (decisions.md G-037) dans la base propre à
// l'API : création (secret montré une seule fois), authentification, portées, révocation.
//
// Format d'une clé : lpk_<identifiant>_<secret>. Seule l'empreinte SHA-256 du secret est
// conservée (secret aléatoire de 256 bits : un hachage lent n'apporterait rien).
package apikey

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"w3panel/internal/module"
	"w3panel/internal/store"
)

// Portées. ScopeAdmin donne toutes les autres. Elles suivent les ressources de l'API
// (docs/doc_api.md, Clés et portées ; G-160 à G-163) : sites:* pour ce qui appartient à un site (certificats, PHP,
// lecture du vhost, permissions, actions, sauvegardes du site), users:*, databases:*, jobs:* et
// host:* pour le serveur (informations, santé, mesures, services, journaux, sécurité, versions
// de PHP, lecture des modèles de vhost, sauvegardes de tous les sites). Les portées d'avant la
// refonte (ssl:*, php:*, cache:write, system:*, security:*, vhosts:read, backups:read,
// backups:write) n'existent plus : une clé qui en porte encore une la garde sans effet.
const (
	ScopeAdmin = "admin"

	ScopeSitesRead      = "sites:read"
	ScopeSitesWrite     = "sites:write"
	ScopeUsersRead      = "users:read"
	ScopeUsersWrite     = "users:write"
	ScopeDatabasesRead  = "databases:read"
	ScopeDatabasesWrite = "databases:write"
	ScopeJobsRead       = "jobs:read"
	// ScopeJobsWrite : agir sur ses tâches (annulation).
	ScopeJobsWrite = "jobs:write"
	ScopeHostRead  = "host:read"
	ScopeHostWrite = "host:write"

	// Portées sensibles, nommées à part et jamais comprises dans les autres (admin excepté).
	// ScopeVhostsWrite : directives nginx libres (vhost d'un site, modèles de vhost) ; équivaut à root.
	ScopeVhostsWrite = "vhosts:write"
	// ScopeDatabasesCredentials : identifiants maîtres du serveur SQL.
	ScopeDatabasesCredentials = "databases:credentials"
	// ScopeBackupsDownload : archive complète d'un site (fichiers et bases) ;
	// ScopeBackupsRestore : restauration, qui écrase le site (G-154, docs/doc_api.md).
	ScopeBackupsDownload = "backups:download"
	ScopeBackupsRestore  = "backups:restore"
	// ScopeEventsRead : journal d'audit du panneau et journal des requêtes de l'API (adresses IP
	// et activité de chacun).
	ScopeEventsRead = "events:read"
	// ScopeSnapshotsWrite : suppression d'un instantané de la machine (irréversible).
	ScopeSnapshotsWrite = "snapshots:write"
	// ScopeReverseProxyRead, ScopeReverseProxyWrite : routage, répartition et cache des reverse
	// proxys (G-490).
	ScopeReverseProxyRead  = "reverse-proxy:read"
	ScopeReverseProxyWrite = "reverse-proxy:write"
)

// Scopes : portées connues (ScopeAdmin compris).
var Scopes = []string{ScopeAdmin, ScopeSitesRead, ScopeSitesWrite, ScopeUsersRead, ScopeUsersWrite,
	ScopeDatabasesRead, ScopeDatabasesWrite, ScopeJobsRead, ScopeJobsWrite, ScopeHostRead, ScopeHostWrite,
	ScopeVhostsWrite, ScopeDatabasesCredentials, ScopeBackupsDownload, ScopeBackupsRestore, ScopeEventsRead, ScopeSnapshotsWrite,
	ScopeReverseProxyRead, ScopeReverseProxyWrite}

// AllScopes : portées du cœur puis celles des modules compilés (lot M0, G-332 ; module.Default).
// Une portée de module reste valable sur une clé quand son module est désactivé : ses routes
// répondent alors 404 MODULE_DISABLED.
// extra : celles des modules externes installés ; gardées sur la clé, sans effet, si le module est
// retiré.
func AllScopes(extra ...string) []string {
	return slices.Concat(Scopes, module.Default.Scopes(), extra)
}

var (
	// ErrInvalid : jeton refusé (format, clé inconnue ou révoquée, secret faux).
	ErrInvalid = errors.New("clé d'API invalide")
	// ErrExpired : jeton juste, mais clé arrivée à sa fin de validité (à renouveler : Renew).
	ErrExpired = errors.New("clé d'API expirée")
	// ErrExpiryPast : fin de validité demandée déjà passée.
	ErrExpiryPast = errors.New("la fin de validité doit être dans le futur")
	// ErrNotFound : aucune clé active de ce nom (Revoke, SetAllowedIPs).
	ErrNotFound = errors.New("clé d'API introuvable")
	nameRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	tokenRe     = regexp.MustCompile(`^lpk_([0-9a-f]{12})_([A-Za-z0-9_-]{43})$`)
)

// Key : clé enregistrée (sans secret).
type Key struct {
	ID        string
	Name      string
	Scopes    []string
	CreatedAt time.Time
	LastUsed  *time.Time
	RevokedAt *time.Time
	// AllowedIPs : adresses ou réseaux d'où la clé peut être utilisée (au moins un,
	// obligatoire depuis le 14 nov. 2026, décision de l'utilisateur).
	AllowedIPs []netip.Prefix
	// Tail : 3 derniers caractères du jeton, gardés à la création pour reconnaître la clé dans
	// la liste (G-111) ; vide pour une clé créée avant.
	Tail string
	// Description : usage de la clé, libre (G-111) ; vide si non renseignée.
	Description string
	// ExpiresAt : fin de validité (audit de l'API, API-2) ; nil : la clé n'expire pas.
	ExpiresAt *time.Time
	// UserName : utilisateur du panneau auquel la clé est rattachée (audit de l'API, API-1) : la
	// clé ne peut jamais plus que lui. Vide : clé sans utilisateur, droits d'un administrateur
	// (clés créées en ligne de commande sans --user, comme wpanelctl).
	UserName string
	// UserID : identifiant du compte du panneau (AX-3, audit du 22 nov. 2026) ; la clé suit ce
	// compte, jamais un autre qui reprendrait son nom (les identifiants ne sont pas réutilisés).
	// 0 avec un UserName : clé créée avant, rattachée à sa première utilisation (BindUser).
	UserID int64
	// AllowedHosts : noms de domaine saisis et adresses qu'ils désignaient (0.6.1) ; leurs
	// adresses sont aussi dans AllowedIPs, seules prises en compte au contrôle.
	AllowedHosts []HostEntry
	// AllowedManual : adresses et réseaux saisis à la main (G-207) ; manualKnown : colonne
	// remplie (clé enregistrée depuis G-207).
	AllowedManual []netip.Prefix
	manualKnown   bool
}

// Expired : la clé a dépassé sa fin de validité à l'instant now.
func (k *Key) Expired(now time.Time) bool { return k.ExpiresAt != nil && !now.Before(*k.ExpiresAt) }

// MaxDescription : longueur maximale (en caractères) de la description d'une clé.
const MaxDescription = 255

// ErrDescription : description trop longue ou avec des caractères de contrôle.
var ErrDescription = fmt.Errorf("description invalide : %d caractères au plus, sur une ligne", MaxDescription)

// validDescription : description sur une ligne, sans caractère de contrôle, assez courte.
func validDescription(d string) bool {
	return utf8.ValidString(d) && utf8.RuneCountInString(d) <= MaxDescription && !strings.ContainsFunc(d, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// Masked : jeton tel que montré dans la liste : préfixe et identifiant (publics), secret
// remplacé par « … » sauf ses 3 derniers caractères quand ils sont connus.
func (k *Key) Masked() string {
	return "lpk_" + k.ID + "_…" + k.Tail
}

// AllowsIP indique si la clé peut être utilisée depuis l'adresse ip (adresse du client
// telle que vue par l'API, proxys déclarés compris). Une clé sans adresse autorisée (créée
// avant que ce soit obligatoire) est refusée partout.
func (k *Key) AllowsIP(ip string) bool {
	if len(k.AllowedIPs) == 0 {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range k.AllowedIPs {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Allows indique si la clé porte la portée demandée (ou admin).
func (k *Key) Allows(scope string) bool {
	for _, s := range k.Scopes {
		if s == ScopeAdmin || s == scope {
			return true
		}
	}
	return false
}

// Store : clés dans la base de l'API.
type Store struct {
	DB  *store.DB
	Now func() time.Time
	// ExtraScopes : portées des modules externes installés, acceptées à la création.
	ExtraScopes func(ctx context.Context) ([]string, error)
}

// now renvoie l'heure courante (horloge du test si fournie).
func (s *Store) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

// Schema : tables de l'API (créées au démarrage, idempotent).
const Schema = `
CREATE TABLE IF NOT EXISTS api_key (
	id TEXT PRIMARY KEY NOT NULL,
	name TEXT NOT NULL UNIQUE,
	secret_hash TEXT NOT NULL,
	scopes TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	last_used_at DATETIME DEFAULT NULL,
	revoked_at DATETIME DEFAULT NULL,
	allowed_ips TEXT DEFAULT NULL,
	secret_tail TEXT DEFAULT NULL,
	description TEXT DEFAULT NULL,
	expires_at TEXT DEFAULT NULL,
	user_name TEXT DEFAULT NULL,
	user_id TEXT DEFAULT NULL,
	allowed_hosts TEXT DEFAULT NULL,
	allowed_manual TEXT DEFAULT NULL
);
CREATE TABLE IF NOT EXISTS api_idempotency (
	key_id TEXT NOT NULL,
	idem_key TEXT NOT NULL,
	fingerprint TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	status INTEGER NOT NULL DEFAULT 0,
	response TEXT DEFAULT NULL,
	PRIMARY KEY (key_id, idem_key)
);
CREATE INDEX IF NOT EXISTS api_idempotency_created_at ON api_idempotency (created_at);
CREATE TABLE IF NOT EXISTS api_audit (
	id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
	created_at DATETIME NOT NULL,
	key_id TEXT DEFAULT NULL,
	key_name TEXT DEFAULT NULL,
	method TEXT NOT NULL,
	path TEXT NOT NULL,
	status INTEGER NOT NULL,
	ip TEXT NOT NULL,
	duration_ms INTEGER NOT NULL,
	request_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS api_audit_created_at ON api_audit (created_at);
`

// NormalizeScopes contrôle et trie les portées ; vide ou inconnue : erreur.
func NormalizeScopes(in []string, extra ...string) ([]string, error) {
	known := map[string]bool{}
	for _, s := range AllScopes(extra...) {
		known[s] = true
	}
	set := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !known[s] {
			return nil, fmt.Errorf("portée inconnue %q (connues : %s)", s, strings.Join(AllScopes(extra...), ", "))
		}
		set[s] = true
	}
	if len(set) == 0 {
		return nil, errors.New("au moins une portée est requise")
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

// hashSecret renvoie l'empreinte SHA-256 (hexadécimale) du secret d'une clé.
func hashSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// Create enregistre une clé (nom, portées, au moins une adresse autorisée : ErrNoAllowedIP
// sinon) et renvoie le jeton complet, à transmettre une seule fois.
func (s *Store) Create(ctx context.Context, name string, scopes []string, allowedIPs []netip.Prefix) (string, *Key, error) {
	return s.CreateDescribed(ctx, name, "", scopes, allowedIPs)
}

// CreateDescribed : Create avec une description (facultative ; ErrDescription si invalide).
func (s *Store) CreateDescribed(ctx context.Context, name, description string, scopes []string, allowedIPs []netip.Prefix) (string, *Key, error) {
	return s.CreateExpiring(ctx, name, description, scopes, allowedIPs, nil)
}

// newSecret tire le secret d'un jeton et rend aussi ses 3 derniers caractères (3 sur les 43
// d'un secret de 256 bits : rien d'exploitable).
func newSecret() (secret, tail string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	secret = base64.RawURLEncoding.EncodeToString(b)
	return secret, secret[len(secret)-3:], nil
}

// expiryValue contrôle une fin de validité (nil : aucune ; passée : ErrExpiryPast) et rend sa
// valeur pour la base.
func (s *Store) expiryValue(expiresAt *time.Time) (any, *time.Time, error) {
	if expiresAt == nil {
		return nil, nil, nil
	}
	t := expiresAt.UTC().Truncate(time.Second)
	if !t.After(s.now()) {
		return nil, nil, ErrExpiryPast
	}
	return store.FormatTime(t), &t, nil
}

// CreateExpiring : CreateDescribed avec une fin de validité (nil : la clé n'expire pas).
func (s *Store) CreateExpiring(ctx context.Context, name, description string, scopes []string, allowedIPs []netip.Prefix, expiresAt *time.Time) (string, *Key, error) {
	return s.CreateForUser(ctx, name, description, "", scopes, allowedIPs, expiresAt)
}

// ErrUserName : nom d'utilisateur du panneau mal formé.
var ErrUserName = errors.New("utilisateur invalide")

// CreateForUser : CreateExpiring pour une clé rattachée à un utilisateur du panneau (userName ;
// vide : aucun), sans son identifiant : rattachée à sa première utilisation. Préférer
// CreateForUserID.
func (s *Store) CreateForUser(ctx context.Context, name, description, userName string, scopes []string, allowedIPs []netip.Prefix, expiresAt *time.Time) (string, *Key, error) {
	return s.CreateForUserID(ctx, name, description, 0, userName, scopes, allowedIPs, expiresAt)
}

// CreateForUserID : clé rattachée au compte du panneau d'identifiant userID et de nom userName
// (0 et "" : aucun, droits d'administrateur). L'existence du compte est contrôlée par
// l'appelant, puis à chaque requête.
func (s *Store) CreateForUserID(ctx context.Context, name, description string, userID int64, userName string, scopes []string, allowedIPs []netip.Prefix, expiresAt *time.Time) (string, *Key, error) {
	userName = strings.TrimSpace(userName)
	if len(userName) > 128 || strings.ContainsFunc(userName, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", nil, ErrUserName
	}
	name = strings.TrimSpace(name)
	description = strings.TrimSpace(description)
	if !validDescription(description) {
		return "", nil, ErrDescription
	}
	if !nameRe.MatchString(name) {
		return "", nil, errors.New("nom invalide : minuscules, chiffres, « . », « _ », « - », 64 caractères au plus")
	}
	var extra []string
	var err error
	if s.ExtraScopes != nil {
		if extra, err = s.ExtraScopes(ctx); err != nil {
			return "", nil, err
		}
	}
	scopes, err = NormalizeScopes(scopes, extra...)
	if err != nil {
		return "", nil, err
	}
	if len(allowedIPs) == 0 {
		return "", nil, ErrNoAllowedIP
	}
	expiry, expires, err := s.expiryValue(expiresAt)
	if err != nil {
		return "", nil, err
	}
	idb := make([]byte, 6)
	if _, err := rand.Read(idb); err != nil {
		return "", nil, err
	}
	secret, tail, err := newSecret()
	if err != nil {
		return "", nil, err
	}
	id := hex.EncodeToString(idb)
	now := s.now()
	if userName == "" {
		userID = 0
	}
	var uid any
	if userID > 0 {
		uid = strconv.FormatInt(userID, 10)
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO api_key (id, name, secret_hash, scopes, created_at, allowed_ips, secret_tail, description, expires_at, user_name, user_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, name, hashSecret(secret), strings.Join(scopes, " "), store.FormatTime(now), joinPrefixes(allowedIPs), tail, nullIfEmpty(description), expiry, nullIfEmpty(userName), uid)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return "", nil, fmt.Errorf("une clé nommée %q existe déjà", name)
		}
		return "", nil, err
	}
	return "lpk_" + id + "_" + secret, &Key{ID: id, Name: name, Scopes: scopes, CreatedAt: now.UTC().Truncate(time.Second), AllowedIPs: allowedIPs, Tail: tail,
		Description: description, ExpiresAt: expires, UserName: userName, UserID: userID}, nil
}

// BindUser rattache une clé créée sans identifiant de compte (avant AX-3) au compte userID, et
// met à jour le nom affiché ; sans effet sur une clé déjà rattachée à un autre compte.
func (s *Store) BindUser(ctx context.Context, keyID string, userID int64, userName string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE api_key SET user_id = ?, user_name = ? WHERE id = ? AND (user_id IS NULL OR user_id = ?)`,
		strconv.FormatInt(userID, 10), userName, keyID, strconv.FormatInt(userID, 10))
	return err
}

// RevokeUser révoque toutes les clés actives du compte userID (compte supprimé) en les effaçant
// (G-428) ; rend leur nombre.
func (s *Store) RevokeUser(ctx context.Context, userID int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM api_key WHERE user_id = ? AND revoked_at IS NULL`, strconv.FormatInt(userID, 10))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Renew renouvelle la clé active nommée sans changer son nom, ses portées ni ses adresses : un
// nouveau secret remplace l'ancien, qui cesse aussitôt de fonctionner, et la fin de validité
// devient expiresAt (nil : aucune). Rend le nouveau jeton, à transmettre une seule fois. Une
// clé expirée se renouvelle ; une clé révoquée, non (ErrNotFound).
func (s *Store) Renew(ctx context.Context, name string, expiresAt *time.Time) (string, *Key, error) {
	expiry, _, err := s.expiryValue(expiresAt)
	if err != nil {
		return "", nil, err
	}
	rows, err := s.query(ctx, `WHERE name = ? AND revoked_at IS NULL`, strings.TrimSpace(name))
	if err != nil {
		return "", nil, err
	}
	if len(rows) == 0 {
		return "", nil, ErrNotFound
	}
	secret, tail, err := newSecret()
	if err != nil {
		return "", nil, err
	}
	id := rows[0].key.ID
	if _, err := s.DB.ExecContext(ctx, `UPDATE api_key SET secret_hash = ?, secret_tail = ?, expires_at = ? WHERE id = ? AND revoked_at IS NULL`,
		hashSecret(secret), tail, expiry, id); err != nil {
		return "", nil, err
	}
	k, _, err := s.get(ctx, id)
	if err != nil {
		return "", nil, err
	}
	return "lpk_" + id + "_" + secret, k, nil
}

// Authenticate contrôle un jeton (Verify), puis note son utilisation (MarkUsed).
// TokenID : identifiant de la clé d'un jeton bien formé (sans rien vérifier) ; false sinon.
func TokenID(token string) (string, bool) {
	m := tokenRe.FindStringSubmatch(token)
	if m == nil {
		return "", false
	}
	return m[1], true
}

func (s *Store) Authenticate(ctx context.Context, token string) (*Key, error) {
	k, err := s.Verify(ctx, token)
	if err == nil {
		s.MarkUsed(ctx, k)
	}
	return k, err
}

// Verify contrôle un jeton (temps constant sur le secret), sans rien écrire. Clé inconnue,
// révoquée ou secret faux : ErrInvalid, sans distinction. Jeton juste d'une clé expirée :
// ErrExpired (dit seulement à qui détient le bon secret).
func (s *Store) Verify(ctx context.Context, token string) (*Key, error) {
	m := tokenRe.FindStringSubmatch(token)
	if m == nil {
		return nil, ErrInvalid
	}
	k, hash, err := s.get(ctx, m[1])
	if errors.Is(err, ErrNotFound) {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(hashSecret(m[2]))) != 1 || k.RevokedAt != nil {
		return nil, ErrInvalid
	}
	if k.Expired(s.now()) {
		return nil, ErrExpired
	}
	return k, nil
}

// MarkUsed note l'utilisation d'une clé acceptée (adresse autorisée comprise, AX-33). Date
// écrite au plus une fois par minute : une écriture SQLite à chaque requête disputait le verrou
// de la base (audit AM-5).
func (s *Store) MarkUsed(ctx context.Context, k *Key) {
	if now := s.now(); k.LastUsed == nil || now.Sub(*k.LastUsed) >= time.Minute {
		_, _ = s.DB.ExecContext(ctx, `UPDATE api_key SET last_used_at = ? WHERE id = ?`, store.FormatTime(now), k.ID)
	}
}

// get charge une clé par son identifiant, avec l'empreinte de son secret.
func (s *Store) get(ctx context.Context, id string) (*Key, string, error) {
	rows, err := s.query(ctx, `WHERE id = ?`, id)
	if err != nil {
		return nil, "", err
	}
	if len(rows) == 0 {
		return nil, "", ErrNotFound
	}
	return rows[0].key, rows[0].hash, nil
}

// Active : la clé existe et n'est ni révoquée ni expirée.
func (s *Store) Active(ctx context.Context, id string) (bool, error) {
	k, _, err := s.get(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return k.RevokedAt == nil && !k.Expired(s.now()), nil
}

// keyRow est une clé lue en base, avec l'empreinte de son secret.
type keyRow struct {
	key  *Key
	hash string
}

// query charge les clés qui répondent à la condition SQL donnée.
func (s *Store) query(ctx context.Context, where string, args ...any) ([]keyRow, error) {
	rs, err := s.DB.QueryContext(ctx, `SELECT id, name, secret_hash, scopes, created_at || '', COALESCE(last_used_at || '', ''), COALESCE(revoked_at || '', ''),
		COALESCE(allowed_ips, ''), COALESCE(secret_tail, ''), COALESCE(description, ''), COALESCE(expires_at, ''), COALESCE(user_name, ''), COALESCE(user_id, ''), COALESCE(allowed_hosts, ''), allowed_manual FROM api_key `+where+` ORDER BY name`, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []keyRow
	for rs.Next() {
		var k Key
		var hash, scopes, created, used, revoked, ips, expires, uid, hosts string
		var manual sql.NullString
		if err := rs.Scan(&k.ID, &k.Name, &hash, &scopes, &created, &used, &revoked, &ips, &k.Tail, &k.Description, &expires, &k.UserName, &uid, &hosts, &manual); err != nil {
			return nil, err
		}
		k.AllowedHosts = parseHosts(hosts)
		if manual.Valid {
			k.manualKnown = true
			for _, f := range strings.Fields(manual.String) {
				if p, err := netip.ParsePrefix(f); err == nil {
					k.AllowedManual = append(k.AllowedManual, p)
				}
			}
		}
		k.UserID, _ = strconv.ParseInt(uid, 10, 64)
		if t, err := store.ParseTime(expires); err == nil {
			k.ExpiresAt = &t
		}
		for _, f := range strings.Fields(ips) {
			if p, err := netip.ParsePrefix(f); err == nil {
				k.AllowedIPs = append(k.AllowedIPs, p)
			}
		}
		k.Scopes = strings.Fields(scopes)
		k.CreatedAt, _ = store.ParseTime(created)
		if t, err := store.ParseTime(used); err == nil {
			k.LastUsed = &t
		}
		if t, err := store.ParseTime(revoked); err == nil {
			k.RevokedAt = &t
		}
		out = append(out, keyRow{&k, hash})
	}
	return out, rs.Err()
}

// List renvoie toutes les clés (révoquées comprises), par nom.
func (s *Store) List(ctx context.Context) ([]*Key, error) {
	rows, err := s.query(ctx, ``)
	if err != nil {
		return nil, err
	}
	out := make([]*Key, len(rows))
	for i, r := range rows {
		out[i] = r.key
	}
	return out, nil
}

// Revoke révoque la clé nommée en l'effaçant (G-428 : une clé révoquée n'est plus affichée et son
// nom redevient libre ; la trace reste dans le journal d'audit et celui des requêtes, qui recopient
// son nom) ; ErrNotFound si aucune clé active ne porte ce nom. Les clés révoquées avant G-428
// gardent leur ligne (revoked_at).
func (s *Store) Revoke(ctx context.Context, name string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM api_key WHERE name = ? AND revoked_at IS NULL`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Migrate crée les tables de l'API, et ajoute aux bases plus anciennes les colonnes
// allowed_ips (adresses autorisées par clé), secret_tail (fin du jeton) et description (G-111).
func Migrate(ctx context.Context, db *store.DB) error {
	if _, err := db.ExecContext(ctx, Schema); err != nil {
		return err
	}
	for _, col := range []string{"allowed_ips", "secret_tail", "description", "expires_at", "user_name", "user_id", "allowed_hosts", "allowed_manual"} {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('api_key') WHERE name = ?`, col).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := db.ExecContext(ctx, `ALTER TABLE api_key ADD COLUMN `+col+` TEXT DEFAULT NULL`); err != nil {
				return err
			}
		}
	}
	return nil
}

// ErrNoAllowedIP : aucune adresse autorisée (obligatoire pour toute clé).
var ErrNoAllowedIP = errors.New("au moins une adresse IP ou un réseau autorisé est obligatoire")

// MaxAllowedIPs : nombre maximal d'adresses ou de réseaux autorisés par clé.
const MaxAllowedIPs = 32

// Préfixes les plus larges acceptés pour les adresses autorisées d'une clé (AX-34).
const (
	minAllowedBitsV4 = 8
	minAllowedBitsV6 = 16
)

// ParseAllowedIPs lit des adresses ou réseaux (CIDR), séparés par des virgules, espaces ou
// retours à la ligne ; ils sont normalisés (réseau masqué, adresse seule en /32 ou /128),
// sans doublon. 0.0.0.0/0 et ::/0 (toutes les adresses) sont refusés : la restriction est
// obligatoire. Le résultat peut être vide : Create et SetAllowedIPs le refusent.
func ParseAllowedIPs(raw string) ([]netip.Prefix, error) {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, f := range fields {
		var p netip.Prefix
		if a, err := netip.ParseAddr(f); err == nil {
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		} else if q, err := netip.ParsePrefix(f); err == nil {
			bits := q.Bits()
			if q.Addr().Is4In6() {
				// Réseau IPv4 écrit en IPv6 (::ffff:a.b.c.d/n) : n compte les 96 bits du préfixe
				// ::ffff:0:0 ; en dessous, ce n'est plus un réseau IPv4 (AX-34).
				bits -= 96
			}
			p = netip.PrefixFrom(q.Addr().Unmap(), bits).Masked()
		} else {
			return nil, fmt.Errorf("adresse ou réseau invalide : %q", f)
		}
		if !p.IsValid() {
			return nil, fmt.Errorf("adresse ou réseau invalide : %q", f)
		}
		// Réseaux trop larges refusés, pas seulement /0 : 0.0.0.0/1 et 128.0.0.0/1 ouvraient
		// aussi tout Internet (AX-34).
		if min := map[bool]int{true: minAllowedBitsV4, false: minAllowedBitsV6}[p.Addr().Is4()]; p.Bits() < min {
			return nil, fmt.Errorf("%q est trop large : /%d au moins en IPv%s ; indiquer des adresses ou des réseaux précis", f, min, map[bool]string{true: "4", false: "6"}[p.Addr().Is4()])
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > MaxAllowedIPs {
		return nil, fmt.Errorf("au plus %d adresses ou réseaux", MaxAllowedIPs)
	}
	return out, nil
}

// SetAllowedIPs remplace les adresses autorisées de la clé nommée, sans nom de domaine (voir
// SetAllowed) ; non révoquée, ErrNotFound sinon ; au moins une (ErrNoAllowedIP).
func (s *Store) SetAllowedIPs(ctx context.Context, name string, prefixes []netip.Prefix) error {
	return s.SetAllowed(ctx, name, prefixes, nil)
}

// joinPrefixes écrit les réseaux pour la base, séparés par des espaces.
func joinPrefixes(prefixes []netip.Prefix) string {
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, " ")
}

// FormatAllowedIPs écrit les adresses autorisées, séparées par des virgules (adresse seule
// sans /32 ni /128).
func FormatAllowedIPs(prefixes []netip.Prefix) string {
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		if p.IsSingleIP() {
			parts[i] = p.Addr().String()
		} else {
			parts[i] = p.String()
		}
	}
	return strings.Join(parts, ", ")
}

// LoopbackOnly : la clé n'accepte que des requêtes du serveur lui-même (127.0.0.0/8, ::1).
// Tout compte du serveur (PHP des sites compris) joint l'API depuis cette adresse : le secret de
// la clé est alors sa seule protection (G-277, constats API N-05 à N-12 du lot 6) ; le panneau le dit.
func LoopbackOnly(prefixes []netip.Prefix) bool {
	if len(prefixes) == 0 {
		return false
	}
	for _, p := range prefixes {
		a, bits := p.Addr(), p.Bits()
		if a.Is4In6() {
			a, bits = a.Unmap(), bits-96
		}
		// Réseau entièrement en boucle locale : dans 127.0.0.0/8, ou ::1 seul.
		if !a.IsLoopback() || (a.Is4() && bits < 8) || (a.Is6() && bits < 128) {
			return false
		}
	}
	return true
}

// nullIfEmpty : NULL pour une chaîne vide.
func nullIfEmpty(v string) any {
	if v == "" {
		return nil
	}
	return v
}
