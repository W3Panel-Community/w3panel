package mcp

// Jetons d'accès (lot M1) : « lpmcp_<identifiant public>_<secret> », secret de 256 bits tiré au
// hasard ; seule son empreinte SHA-256 est gardée, le jeton complet n'est montré qu'une fois.
// Un jeton vaut pour un site et un propriétaire ; il ne sert qu'à /mcp (il n'ouvre pas l'API).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"w3panel/internal/store"
)

const (
	tokenTable  = "w3panel_mcp_token"
	tokenPrefix = "lpmcp_"
	// maxNameLength : longueur maximale du nom d'un jeton (caractères).
	maxNameLength = 64
	// retention : un jeton révoqué ou expiré reste affiché ce temps, puis il est effacé (D7).
	retention = 90 * 24 * time.Hour
	// usedEvery : dernière utilisation écrite au plus une fois par cet intervalle.
	usedEvery = time.Minute
)

// Durations : durées de validité permises, en jours (D3) ; DefaultDays : celle proposée.
var Durations = []int{7, 30, 90, 365}

const DefaultDays = 30

// Access : ce qu'un jeton permet (G-463), fixé à la création. Outils permis : Tool.allowed.
type Access string

const (
	AccessRead  Access = "read"  // lire, ne rien changer
	AccessWrite Access = "write" // en plus, changer les fichiers du site et les lignes des bases
	AccessFull  Access = "full"  // en plus, bases, tables, utilisateurs SQL et réglages du site
)

// Accesses : accès proposés, dans l'ordre ; le premier (lecture seule) l'est d'office.
var Accesses = []Access{AccessRead, AccessWrite, AccessFull}

var tokenRe = regexp.MustCompile(`^lpmcp_([0-9a-f]{12})_([A-Za-z0-9_-]{43})$`)

// Erreurs.
var (
	ErrInvalid  = errors.New("mcp : jeton invalide")
	ErrName     = errors.New("mcp : nom de jeton invalide")
	ErrDuration = errors.New("mcp : durée invalide")
	ErrAccess   = errors.New("mcp : accès invalide")
	ErrNotFound = errors.New("mcp : jeton introuvable")
)

// Token : jeton enregistré (jamais le secret).
type Token struct {
	ID         int64
	SiteID     int64
	UserID     int64
	UserName   string // propriétaire (vide si le compte n'existe plus)
	PublicID   string
	Name       string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	RevokedBy  string
	Access     Access
}

// Expired : fin de validité passée.
func (t *Token) Expired(now time.Time) bool { return !now.Before(t.ExpiresAt) }

// Store : jetons en base.
type Store struct {
	DB  *store.DB
	Now func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func hashSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// ValidName : nom d'un jeton nettoyé (espaces de bord retirés) ; ErrName s'il est vide, trop
// long, en UTF-8 invalide ou s'il contient un caractère de contrôle.
func ValidName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxNameLength {
		return "", ErrName
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return "", ErrName
		}
	}
	return name, nil
}

// ValidDays : durée permise (D3).
func ValidDays(days int) bool {
	for _, d := range Durations {
		if d == days {
			return true
		}
	}
	return false
}

// Create enregistre un jeton du site pour le compte userID, avec l'accès access, et rend le jeton
// entier, à montrer une seule fois.
func (s *Store) Create(ctx context.Context, siteID, userID int64, name string, days int, access Access) (string, *Token, error) {
	name, err := ValidName(name)
	if err != nil {
		return "", nil, err
	}
	if !ValidDays(days) {
		return "", nil, ErrDuration
	}
	if !slices.Contains(Accesses, access) {
		return "", nil, ErrAccess
	}
	idb, secret := make([]byte, 6), make([]byte, 32)
	if _, err := rand.Read(idb); err != nil {
		return "", nil, err
	}
	if _, err := rand.Read(secret); err != nil {
		return "", nil, err
	}
	publicID, sec := hex.EncodeToString(idb), base64.RawURLEncoding.EncodeToString(secret)
	now := s.now().UTC().Truncate(time.Second)
	expires := now.Add(time.Duration(days) * 24 * time.Hour)
	res, err := s.DB.ExecContext(ctx, `INSERT INTO `+tokenTable+` (site_id, user_id, public_id, secret_hash, name, created_at, expires_at, access, read_only) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		siteID, userID, publicID, hashSecret(sec), name, store.FormatTime(now), store.FormatTime(expires), string(access), access != AccessFull)
	if err != nil {
		return "", nil, err
	}
	id, _ := res.LastInsertId()
	s.purge(ctx)
	return tokenPrefix + publicID + "_" + sec, &Token{ID: id, SiteID: siteID, UserID: userID, PublicID: publicID, Name: name, CreatedAt: now, ExpiresAt: expires, Access: access}, nil
}

// purge efface les jetons révoqués ou expirés depuis plus de retention (D7).
func (s *Store) purge(ctx context.Context) {
	limit := store.FormatTime(s.now().Add(-retention))
	_, _ = s.DB.ExecContext(ctx, `DELETE FROM `+tokenTable+` WHERE (revoked_at IS NOT NULL AND revoked_at < ?) OR expires_at < ?`, limit, limit)
}

const tokenColumns = `t.id, t.site_id, t.user_id, COALESCE(u.user_name, ''), t.public_id, t.name, t.created_at, t.expires_at, t.last_used_at, t.revoked_at, t.revoked_by, t.access`

func scanToken(sc interface{ Scan(...any) error }) (*Token, error) {
	var t Token
	var used, revoked sql.NullTime
	if err := sc.Scan(&t.ID, &t.SiteID, &t.UserID, &t.UserName, &t.PublicID, &t.Name, &t.CreatedAt, &t.ExpiresAt, &used, &revoked, &t.RevokedBy, &t.Access); err != nil {
		return nil, err
	}
	t.CreatedAt, t.ExpiresAt = t.CreatedAt.UTC(), t.ExpiresAt.UTC()
	if used.Valid {
		v := used.Time.UTC()
		t.LastUsedAt = &v
	}
	if revoked.Valid {
		v := revoked.Time.UTC()
		t.RevokedAt = &v
	}
	return &t, nil
}

// List : jetons du site, les plus récents d'abord (révoqués et expirés compris, jusqu'à leur
// effacement).
func (s *Store) List(ctx context.Context, siteID int64) ([]*Token, error) {
	s.purge(ctx)
	rows, err := s.DB.QueryContext(ctx, `SELECT `+tokenColumns+` FROM `+tokenTable+` t LEFT JOIN user u ON u.id = t.user_id WHERE t.site_id = ? ORDER BY t.id DESC`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Get : jeton id du site (ErrNotFound sinon).
func (s *Store) Get(ctx context.Context, siteID, id int64) (*Token, error) {
	t, err := scanToken(s.DB.QueryRowContext(ctx, `SELECT `+tokenColumns+` FROM `+tokenTable+` t LEFT JOIN user u ON u.id = t.user_id WHERE t.site_id = ? AND t.id = ?`, siteID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

// Revoke révoque le jeton en l'effaçant (G-428 : un jeton révoqué n'est plus affiché ; la trace
// reste dans le journal d'audit et dans l'historique des appels, qui recopie son nom) ;
// ErrNotFound s'il n'existe pas ou s'il était déjà révoqué avant G-428.
func (s *Store) Revoke(ctx context.Context, siteID, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM `+tokenTable+` WHERE site_id = ? AND id = ? AND revoked_at IS NULL`, siteID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Verify contrôle un jeton (temps constant sur le secret) : jeton mal formé, inconnu, faux,
// révoqué ou expiré : ErrInvalid, sans distinction. Ne contrôle ni le compte ni le site.
func (s *Store) Verify(ctx context.Context, token string) (*Token, error) {
	m := tokenRe.FindStringSubmatch(token)
	if m == nil {
		return nil, ErrInvalid
	}
	var hash string
	t, err := scanToken(rowWithHash{s.DB.QueryRowContext(ctx, `SELECT `+tokenColumns+`, t.secret_hash FROM `+tokenTable+` t LEFT JOIN user u ON u.id = t.user_id WHERE t.public_id = ?`, m[1]), &hash})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(hashSecret(m[2]))) != 1 || t.RevokedAt != nil || t.Expired(s.now()) {
		return nil, ErrInvalid
	}
	return t, nil
}

// rowWithHash : ligne de tokenColumns suivie de l'empreinte du secret.
type rowWithHash struct {
	row  *sql.Row
	hash *string
}

func (r rowWithHash) Scan(dest ...any) error { return r.row.Scan(append(dest, r.hash)...) }

// MarkUsed note l'utilisation d'un jeton accepté, au plus une fois par usedEvery (une écriture
// SQLite à chaque requête disputerait le verrou de la base).
func (s *Store) MarkUsed(ctx context.Context, t *Token) {
	if now := s.now(); t.LastUsedAt == nil || now.Sub(*t.LastUsedAt) >= usedEvery {
		_, _ = s.DB.ExecContext(ctx, `UPDATE `+tokenTable+` SET last_used_at = ? WHERE id = ?`, store.FormatTime(now), t.ID)
	}
}
