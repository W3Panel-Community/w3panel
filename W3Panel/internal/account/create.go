package account

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"

	"w3panel/internal/auth"
	"w3panel/internal/store"
	"w3panel/internal/validate"
)

// Limites du mot de passe et fuseau par défaut.
const (
	PasswordMinLength = 8
	PasswordMaxLength = 100
	DefaultTimezone   = "Europe/Berlin" // fuseau proposé à la création d'un utilisateur
)

var userNameRe = regexp.MustCompile(`^[a-z][-.a-z0-9_]+$`)

// NewUser regroupe les champs saisis pour créer un utilisateur.
type NewUser struct {
	UserName   string
	Email      string
	FirstName  string
	LastName   string
	Password   string
	TimezoneID int64
	Role       string
}

// Violations : erreurs par champ (nom du champ du formulaire → messages).
type Violations map[string][]string

// ErrNotFirstUser : un utilisateur existe déjà (création du premier admin refusée).
var ErrNotFirstUser = errors.New("un utilisateur existe déjà")

var tagRe = regexp.MustCompile(`<[^>]*>`)

// stripTags retire les balises (version simple de strip_tags).
func stripTags(s string) string { return tagRe.ReplaceAllString(s, "") }

// ucfirst : ucfirst de PHP (premier octet ASCII seulement).
func ucfirst(s string) string {
	if s != "" && s[0] >= 'a' && s[0] <= 'z' {
		return string(s[0]-32) + s[1:]
	}
	return s
}

// Normalize applique les transformations du formulaire PHP : écouteurs PRE_SUBMIT
// (prénom et nom avec majuscule initiale, identifiant en minuscules) et filtres des
// attributs de User (Trim, ToLower, StripTags).
func (n *NewUser) Normalize() {
	n.UserName = strings.ToLower(strings.TrimSpace(n.UserName))
	n.FirstName = strings.TrimSpace(stripTags(ucfirst(n.FirstName)))
	n.LastName = strings.TrimSpace(stripTags(ucfirst(n.LastName)))
	n.Email = strings.TrimSpace(stripTags(n.Email))
}

// Validate applique les contraintes d'une création (mot de passe obligatoire).
func (n *NewUser) Validate(ctx context.Context, db *store.DB) (Violations, error) {
	return n.ValidateFor(ctx, db, 0, true)
}

// ValidateFor : contraintes du compte pour une création (excludeID 0) ou la modification
// du compte excludeID (unicité hors de lui-même) ; sans passwordRequired, un mot de passe
// vide signifie « inchangé » et n'est pas contrôlé.
func (n *NewUser) ValidateFor(ctx context.Context, db *store.DB, excludeID int64, passwordRequired bool) (Violations, error) {
	v := Violations{}
	add := func(field string, msgs []string) {
		if len(msgs) > 0 {
			v[field] = append(v[field], msgs...)
		}
	}
	add("userName", validate.Check(validate.Of(n.UserName), validate.NotBlank, validate.Matches(userNameRe), validate.MinLength(3), validate.MaxLength(64)))
	add("firstName", validate.Check(validate.Of(n.FirstName), validate.NotBlank, validate.MinLength(2), validate.MaxLength(64)))
	add("lastName", validate.Check(validate.Of(n.LastName), validate.NotBlank, validate.MinLength(2), validate.MaxLength(64)))
	add("email", validate.Check(validate.Of(n.Email), validate.NotBlank, validate.MinLength(3), validate.MaxLength(128), validate.Email))
	// empty_data '' : un mot de passe vide n'est pas null, la longueur s'applique.
	if passwordRequired || n.Password != "" {
		add("plainPassword", validate.Check(validate.Value{S: n.Password, Set: true}, validate.MinLength(PasswordMinLength), validate.MaxLength(PasswordMaxLength)))
	}
	if n.TimezoneID == 0 {
		add("timezone", []string{validate.MsgNotNull})
	} else {
		var one int
		err := db.QueryRowContext(ctx, `SELECT 1 FROM timezone WHERE id = ?`, n.TimezoneID).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			add("timezone", []string{validate.MsgChoice})
		} else if err != nil {
			return nil, err
		}
	}
	// Unicité de l'identifiant et de l'adresse.
	for field, col := range map[string]string{"userName": "user_name", "email": "email"} {
		val := n.UserName
		if field == "email" {
			val = n.Email
		}
		if val == "" {
			continue
		}
		var one int
		err := db.QueryRowContext(ctx, `SELECT 1 FROM user WHERE `+col+` = ? AND id <> ?`, val, excludeID).Scan(&one)
		if err == nil {
			add(field, []string{validate.MsgExists})
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	return v, nil
}

// CreateFirstAdmin crée le premier administrateur. La table est revérifiée vide dans la
// même transaction (BEGIN IMMEDIATE) : deux envois simultanés ne créent qu'un admin
// (ErrNotFirstUser pour l'autre). Le compte est actif, double authentification désactivée.
func CreateFirstAdmin(ctx context.Context, db *store.DB, n NewUser, now time.Time) (int64, error) {
	hash, err := auth.HashPassword(n.Password)
	if err != nil {
		return 0, err
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return 0, err
	}
	var id int64
	err = db.InTx(ctx, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user`).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return ErrNotFirstUser
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 1)`,
			n.TimezoneID, store.FormatTime(now), store.FormatTime(now), n.UserName, n.FirstName, n.LastName, n.Email, hash, RoleAdmin, secret)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}
