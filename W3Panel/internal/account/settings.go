package account

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"w3panel/internal/auth"
	"w3panel/internal/secret"
	"w3panel/internal/store"
	"w3panel/internal/validate"
)

// Settings : champs modifiables de son propre compte. L'identifiant n'en fait pas partie (champ désactivé, réimposé par l'écouteur PRE_SUBMIT du PHP).
type Settings struct {
	Email      string
	FirstName  string
	LastName   string
	Password   string // vide : inchangé (empty_data null)
	TimezoneID int64
}

// Normalize : majuscule initiale (prénom, nom), balises retirées, espaces de bord retirés.
func (s *Settings) Normalize() {
	s.FirstName = strings.TrimSpace(stripTags(ucfirst(s.FirstName)))
	s.LastName = strings.TrimSpace(stripTags(ucfirst(s.LastName)))
	s.Email = strings.TrimSpace(stripTags(s.Email))
}

// Validate : contraintes du compte (sauf l'identifiant) ; mot de passe contrôlé seulement
// s'il est saisi ; adresse unique hors du compte lui-même.
func (s *Settings) Validate(ctx context.Context, db *store.DB, userID int64) (Violations, error) {
	v := Violations{}
	add := func(field string, msgs []string) {
		if len(msgs) > 0 {
			v[field] = append(v[field], msgs...)
		}
	}
	add("firstName", validate.Check(validate.Of(s.FirstName), validate.NotBlank, validate.MinLength(2), validate.MaxLength(64)))
	add("lastName", validate.Check(validate.Of(s.LastName), validate.NotBlank, validate.MinLength(2), validate.MaxLength(64)))
	add("email", validate.Check(validate.Of(s.Email), validate.NotBlank, validate.MinLength(3), validate.MaxLength(128), validate.Email))
	if s.Password != "" {
		add("plainPassword", validate.Check(validate.Of(s.Password), validate.MinLength(PasswordMinLength), validate.MaxLength(PasswordMaxLength)))
	}
	if s.TimezoneID == 0 {
		add("timezone", []string{validate.MsgNotNull})
	} else {
		var one int
		err := db.QueryRowContext(ctx, `SELECT 1 FROM timezone WHERE id = ?`, s.TimezoneID).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			add("timezone", []string{validate.MsgChoice})
		} else if err != nil {
			return nil, err
		}
	}
	if s.Email != "" {
		var one int
		err := db.QueryRowContext(ctx, `SELECT 1 FROM user WHERE email = ? AND id <> ?`, s.Email, userID).Scan(&one)
		if err == nil {
			add("email", []string{validate.MsgExists})
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	return v, nil
}

// SaveSettings enregistre les réglages (déjà normalisés et validés) ; le mot de passe n'est
// haché et remplacé que s'il est saisi.
func SaveSettings(ctx context.Context, db *store.DB, userID int64, s Settings, now time.Time) error {
	if s.Password == "" {
		_, err := db.ExecContext(ctx, `UPDATE user SET email = ?, first_name = ?, last_name = ?, timezone_id = ?, updated_at = ? WHERE id = ?`,
			s.Email, s.FirstName, s.LastName, s.TimezoneID, store.FormatTime(now), userID)
		return err
	}
	hash, err := auth.HashPassword(s.Password)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `UPDATE user SET email = ?, first_name = ?, last_name = ?, timezone_id = ?, password = ?, updated_at = ? WHERE id = ?`,
		s.Email, s.FirstName, s.LastName, s.TimezoneID, hash, store.FormatTime(now), userID)
	return err
}

// ErrMFAAlreadyEnabled : l'activation a déjà eu lieu (autre onglet, requête concurrente).
var ErrMFAAlreadyEnabled = errors.New("double authentification déjà active")

// EnableMFA vérifie code contre le secret proposé à l'enrôlement puis active la double
// authentification avec ce secret, dans une transaction. Le PHP réutilisait le secret créé
// avec le compte, jamais renouvelé : un secret vu une fois (désactivation puis réactivation,
// sauvegarde de la base) restait valable. Le pas TOTP accepté est enregistré : le même code
// ne sert pas une seconde fois à la connexion. Le secret est chiffré par le secret applicatif
// avant d'entrer en base. Renvoie false si le code est faux.
func (s *Service) EnableMFA(ctx context.Context, userID int64, totp, code string) (bool, error) {
	now := s.Now()
	slice, ok := auth.VerifyTOTP(totp, code, now, 0)
	if !ok {
		return false, nil
	}
	sealed, err := secret.Seal(s.Cipher, totp) // hors de la transaction : calcul long
	if err != nil {
		return false, err
	}
	err = s.DB.InTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE user SET mfa = 1, mfa_secret = ?, updated_at = ? WHERE id = ? AND mfa = 0`, sealed, store.FormatTime(now), userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrMFAAlreadyEnabled
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO w3panel_mfa_state (user_id, last_time_slice) VALUES (?, ?)
			ON CONFLICT(user_id) DO UPDATE SET last_time_slice = excluded.last_time_slice`, userID, slice)
		return err
	})
	return err == nil, err
}
