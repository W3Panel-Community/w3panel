package sitesecurity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/validate"
	"w3panel/internal/vhost"
)

// Limite des tentatives de connexion d'un site (G-142) : nginx compte, par adresse IP, les
// envois (POST) à l'adresse de la page de connexion et répond 429 au-delà du nombre permis par
// minute. Valable pour toute application (WordPress, Nextcloud, application sur mesure) : seule
// l'adresse change. Une adresse par site (choix de l'utilisateur, 20 nov. 2026).
//
// Ce n'est pas un bannissement : l'adresse du visiteur n'est pas bloquée, ses envois sont
// freinés. Les pages affichées (GET) ne sont jamais comptées.

// DefaultLoginAttempts : nombre de tentatives par minute proposé.
const DefaultLoginAttempts = 5

// WordPressLoginPath : adresse de connexion d'un site WordPress.
const WordPressLoginPath = "/wp-login.php"

// MsgLoginAttemptsRange : nombre de tentatives hors bornes.
var MsgLoginAttemptsRange = fmt.Sprintf("This value should be between %d and %d.", vhost.MinLoginAttempts, vhost.MaxLoginAttempts)

// LoginLimit : réglages de la limite d'un site.
type LoginLimit struct {
	Enabled  bool
	Path     string
	Attempts int
}

// NormalizeLoginPath : adresse saisie mise sous la forme enregistrée (espaces et « / » final
// retirés) ; false si elle n'est pas utilisable dans le vhost.
func NormalizeLoginPath(raw string) (string, bool) {
	path := strings.TrimSpace(raw)
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	return path, vhost.ValidLoginPath(path)
}

// GetLoginLimit lit la limite du site (sans ligne : désactivée, nombre proposé).
func (s *Service) GetLoginLimit(ctx context.Context, siteID int64) (LoginLimit, error) {
	l := LoginLimit{Attempts: DefaultLoginAttempts}
	err := s.Ops.DB.QueryRowContext(ctx, `SELECT enabled, path, attempts FROM w3panel_site_login_limit WHERE site_id = ?`, siteID).Scan(&l.Enabled, &l.Path, &l.Attempts)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return l, err
	}
	return l, nil
}

// SaveLoginLimit : contrôles (adresse exigée pour activer, forme de l'adresse, bornes du
// nombre), vhost appliqué (nginx -t, retour arrière), puis base. Renvoie la limite enregistrée
// (adresse normalisée), ou les violations sans rien modifier s'il y en a.
func (s *Service) SaveLoginLimit(ctx context.Context, st *site.Site, in LoginLimit) (LoginLimit, Violations, error) {
	in, v := CheckLoginLimit(in)
	if len(v) > 0 {
		return in, v, nil
	}
	ctx, unlock, err := site.Repo{DB: s.Ops.DB}.Lock(ctx, st) // ARC2-043
	if err != nil {
		return in, nil, err
	}
	defer unlock()
	vs, err := s.Ops.VhostSite(ctx, st)
	if err != nil {
		return in, nil, err
	}
	vs.LoginLimit = nil
	if in.Enabled {
		vs.LoginLimit = &vhost.LoginLimit{Path: in.Path, Attempts: in.Attempts}
	}
	if err := s.Ops.ApplyVhost(ctx, st, vs); err != nil {
		return in, nil, err
	}
	ts := store.FormatTime(s.now())
	_, err = s.Ops.DB.ExecContext(ctx, `INSERT INTO w3panel_site_login_limit (site_id, created_at, updated_at, enabled, path, attempts) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (site_id) DO UPDATE SET updated_at = excluded.updated_at, enabled = excluded.enabled, path = excluded.path, attempts = excluded.attempts`,
		st.ID, ts, ts, in.Enabled, in.Path, in.Attempts)
	return in, nil, err
}

// CheckLoginLimit : contrôles de SaveLoginLimit, sans rien modifier ; rend la limite avec
// l'adresse normalisée, ou la saisie et ses violations.
func CheckLoginLimit(in LoginLimit) (LoginLimit, Violations) {
	v := Violations{}
	path := strings.TrimSpace(in.Path)
	switch {
	case path == "" && in.Enabled:
		v.add("path", validate.MsgNotBlank)
	case path != "":
		var ok bool
		if path, ok = NormalizeLoginPath(path); !ok {
			v.add("path", validate.MsgNotValid)
		}
	}
	if in.Attempts < vhost.MinLoginAttempts || in.Attempts > vhost.MaxLoginAttempts {
		v.add("attempts", MsgLoginAttemptsRange)
	}
	if len(v) > 0 {
		return in, v
	}
	in.Path = path
	return in, nil
}
