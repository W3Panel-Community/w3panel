package git

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/store"
)

// Identité Git du site (D3, lot L3a) : auteur des commits faits depuis le panneau (création du
// dépôt local, Commit) et du rebase d'un Pull. Saisie dans l'onglet Git par tout rôle qui a
// accès au site ; absente : « W3Panel <noreply@domaine du site> ».

// Identité par défaut (D3).
const (
	DefaultAuthorName = "W3Panel"
	defaultEmailUser  = "noreply@"
)

// EventIdentity : identité Git du site changée.
const EventIdentity = "GIT_IDENTITY"

// Identity : identité Git d'un site ; Custom faux : celle par défaut.
type Identity struct {
	Name, Email string
	Custom      bool
}

// DefaultIdentity : identité d'un site qui n'en a pas saisi.
func DefaultIdentity(domain string) Identity {
	return Identity{Name: DefaultAuthorName, Email: defaultEmailUser + domain}
}

// IdentityOf : identité Git du site (celle par défaut s'il n'en a pas).
func IdentityOf(ctx context.Context, db *store.DB, s module.SiteRef) (Identity, error) {
	id := Identity{Custom: true}
	err := db.QueryRowContext(ctx, `SELECT name, email FROM w3panel_git_identity WHERE site_id = ?`, s.ID).Scan(&id.Name, &id.Email)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultIdentity(s.Domain), nil
	}
	return id, err
}

// SaveIdentity : identité saisie (nom et adresse, les deux ou aucun ; aucun : celle par
// défaut) ; formError si elle est refusée.
func (x *host) SaveIdentity(ctx context.Context, s module.SiteRef, name, email string) (Identity, error) {
	name, email = strings.TrimSpace(name), strings.TrimSpace(email)
	now := time.Now()
	if name == "" && email == "" {
		if _, err := x.db.ExecContext(ctx, `DELETE FROM w3panel_git_identity WHERE site_id = ?`, s.ID); err != nil {
			return Identity{}, err
		}
		x.audit(EventIdentity, map[string]any{"domainName": s.Domain, "default": true})
		return DefaultIdentity(s.Domain), nil
	}
	if gitexec.CheckAuthor(name, email) != nil {
		return Identity{}, formError("Enter a name (100 characters at most, without < or >) and a valid email address, or leave both empty.")
	}
	if _, err := x.db.ExecContext(ctx, `INSERT INTO w3panel_git_identity (site_id, name, email, updated_by, updated_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (site_id) DO UPDATE SET name = excluded.name, email = excluded.email, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
		s.ID, name, email, x.user, store.FormatTime(now)); err != nil {
		return Identity{}, err
	}
	x.audit(EventIdentity, map[string]any{"domainName": s.Domain, "name": name, "email": email})
	return Identity{Name: name, Email: email, Custom: true}, nil
}

// author : identité à donner à root pour un commit ou un rebase ; formError si celle par défaut
// est refusée (domaine sans point, par exemple).
func (x *host) author(ctx context.Context, s module.SiteRef) (Identity, error) {
	id, err := IdentityOf(ctx, x.db, s)
	if err != nil {
		return id, err
	}
	if gitexec.CheckAuthor(id.Name, id.Email) != nil {
		return id, formError("Set the Git identity of the site first.")
	}
	return id, nil
}

// saveIdentity : formulaire « Git identity » de l'onglet.
func saveIdentity(h module.PanelHost, w http.ResponseWriter, r *http.Request) {
	s, ok := h.Site(w, r)
	if !ok {
		return
	}
	if !h.ValidCSRF(r, localCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	defer http.Redirect(w, r, tabURL(s.Domain)+"#git-local", http.StatusFound)
	if _, err := panelHost(h, r).SaveIdentity(r.Context(), s, r.PostFormValue("name"), r.PostFormValue("email")); err != nil {
		h.Flash(r, "danger", errorText(h, r, err, "The Git identity could not be saved."))
		return
	}
	h.Flash(r, "success", h.Translate(r, "The Git identity of the site has been saved."))
}
