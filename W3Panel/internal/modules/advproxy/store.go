package advproxy

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/store"
)

// Messages montrés à l'utilisateur (anglais, clés du catalogue de traductions).
const (
	MsgNotConvertible = "The address of this reverse proxy carries arguments, credentials or unusual characters: it cannot become an advanced proxy."
	MsgReadOnly       = "Only administrators and site managers can change an advanced proxy."
	MsgNoDocument     = "This site has no advanced proxy configuration."
)

func refusal(code, msg string) error { return &module.ProxyError{Code: code, Message: msg} }

// refuseInvalid : document refusé, dit à l'utilisateur avec la valeur en cause.
func refuseInvalid(err error) error {
	var inv *Invalid
	if errors.As(err, &inv) {
		return &module.ProxyError{Code: module.ProxyInvalid, Message: inv.Message, Detail: "(" + inv.Field + ")"}
	}
	return err
}

// Stored : document enregistré d'un site.
type Stored struct {
	Config    *Config
	UpdatedBy string
	UpdatedAt time.Time
}

// Load : document du site ; nil s'il n'en a pas. Un document illisible est une erreur : il n'est
// jamais remplacé en silence par un document par défaut.
func Load(ctx context.Context, db *store.DB, siteID int64) (*Stored, error) {
	var doc, by, at string
	err := db.QueryRowContext(ctx, `SELECT document, updated_by, updated_at FROM w3panel_advproxy_site WHERE site_id = ?`, siteID).Scan(&doc, &by, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c, err := Parse([]byte(doc))
	if err != nil {
		return nil, err
	}
	s := &Stored{Config: c, UpdatedBy: by}
	s.UpdatedAt, _ = store.ParseTime(at)
	return s, nil
}

// write enregistre le document dans la transaction du changement de vhost ; le document en place
// devient le précédent.
func write(ctx context.Context, tx *sql.Tx, siteID int64, doc []byte, by string, now time.Time) error {
	ts := store.FormatTime(now)
	_, err := tx.ExecContext(ctx, `INSERT INTO w3panel_advproxy_site (site_id, document, previous, updated_by, created_at, updated_at) VALUES (?, ?, '', ?, ?, ?)
		ON CONFLICT (site_id) DO UPDATE SET previous = w3panel_advproxy_site.document, document = excluded.document, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
		siteID, string(doc), by, ts, ts)
	return err
}

// now : heure des écritures (remplacée dans les tests).
var now = time.Now

// TakeSite : un reverse proxy simple devient un proxy avancé (module.ProxyModule). Son document
// est tiré de son adresse : un groupe d'un backend et la règle par défaut, en préréglage
// WebSocket. Un document gardé d'une période précédente passe en document précédent.
func (m *Module) TakeSite(ctx context.Context, siteID int64, fresh bool) error {
	s, err := m.host.Site(ctx, siteID)
	if err != nil {
		return err
	}
	c, err := FromSimpleURL(s.URL)
	if err != nil {
		return refusal(module.ProxyInvalid, MsgNotConvertible)
	}
	tpl, doc, err := m.build(siteID, c)
	if err != nil {
		return err
	}
	return m.host.Take(ctx, siteID, module.ProxyChange{Template: tpl, RequireStandard: !fresh, Save: func(tx *sql.Tx) error {
		return write(ctx, tx, siteID, doc, "", now())
	}})
}

// ReleaseSite : le proxy avancé redevient un reverse proxy simple, vers le premier backend du
// groupe de la règle par défaut. Le document est gardé.
func (m *Module) ReleaseSite(ctx context.Context, siteID int64) error {
	st, err := Load(ctx, m.host.DB(), siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return refusal(module.ProxyNotHeld, MsgNoDocument)
	}
	return m.host.Release(ctx, siteID, st.Config.SimpleURL(), nil)
}

// Save enregistre un nouveau document pour un proxy avancé et l'applique : contrôle, rendu,
// vhost écrit par le cœur, puis document enregistré avec lui. Un refus de nginx remet le vhost et
// le document d'avant. Administrateurs et gestionnaires de sites seulement (décision D1) : un
// Client lit. Les pages des lots P1 à P3 passent toutes par ici.
//
// Les règles sont rangées (Config.Sort) : deux documents qui disent la même chose donnent le même
// texte. Une règle propre à un domaine doit nommer un domaine servi par le site.
func (m *Module) Save(ctx context.Context, u module.UserRef, siteID int64, c *Config) error {
	if !CanEdit(u) {
		return refusal(module.ProxyReadOnly, MsgReadOnly)
	}
	return m.save(ctx, u.Name, siteID, c)
}

// save : Save sans le contrôle du rôle, au nom de by. Pour l'API et wpanelctl (lot P4, api.go),
// dont le cadre a déjà contrôlé qui appelle : rôle de la clé pour l'API, root pour wpanelctl.
func (m *Module) save(ctx context.Context, by string, siteID int64, c *Config) error {
	c.Sort()
	tpl, doc, err := m.build(siteID, c)
	if err != nil {
		return err
	}
	s, err := m.host.Site(ctx, siteID)
	if err != nil {
		return err
	}
	if err := c.CheckDomains(s.Names); err != nil {
		return refuseInvalid(err)
	}
	change := module.ProxyChange{Template: tpl, URL: c.SimpleURL(), Save: func(tx *sql.Tx) error {
		return write(ctx, tx, siteID, doc, by, now())
	}}
	// Cache activé : le cœur déclare la zone du site avant d'écrire le vhost ; coupé : il la
	// retire après, avec ce qu'elle garde.
	if k := c.Cache; k != nil && k.Enabled {
		change.Cache = &module.ProxyCache{SizeMiB: k.SizeMiB}
	}
	return m.host.Update(ctx, siteID, change)
}

// CanEdit : l'utilisateur peut changer un proxy avancé (décision D1).
func CanEdit(u module.UserRef) bool { return u.Role == "ROLE_ADMIN" || u.Role == "ROLE_SITE_MANAGER" }

// build contrôle le document (adresses comprises) et rend son vhost et son texte enregistré.
func (m *Module) build(siteID int64, c *Config) (tpl string, doc []byte, err error) {
	if err := c.Validate(m.host.CheckTarget); err != nil {
		return "", nil, refuseInvalid(err)
	}
	if tpl, err = Render(c, siteID); err != nil {
		return "", nil, refuseInvalid(err)
	}
	doc, err = c.Encode()
	return tpl, doc, err
}

// SitesWithData : sites qui ont un document (page Modules : un reverse proxy déjà passé par le
// module y est signalé).
func (m *Module) SitesWithData(ctx context.Context, db *store.DB) (map[int64]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT site_id FROM w3panel_advproxy_site`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
