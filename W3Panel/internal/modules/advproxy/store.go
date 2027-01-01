package advproxy

import (
	"context"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/proxyconf"
)

// Messages montrés à l'utilisateur (anglais, clés du catalogue de traductions).
const MsgReadOnly = "Only administrators and site managers can change an advanced proxy."

func refusal(code, msg string) error { return &proxyconf.Error{Code: code, Message: msg} }

// now : heure de la lecture du journal (remplacée dans les tests).
var now = time.Now

// TakeSite : un reverse proxy simple devient un proxy avancé (module.ProxyModule). Son document
// est tiré de son adresse : un groupe d'un backend et la règle par défaut, en préréglage
// WebSocket.
func (m *Module) TakeSite(ctx context.Context, siteID int64, fresh bool) error {
	return m.host.Generate(ctx, siteID, "", fresh)
}

// ReleaseSite : le proxy avancé redevient un reverse proxy simple, vers le premier backend du
// groupe de la règle par défaut. Son document est effacé.
func (m *Module) ReleaseSite(ctx context.Context, siteID int64) error {
	return m.host.Reset(ctx, siteID)
}

// proxy : site tenu et sa configuration. Le cadre n'appelle une page, une route ou une commande
// que pour un site coché ; un site coché sans document ne se voit pas hors d'une base abîmée.
func (m *Module) proxy(ctx context.Context, siteID int64) (*proxyconf.Proxy, error) {
	if m.host == nil {
		return nil, errNoHost
	}
	p, err := m.host.Read(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if p.Mode != proxyconf.ModeConfigured {
		return nil, refusal(proxyconf.CodeNotHeld, proxyconf.MsgNotConfigured)
	}
	return p, nil
}

// Save enregistre un nouveau document pour un proxy avancé et l'applique (siteproxy.Save).
// Administrateurs et gestionnaires de sites seulement (décision D1) : un Client lit.
func (m *Module) Save(ctx context.Context, u module.UserRef, siteID int64, c *proxyconf.Config) error {
	if !CanEdit(u) {
		return refusal(proxyconf.CodeReadOnly, MsgReadOnly)
	}
	return m.save(ctx, u.Name, siteID, c)
}

// save : Save sans le contrôle du rôle, au nom de by. Pour l'API et wpanelctl (api.go), dont le
// cadre a déjà contrôlé qui appelle : rôle de la clé pour l'API, root pour wpanelctl.
func (m *Module) save(ctx context.Context, by string, siteID int64, c *proxyconf.Config) error {
	if _, err := m.proxy(ctx, siteID); err != nil {
		return err
	}
	return m.host.Save(ctx, siteID, by, c)
}

// CanEdit : l'utilisateur peut changer un proxy avancé (décision D1).
func CanEdit(u module.UserRef) bool { return u.Role == "ROLE_ADMIN" || u.Role == "ROLE_SITE_MANAGER" }
