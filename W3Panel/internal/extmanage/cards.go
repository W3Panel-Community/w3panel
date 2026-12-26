package extmanage

import (
	"context"
	"errors"
	"fmt"

	"w3panel/internal/extmodule"
)

// Card : module activé qui a une carte dans /site/new, donc des pages.
type Card struct {
	ID, Name, Version string
	Hook              extmodule.Hook
	// Settings : page de réglages ; "" : aucune.
	Settings string
}

// Card rend la carte d'un module installé : ErrNotInstalled, ErrDisabled, ou nil sans erreur si
// le module n'a pas de carte.
func (m *Manager) Card(ctx context.Context, id string) (*Card, error) {
	i, err := m.Get(ctx, id)
	switch {
	case err != nil:
		return nil, err
	case i == nil:
		return nil, ErrNotInstalled
	case !i.Enabled:
		return nil, ErrDisabled
	}
	return m.card(i)
}

func (m *Manager) card(i *Installed) (*Card, error) {
	mf, err := m.manifest(i.ID)
	if err != nil {
		return nil, fmt.Errorf("module %s : manifeste : %w", i.ID, err)
	}
	for _, h := range mf.Hooks {
		if h.Type == extmodule.HookNewSiteCard {
			return &Card{ID: i.ID, Name: i.Name, Version: i.Version, Hook: h, Settings: mf.SettingsRoute()}, nil
		}
	}
	return nil, nil
}

// Cards rend les cartes des modules activés, par nom. Un manifeste illisible n'enlève que la
// carte de son module ; l'erreur est rendue avec les autres cartes. Aucun module n'est contacté.
func (m *Manager) Cards(ctx context.Context) ([]*Card, error) {
	list, err := m.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []*Card
	var errs []error
	for _, i := range list {
		if !i.Enabled {
			continue
		}
		c, err := m.card(i)
		if err != nil {
			errs = append(errs, err)
		} else if c != nil {
			out = append(out, c)
		}
	}
	return out, errors.Join(errs...)
}

// Pages : client des pages des modules.
func (m *Manager) Pages() *Client { return m.client() }
