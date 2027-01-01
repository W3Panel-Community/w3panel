package module

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"w3panel/internal/store"
)

// MigrationsTable : migrations appliquées des modules (migration 36 du cœur).
const MigrationsTable = "w3panel_module_migration"

// EnabledKey : clé de la table config qui porte l'état d'un module (« 1 » : activé).
func EnabledKey(name string) string { return "module." + name + ".enabled" }

// Erreurs de gestion des modules.
var (
	ErrUnknown = errors.New("module inconnu")
)

// MissingError : programmes requis absents ; le module n'est pas activé.
type MissingError struct {
	Module  string
	Missing []Requirement
}

func (e *MissingError) Error() string {
	var names []string
	for _, r := range e.Missing {
		names = append(names, r.Program+" ("+r.Package+")")
	}
	return fmt.Sprintf("module %s : programmes requis absents : %s", e.Module, strings.Join(names, ", "))
}

// Packages : paquets à installer (apt install …), sans doublon.
func (e *MissingError) Packages() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range e.Missing {
		if r.Package != "" && !seen[r.Package] {
			seen[r.Package] = true
			out = append(out, r.Package)
		}
	}
	return out
}

// Enabled : le module est activé (réglage à « 1 »). Base illisible : faux et l'erreur.
func Enabled(ctx context.Context, db *store.DB, name string) (bool, error) {
	v, err := store.ConfigValue(ctx, db, EnabledKey(name))
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(v) == "1", nil
}

// Manager : activation, désactivation et état des modules.
type Manager struct {
	DB       *store.DB
	Registry *Registry // nil : Default
	Now      func() time.Time
	// Executable : programme présent et exécutable (nil : os.Stat) ; remplacé dans les tests.
	Executable func(path string) bool
}

func (m *Manager) registry() *Registry {
	if m.Registry != nil {
		return m.Registry
	}
	return Default
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func executable(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

// Missing : programmes requis absents.
func (m *Manager) Missing(mod Module) []Requirement {
	check := m.Executable
	if check == nil {
		check = executable
	}
	var out []Requirement
	for _, r := range mod.Requirements() {
		if !check(r.Program) {
			out = append(out, r)
		}
	}
	return out
}

// Info : état d'un module pour la page Paramètres > Modules et module:list.
type Info struct {
	Name, Title, Description string
	Enabled                  bool
	Requirements             []Requirement
	Missing                  []Requirement
}

// Available : programmes requis présents.
func (i Info) Available() bool { return len(i.Missing) == 0 }

// List : état de tous les modules compilés. Les programmes ne sont vérifiés que sur demande
// (cette liste) : un module désactivé ne vérifie rien de lui-même.
func (m *Manager) List(ctx context.Context) ([]Info, error) {
	var out []Info
	for _, mod := range m.registry().All() {
		on, err := Enabled(ctx, m.DB, mod.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, Info{Name: mod.Name(), Title: mod.Title(), Description: mod.Description(),
			Enabled: on, Requirements: mod.Requirements(), Missing: m.Missing(mod)})
	}
	return out, nil
}

// Enable : programmes requis vérifiés (MissingError sinon), migrations du module appliquées,
// puis réglage à 1. Déjà activé : migrations manquantes appliquées, rien d'autre.
func (m *Manager) Enable(ctx context.Context, name string) ([]Applied, error) {
	mod := m.registry().Get(name)
	if mod == nil {
		return nil, fmt.Errorf("%w : %s", ErrUnknown, name)
	}
	if miss := m.Missing(mod); len(miss) > 0 {
		return nil, &MissingError{Module: name, Missing: miss}
	}
	applied, err := Migrate(ctx, m.DB, mod, m.now())
	if err != nil {
		return applied, err
	}
	return applied, setConfig(ctx, m.DB, EnabledKey(name), "1")
}

// Disable : réglage à 0. Rien n'est supprimé : tables, réglages et fichiers du module restent.
// Un module qui tient encore le vhost de sites n'est pas désactivé (ErrHoldsSites, G-480).
func (m *Manager) Disable(ctx context.Context, name string) error {
	if m.registry().Get(name) == nil {
		return fmt.Errorf("%w : %s", ErrUnknown, name)
	}
	if proxyModules[name] {
		n, err := heldSites(ctx, m.DB, name)
		if err != nil {
			return err
		}
		if n > 0 {
			return ErrHoldsSites
		}
	}
	return setConfig(ctx, m.DB, EnabledKey(name), "0")
}

// MigrateEnabled : migrations manquantes des modules activés (« db migrate » après une mise à
// jour). Les modules désactivés ne sont pas touchés : leurs migrations attendent l'activation.
func (m *Manager) MigrateEnabled(ctx context.Context) ([]Applied, error) {
	var all []Applied
	for _, mod := range m.registry().All() {
		on, err := Enabled(ctx, m.DB, mod.Name())
		if err != nil {
			return all, err
		}
		if !on {
			continue
		}
		applied, err := Migrate(ctx, m.DB, mod, m.now())
		all = append(all, applied...)
		if err != nil {
			return all, err
		}
	}
	return all, nil
}

func setConfig(ctx context.Context, db *store.DB, key, value string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// Applied : migration de module appliquée.
type Applied struct {
	Module  string
	Version int
	Name    string
}

// Migrate applique les migrations manquantes du module, chacune dans sa transaction.
func Migrate(ctx context.Context, db *store.DB, mod Module, now time.Time) ([]Applied, error) {
	done := map[int]bool{}
	rows, err := db.QueryContext(ctx, `SELECT version FROM `+MigrationsTable+` WHERE module = ?`, mod.Name())
	if err != nil {
		return nil, fmt.Errorf("migrations du module %s : %w", mod.Name(), err)
	}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return nil, err
		}
		done[v] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []Applied
	for _, mg := range mod.Migrations() {
		if done[mg.Version] {
			continue
		}
		err := db.InTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, mg.SQL); err != nil {
				return fmt.Errorf("module %s, migration %d (%s) : %w", mod.Name(), mg.Version, mg.Name, err)
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO `+MigrationsTable+` (module, version, name, applied_at) VALUES (?, ?, ?, ?)`,
				mod.Name(), mg.Version, mg.Name, store.FormatTime(now))
			return err
		})
		if err != nil {
			return out, err
		}
		out = append(out, Applied{Module: mod.Name(), Version: mg.Version, Name: mg.Name})
	}
	return out, nil
}
