// Package vhosttpl gère les modèles de vhost (table vhost_template) : import des modèles
// système, ajout et suppression de modèles personnalisés (VhostTemplates*Command).
// Différence avec le PHP : l'import lit un dossier local au lieu de cloner le dépôt git de
// l'éditeur (ADR-010), et remplace les modèles système en une seule transaction.
package vhosttpl

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"w3panel/internal/phpjson"
	"w3panel/internal/store"
)

// Types (VhostTemplate::TYPE_*).
const (
	TypeSystem = 1
	TypeCustom = 100
)

// Template : une ligne de vhost_template.
type Template struct {
	Name            string
	Template        string
	RootDirectory   string
	PHPVersion      string
	VarnishSettings string // JSON compact (json_encode)
	Type            int
}

// TypeLabel : « System » ou « Custom » (vhost-templates:list).
func (t Template) TypeLabel() string {
	if t.Type == TypeSystem {
		return "System"
	}
	return "Custom"
}

// Parse lit un fichier de modèle : une première ligne « # {json} » donne rootDirectory,
// phpVersion et varnishCacheSettings, le reste est le modèle (espaces de bord retirés).
// Sans ligne de métadonnées, tout le fichier est le modèle.
func Parse(content string) (Template, error) {
	var t Template
	first, rest, _ := strings.Cut(content, "\n")
	if !strings.HasPrefix(first, "#") {
		t.Template = strings.TrimSpace(content)
		return t, nil
	}
	t.Template = strings.TrimSpace(rest)
	var meta phpjson.Object
	if json.Unmarshal([]byte(strings.TrimSpace(first[1:])), &meta) != nil {
		return t, nil // @json_decode : métadonnées illisibles ignorées
	}
	if raw, ok := meta.Get("rootDirectory"); ok && !empty(raw) {
		t.RootDirectory = strings.Trim(scalar(raw), "/")
	}
	if raw, ok := meta.Get("phpVersion"); ok && !empty(raw) {
		t.PHPVersion = scalar(raw)
	}
	if raw, ok := meta.Get("varnishCacheSettings"); ok && !empty(raw) {
		enc, err := phpjson.Reencode(raw, false)
		if err != nil {
			return t, err
		}
		t.VarnishSettings = enc
	}
	return t, nil
}

// empty : empty() de PHP sur une valeur JSON décodée.
func empty(raw json.RawMessage) bool {
	switch strings.TrimSpace(string(raw)) {
	case "", "null", "false", "0", `""`, `"0"`, "[]", "{}":
		return true
	}
	var f float64
	return json.Unmarshal(raw, &f) == nil && f == 0
}

// scalar : chaîne d'une valeur scalaire JSON (nombre tel qu'écrit, chaîne décodée).
func scalar(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return strings.TrimSpace(string(raw))
}

// List : modèles par nom croissant.
func List(ctx context.Context, db *store.DB) ([]Template, error) {
	rows, err := db.QueryContext(ctx, `SELECT name, template, COALESCE(root_directory, ''), COALESCE(php_version, ''), COALESCE(varnish_cache_settings, ''), type FROM vhost_template ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Template
	for rows.Next() {
		var t Template
		if err := rows.Scan(&t.Name, &t.Template, &t.RootDirectory, &t.PHPVersion, &t.VarnishSettings, &t.Type); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ErrNotFound : modèle inconnu.
var ErrNotFound = errors.New("modèle de vhost inconnu")

// Get lit un modèle par son nom.
func Get(ctx context.Context, db *store.DB, name string) (*Template, error) {
	t := Template{Name: name}
	err := db.QueryRowContext(ctx, `SELECT template, COALESCE(root_directory, ''), COALESCE(php_version, ''), COALESCE(varnish_cache_settings, ''), type FROM vhost_template WHERE name = ?`, name).
		Scan(&t.Template, &t.RootDirectory, &t.PHPVersion, &t.VarnishSettings, &t.Type)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &t, err
}

// Delete supprime un modèle (ErrNotFound s'il n'existe pas).
func Delete(ctx context.Context, db *store.DB, name string) error {
	res, err := db.ExecContext(ctx, `DELETE FROM vhost_template WHERE name = ?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// nullable convertit une chaîne vide en NULL SQL.
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// insert enregistre un modèle de vhost.
func insert(ctx context.Context, tx *sql.Tx, t Template, now time.Time) error {
	ts := store.FormatTime(now)
	_, err := tx.ExecContext(ctx, `INSERT INTO vhost_template (created_at, updated_at, name, template, root_directory, php_version, varnish_cache_settings, type) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ts, ts, t.Name, t.Template, nullable(t.RootDirectory), nullable(t.PHPVersion), nullable(t.VarnishSettings), t.Type)
	return err
}

// RequiredPlaceholders : jetons obligatoires d'un modèle personnalisé (VhostTemplateAddCommand).
var RequiredPlaceholders = []string{"server_name", "root"}

// Erreurs de vhost-template:add (messages du PHP).
var (
	ErrEmpty = errors.New("Vhost Template cannot be empty.")
)

// ErrInvalid : contenu de modèle refusé (jeton obligatoire absent, modèle illisible) ; le
// distingue d'une erreur de la base (AX-14).
type ErrInvalid struct{ Err error }

// Error rend le message du refus.
func (e ErrInvalid) Error() string { return e.Err.Error() }

// Unwrap rend l'erreur d'origine.
func (e ErrInvalid) Unwrap() error { return e.Err }

// ErrExists : nom déjà pris.
type ErrExists struct{ Name string }

// Error signale le modèle déjà présent.
func (e ErrExists) Error() string { return fmt.Sprintf("Vhost Template \"%s\" already exist.", e.Name) }

// Add enregistre un modèle personnalisé à partir du contenu d'un fichier : ErrEmpty si le
// contenu est vide, erreur si {{server_name}} ou {{root}} manque, ErrExists si le nom est pris.
func Add(ctx context.Context, db *store.DB, name, content string, now time.Time) error {
	content = strings.TrimSpace(content)
	if content == "" {
		return ErrEmpty
	}
	for _, p := range RequiredPlaceholders {
		if !strings.Contains(content, "{{"+p+"}}") {
			return ErrInvalid{fmt.Errorf("Placeholder \"{{%s}}\" is required and missing.", p)}
		}
	}
	t, err := Parse(content)
	if err != nil {
		return ErrInvalid{err}
	}
	t.Name, t.Type = name, TypeCustom
	return db.InTx(ctx, func(tx *sql.Tx) error {
		var one int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM vhost_template WHERE name = ?`, name).Scan(&one)
		if err == nil {
			return ErrExists{name}
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return insert(ctx, tx, t, now)
	})
}

// ErrDirectory : dossier d'import absent.
type ErrDirectory struct{ Dir string }

// Error signale le dossier absent.
func (e ErrDirectory) Error() string { return fmt.Sprintf("Directory \"%s\" does not exist.", e.Dir) }

// ErrCustomExists : l'import s'arrête, un modèle livré porte le nom d'un modèle personnalisé.
type ErrCustomExists struct{ Name string }

// Error signale le modèle personnalisé du même nom.
func (e ErrCustomExists) Error() string {
	return fmt.Sprintf("Vhost Template \"%s\" already exists as a custom template.", e.Name)
}

// ErrNoTemplates : aucun modèle trouvé.
var ErrNoTemplates = errors.New("No vhost templates found.")

// Read parcourt dir/<application>/… : chaque fichier (dossiers et fichiers cachés
// ignorés) est un modèle nommé par son nom de fichier ; un modèle vide est ignoré. Erreurs :
// ErrDirectory, ErrNoTemplates, même nom dans deux applications.
func Read(dir string) ([]Template, error) {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return nil, ErrDirectory{strings.TrimRight(dir, "/") + "/"}
	}
	apps, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Template
	seen := map[string]string{}
	for _, app := range apps {
		if !app.IsDir() || strings.HasPrefix(app.Name(), ".") {
			continue
		}
		byName := map[string]Template{}
		root := filepath.Join(dir, app.Name())
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if strings.HasPrefix(d.Name(), ".") && path != root {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			t, err := Parse(string(b))
			if err != nil {
				return fmt.Errorf("%s : %w", path, err)
			}
			if t.Template != "" {
				t.Name, t.Type = d.Name(), TypeSystem
				byName[d.Name()] = t
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(byName))
		for n := range byName {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if other, dup := seen[n]; dup {
				return nil, fmt.Errorf("Vhost Template \"%s\" is defined twice (%s, %s).", n, other, app.Name())
			}
			seen[n] = app.Name()
			out = append(out, byName[n])
		}
	}
	if len(out) == 0 {
		return nil, ErrNoTemplates
	}
	return out, nil
}

// Import remplace les modèles système par ceux du dossier, en une transaction ; un nom
// déjà pris par un modèle personnalisé annule l'import. Renvoie le nombre importé.
func Import(ctx context.Context, db *store.DB, dir string, now time.Time) (int, error) {
	tpls, err := Read(dir)
	if err != nil {
		return 0, err
	}
	err = db.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM vhost_template WHERE type = ?`, TypeSystem); err != nil {
			return err
		}
		for _, t := range tpls {
			var one int
			if err := tx.QueryRowContext(ctx, `SELECT 1 FROM vhost_template WHERE name = ?`, t.Name).Scan(&one); err == nil {
				return ErrCustomExists{t.Name}
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if err := insert(ctx, tx, t, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(tpls), nil
}
