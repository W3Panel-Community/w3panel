package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// Column décrit une colonne telle que la voit PRAGMA table_info.
type Column struct {
	Name    string
	Type    string
	NotNull bool
	PK      bool
}

// Drift est un écart entre la base et le schéma attendu.
type Drift struct {
	// Severity : "erreur" (le panneau ne peut pas fonctionner correctement) ou
	// "info" (ajout toléré : table ou colonne supplémentaire, index en plus).
	Severity string
	Message  string
}

// Report est le résultat de Check.
type Report struct {
	Drifts []Drift
}

// Errors renvoie les écarts bloquants.
func (r Report) Errors() []Drift {
	var out []Drift
	for _, d := range r.Drifts {
		if d.Severity == "erreur" {
			out = append(out, d)
		}
	}
	return out
}

// schemaSnapshot est le relevé du schéma SQLite (tables, colonnes, index).
type schemaSnapshot struct {
	tables  map[string][]Column
	indexes map[string]indexInfo // nom → description
}

// indexInfo décrit un index (unicité, colonnes).
type indexInfo struct {
	table   string
	unique  bool
	columns string
}

// Check compare la base au schéma de base attendu (créé dans une base en mémoire à partir
// de BaseSchemaSQL) ; les tables des migrations suivantes ressortent en « info ». Lecture
// seule : aucune écriture dans db.
func Check(ctx context.Context, db *DB) (Report, error) {
	ref, err := sql.Open("sqlite", "file:w3panel-ref?mode=memory&cache=private")
	if err != nil {
		return Report{}, err
	}
	defer ref.Close()
	ref.SetMaxOpenConns(1)
	if _, err := ref.ExecContext(ctx, BaseSchemaSQL); err != nil {
		return Report{}, fmt.Errorf("schéma de référence : %w", err)
	}
	want, err := snapshot(ctx, ref)
	if err != nil {
		return Report{}, err
	}
	got, err := snapshot(ctx, db.DB)
	if err != nil {
		return Report{}, err
	}
	return compare(want, got), nil
}

// compare relève les écarts entre le schéma attendu et le schéma trouvé.
func compare(want, got schemaSnapshot) Report {
	var r Report
	add := func(sev, format string, a ...any) { r.Drifts = append(r.Drifts, Drift{sev, fmt.Sprintf(format, a...)}) }

	for _, table := range sortedKeys(want.tables) {
		gotCols, ok := got.tables[table]
		if !ok {
			add("erreur", "table absente : %s", table)
			continue
		}
		byName := map[string]Column{}
		for _, c := range gotCols {
			byName[c.Name] = c
		}
		wantNames := map[string]bool{}
		for _, w := range want.tables[table] {
			wantNames[w.Name] = true
			g, ok := byName[w.Name]
			switch {
			case !ok:
				add("erreur", "%s : colonne absente : %s", table, w.Name)
			case !strings.EqualFold(g.Type, w.Type):
				add("erreur", "%s.%s : type %s, attendu %s", table, w.Name, g.Type, w.Type)
			case g.NotNull != w.NotNull:
				add("erreur", "%s.%s : NOT NULL %v, attendu %v", table, w.Name, g.NotNull, w.NotNull)
			case g.PK != w.PK:
				add("erreur", "%s.%s : clé primaire %v, attendu %v", table, w.Name, g.PK, w.PK)
			}
		}
		for _, g := range gotCols {
			if !wantNames[g.Name] {
				add("info", "%s : colonne supplémentaire : %s", table, g.Name)
			}
		}
	}
	for _, table := range sortedKeys(got.tables) {
		if _, ok := want.tables[table]; !ok {
			add("info", "table supplémentaire : %s", table)
		}
	}
	for _, name := range sortedKeys(want.indexes) {
		w := want.indexes[name]
		g, ok := got.indexes[name]
		switch {
		case !ok:
			// Un index unique absent change le comportement (doublons possibles).
			sev := "info"
			if w.unique {
				sev = "erreur"
			}
			add(sev, "index absent : %s sur %s(%s)", name, w.table, w.columns)
		case g.table != w.table || g.columns != w.columns || g.unique != w.unique:
			add("erreur", "index %s : %s(%s) unique=%v, attendu %s(%s) unique=%v", name, g.table, g.columns, g.unique, w.table, w.columns, w.unique)
		}
	}
	return r
}

// querier est le sous-ensemble de *sql.DB utilisé pour lire le schéma.
type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// snapshot relève le schéma de la base (tables, colonnes, index).
func snapshot(ctx context.Context, q querier) (schemaSnapshot, error) {
	s := schemaSnapshot{tables: map[string][]Column{}, indexes: map[string]indexInfo{}}
	present, err := existingTables(ctx, q)
	if err != nil {
		return s, err
	}
	for table := range present {
		cols, err := tableInfo(ctx, q, table)
		if err != nil {
			return s, err
		}
		s.tables[table] = cols
		idx, err := indexList(ctx, q, table)
		if err != nil {
			return s, err
		}
		for k, v := range idx {
			s.indexes[k] = v
		}
	}
	return s, nil
}

// quoteIdent cite un identifiant SQLite entre guillemets doubles.
func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

// tableInfo lit les colonnes d'une table (PRAGMA table_info).
func tableInfo(ctx context.Context, q querier, table string) ([]Column, error) {
	rows, err := q.QueryContext(ctx, "PRAGMA table_info("+quoteIdent(table)+")")
	if err != nil {
		return nil, fmt.Errorf("table_info(%s) : %w", table, err)
	}
	defer rows.Close()
	var cols []Column
	for rows.Next() {
		var (
			cid     int
			name    string
			typ     string
			notnull int
			dflt    sql.NullString
			pk      int
		)
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols = append(cols, Column{Name: name, Type: typ, NotNull: notnull == 1, PK: pk > 0})
	}
	return cols, rows.Err()
}

// indexList lit les index créés explicitement d'une table (PRAGMA index_list et index_info).
func indexList(ctx context.Context, q querier, table string) (map[string]indexInfo, error) {
	rows, err := q.QueryContext(ctx, "PRAGMA index_list("+quoteIdent(table)+")")
	if err != nil {
		return nil, err
	}
	type entry struct {
		name   string
		unique bool
		origin string
	}
	var entries []entry
	for rows.Next() {
		var (
			seq     int
			name    string
			unique  int
			origin  string
			partial int
		)
		if err := rows.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
			rows.Close()
			return nil, err
		}
		entries = append(entries, entry{name, unique == 1, origin})
	}
	rows.Close()
	out := map[string]indexInfo{}
	for _, e := range entries {
		if e.origin != "c" { // index implicites (clé primaire, UNIQUE de colonne) ignorés
			continue
		}
		cr, err := q.QueryContext(ctx, "PRAGMA index_info("+quoteIdent(e.name)+")")
		if err != nil {
			return nil, err
		}
		var cols []string
		for cr.Next() {
			var (
				seqno, cid int
				name       sql.NullString
			)
			if err := cr.Scan(&seqno, &cid, &name); err != nil {
				cr.Close()
				return nil, err
			}
			cols = append(cols, name.String)
		}
		cr.Close()
		out[e.name] = indexInfo{table: table, unique: e.unique, columns: strings.Join(cols, ",")}
	}
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
