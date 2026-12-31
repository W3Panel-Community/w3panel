package databases

// Contenu d'une base avant l'import d'un dump depuis la page des bases (G-464), et retrait de ce
// qu'un import arrêté en route y a laissé.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"w3panel/internal/sqldump"
	"w3panel/internal/sqlserver"
)

// maxObjects : objets lus au plus dans une base ; au-delà, l'import est refusé.
const maxObjects = 200_000

// object : objet d'une base et mot à écrire après DROP pour le retirer (vide : jamais retiré
// seul, il part avec sa table).
type object struct {
	sqldump.Object
	drop string
}

// Contents : objets d'une base à un moment donné.
type Contents struct{ objects []object }

// Objects : les mêmes, pour les comparer à ceux d'un dump.
func (c *Contents) Objects() []sqldump.Object {
	out := make([]sqldump.Object, len(c.objects))
	for i, o := range c.objects {
		out[i] = o.Object
	}
	return out
}

const mysqlContents = `SELECT 'relation', '', table_name, CASE table_type WHEN 'VIEW' THEN 'VIEW' WHEN 'SEQUENCE' THEN 'SEQUENCE' ELSE 'TABLE' END FROM information_schema.tables WHERE table_schema = DATABASE()
UNION ALL SELECT 'routine', '', routine_name, routine_type FROM information_schema.routines WHERE routine_schema = DATABASE()
UNION ALL SELECT 'event', '', event_name, 'EVENT' FROM information_schema.events WHERE event_schema = DATABASE()
UNION ALL SELECT 'trigger', '', trigger_name, '' FROM information_schema.triggers WHERE trigger_schema = DATABASE()`

const postgresContents = `SELECT 'relation', n.nspname::text, c.relname::text, CASE c.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' WHEN 'f' THEN 'FOREIGN TABLE' WHEN 'S' THEN 'SEQUENCE' WHEN 'r' THEN 'TABLE' WHEN 'p' THEN 'TABLE' ELSE '' END
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S', 'i', 'I') AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'`

var objectClasses = map[string]sqldump.Class{"relation": sqldump.Relation, "routine": sqldump.Routine, "event": sqldump.Event, "trigger": sqldump.Trigger}

// Contents lit les objets de la base name du site. Compte temporaire en lecture et écriture :
// MySQL ne montre les procédures qu'à un compte qui peut les exécuter.
func (s *Service) Contents(ctx context.Context, siteID int64, name string) (*Contents, error) {
	family, err := s.databaseFamily(ctx, siteID, name)
	if err != nil {
		return nil, err
	}
	q := mysqlContents
	if family == sqlserver.FamilyPostgreSQL {
		q = postgresContents
	}
	out := &Contents{}
	err = s.withData(ctx, siteID, name, sqlserver.PermReadWrite, false, func(c DataConn) error {
		res, err := c.Query(ctx, q, maxObjects, 64<<20)
		if err != nil {
			return err
		}
		if res.Truncated {
			return fmt.Errorf("the database %s has too many objects", name)
		}
		for _, r := range res.Rows {
			var v [4]string
			for i := range v {
				if i < len(r) {
					v[i], _ = r[i].(string)
				}
			}
			out.objects = append(out.objects, object{Object: sqldump.Object{Class: objectClasses[v[0]], Schema: v[1], Name: v[2]}, drop: v[3]})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// databaseFamily : famille du moteur de la base name du site.
func (s *Service) databaseFamily(ctx context.Context, siteID int64, name string) (string, error) {
	d, err := s.SiteDatabase(ctx, siteID, "name = ?", name)
	if err != nil {
		return "", err
	}
	sv, err := s.server(ctx, `id = ?`, d.ServerID)
	if err != nil {
		return "", err
	}
	return sv.Family(), nil
}

// dropOrder : les vues d'abord, elles lisent les tables ; les séquences après leurs tables.
var dropOrder = []string{"VIEW", "MATERIALIZED VIEW", "FOREIGN TABLE", "TABLE", "SEQUENCE", "PROCEDURE", "FUNCTION", "EVENT"}

// dropBatch : instructions envoyées ensemble (une instruction par objet, sous MaxStatements).
const dropBatch = 500

// DropAdded retire de la base name du site ce qui n'était pas dans before. Rend le nombre
// d'objets retirés.
func (s *Service) DropAdded(ctx context.Context, siteID int64, name string, before *Contents) (int, error) {
	now, err := s.Contents(ctx, siteID, name)
	if err != nil {
		return 0, err
	}
	known := make(map[sqldump.Object]bool, len(before.objects))
	for _, o := range before.objects {
		known[o.Object] = true
	}
	family, err := s.databaseFamily(ctx, siteID, name)
	if err != nil {
		return 0, err
	}
	pg := family == sqlserver.FamilyPostgreSQL
	var drops []string
	for _, kind := range dropOrder {
		for _, o := range now.objects {
			if o.drop == kind && !known[o.Object] {
				drops = append(drops, dropStatement(o, pg))
			}
		}
	}
	for batch := range slices.Chunk(drops, dropBatch) {
		if !pg {
			batch = append([]string{"SET SESSION foreign_key_checks = 0;"}, batch...)
		}
		err := s.withData(ctx, siteID, name, sqlserver.PermReadWrite, true, func(c DataConn) error {
			_, err := c.Execute(ctx, strings.Join(batch, "\n"))
			return err
		})
		if err != nil {
			return 0, err
		}
	}
	return len(drops), nil
}

// dropStatement : DROP … IF EXISTS d'un objet créé par l'import. PostgreSQL : CASCADE, les objets
// de l'import peuvent dépendre les uns des autres (rien d'antérieur ne peut dépendre d'eux).
func dropStatement(o object, pg bool) string {
	if pg {
		q := func(n string) string { return `"` + strings.ReplaceAll(n, `"`, `""`) + `"` }
		return "DROP " + o.drop + " IF EXISTS " + q(o.Schema) + "." + q(o.Name) + " CASCADE;"
	}
	return "DROP " + o.drop + " IF EXISTS `" + strings.ReplaceAll(o.Name, "`", "``") + "`;"
}
