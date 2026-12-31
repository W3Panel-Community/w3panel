package sqldump

import (
	"slices"
	"strings"
)

// cursor parcourt les mots d'une instruction.
type cursor struct {
	toks []token
	i    int
}

func (c *cursor) up() string {
	if c.i < len(c.toks) {
		return c.toks[c.i].up
	}
	return ""
}

func (c *cursor) punct(p string) bool {
	return c.i < len(c.toks) && c.toks[c.i].kind == punct && c.toks[c.i].text == p
}

// skip passe les mots donnés, dans n'importe quel ordre.
func (c *cursor) skip(words ...string) {
	for c.up() != "" && slices.Contains(words, c.up()) {
		c.i++
	}
}

// after avance juste après le premier des mots donnés et le rend ; "" s'il n'y en a pas.
func (c *cursor) after(words ...string) string {
	for ; c.i < len(c.toks); c.i++ {
		if u := c.up(); u != "" && slices.Contains(words, u) {
			c.i++
			return u
		}
	}
	return ""
}

// name lit un nom, avec ses préfixes (« base.table », « schéma.table »).
func (c *cursor) name() []token {
	var parts []token
	for c.i < len(c.toks) && (c.toks[c.i].kind == word || c.toks[c.i].kind == quoted) {
		parts = append(parts, c.toks[c.i])
		c.i++
		if !c.punct(".") {
			break
		}
		c.i++
	}
	return parts
}

// Mots qui donnent la nature de l'objet d'un CREATE, d'un ALTER ou d'un DROP.
var objectKinds = []string{"TABLE", "TABLES", "VIEW", "SEQUENCE", "INDEX", "TRIGGER", "PROCEDURE", "FUNCTION", "EVENT", "DATABASE", "SCHEMA",
	"TYPE", "DOMAIN", "EXTENSION", "RULE", "POLICY", "AGGREGATE", "OPERATOR", "COLLATION", "CAST", "LANGUAGE", "SERVER", "PUBLICATION",
	"SUBSCRIPTION", "STATISTICS", "ROLE", "USER", "GROUP", "OWNED", "TABLESPACE", "PACKAGE", "ROUTINE", "CONVERSION", "TRANSFORM", "ACCESS"}

// classify note les objets d'une instruction ; copyData : des données de COPY suivent.
func (s *scanner) classify(toks []token) (copyData bool, err error) {
	c := &cursor{toks: toks, i: 1}
	pg := s.opt.PostgreSQL
	switch toks[0].up {
	case "CREATE", "ALTER", "DROP":
		return false, s.definition(c, toks[0].up)
	case "INSERT", "REPLACE":
		c.skip("LOW_PRIORITY", "DELAYED", "HIGH_PRIORITY", "IGNORE", "INTO")
		return false, s.touch(c, Relation)
	case "UPDATE":
		c.skip("LOW_PRIORITY", "IGNORE", "ONLY")
		return false, s.touch(c, Relation)
	case "DELETE", "MERGE":
		if c.after("FROM", "INTO") == "" {
			return false, nil
		}
		c.skip("ONLY")
		return false, s.touch(c, Relation)
	case "TRUNCATE":
		c.skip("TABLE", "ONLY")
		return false, s.touchList(c, Relation)
	case "RENAME":
		if c.up() != "TABLE" && c.up() != "TABLES" {
			return false, nil
		}
		c.i++
		return false, s.touchList(c, Relation)
	case "LOAD":
		if c.after("TABLE") == "" {
			return false, nil
		}
		return false, s.touch(c, Relation)
	case "USE":
		if !pg {
			return false, s.sameDatabase(c, "USE")
		}
	case "COPY":
		if pg && !c.punct("(") {
			if err := s.touch(c, Relation); err != nil {
				return false, err
			}
			return c.after("FROM") != "" && c.up() == "STDIN", nil
		}
	}
	return false, nil
}

// definition : CREATE, ALTER ou DROP.
func (s *scanner) definition(c *cursor, verb string) error {
	pg := s.opt.PostgreSQL
	what := c.after(objectKinds...)
	temporary := slices.ContainsFunc(c.toks[:min(c.i, len(c.toks))], func(t token) bool { return t.up == "TEMPORARY" || t.up == "TEMP" })
	if pg && verb == "DROP" && what != "TABLE" && what != "VIEW" && slices.ContainsFunc(c.toks, func(t token) bool { return t.up == "CASCADE" }) {
		// « DROP TYPE … CASCADE » retirerait des colonnes des tables existantes.
		return &ForbiddenError{Statement: "DROP " + what + " … CASCADE"}
	}
	class := Relation
	switch what {
	case "DATABASE", "SCHEMA":
		if pg && what == "SCHEMA" {
			return nil
		}
		if verb == "DROP" || pg && verb == "CREATE" {
			return &ForbiddenError{Statement: verb + " " + what}
		}
		if pg {
			return nil
		}
		c.skip("IF", "NOT", "EXISTS")
		return s.sameDatabase(c, verb+" "+what)
	case "OWNED":
		return &ForbiddenError{Statement: verb + " OWNED"}
	case "TABLE", "TABLES", "VIEW":
		if verb == "CREATE" && !temporary {
			s.sum.Created++
		}
	case "SEQUENCE":
	case "INDEX", "TRIGGER", "RULE", "POLICY":
		// L'objet appartient à une table, nommée après ON (« TO » pour une règle).
		if what == "TRIGGER" && !pg {
			c.skip("IF", "NOT", "EXISTS")
			if err := s.touch(c, Trigger); err != nil {
				return err
			}
		}
		if what == "INDEX" && pg && verb != "CREATE" {
			break
		}
		if c.after("ON", "TO") == "" {
			return nil
		}
		c.skip("ONLY")
		return s.touch(c, Relation)
	case "PROCEDURE", "FUNCTION":
		if pg {
			return nil
		}
		class = Routine
	case "EVENT":
		if pg {
			return nil
		}
		class = Event
	default:
		return nil
	}
	c.skip("IF", "NOT", "EXISTS", "ONLY", "CONCURRENTLY")
	if temporary {
		return nil
	}
	if verb == "DROP" {
		return s.touchList(c, class)
	}
	return s.touch(c, class)
}

// touchList : noms séparés par « , » ou par TO (RENAME TABLE a TO b).
func (s *scanner) touchList(c *cursor, class Class) error {
	for {
		if err := s.touch(c, class); err != nil {
			return err
		}
		if c.punct("*") {
			c.i++
		}
		if !c.punct(",") && c.up() != "TO" {
			return nil
		}
		c.i++
		c.skip("ONLY")
	}
}

// touch note l'objet nommé à la position du curseur.
func (s *scanner) touch(c *cursor, class Class) error {
	parts := c.name()
	if len(parts) == 0 {
		return nil
	}
	o := Object{Class: class, Name: s.fold(parts[len(parts)-1])}
	if len(parts) > 1 {
		owner := parts[len(parts)-2]
		if s.opt.PostgreSQL {
			o.Schema = s.fold(owner)
		} else if !strings.EqualFold(owner.text, s.opt.Database) {
			return &ForbiddenError{Statement: c.toks[0].text + " … " + owner.text + "." + o.Name}
		}
	}
	if s.seen[o] {
		return nil
	}
	if len(s.sum.Objects) >= maxObjects {
		return ErrTooManyObjects
	}
	s.seen[o] = true
	s.sum.Objects = append(s.sum.Objects, o)
	return nil
}

// fold : PostgreSQL met en minuscules un nom écrit sans guillemets.
func (s *scanner) fold(t token) string {
	if s.opt.PostgreSQL && t.kind == word {
		return strings.ToLower(t.text)
	}
	return t.text
}

// sameDatabase refuse une autre base que celle de l'import.
func (s *scanner) sameDatabase(c *cursor, statement string) error {
	start := c.i
	parts := c.name()
	if len(parts) == 0 || strings.EqualFold(parts[0].text, s.opt.Database) {
		return nil
	}
	// « ALTER DATABASE CHARACTER SET … » : base courante.
	if strings.HasPrefix(statement, "ALTER") && c.toks[start].kind == word {
		switch parts[0].up {
		case "CHARACTER", "CHARSET", "COLLATE", "DEFAULT":
			return nil
		}
	}
	return &ForbiddenError{Statement: statement + " " + parts[0].text}
}

// Existing rend les objets du dump déjà présents parmi ceux de la base, dans l'ordre du dump.
// MySQL et MariaDB : casse ignorée (selon le serveur, « Users » et « users » sont la même table).
// PostgreSQL : un nom sans schéma est cherché dans tous les schémas.
func (s *Summary) Existing(present []Object, postgresql bool) []Object {
	key := func(o Object) Object {
		if !postgresql {
			o.Name, o.Schema = strings.ToLower(o.Name), ""
		}
		return o
	}
	have := make(map[Object]bool, 2*len(present))
	for _, o := range present {
		o = key(o)
		have[o] = true
		o.Schema = ""
		have[o] = true
	}
	var out []Object
	for _, o := range s.Objects {
		if have[key(o)] {
			out = append(out, o)
		}
	}
	return out
}
