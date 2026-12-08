package system

import "testing"

// Q11 : la compression des dumps (export et import, MySQL et PostgreSQL) est déduite du
// suffixe « .gz », casse ignorée ; un nom qui finit par « gz » sans point reste en clair.
func TestDumpCompressionMode(t *testing.T) {
	builders := map[string]func(file string) (Cmd, error){
		"DBExport": func(f string) (Cmd, error) { return DBExport("shopdb", f, "shop", nil) },
		"DBImport": func(f string) (Cmd, error) { return DBImport("shopdb", f, "shop", nil) },
		"PGExport": func(f string) (Cmd, error) { return PGExport("shopdb", f, "shop", nil) },
		"PGImport": func(f string) (Cmd, error) { return PGImport("shopdb", f, "shop", nil) },
	}
	for file, want := range map[string]string{
		"/home/shop/dump.sql.gz": "gz",
		"/home/shop/DUMP.SQL.GZ": "gz",
		"/home/shop/dump.sql":    "plain",
		"/home/shop/dump.sqlgz":  "plain",
		"/home/shop/dumpgz":      "plain",
	} {
		for name, build := range builders {
			c, err := build(file)
			if err != nil {
				t.Fatalf("%s %s : %v", name, file, err)
			}
			if got := c.Args[len(c.Args)-1]; got != want {
				t.Errorf("%s %s : mode %q, attendu %q", name, file, got, want)
			}
		}
	}
}
