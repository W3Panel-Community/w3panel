package databases

import (
	"testing"
)

// Entries : bases par nom, avec site, serveur et utilisateurs par nom ; une base par son nom ;
// jamais de mot de passe ; base sans serveur enregistré gardée.
func TestEntries(t *testing.T) {
	s, _, _ := setup(t)
	if v, err := s.AddDatabase(ctx, 2, "zetadb", "zetauser", "Str0ng-pass!x"); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	if v, err := s.AddDatabase(ctx, 1, "salpha", "salphauser", "Str0ng-pass!x"); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	d, err := s.SiteDatabase(ctx, 1, "name = ?", "salpha")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.AddUser(ctx, 1, d.ID, "saaareader", "Str0ng-pass!x", "ro"); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	all, err := Entries(ctx, s.DB, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("%+v %v", all, err)
	}
	a, z := all[0], all[1]
	if a.Name != "salpha" || a.Domain != "a.test" || a.SiteID != 1 || a.Host != "127.0.0.1" || a.Port != 3306 || a.Engine != "MySQL" ||
		len(a.Users) != 2 || a.Users[0] != (EntryUser{"saaareader", "ro"}) || a.Users[1] != (EntryUser{"salphauser", "rw"}) {
		t.Fatalf("alpha : %+v", a)
	}
	if z.Name != "zetadb" || z.Domain != "b.test" || len(z.Users) != 1 || z.Users[0].UserName != "zetauser" {
		t.Fatalf("zeta : %+v", z)
	}
	one, err := Entries(ctx, s.DB, "zetadb")
	if err != nil || len(one) != 1 || one[0].Name != "zetadb" || len(one[0].Users) != 1 {
		t.Fatalf("%+v %v", one, err)
	}
	if none, err := Entries(ctx, s.DB, "absente"); err != nil || none == nil || len(none) != 0 {
		t.Fatalf("%+v %v", none, err)
	}
	// Serveur retiré de la table : la base reste listée, serveur vide.
	s.DB.Exec(`PRAGMA foreign_keys = OFF`)
	s.DB.Exec(`UPDATE "database" SET database_server_id = 999 WHERE name = 'zetadb'`)
	if one, err = Entries(ctx, s.DB, "zetadb"); err != nil || len(one) != 1 || one[0].Host != "" || one[0].Engine != "" {
		t.Fatalf("sans serveur : %+v %v", one, err)
	}
}
