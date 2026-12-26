package databases

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/mysqladmin"
	"w3panel/internal/stagingname"
)

// likeAdmin : faux serveur qui crée une base comme une autre et donne la taille des bases.
type likeAdmin struct {
	*fakeAdmin
	size int64
}

func (a likeAdmin) CreateDatabaseLike(_ context.Context, n, like string) error {
	return a.do("create db " + n + " like " + like)
}
func (a likeAdmin) DatabaseSize(context.Context, string) (int64, error) {
	return a.size, a.do("size")
}

// stagingSetup : production (site 1) avec une base et deux utilisateurs, Staging (site 2).
func stagingSetup(t *testing.T) (*Service, *fakeAdmin) {
	t.Helper()
	s, fa, _ := setup(t)
	s.Open = func(context.Context, mysqladmin.Server) (Admin, error) { return likeAdmin{fa, 1000}, nil }
	if v, err := s.AddDatabase(ctx, 1, "shopdb", "shopuser", "secret123456"); err != nil || len(v) != 0 {
		t.Fatalf("%v %v", v, err)
	}
	if v, err := s.AddUser(ctx, 1, 1, "reader", "lecture12345", mysqladmin.PermReadOnly); err != nil || len(v) != 0 {
		t.Fatalf("%v %v", v, err)
	}
	fa.ops = nil
	return s, fa
}

func passwords() func() string {
	n := 0
	return func() string { n++; return "neuf-" + string(rune('0'+n)) }
}

// Bases du Staging (G-451) : noms préfixés, mêmes droits, mots de passe neufs, jeu de caractères
// de la production ; les bases de la production ne sont jamais écrites.
func TestStagingDatabases(t *testing.T) {
	s, fa := stagingSetup(t)
	dbs, err := s.StagingDatabases(ctx, 1, 0)
	if err != nil || len(dbs) != 1 {
		t.Fatalf("%+v %v", dbs, err)
	}
	d := dbs[0]
	if d.Source != "shopdb" || d.Name != "staging-shopdb" || d.Exists || !slices.Equal(d.Users, []StagingUser{{"staging-shopuser", "rw"}, {"staging-reader", "ro"}}) {
		t.Fatalf("%+v", d)
	}
	if len(fa.ops) != 0 {
		t.Fatalf("serveur modifié par la préparation : %v", fa.ops)
	}
	if err := s.CreateStagingDatabase(ctx, 2, d, passwords()); err != nil {
		t.Fatal(err)
	}
	want := "create db staging-shopdb like shopdb|create user staging-shopuser rw staging-shopdb neuf-1|create user staging-reader ro staging-shopdb neuf-2"
	if got := strings.Join(fa.ops, "|"); got != want {
		t.Fatalf("opérations : %s", got)
	}
	conns, err := s.SiteConnections(ctx, 2)
	if err != nil || len(conns) != 2 || conns[0].User != "staging-shopuser" || conns[0].Password != "neuf-1" || conns[0].Permissions != "rw" || conns[1].Password != "neuf-2" {
		t.Fatalf("%+v %v", conns, err)
	}
	if pw, err := s.SitePasswords(ctx, 1); err != nil || !slices.Equal(pw, []string{"secret123456", "lecture12345"}) {
		t.Fatalf("mots de passe de la production : %v %v", pw, err)
	}
	if dbs, err = s.StagingDatabases(ctx, 1, 2); err != nil || len(dbs) != 1 || !dbs[0].Exists {
		t.Fatalf("actualisation : %+v %v", dbs, err)
	}
	if _, err := s.StagingDatabases(ctx, 1, 0); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("base d'un autre site prise pour celle du Staging : %v", err)
	}
	if n, err := s.SiteDatabasesSize(ctx, 1); err != nil || n != 1000 {
		t.Fatalf("taille : %d %v", n, err)
	}
}

// Nom déjà pris sur le serveur, hors du panneau : refusé avant toute création.
func TestStagingDatabaseNameTaken(t *testing.T) {
	s, fa := stagingSetup(t)
	fa.existing["staging-shopdb"] = true
	if _, err := s.StagingDatabases(ctx, 1, 0); !errors.Is(err, ErrNameTaken) || !strings.Contains(err.Error(), "staging-shopdb") {
		t.Fatalf("%v", err)
	}
	if err := s.CreateStagingDatabase(ctx, 2, StagingDatabase{Name: "staging-shopdb", ServerID: 1}, passwords()); !errors.Is(err, ErrNameTaken) || len(fa.ops) != 0 {
		t.Fatalf("%v %v", err, fa.ops)
	}
}

// Échec sur un utilisateur : ce qui a été créé est retiré du serveur, rien n'est enregistré.
func TestCreateStagingDatabaseCleansUp(t *testing.T) {
	s, fa := stagingSetup(t)
	dbs, err := s.StagingDatabases(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	fa.failOn = "create user staging-reader"
	if err := s.CreateStagingDatabase(ctx, 2, dbs[0], passwords()); err == nil {
		t.Fatal("échec attendu")
	}
	if got := strings.Join(fa.ops[len(fa.ops)-2:], "|"); got != "drop user staging-shopuser|drop db staging-shopdb" {
		t.Fatalf("%v", fa.ops)
	}
	if left, err := s.SiteDatabases(ctx, 2); err != nil || len(left) != 0 {
		t.Fatalf("%v %v", left, err)
	}
}

// EmptyDatabase ne vide jamais une base de production, même appartenant au site donné.
func TestEmptyDatabaseStagingOnly(t *testing.T) {
	s, fa := stagingSetup(t)
	for _, name := range []string{"shopdb", "", "mysql", "Staging", "stagingdb"} {
		if err := s.EmptyDatabase(ctx, 1, name, "shopdb"); err == nil {
			t.Errorf("%q vidée", name)
		}
	}
	if err := s.EmptyDatabase(ctx, 1, "staging-shopdb", "shopdb"); !errors.Is(err, ErrNotFound) {
		t.Errorf("base absente du site : %v", err)
	}
	if len(fa.ops) != 0 {
		t.Fatalf("serveur modifié : %v", fa.ops)
	}
	dbs, _ := s.StagingDatabases(ctx, 1, 0)
	if err := s.CreateStagingDatabase(ctx, 2, dbs[0], passwords()); err != nil {
		t.Fatal(err)
	}
	fa.ops = nil
	if err := s.EmptyDatabase(ctx, 1, "staging-shopdb", "shopdb"); !errors.Is(err, ErrNotFound) || len(fa.ops) != 0 {
		t.Fatalf("base d'un autre site : %v %v", err, fa.ops)
	}
	if err := s.EmptyDatabase(ctx, 2, "staging-shopdb", "shopdb"); err != nil {
		t.Fatal(err)
	}
	ops := strings.Join(fa.ops, "|")
	if !strings.HasPrefix(ops, "drop db staging-shopdb|create db staging-shopdb like shopdb|") || !strings.Contains(ops, "staging-shopuser rw staging-shopdb neuf-1") || !strings.Contains(ops, "staging-reader ro staging-shopdb neuf-2") {
		t.Fatalf("%s", ops)
	}
}

// OwnerAccount : utilisateur en lecture-écriture de la base ; sans lui, compte temporaire.
func TestOwnerAccount(t *testing.T) {
	s, fa := stagingSetup(t)
	opts, drop, err := s.OwnerAccount(ctx, 1, "shopdb")
	if err != nil || !strings.Contains(string(opts), `user="shopuser"`) || !strings.Contains(string(opts), "secret123456") {
		t.Fatalf("%s %v", opts, err)
	}
	if err := drop(ctx); err != nil || len(fa.ops) != 0 {
		t.Fatalf("l'utilisateur du site ne doit pas être touché : %v %v", err, fa.ops)
	}
	s.DB.Exec(`UPDATE database_user SET permissions = 'ro'`)
	if opts, drop, err = s.OwnerAccount(ctx, 1, "shopdb"); err != nil || !strings.Contains(string(opts), `user="lpimport-`) {
		t.Fatalf("%s %v", opts, err)
	}
	if err := drop(ctx); err != nil || !strings.HasPrefix(fa.ops[len(fa.ops)-1], "drop user lpimport-") {
		t.Fatalf("%v %v", err, fa.ops)
	}
	if _, _, err := s.OwnerAccount(ctx, 2, "shopdb"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("base d'un autre site : %v", err)
	}
}

// Préfixe réservé : refusé pour une base et un utilisateur ordinaires.
func TestStagingPrefixReserved(t *testing.T) {
	s, fa := stagingSetup(t)
	for _, n := range []string{"staging-x", "Staging-x"} {
		v, err := s.AddDatabase(ctx, 1, n, n+"u", "secret123456")
		if err != nil || !slices.Contains(v["name"], stagingname.MsgReserved) || !slices.Contains(v["userName"], stagingname.MsgReserved) {
			t.Errorf("%s : %v %v", n, v, err)
		}
	}
	if v, err := s.AddUser(ctx, 1, 1, "staging-u", "secret123456", "rw"); err != nil || !slices.Contains(v["userName"], stagingname.MsgReserved) {
		t.Errorf("%v %v", v, err)
	}
	if len(fa.ops) != 0 {
		t.Fatalf("%v", fa.ops)
	}
}
