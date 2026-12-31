package databases

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"w3panel/internal/validate"
)

func freeNames(t *testing.T, s *Service, site int64) string {
	t.Helper()
	list, err := FreeUsers(ctx, s.DB, site)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, u := range list {
		out = append(out, u.UserName+"<"+u.LastDatabase)
	}
	return strings.Join(out, ",")
}

func usersOf(t *testing.T, s *Service, database string) string {
	t.Helper()
	list, err := Entries(ctx, s.DB, database)
	if err != nil || len(list) != 1 {
		t.Fatalf("base %s : %v %v", database, list, err)
	}
	var out []string
	for _, u := range list[0].Users {
		out = append(out, u.UserName+" "+u.Permissions)
	}
	return strings.Join(out, ",")
}

func okV(t *testing.T, v Violations, err error) {
	t.Helper()
	if err != nil || len(v) != 0 {
		t.Fatalf("%v %v", v, err)
	}
}

// twoUsers : base shopdb du site 1, avec shopuser (rw) et shopread (ro).
func twoUsers(t *testing.T, s *Service) {
	t.Helper()
	v, err := s.AddDatabase(ctx, 1, "shopdb", "shopuser", "secret123456")
	okV(t, v, err)
	d, err := s.SiteDatabase(ctx, 1, "name = ?", "shopdb")
	if err != nil {
		t.Fatal(err)
	}
	v, err = s.AddUser(ctx, 1, d.ID, "shopread", "secret456789", "ro")
	okV(t, v, err)
}

// G-465 : supprimer une base garde ses utilisateurs ; recréée par le même site, elle les retrouve
// avec leur mot de passe et leurs droits ; un autre site ne les reçoit jamais.
func TestDeleteDatabaseKeepsUsers(t *testing.T) {
	s, fa, _ := setup(t)
	twoUsers(t, s)
	fa.ops = nil
	if err := s.DeleteDatabase(ctx, 1, "shopdb"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fa.ops, " | "); got != "drop db shopdb | suspend user shopuser | suspend user shopread" {
		t.Fatalf("opérations : %s", got)
	}
	if got := freeNames(t, s, 1); got != "shopread<shopdb,shopuser<shopdb" {
		t.Fatalf("utilisateurs gardés : %s", got)
	}
	// Nom toujours pris, pour tous les sites ; compte d'un autre site jamais rattaché.
	for _, site := range []int64{1, 2} {
		if msgs, err := s.ValidateUserName(ctx, "shopuser"); err != nil || len(msgs) != 1 || msgs[0] != MsgExists {
			t.Fatalf("site %d : %v %v", site, msgs, err)
		}
	}
	if v, err := s.AddDatabase(ctx, 2, "otherdb", "shopuser", "secret123456"); err != nil || v["userName"][0] != MsgExists {
		t.Fatalf("utilisateur d'un autre site : %v %v", v, err)
	}
	if v, err := s.AddDatabase(ctx, 2, "shopdb", "", ""); err != nil || v["userName"][0] != validate.MsgNotBlank {
		t.Fatalf("base du même nom d'un autre site : %v %v", v, err)
	}
	fa.ops = nil
	v, err := s.AddDatabase(ctx, 2, "shopdb", "zuser1", "secret123456")
	okV(t, v, err)
	if got := strings.Join(fa.ops, " | "); got != "create db shopdb | create user zuser1 rw shopdb secret123456" || freeNames(t, s, 1) != "shopread<shopdb,shopuser<shopdb" {
		t.Fatalf("base d'un autre site : %s", got)
	}
	if err := s.DeleteDatabase(ctx, 2, "shopdb"); err != nil {
		t.Fatal(err)
	}
	// Même site, même nom, avec un nouvel utilisateur.
	fa.ops = nil
	v, err = s.AddDatabase(ctx, 1, "shopdb", "newuser", "secret000000")
	okV(t, v, err)
	want := "create db shopdb | create user newuser rw shopdb secret000000 | replace user shopread ro shopdb secret456789 | replace user shopuser rw shopdb secret123456"
	if got := strings.Join(fa.ops, " | "); got != want {
		t.Fatalf("base recréée : %s", got)
	}
	if got := usersOf(t, s, "shopdb"); got != "newuser rw,shopread ro,shopuser rw" || freeNames(t, s, 1) != "" || freeNames(t, s, 2) != "zuser1<shopdb" {
		t.Fatalf("utilisateurs : %s", got)
	}
}

// G-465 : même nom, sans utilisateur demandé ; mot de passe sans nom refusé.
func TestRecreatedDatabaseWithoutNewUser(t *testing.T) {
	s, _, _ := setup(t)
	twoUsers(t, s)
	s.DeleteDatabase(ctx, 1, "shopdb")
	if v, err := s.AddDatabase(ctx, 1, "shopdb", "", "secret123456"); err != nil || len(v["userName"]) == 0 {
		t.Fatalf("mot de passe sans utilisateur : %v %v", v, err)
	}
	v, err := s.AddDatabase(ctx, 1, "shopdb", "", "")
	okV(t, v, err)
	if got := usersOf(t, s, "shopdb"); got != "shopread ro,shopuser rw" {
		t.Fatal(got)
	}
	// L'un d'eux nommé, avec un nouveau mot de passe : rattaché une seule fois.
	s.DeleteDatabase(ctx, 1, "shopdb")
	v, err = s.AddDatabase(ctx, 1, "shopdb", "shopuser", "changed-pass-1")
	okV(t, v, err)
	if got := usersOf(t, s, "shopdb"); got != "shopread ro,shopuser rw" {
		t.Fatal(got)
	}
	var id int64
	s.DB.QueryRow(`SELECT id FROM database_user WHERE user_name = 'shopuser'`).Scan(&id)
	if c, err := s.UserCredentials(ctx, id); err != nil || c.Password != "changed-pass-1" {
		t.Fatalf("mot de passe : %+v %v", c, err)
	}
}

// G-465 : utilisateur sans base rattaché à une autre base du site, supprimé, ou refusé quand il est
// sur un autre serveur SQL.
func TestFreeUserAttachedOrDeleted(t *testing.T) {
	s, fa, _ := setup(t)
	twoUsers(t, s)
	s.DeleteDatabase(ctx, 1, "shopdb")
	v, err := s.AddDatabase(ctx, 1, "blogdb", "shopuser", "")
	okV(t, v, err)
	if got := usersOf(t, s, "blogdb"); got != "shopuser rw" || freeNames(t, s, 1) != "shopread<shopdb" {
		t.Fatalf("base créée avec un utilisateur gardé : %s", got)
	}
	d, _ := s.SiteDatabase(ctx, 1, "name = ?", "blogdb")
	fa.ops = nil
	v, err = s.AddUser(ctx, 1, d.ID, "shopread", "", "rw")
	okV(t, v, err)
	if got := strings.Join(fa.ops, " | "); got != "replace user shopread rw blogdb secret456789" {
		t.Fatal(got)
	}
	// Déjà sur une base : une seule base par utilisateur.
	if v, err := s.AddUser(ctx, 1, d.ID, "shopread", "secret456789", "rw"); err != nil || v["userName"][0] != MsgExists {
		t.Fatalf("%v %v", v, err)
	}
	s.DeleteDatabase(ctx, 1, "blogdb")
	if err := s.DeleteUser(ctx, 2, "shopread"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("supprimé depuis un autre site : %v", err)
	}
	fa.ops = nil
	if err := s.DeleteUser(ctx, 1, "shopread"); err != nil || strings.Join(fa.ops, ",") != "drop user shopread" || freeNames(t, s, 1) != "shopuser<blogdb" {
		t.Fatalf("suppression : %v %v", err, fa.ops)
	}
	// Autre serveur actif : l'utilisateur gardé reste sur le sien, qui ne peut pas être retiré.
	s.DB.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port)
		SELECT created_at, updated_at, 0, 0, engine, version, 'db2.test', user_name, password, port FROM database_server WHERE id = 1`)
	s.DB.Exec(`UPDATE database_server SET is_active = id = 2, is_default = 0`)
	if v, err := s.AddDatabase(ctx, 1, "blogdb", "", ""); err != nil || len(v["userName"]) == 0 {
		t.Fatalf("autre serveur : %v %v", v, err)
	}
	if v, err := s.AddDatabase(ctx, 1, "wikidb", "shopuser", "secret123456"); err != nil || v["userName"][0] != MsgExists {
		t.Fatalf("autre serveur : %v %v", v, err)
	}
	if _, err := s.DeleteServer(ctx, 1); !errors.Is(err, ErrServerInUse) {
		t.Fatalf("serveur retiré avec un utilisateur gardé : %v", err)
	}
}

// G-465 : suppression du site, et base de Staging : plus aucun utilisateur.
func TestUsersNotKept(t *testing.T) {
	s, fa, _ := setup(t)
	twoUsers(t, s)
	s.DeleteDatabase(ctx, 1, "shopdb")
	v, err := s.AddDatabase(ctx, 1, "blogdb", "bloguser", "secret123456")
	okV(t, v, err)
	fa.ops = nil
	if err := s.DeleteSiteDatabases(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fa.ops, " | "); got != "drop db blogdb | drop user bloguser | drop user shopread | drop user shopuser" || freeNames(t, s, 1) != "" {
		t.Fatalf("suppression du site : %s", got)
	}
	v, err = s.AddDatabase(ctx, 1, "shopdb", "shopuser", "secret123456")
	okV(t, v, err)
	st := []StagingDatabase{{Name: "staging-shopdb", Source: "shopdb", ServerID: 1, Users: []StagingUser{{Name: "staging-shopuser", Permissions: "rw"}}}}
	if err := s.CreateStagingDatabase(ctx, 2, st[0], func() string { return "secret123456" }); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteDatabase(ctx, 2, "staging-shopdb"); err != nil || freeNames(t, s, 2) != "" {
		t.Fatalf("utilisateur de Staging gardé : %v", err)
	}
}

// G-465 : un échec laisse la base enregistrée à la suppression ; à la création, l'utilisateur gardé
// reste sans base et bloqué.
func TestFreeUsersAfterFailure(t *testing.T) {
	s, fa, _ := setup(t)
	twoUsers(t, s)
	fa.failOn = "suspend user shopread"
	if err := s.DeleteDatabase(ctx, 1, "shopdb"); err == nil || usersOf(t, s, "shopdb") != "shopread ro,shopuser rw" || freeNames(t, s, 1) != "" {
		t.Fatalf("échec de la suppression : %v", err)
	}
	fa.failOn = ""
	if err := s.DeleteDatabase(ctx, 1, "shopdb"); err != nil {
		t.Fatal(err)
	}
	fa.failOn, fa.ops = "replace user shopuser", nil
	if _, err := s.AddDatabase(ctx, 1, "shopdb", "", ""); err == nil {
		t.Fatal("échec attendu")
	}
	if got := strings.Join(fa.ops, " | "); !strings.HasSuffix(got, "suspend user shopread | suspend user shopuser | drop db shopdb") || freeNames(t, s, 1) != "shopread<shopdb,shopuser<shopdb" {
		t.Fatalf("retour arrière : %s", got)
	}
	// Enregistrement impossible : même retour arrière.
	fa.failOn, fa.ops = "", nil
	s.DB.Exec(`CREATE TRIGGER refus BEFORE INSERT ON database_user BEGIN SELECT RAISE(ABORT, 'refus'); END`)
	if _, err := s.AddDatabase(ctx, 1, "shopdb", "", ""); err == nil || !strings.HasSuffix(strings.Join(fa.ops, " | "), "suspend user shopuser | drop db shopdb") {
		t.Fatalf("%v %v", err, fa.ops)
	}
	var n int
	if err := s.DB.InTx(ctx, func(tx *sql.Tx) error { return tx.QueryRow(`SELECT COUNT(*) FROM "database"`).Scan(&n) }); err != nil || n != 0 {
		t.Fatalf("base enregistrée : %d %v", n, err)
	}
}
