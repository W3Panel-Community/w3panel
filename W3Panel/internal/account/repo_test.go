package account

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"w3panel/internal/auth"
	"w3panel/internal/validate"
)

// addSite crée un site minimal (domaine et utilisateur système uniques).
func addSite(t *testing.T, s *Service, domain, sysUser string) int64 {
	t.Helper()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, 'public', ?, 0, '', 0, 0)`, domain, sysUser)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

// timezoneID renvoie l'identifiant d'un fuseau de la base migrée.
func timezoneID(t *testing.T, s *Service, name string) int64 {
	t.Helper()
	id, err := Repo{s.DB}.TimezoneID(ctx, name)
	if err != nil || id == 0 {
		t.Fatalf("fuseau %s : %d %v", name, id, err)
	}
	return id
}

// Lectures du dépôt : par identifiant, par nom (casse comprise), compte inconnu nil sans
// erreur, comptage, liste triée, double authentification et hachage modifiés.
func TestRepoReadsListAndUpdates(t *testing.T) {
	s, now := setup(t)
	repo := Repo{s.DB}
	if n, err := repo.Count(ctx); err != nil || n != 0 {
		t.Fatalf("base vide : %d %v", n, err)
	}
	zoe := addUser(t, s, "zoe", "x", RoleUser, false, false, "SECRETZOE")
	ada := addUser(t, s, "ada", "x", RoleAdmin, true, true, "SECRETADA")
	addUser(t, s, "max", "x", RoleSiteManager, false, true, "SECRETMAX")

	u, err := repo.ByID(ctx, ada)
	if err != nil || u == nil || u.UserName != "ada" || !u.IsAdmin() || !u.SeesAllSites() || !u.MFA || !u.Active || u.MFASecret != "SECRETADA" || u.Email != "ada@example.test" {
		t.Fatalf("lecture par identifiant : %+v %v", u, err)
	}
	if u, err := repo.ByUserName(ctx, "zoe"); err != nil || u == nil || u.ID != zoe || u.Active || u.IsAdmin() || u.SeesAllSites() {
		t.Fatalf("lecture par nom : %+v %v", u, err)
	}
	for _, name := range []string{"Zoe", "ghost", ""} {
		if u, err := repo.ByUserName(ctx, name); u != nil || err != nil {
			t.Fatalf("nom %q : %+v %v", name, u, err)
		}
	}
	if u, err := repo.ByID(ctx, 999999); u != nil || err != nil {
		t.Fatalf("identifiant inconnu : %+v %v", u, err)
	}
	if n, err := repo.Count(ctx); err != nil || n != 3 {
		t.Fatalf("comptage : %d %v", n, err)
	}

	list, err := repo.List(ctx)
	if err != nil || len(list) != 3 {
		t.Fatalf("liste : %+v %v", list, err)
	}
	want := []ListedUser{
		{"ada", "F", "L", "ada@example.test", RoleAdmin, true},
		{"max", "F", "L", "max@example.test", RoleSiteManager, true},
		{"zoe", "F", "L", "zoe@example.test", RoleUser, false},
	}
	if !reflect.DeepEqual(list, want) {
		t.Fatalf("liste : %+v", list)
	}

	// Double authentification coupée : secret conservé, comptage suivi.
	if n, _ := repo.CountMFA(ctx); n != 1 {
		t.Fatalf("comptes avec double authentification : %d", n)
	}
	if err := repo.SetMFA(ctx, ada, false, *now); err != nil {
		t.Fatal(err)
	}
	if u, _ := repo.ByID(ctx, ada); u.MFA || u.MFASecret != "SECRETADA" {
		t.Fatalf("désactivation de la double authentification : %+v", u)
	}
	if n, _ := repo.CountMFA(ctx); n != 0 {
		t.Fatalf("comptes avec double authentification : %d", n)
	}
	if err := repo.SetPasswordHash(ctx, zoe, "nouveau", *now); err != nil {
		t.Fatal(err)
	}
	var hash, updated string
	s.DB.QueryRow(`SELECT password, CAST(updated_at AS TEXT) FROM user WHERE id = ?`, zoe).Scan(&hash, &updated)
	if hash != "nouveau" || updated != "2027-01-15 08:00:00" {
		t.Fatalf("hachage remplacé : %q %q", hash, updated)
	}
}

// Liste d'administration : comptes triés, sites de chacun triés (aucun : liste vide).
func TestAdminListAndSitesOf(t *testing.T) {
	s, _ := setup(t)
	repo := Repo{s.DB}
	bob := addUser(t, s, "bob", "x", RoleUser, false, true, "SECRETBOB")
	ada := addUser(t, s, "ada", "x", RoleAdmin, false, true, "SECRETADA")
	b := addSite(t, s, "b.test", "sysb")
	a := addSite(t, s, "a.test", "sysa")
	addSite(t, s, "c.test", "sysc")
	for _, sid := range []int64{b, a} {
		if _, err := s.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, sid); err != nil {
			t.Fatal(err)
		}
	}
	users, sites, err := repo.AdminList(ctx)
	if err != nil || len(users) != 2 || users[0].ID != ada || users[1].ID != bob {
		t.Fatalf("liste d'administration : %+v %v", users, err)
	}
	if !reflect.DeepEqual(sites[bob], []string{"a.test", "b.test"}) || len(sites[ada]) != 0 {
		t.Fatalf("sites : %v", sites)
	}
}

// Sites selon le rôle : aucun hors ROLE_USER ; pour ROLE_USER, domaines inconnus ignorés,
// doublons retirés, tri ; aucun site valable : MsgNotValid.
func TestResolveSites(t *testing.T) {
	s, _ := setup(t)
	addSite(t, s, "a.test", "sysa")
	addSite(t, s, "b.test", "sysb")
	for _, role := range []string{RoleAdmin, RoleSiteManager} {
		if d, msgs, err := ResolveSites(ctx, s.DB, role, "a.test", 0); d != nil || msgs != nil || err != nil {
			t.Fatalf("rôle %s : %v %v %v", role, d, msgs, err)
		}
	}
	d, msgs, err := ResolveSites(ctx, s.DB, RoleUser, " b.test, ghost.test,a.test, b.test ,", 0)
	if err != nil || msgs != nil || !reflect.DeepEqual(d, []string{"a.test", "b.test"}) {
		t.Fatalf("liste réduite : %v %v %v", d, msgs, err)
	}
	for _, list := range []string{"", " , ", "ghost.test"} {
		if d, msgs, err := ResolveSites(ctx, s.DB, RoleUser, list, 0); err != nil || d != nil || !reflect.DeepEqual(msgs, []string{validate.MsgNotValid}) {
			t.Fatalf("liste %q : %v %v %v", list, d, msgs, err)
		}
	}
	if !ValidRole(RoleAdmin) || !ValidRole(RoleUser) || !ValidRole(RoleSiteManager) || ValidRole("ROLE_ROOT") || ValidRole("") {
		t.Fatal("rôles reconnus")
	}
}

// Création : site inconnu refusé (ErrUnknownSite) sans rien créer ; sinon compte enregistré
// avec ses champs, mot de passe haché, double authentification coupée, sites rattachés
// (doublon ignoré).
func TestCreateUserAttachesSitesInTransaction(t *testing.T) {
	s, now := setup(t)
	repo := Repo{s.DB}
	tz := timezoneID(t, s, "Europe/Paris")
	addSite(t, s, "a.test", "sysa")
	addSite(t, s, "b.test", "sysb")
	n := NewUser{UserName: "bob", Email: "bob@example.test", FirstName: "Bob", LastName: "Martin", Password: "motdepasse1", TimezoneID: tz, Role: RoleUser}

	_, err := CreateUser(ctx, s.DB, n, true, []string{"a.test", "ghost.test"}, *now)
	var unknown ErrUnknownSite
	if !errors.As(err, &unknown) || unknown.Domain != "ghost.test" || err.Error() != `Site "ghost.test" does not exist.` {
		t.Fatalf("site inconnu : %v", err)
	}
	if c, _ := repo.Count(ctx); c != 0 {
		t.Fatal("compte créé malgré le site inconnu")
	}

	id, err := CreateUser(ctx, s.DB, n, false, []string{"b.test", "a.test", "a.test"}, *now)
	if err != nil || id == 0 {
		t.Fatalf("création : %d %v", id, err)
	}
	u, _ := repo.ByID(ctx, id)
	if u == nil || u.UserName != "bob" || u.Email != "bob@example.test" || u.FirstName != "Bob" || u.LastName != "Martin" ||
		u.Role != RoleUser || u.Active || u.MFA || u.MFASecret == "" || u.TimezoneID.Int64 != tz {
		t.Fatalf("compte créé : %+v", u)
	}
	if ok, _, err := auth.VerifyPassword(u.Password, "motdepasse1"); !ok || err != nil {
		t.Fatalf("mot de passe non haché correctement : %v %v", ok, err)
	}
	if sites, _ := repo.SitesOf(ctx, id); !reflect.DeepEqual(sites, []string{"a.test", "b.test"}) {
		t.Fatalf("sites rattachés : %v", sites)
	}
}

// Premier administrateur : créé actif, sans double authentification, si la table est vide ;
// refusé (ErrNotFirstUser) dès qu'un compte existe.
func TestCreateFirstAdmin(t *testing.T) {
	s, now := setup(t)
	repo := Repo{s.DB}
	n := NewUser{UserName: "ada", Email: "ada@example.test", FirstName: "Ada", LastName: "Lovelace", Password: "motdepasse1", TimezoneID: timezoneID(t, s, "Europe/Paris")}
	id, err := CreateFirstAdmin(ctx, s.DB, n, *now)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := repo.ByID(ctx, id)
	if u == nil || !u.IsAdmin() || !u.Active || u.MFA || u.MFASecret == "" {
		t.Fatalf("premier administrateur : %+v", u)
	}
	n.UserName, n.Email = "bob", "bob@example.test"
	if _, err := CreateFirstAdmin(ctx, s.DB, n, *now); !errors.Is(err, ErrNotFirstUser) {
		t.Fatalf("second « premier » administrateur : %v", err)
	}
	if c, _ := repo.Count(ctx); c != 1 {
		t.Fatalf("comptes : %d", c)
	}
}

// Modification par un administrateur : rétrograder ou désactiver le dernier administrateur
// actif est refusé (ErrLastAdmin) sans rien changer ; un administrateur désactivé ne compte
// pas ; avec un second administrateur actif, c'est permis.
func TestUpdateUserKeepsLastActiveAdmin(t *testing.T) {
	s, now := setup(t)
	repo := Repo{s.DB}
	tz := timezoneID(t, s, "Europe/Paris")
	ada := addUser(t, s, "ada", "x", RoleAdmin, false, true, "SECRETADA")
	addUser(t, s, "eve", "x", RoleAdmin, false, false, "SECRETEVE")
	edit := NewUser{UserName: "ada", Email: "ada@example.test", FirstName: "Ada", LastName: "L", TimezoneID: tz}

	cases := []struct {
		name   string
		role   string
		active bool
	}{
		{"rétrogradé en Utilisateur", RoleUser, true},
		{"rétrogradé en Gestionnaire de sites", RoleSiteManager, true},
		{"désactivé", RoleAdmin, false},
		{"rétrogradé et désactivé", RoleUser, false},
	}
	for _, c := range cases {
		n := edit
		n.Role = c.role
		if err := UpdateUser(ctx, s.DB, ada, n, c.active, nil, *now); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("dernier administrateur actif %s : %v", c.name, err)
		}
	}
	if u, _ := repo.ByID(ctx, ada); u.Role != RoleAdmin || !u.Active || u.FirstName != "F" {
		t.Fatalf("compte modifié malgré le refus : %+v", u)
	}
	// Le dernier administrateur peut modifier ses autres champs.
	n := edit
	n.Role = RoleAdmin
	if err := UpdateUser(ctx, s.DB, ada, n, true, nil, *now); err != nil {
		t.Fatalf("modification sans retrait : %v", err)
	}
	if u, _ := repo.ByID(ctx, ada); u.FirstName != "Ada" || u.Password != "x" {
		t.Fatalf("modification : %+v", u)
	}
	// Un second administrateur actif : la désactivation passe.
	addUser(t, s, "zoe", "x", RoleAdmin, false, true, "SECRETZOE")
	if err := UpdateUser(ctx, s.DB, ada, n, false, nil, *now); err != nil {
		t.Fatalf("désactivation avec un autre administrateur actif : %v", err)
	}
	if u, _ := repo.ByID(ctx, ada); u.Active {
		t.Fatal("compte non désactivé")
	}
	// Compte inconnu : sql.ErrNoRows.
	if err := UpdateUser(ctx, s.DB, 999999, n, true, nil, *now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("compte inconnu : %v", err)
	}
}

// Modification : sites remplacés, mot de passe vide inchangé, saisi haché ; doublon de nom
// refusé par la base sans rien changer (transaction annulée).
func TestUpdateUserReplacesSitesAndPassword(t *testing.T) {
	s, now := setup(t)
	repo := Repo{s.DB}
	tz := timezoneID(t, s, "Europe/Paris")
	addUser(t, s, "ada", "x", RoleAdmin, false, true, "SECRETADA")
	bob := addUser(t, s, "bob", "x", RoleUser, false, true, "SECRETBOB")
	a := addSite(t, s, "a.test", "sysa")
	addSite(t, s, "b.test", "sysb")
	s.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, a)

	n := NewUser{UserName: "bob", Email: "bob@example.test", FirstName: "Bob", LastName: "Martin", TimezoneID: tz, Role: RoleUser}
	if err := UpdateUser(ctx, s.DB, bob, n, true, []string{"b.test"}, *now); err != nil {
		t.Fatal(err)
	}
	if sites, _ := repo.SitesOf(ctx, bob); !reflect.DeepEqual(sites, []string{"b.test"}) {
		t.Fatalf("sites remplacés : %v", sites)
	}
	if u, _ := repo.ByID(ctx, bob); u.Password != "x" || u.LastName != "Martin" {
		t.Fatalf("mot de passe vide : %+v", u)
	}
	// Passage en Gestionnaire de sites : plus aucun site rattaché.
	n.Role = RoleSiteManager
	n.Password = "motdepasse1"
	if err := UpdateUser(ctx, s.DB, bob, n, true, nil, *now); err != nil {
		t.Fatal(err)
	}
	u, _ := repo.ByID(ctx, bob)
	if ok, _, _ := auth.VerifyPassword(u.Password, "motdepasse1"); !ok || u.Role != RoleSiteManager {
		t.Fatalf("mot de passe saisi : %+v", u)
	}
	if sites, _ := repo.SitesOf(ctx, bob); len(sites) != 0 {
		t.Fatalf("sites restants : %v", sites)
	}
	// Doublon de nom : erreur de la base, sites intacts.
	s.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, a)
	n = NewUser{UserName: "ada", Email: "bob@example.test", FirstName: "Bob", LastName: "Martin", TimezoneID: tz, Role: RoleUser}
	if err := UpdateUser(ctx, s.DB, bob, n, true, []string{"b.test"}, *now); err == nil {
		t.Fatal("doublon de nom accepté")
	}
	if sites, _ := repo.SitesOf(ctx, bob); !reflect.DeepEqual(sites, []string{"a.test"}) {
		t.Fatalf("transaction non annulée : %v", sites)
	}
}

// Normalisation du formulaire : identifiant en minuscules, majuscule initiale, balises et
// espaces de bord retirés.
func TestNewUserNormalize(t *testing.T) {
	n := NewUser{UserName: "  Alice.B ", FirstName: "jean<b>-luc</b> ", LastName: "dupont", Email: " <i>a@b.test</i> "}
	n.Normalize()
	if n.UserName != "alice.b" || n.FirstName != "Jean-luc" || n.LastName != "Dupont" || n.Email != "a@b.test" {
		t.Fatalf("normalisation : %+v", n)
	}
	st := Settings{FirstName: "élise", LastName: " x<br>y", Email: "c@d.test "}
	st.Normalize()
	if st.FirstName != "élise" || st.LastName != "xy" || st.Email != "c@d.test" {
		t.Fatalf("normalisation des réglages : %+v", st)
	}
}

// Contraintes d'un compte : champs vides, formats, longueurs, fuseau absent ou inconnu,
// identifiant et adresse déjà pris (sauf par le compte modifié), mot de passe facultatif en
// modification.
func TestNewUserValidate(t *testing.T) {
	s, _ := setup(t)
	tz := timezoneID(t, s, "Europe/Paris")
	bob := addUser(t, s, "bob", "x", RoleUser, false, true, "SECRETBOB")
	valid := NewUser{UserName: "alice", Email: "alice@example.test", FirstName: "Alice", LastName: "Martin", Password: "motdepasse1", TimezoneID: tz, Role: RoleUser}
	if v, err := valid.Validate(ctx, s.DB); err != nil || len(v) != 0 {
		t.Fatalf("compte valable refusé : %v %v", v, err)
	}

	empty := NewUser{}
	v, err := empty.Validate(ctx, s.DB)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"userName", "firstName", "lastName", "email", "plainPassword"} {
		if len(v[f]) == 0 {
			t.Fatalf("champ vide %s accepté : %v", f, v)
		}
	}
	if !reflect.DeepEqual(v["timezone"], []string{validate.MsgNotNull}) {
		t.Fatalf("fuseau absent : %v", v["timezone"])
	}

	long := string(make([]byte, 101))
	for name, c := range map[string]struct {
		mut   func(*NewUser)
		field string
	}{
		"identifiant commençant par un chiffre": {func(n *NewUser) { n.UserName = "1alice" }, "userName"},
		"identifiant avec espace":               {func(n *NewUser) { n.UserName = "al ice" }, "userName"},
		"identifiant trop court":                {func(n *NewUser) { n.UserName = "al" }, "userName"},
		"prénom trop court":                     {func(n *NewUser) { n.FirstName = "A" }, "firstName"},
		"adresse invalide":                      {func(n *NewUser) { n.Email = "pas-une-adresse" }, "email"},
		"mot de passe trop court":               {func(n *NewUser) { n.Password = "court" }, "plainPassword"},
		"mot de passe trop long":                {func(n *NewUser) { n.Password = long }, "plainPassword"},
		"fuseau inconnu":                        {func(n *NewUser) { n.TimezoneID = 999999 }, "timezone"},
		"identifiant pris":                      {func(n *NewUser) { n.UserName = "bob" }, "userName"},
		"adresse prise":                         {func(n *NewUser) { n.Email = "bob@example.test" }, "email"},
	} {
		n := valid
		c.mut(&n)
		v, err := n.Validate(ctx, s.DB)
		if err != nil || len(v[c.field]) == 0 || len(v) != 1 {
			t.Fatalf("%s : %v %v", name, v, err)
		}
	}
	n := valid
	n.TimezoneID = 999999
	if v, _ := n.Validate(ctx, s.DB); !reflect.DeepEqual(v["timezone"], []string{validate.MsgChoice}) {
		t.Fatalf("fuseau inconnu : %v", v["timezone"])
	}
	n = valid
	n.UserName = "bob"
	if v, _ := n.Validate(ctx, s.DB); !reflect.DeepEqual(v["userName"], []string{validate.MsgExists}) {
		t.Fatalf("identifiant pris : %v", v["userName"])
	}

	// Modification de bob : son nom et son adresse ne sont pas des doublons ; mot de passe
	// vide inchangé, mais contrôlé s'il est saisi.
	edit := NewUser{UserName: "bob", Email: "bob@example.test", FirstName: "Bob", LastName: "Martin", TimezoneID: tz}
	if v, err := edit.ValidateFor(ctx, s.DB, bob, false); err != nil || len(v) != 0 {
		t.Fatalf("modification de soi : %v %v", v, err)
	}
	edit.Password = "court"
	if v, _ := edit.ValidateFor(ctx, s.DB, bob, false); len(v["plainPassword"]) == 0 {
		t.Fatalf("mot de passe saisi trop court accepté : %v", v)
	}
}

// Réglages de son compte : contraintes (adresse unique hors de soi, mot de passe contrôlé
// seulement s'il est saisi, fuseau) ; enregistrement sans mot de passe : hachage inchangé.
func TestSettingsValidateAndSave(t *testing.T) {
	s, now := setup(t)
	repo := Repo{s.DB}
	tz := timezoneID(t, s, "Europe/Paris")
	ada := addUser(t, s, "ada", "x", RoleAdmin, false, true, "SECRETADA")
	addUser(t, s, "bob", "x", RoleUser, false, true, "SECRETBOB")

	st := Settings{Email: "ada@example.test", FirstName: "Ada", LastName: "Lovelace", TimezoneID: tz}
	if v, err := st.Validate(ctx, s.DB, ada); err != nil || len(v) != 0 {
		t.Fatalf("réglages valables refusés : %v %v", v, err)
	}
	for name, c := range map[string]struct {
		mut   func(*Settings)
		field string
		msg   string
	}{
		"adresse d'un autre":      {func(s *Settings) { s.Email = "bob@example.test" }, "email", validate.MsgExists},
		"adresse vide":            {func(s *Settings) { s.Email = "" }, "email", validate.MsgNotBlank},
		"nom vide":                {func(s *Settings) { s.LastName = "" }, "lastName", validate.MsgNotBlank},
		"fuseau absent":           {func(s *Settings) { s.TimezoneID = 0 }, "timezone", validate.MsgNotNull},
		"fuseau inconnu":          {func(s *Settings) { s.TimezoneID = 999999 }, "timezone", validate.MsgChoice},
		"mot de passe trop court": {func(s *Settings) { s.Password = "court" }, "plainPassword", ""},
	} {
		x := st
		c.mut(&x)
		v, err := x.Validate(ctx, s.DB, ada)
		if err != nil || len(v) != 1 || len(v[c.field]) == 0 || (c.msg != "" && v[c.field][0] != c.msg) {
			t.Fatalf("%s : %v %v", name, v, err)
		}
	}

	st.TimezoneID = timezoneID(t, s, "UTC")
	if err := SaveSettings(ctx, s.DB, ada, st, *now); err != nil {
		t.Fatal(err)
	}
	u, _ := repo.ByID(ctx, ada)
	if u.FirstName != "Ada" || u.LastName != "Lovelace" || u.TimezoneID.Int64 != st.TimezoneID || u.Password != "x" || u.UserName != "ada" || u.Role != RoleAdmin {
		t.Fatalf("réglages sans mot de passe : %+v", u)
	}
	st.Password = "motdepasse1"
	if err := SaveSettings(ctx, s.DB, ada, st, *now); err != nil {
		t.Fatal(err)
	}
	u, _ = repo.ByID(ctx, ada)
	if ok, _, _ := auth.VerifyPassword(u.Password, "motdepasse1"); !ok {
		t.Fatalf("mot de passe non remplacé : %q", u.Password)
	}
}

// Activation de la double authentification : code faux sans effet ; code juste : secret
// proposé enregistré, pas TOTP retenu (le même code ne sert pas à la connexion) ; seconde
// activation refusée (ErrMFAAlreadyEnabled).
func TestEnableMFA(t *testing.T) {
	s, now := setup(t)
	repo := Repo{s.DB}
	id := addUser(t, s, "ada", "x", RoleAdmin, false, true, "ANCIENSECRET")
	const secret = "JBSWY3DPEHPK3PXP"
	code, err := auth.TOTPCode(secret, auth.TimeSlice(*now))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.EnableMFA(ctx, id, secret, "12345"); ok || err != nil {
		t.Fatalf("code faux : %v %v", ok, err)
	}
	if u, _ := repo.ByID(ctx, id); u.MFA || u.MFASecret != "ANCIENSECRET" {
		t.Fatalf("activation malgré le code faux : %+v", u)
	}
	if ok, err := s.EnableMFA(ctx, id, secret, code); !ok || err != nil {
		t.Fatalf("code juste : %v %v", ok, err)
	}
	if u, _ := repo.ByID(ctx, id); !u.MFA || !strings.HasPrefix(u.MFASecret, "enc:") || strings.Contains(u.MFASecret, secret) {
		t.Fatalf("activation : %+v", u)
	}
	if err := s.VerifyMFA(ctx, id, code, Client{IP: "192.0.2.1"}); !errors.Is(err, ErrBadMFACode) {
		t.Fatalf("code d'activation réutilisé à la connexion : %v", err)
	}
	if ok, err := s.EnableMFA(ctx, id, secret, code); ok || !errors.Is(err, ErrMFAAlreadyEnabled) {
		t.Fatalf("seconde activation : %v %v", ok, err)
	}
}

// Journal d'audit : données en JSON (NULL si vides), IP et User-Agent facultatifs ; lecture
// du plus récent au plus ancien, bornes comprises, filtres par auteur et par nom, limite.
func TestRecordAndReadEvents(t *testing.T) {
	s, now := setup(t)
	base := *now
	events := []Event{
		{Name: EventLogin, UserName: "ada", UserRole: RoleAdmin, IP: "192.0.2.1", UserAgent: "ua", Time: base},
		{Name: EventAdminUserAdd, UserName: "ada", UserRole: RoleAdmin, Data: map[string]any{"userName": "bob"}, Time: base.Add(time.Minute)},
		{Name: EventLogin, UserName: "bob", UserRole: RoleUser, Time: base.Add(2 * time.Minute)},
		{Name: EventLogin, UserName: "ada", UserRole: RoleAdmin, Time: base.Add(time.Hour)},
	}
	for _, e := range events {
		if err := RecordEvent(ctx, s.DB, e); err != nil {
			t.Fatal(err)
		}
	}
	if err := RecordEvent(ctx, s.DB, Event{Name: "X", Data: map[string]any{"f": func() {}}, Time: base}); err == nil {
		t.Fatal("données non sérialisables acceptées")
	}

	all, err := Events(ctx, s.DB, EventFilter{From: base, To: base.Add(2 * time.Minute), Limit: 10})
	if err != nil || len(all) != 3 {
		t.Fatalf("période : %+v %v", all, err)
	}
	if all[0].UserName != "bob" || all[2].Name != EventLogin || all[2].IP != "192.0.2.1" || all[2].UserAgent != "ua" || !all[2].Time.Equal(base) {
		t.Fatalf("ordre ou champs : %+v", all)
	}
	if all[1].Data != `{"userName":"bob"}` || all[0].Data != "" || all[0].IP != "" {
		t.Fatalf("données : %+v", all[:2])
	}
	if got, _ := Events(ctx, s.DB, EventFilter{From: base, To: base.Add(2 * time.Hour), UserName: "ada", Name: EventLogin, Limit: 10}); len(got) != 2 || got[0].Time.Before(got[1].Time) {
		t.Fatalf("filtres : %+v", got)
	}
	if got, _ := Events(ctx, s.DB, EventFilter{From: base, To: base.Add(2 * time.Hour), Limit: 1}); len(got) != 1 || !got[0].Time.Equal(base.Add(time.Hour)) {
		t.Fatalf("limite : %+v", got)
	}
	if got, err := Events(ctx, s.DB, EventFilter{From: base, To: base.Add(2 * time.Hour)}); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("limite nulle : %+v %v", got, err)
	}
}

// G-271 (LP-AUDIT-162) : contexte annulé (client parti après l'action) : événement écrit.
func TestRecordEventSurvivesCancel(t *testing.T) {
	s, now := setup(t)
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := RecordEvent(cctx, s.DB, Event{Name: EventUserMFADisable, UserName: "ada", Time: *now}); err != nil {
		t.Fatal(err)
	}
	if got, _ := Events(ctx, s.DB, EventFilter{From: now.Add(-time.Minute), To: now.Add(time.Minute), Limit: 10}); len(got) != 1 || got[0].Name != EventUserMFADisable {
		t.Fatalf("%+v", got)
	}
}

// Un site n'a qu'un client (règle de l'utilisateur, 6 déc. 2026) : création, modification et
// validation refusent un site qui a déjà un autre client ; les administrateurs et gestionnaires
// de sites rattachés ne comptent pas ; un client garde ses propres sites ; un site déjà partagé
// (données d'avant la règle) bloque l'enregistrement tant qu'on ne le retire pas d'un des deux.
func TestOneClientPerSite(t *testing.T) {
	s, now := setup(t)
	repo := Repo{s.DB}
	tz := timezoneID(t, s, "Europe/Paris")
	a := addSite(t, s, "a.test", "sysa")
	addSite(t, s, "b.test", "sysb")
	ada := addUser(t, s, "ada", "x", RoleAdmin, false, true, "SECRETADA")
	max := addUser(t, s, "max", "x", RoleSiteManager, false, true, "SECRETMAX")
	for _, id := range []int64{ada, max} {
		s.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, id, a)
	}
	client := func(name string) NewUser {
		return NewUser{UserName: name, Email: name + "@example.test", FirstName: "F", LastName: "L", Password: "motdepasse1", TimezoneID: tz, Role: RoleUser}
	}
	bob, err := CreateUser(ctx, s.DB, client("bob"), true, []string{"a.test"}, *now)
	if err != nil {
		t.Fatalf("site rattaché à un administrateur et un gestionnaire : %v", err)
	}
	_, err = CreateUser(ctx, s.DB, client("eve"), true, []string{"b.test", "a.test"}, *now)
	var taken ErrSiteTaken
	if !errors.As(err, &taken) || taken.Domain != "a.test" || taken.Client != "bob" {
		t.Fatalf("second client : %v", err)
	}
	if u, _ := repo.ByUserName(ctx, "eve"); u != nil {
		t.Fatal("compte créé malgré le refus")
	}
	if _, msgs, _ := ResolveSites(ctx, s.DB, RoleUser, "a.test,b.test", 0); len(msgs) != 1 || !strings.Contains(msgs[0], `"a.test" is already assigned to the client bob`) {
		t.Fatalf("validation : %v", msgs)
	}
	if _, msgs, _ := ResolveSites(ctx, s.DB, RoleUser, "a.test,b.test", bob); msgs != nil {
		t.Fatalf("ses propres sites : %v", msgs)
	}
	eve, err := CreateUser(ctx, s.DB, client("eve"), true, []string{"b.test"}, *now)
	if err != nil {
		t.Fatal(err)
	}
	n := client("eve")
	n.Password = ""
	if err := UpdateUser(ctx, s.DB, eve, n, true, []string{"a.test", "b.test"}, *now); !errors.As(err, &taken) {
		t.Fatalf("modification vers un site pris : %v", err)
	}
	if sites, _ := repo.SitesOf(ctx, eve); !reflect.DeepEqual(sites, []string{"b.test"}) {
		t.Fatalf("sites changés malgré le refus : %v", sites)
	}
	// Bob garde son site et en prend un libre.
	nb := client("bob")
	nb.Password = ""
	s.DB.Exec(`DELETE FROM user_sites WHERE user_id = ?`, eve)
	if err := UpdateUser(ctx, s.DB, bob, nb, true, []string{"a.test", "b.test"}, *now); err != nil {
		t.Fatal(err)
	}
	// Données d'avant la règle : a.test partagé par bob et eve ; eve ne peut être enregistrée
	// qu'après avoir retiré a.test ; bob passé gestionnaire ne compte plus.
	s.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, eve, a)
	if err := UpdateUser(ctx, s.DB, eve, n, true, []string{"a.test"}, *now); !errors.As(err, &taken) {
		t.Fatalf("site partagé gardé : %v", err)
	}
	nb.Role = RoleSiteManager
	if err := UpdateUser(ctx, s.DB, bob, nb, true, nil, *now); err != nil {
		t.Fatal(err)
	}
	if err := UpdateUser(ctx, s.DB, eve, n, true, []string{"a.test"}, *now); err != nil {
		t.Fatalf("site libéré : %v", err)
	}
	clients, err := SiteClients(ctx, s.DB, 0)
	if err != nil || !reflect.DeepEqual(clients, map[string]string{"a.test": "eve"}) {
		t.Fatalf("clients des sites : %v %v", clients, err)
	}
	if clients, _ := SiteClients(ctx, s.DB, eve); len(clients) != 0 {
		t.Fatalf("clients hors eve : %v", clients)
	}
}

// Création d'un site Dolibarr (todo_dolibarr.md, D3) : comptes Client actifs proposés, site
// neuf rattaché à l'un d'eux ; un site qui a déjà un autre client, un compte qui n'est pas un
// client ou un site inconnu sont refusés ; rattacher deux fois ne double rien.
func TestClientsAndAssignSite(t *testing.T) {
	s, now := setup(t)
	tz := timezoneID(t, s, "Europe/Paris")
	addSite(t, s, "erp.test", "syserp")
	ada := addUser(t, s, "ada", "x", RoleAdmin, false, true, "SECRETADA")
	client := func(name string) NewUser {
		return NewUser{UserName: name, Email: name + "@example.test", FirstName: "F", LastName: "L", Password: "motdepasse1", TimezoneID: tz, Role: RoleUser}
	}
	bob, _ := CreateUser(ctx, s.DB, client("bob"), true, nil, *now)
	eve, _ := CreateUser(ctx, s.DB, client("eve"), true, nil, *now)
	CreateUser(ctx, s.DB, client("zed"), false, nil, *now) // inactif : non proposé
	list, err := Clients(ctx, s.DB)
	if err != nil || len(list) != 2 || list[0].UserName != "bob" || list[0].Email != "bob@example.test" || list[1].ID != eve {
		t.Fatalf("clients : %+v %v", list, err)
	}
	if err := AssignSite(ctx, s.DB, ada, "erp.test"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("administrateur : %v", err)
	}
	if err := AssignSite(ctx, s.DB, bob, "ghost.test"); !errors.As(err, new(ErrUnknownSite)) {
		t.Fatalf("site inconnu : %v", err)
	}
	for range 2 {
		if err := AssignSite(ctx, s.DB, bob, "erp.test"); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := (Repo{s.DB}).SitesOf(ctx, bob); strings.Join(got, ",") != "erp.test" {
		t.Fatalf("sites de bob : %v", got)
	}
	var taken ErrSiteTaken
	if err := AssignSite(ctx, s.DB, eve, "erp.test"); !errors.As(err, &taken) || taken.Client != "bob" {
		t.Fatalf("second client : %v", err)
	}
}
