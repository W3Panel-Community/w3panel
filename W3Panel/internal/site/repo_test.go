package site

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/sitelock"
	"w3panel/internal/store"
)

var ctx = context.Background()

// openRepo : base SQLite migrée dans un dossier temporaire.
func openRepo(t *testing.T) Repo {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	return Repo{DB: db}
}

// mustExec : requête de préparation qui doit réussir.
func mustExec(t *testing.T, r Repo, q string, args ...any) int64 {
	t.Helper()
	res, err := r.DB.ExecContext(ctx, q, args...)
	if err != nil {
		t.Fatalf("préparation %q : %v", q, err)
	}
	id, _ := res.LastInsertId()
	return id
}

// addSite : site minimal (type, domaine, utilisateur système, date de création).
func addSite(t *testing.T, r Repo, typ, domain, user, created string) int64 {
	t.Helper()
	return mustExec(t, r, `INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES (?, ?, ?, ?, ?, ?, 0, 'tpl', 0, 0)`, created, created, typ, domain, domain+"/public", user)
}

// addUser : compte du panneau avec son rôle.
func addUser(t *testing.T, r Repo, name, role string) *account.User {
	t.Helper()
	id := mustExec(t, r, `INSERT INTO user (created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'P', 'N', ?, 'x', ?, 0, ?, 1)`, name, name+"@example.test", role, "secret-"+name)
	return &account.User{ID: id, UserName: name, Role: role, Active: true}
}

// ByDomain : toutes les colonnes lues (valeurs NULL comprises), nil pour un domaine inconnu.
func TestRepoByDomain(t *testing.T) {
	r := openRepo(t)
	id := addSite(t, r, TypeReverseProxy, "proxy.test", "proxy", "2024-02-03 04:05:06")
	mustExec(t, r, `UPDATE site SET application = 'wordpress', reverse_proxy_url = 'http://127.0.0.1:8080', varnish_cache = 1,
		allow_traffic_from_cloudflare_only = 1, ssh_keys = 'ssh-ed25519 AAA' WHERE id = ?`, id)
	s, err := r.ByDomain(ctx, "proxy.test")
	if err != nil || s == nil {
		t.Fatalf("site introuvable : %v", err)
	}
	if s.ID != id || s.Type != TypeReverseProxy || s.DomainName != "proxy.test" || s.RootDirectory != "proxy.test/public" ||
		s.User != "proxy" || s.VhostTemplate != "tpl" || s.Application != "wordpress" || s.ReverseProxyURL != "http://127.0.0.1:8080" ||
		!s.VarnishCache || !s.CloudflareOnly || s.CertificateID.Valid || s.SSHKeys != "ssh-ed25519 AAA" {
		t.Fatalf("site lu : %+v", s)
	}
	// Colonnes facultatives NULL : chaînes vides.
	addSite(t, r, TypeStatic, "static.test", "static", "2024-01-01 00:00:00")
	s, err = r.ByDomain(ctx, "static.test")
	if err != nil || s == nil || s.Application != "" || s.ReverseProxyURL != "" || s.SSHKeys != "" || s.VarnishCache {
		t.Fatalf("site sans options : %+v, %v", s, err)
	}
	if s, err := r.ByDomain(ctx, "absent.test"); s != nil || err != nil {
		t.Fatalf("domaine inconnu : %+v, %v", s, err)
	}
	// Pas de correspondance partielle ni de motif.
	if s, err := r.ByDomain(ctx, "%.test"); s != nil || err != nil {
		t.Fatalf("motif accepté : %+v, %v", s, err)
	}
}

// CanAccess : administrateur et gestionnaire voient tout, Utilisateur seulement ses sites
// (user_sites) ; sans utilisateur ou sans site : refus.
func TestRepoCanAccessByRole(t *testing.T) {
	r := openRepo(t)
	a := addSite(t, r, TypePHP, "a.test", "usera", "2024-01-01 00:00:00")
	addSite(t, r, TypePHP, "b.test", "userb", "2024-01-01 00:00:00")
	admin := addUser(t, r, "admin", account.RoleAdmin)
	manager := addUser(t, r, "manager", account.RoleSiteManager)
	user := addUser(t, r, "user", account.RoleUser)
	other := addUser(t, r, "other", account.RoleUser)
	mustExec(t, r, `INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, user.ID, a)
	sa, _ := r.ByDomain(ctx, "a.test")
	sb, _ := r.ByDomain(ctx, "b.test")
	for _, c := range []struct {
		name string
		u    *account.User
		s    *Site
		want bool
	}{
		{"admin a", admin, sa, true},
		{"admin b", admin, sb, true},
		{"gestionnaire b", manager, sb, true},
		{"utilisateur a (rattaché)", user, sa, true},
		{"utilisateur b (non rattaché)", user, sb, false},
		{"autre utilisateur a", other, sa, false},
		{"sans utilisateur", nil, sa, false},
		{"sans site", admin, nil, false},
		{"rôle inconnu", &account.User{ID: admin.ID, Role: "ROLE_X"}, sb, false},
	} {
		got, err := r.CanAccess(ctx, c.u, c.s)
		if err != nil || got != c.want {
			t.Errorf("%s : %v (%v), attendu %v", c.name, got, err, c.want)
		}
	}
}

// Summaries : liste par domaine, filtrée par user_sites pour un Utilisateur, complète pour
// un administrateur, un gestionnaire ou sans utilisateur.
func TestRepoSummariesByRole(t *testing.T) {
	r := openRepo(t)
	c := addSite(t, r, TypeNodejs, "c.test", "userc", "2024-03-01 10:00:00")
	addSite(t, r, TypePHP, "a.test", "usera", "2024-01-01 08:30:00")
	b := addSite(t, r, TypeStatic, "b.test", "userb", "2024-02-01 00:00:00")
	mustExec(t, r, `UPDATE site SET application = 'wordpress' WHERE id = ?`, c)
	admin := addUser(t, r, "admin", account.RoleAdmin)
	manager := addUser(t, r, "manager", account.RoleSiteManager)
	user := addUser(t, r, "user", account.RoleUser)
	lonely := addUser(t, r, "lonely", account.RoleUser)
	other := addUser(t, r, "other", account.RoleUser)
	mustExec(t, r, `INSERT INTO user_sites (user_id, site_id) VALUES (?, ?), (?, ?)`, user.ID, c, user.ID, b)
	mustExec(t, r, `INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, other.ID, b)

	domains := func(u *account.User) string {
		t.Helper()
		list, err := r.Summaries(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		if list == nil {
			t.Fatal("liste nil : liste vide attendue")
		}
		var out []string
		for _, s := range list {
			out = append(out, s.DomainName)
		}
		return strings.Join(out, ",")
	}
	for name, u := range map[string]*account.User{"admin": admin, "gestionnaire": manager, "sans utilisateur": nil} {
		if got := domains(u); got != "a.test,b.test,c.test" {
			t.Errorf("%s : %s, tous les sites attendus", name, got)
		}
	}
	if got := domains(user); got != "b.test,c.test" {
		t.Errorf("utilisateur : %s, attendu b.test,c.test", got)
	}
	if got := domains(other); got != "b.test" {
		t.Errorf("autre utilisateur : %s, attendu b.test", got)
	}
	if got := domains(lonely); got != "" {
		t.Errorf("utilisateur sans site : %s, liste vide attendue", got)
	}
	list, _ := r.Summaries(ctx, user)
	want := Summary{DomainName: "c.test", Type: TypeNodejs, User: "userc", Application: "wordpress", CreatedAt: time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC)}
	if list[1] != want {
		t.Fatalf("ligne : %+v, attendu %+v", list[1], want)
	}
}

// Certificates : ordre de création, type entier, défi DNS-01, liste vide pour un autre site.
func TestRepoCertificates(t *testing.T) {
	r := openRepo(t)
	id := addSite(t, r, TypePHP, "a.test", "usera", "2024-01-01 00:00:00")
	other := addSite(t, r, TypePHP, "b.test", "userb", "2024-01-01 00:00:00")
	ins := `INSERT INTO certificate (site_id, uid, created_at, updated_at, expires_at, default_certificate, type, private_key, certificate, challenge_type)
		VALUES (?, ?, ?, ?, '2030-01-01 00:00:00', ?, ?, 'k', ?, ?)`
	mustExec(t, r, ins, id, "le", "2024-05-01 00:00:00", "2024-05-01 00:00:00", 0, "2", "PEM-LE", "dns-01")
	mustExec(t, r, ins, id, "self", "2024-01-01 00:00:00", "2024-01-01 00:00:00", 1, "1", "PEM-SELF", nil)
	mustExec(t, r, ins, other, "x", "2024-01-01 00:00:00", "2024-01-01 00:00:00", 1, "3", "PEM-X", nil)
	list, err := r.Certificates(ctx, id)
	if err != nil || len(list) != 2 {
		t.Fatalf("certificats : %+v, %v", list, err)
	}
	if list[0].UID != "self" || list[0].Type != CertSelfSigned || !list[0].Default || list[0].ChallengeType != "" || list[0].PEM != "PEM-SELF" {
		t.Errorf("premier : %+v", list[0])
	}
	if list[1].UID != "le" || list[1].Type != CertLetsEncrypt || list[1].Default || list[1].ChallengeType != "dns-01" {
		t.Errorf("second : %+v", list[1])
	}
	if !list[1].ExpiresAt.Equal(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("expiration : %v", list[1].ExpiresAt)
	}
	if list, err := r.Certificates(ctx, 999); err != nil || len(list) != 0 {
		t.Fatalf("site inconnu : %+v, %v", list, err)
	}
}

// CronJobs : plus récentes d'abord, seulement celles du site.
func TestRepoCronJobs(t *testing.T) {
	r := openRepo(t)
	id := addSite(t, r, TypePHP, "a.test", "usera", "2024-01-01 00:00:00")
	other := addSite(t, r, TypePHP, "b.test", "userb", "2024-01-01 00:00:00")
	ins := `INSERT INTO cron_job (site_id, created_at, updated_at, minute, hour, day, month, weekday, command) VALUES (?, ?, ?, ?, '*', '*', '*', '*', ?)`
	mustExec(t, r, ins, id, "2024-01-01 00:00:00", "2024-01-01 00:00:00", "0", "ancienne")
	mustExec(t, r, ins, id, "2024-06-01 00:00:00", "2024-06-01 00:00:00", "*/5", "récente")
	mustExec(t, r, ins, other, "2024-07-01 00:00:00", "2024-07-01 00:00:00", "1", "autre site")
	list, err := r.CronJobs(ctx, id)
	if err != nil || len(list) != 2 {
		t.Fatalf("tâches : %+v, %v", list, err)
	}
	if list[0].Command != "récente" || list[0].Schedule() != "*/5 * * * *" || list[1].Command != "ancienne" {
		t.Fatalf("ordre ou contenu : %+v", list)
	}
}

// FtpUsers, SshUsers, SftpUsers : par nom, par site ; clés et mot de passe pour SFTP.
func TestRepoSystemUsers(t *testing.T) {
	r := openRepo(t)
	id := addSite(t, r, TypePHP, "a.test", "usera", "2024-01-01 00:00:00")
	other := addSite(t, r, TypePHP, "b.test", "userb", "2024-01-01 00:00:00")
	const d = "2024-01-01 00:00:00"
	mustExec(t, r, `INSERT INTO ftp_user (site_id, created_at, updated_at, user_name, home_directory) VALUES (?, ?, ?, 'ftp-z', '/home/usera/z'), (?, ?, ?, 'ftp-a', '/home/usera'), (?, ?, ?, 'ftp-o', '/o')`,
		id, d, d, id, d, d, other, d, d)
	mustExec(t, r, `INSERT INTO ssh_user (site_id, created_at, updated_at, user_name, ssh_keys) VALUES (?, ?, ?, 'ssh-b', 'k'), (?, ?, ?, 'ssh-a', NULL)`, id, d, d, id, d, d)
	mustExec(t, r, `INSERT INTO w3panel_sftp_user (site_id, created_at, updated_at, user_name, ssh_keys, password_set) VALUES
		(?, ?, ?, 'sftp-c', 'ssh-ed25519 AAA', 0), (?, ?, ?, 'sftp-b', '   ', 1), (?, ?, ?, 'sftp-a', NULL, 0)`, id, d, d, id, d, d, id, d, d)

	ftp, err := r.FtpUsers(ctx, id)
	if err != nil || len(ftp) != 2 || ftp[0] != (SystemUser{UserName: "ftp-a", HomeDirectory: "/home/usera"}) || ftp[1].UserName != "ftp-z" {
		t.Fatalf("FTP : %+v, %v", ftp, err)
	}
	ssh, err := r.SshUsers(ctx, id)
	if err != nil || len(ssh) != 2 || ssh[0] != (SystemUser{UserName: "ssh-a"}) || ssh[1].UserName != "ssh-b" {
		t.Fatalf("SSH : %+v, %v", ssh, err)
	}
	sftp, err := r.SftpUsers(ctx, id)
	if err != nil || len(sftp) != 3 {
		t.Fatalf("SFTP : %+v, %v", sftp, err)
	}
	want := []SystemUser{
		{UserName: "sftp-a"},
		{UserName: "sftp-b", PasswordSet: true}, // clés vides (espaces) : pas de clé
		{UserName: "sftp-c", HasKeys: true},
	}
	for i := range want {
		if sftp[i] != want[i] {
			t.Errorf("SFTP %d : %+v, attendu %+v", i, sftp[i], want[i])
		}
	}
	if list, err := r.SftpUsers(ctx, other); err != nil || len(list) != 0 {
		t.Fatalf("autre site : %+v, %v", list, err)
	}
}

// Databases : regroupement par base, utilisateurs par nom, base sans utilisateur, plusieurs
// serveurs (G-052), bases d'un autre site absentes.
func TestRepoDatabases(t *testing.T) {
	r := openRepo(t)
	id := addSite(t, r, TypePHP, "a.test", "usera", "2024-01-01 00:00:00")
	other := addSite(t, r, TypePHP, "b.test", "userb", "2024-01-01 00:00:00")
	const d = "2024-01-01 00:00:00"
	insServer := `INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port) VALUES (?, ?, ?, 1, ?, '1', ?, 'root', 'x', ?)`
	my := mustExec(t, r, insServer, d, d, 1, "MariaDB", "127.0.0.1", 3306)
	pg := mustExec(t, r, insServer, d, d, 0, "PostgreSQL", "10.0.0.2", 5432)
	insDB := `INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (?, ?, ?, ?, ?)`
	shop := mustExec(t, r, insDB, id, my, d, d, "shop")
	blog := mustExec(t, r, insDB, id, pg, d, d, "blog")
	mustExec(t, r, insDB, id, my, d, d, "empty")
	foreign := mustExec(t, r, insDB, other, my, d, d, "foreign")
	insUser := `INSERT INTO database_user (database_id, created_at, updated_at, user_name, password, permissions) VALUES (?, ?, ?, ?, 'x', ?)`
	mustExec(t, r, insUser, shop, d, d, "shop-z", "read-only")
	mustExec(t, r, insUser, shop, d, d, "shop-a", "read-write")
	mustExec(t, r, insUser, blog, d, d, "blog-a", "read-write")
	mustExec(t, r, insUser, foreign, d, d, "foreign-a", "read-write")

	list, err := r.Databases(ctx, id)
	if err != nil || len(list) != 3 {
		t.Fatalf("bases : %+v, %v", list, err)
	}
	if b := list[0]; b.Name != "blog" || b.Engine != "PostgreSQL" || b.Host != "10.0.0.2" || b.Port != 5432 || len(b.Users) != 1 || b.Users[0].UserName != "blog-a" {
		t.Errorf("blog : %+v", b)
	}
	if e := list[1]; e.Name != "empty" || e.Users == nil || len(e.Users) != 0 {
		t.Errorf("base sans utilisateur : %+v (liste vide non nil attendue)", e)
	}
	s := list[2]
	if s.Name != "shop" || s.Engine != "MariaDB" || len(s.Users) != 2 ||
		s.Users[0] != (DatabaseUser{UserName: "shop-a", Permissions: "read-write"}) ||
		s.Users[1] != (DatabaseUser{UserName: "shop-z", Permissions: "read-only"}) {
		t.Errorf("shop : %+v", s)
	}
	if list, err := r.Databases(ctx, 999); err != nil || len(list) != 0 {
		t.Fatalf("site inconnu : %+v, %v", list, err)
	}
}

// Réglages PHP, Node.js et Python : lus quand ils existent, nil sinon (sans erreur).
func TestRepoSettings(t *testing.T) {
	r := openRepo(t)
	php := addSite(t, r, TypePHP, "php.test", "php", "2024-01-01 00:00:00")
	node := addSite(t, r, TypeNodejs, "node.test", "node", "2024-01-01 00:00:00")
	py := addSite(t, r, TypePython, "py.test", "py", "2024-01-01 00:00:00")
	const d = "2024-01-01 00:00:00"
	mustExec(t, r, `INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, ?, ?, '8.4', 18001, '512M', '60', '60', '10000', '64M', '64M', NULL)`, php, d, d)
	mustExec(t, r, `INSERT INTO nodejs_settings (site_id, created_at, updated_at, nodejs_version, port) VALUES (?, ?, ?, '24', 3000)`, node, d, d)
	mustExec(t, r, `INSERT INTO python_settings (site_id, created_at, updated_at, python_version, port, app_socket) VALUES (?, ?, ?, '3.12', 8090, 0)`, py, d, d)

	p, err := r.PHPSettingsOf(ctx, php)
	want := PHPSettings{PHPVersion: "8.4", MemoryLimit: "512M", MaxExecutionTime: "60", MaxInputTime: "60", MaxInputVars: "10000", PostMaxSize: "64M", UploadMaxFileSize: "64M", PoolPort: 18001}
	if err != nil || p == nil || *p != want {
		t.Fatalf("PHP : %+v, %v", p, err)
	}
	if p, err := r.PHPSettingsOf(ctx, node); p != nil || err != nil {
		t.Fatalf("PHP absent : %+v, %v", p, err)
	}
	if a, err := r.NodejsSettingsOf(ctx, node); err != nil || a == nil || *a != (AppSettings{Version: "24", Port: 3000, Socket: true}) { // socket par défaut (G-214)
		t.Fatalf("Node.js : %+v, %v", a, err)
	}
	if a, err := r.NodejsSettingsOf(ctx, py); a != nil || err != nil {
		t.Fatalf("Node.js absent : %+v, %v", a, err)
	}
	if a, err := r.PythonSettingsOf(ctx, py); err != nil || a == nil || *a != (AppSettings{Version: "3.12", Port: 8090}) {
		t.Fatalf("Python : %+v, %v", a, err)
	}
	if a, err := r.PythonSettingsOf(ctx, php); a != nil || err != nil {
		t.Fatalf("Python absent : %+v, %v", a, err)
	}
}

// CreatedAt : date lue en UTC ; site inconnu : erreur.
func TestRepoCreatedAt(t *testing.T) {
	r := openRepo(t)
	id := addSite(t, r, TypePHP, "a.test", "usera", "2024-02-03 04:05:06")
	got, err := r.CreatedAt(ctx, id)
	if err != nil || !got.Equal(time.Date(2024, 2, 3, 4, 5, 6, 0, time.UTC)) {
		t.Fatalf("date : %v, %v", got, err)
	}
	if _, err := r.CreatedAt(ctx, 999); err == nil {
		t.Fatal("site inconnu : erreur attendue")
	}
}

// Erreurs de la base propagées (base fermée), jamais converties en « absent ».
func TestRepoClosedDBErrors(t *testing.T) {
	r := openRepo(t)
	r.DB.Close()
	admin := &account.User{ID: 1, Role: account.RoleAdmin}
	user := &account.User{ID: 1, Role: account.RoleUser}
	if s, err := r.ByDomain(ctx, "a.test"); err == nil || s != nil {
		t.Error("ByDomain : erreur attendue")
	}
	if ok, err := r.CanAccess(ctx, user, &Site{ID: 1}); err == nil || ok {
		t.Error("CanAccess : erreur et refus attendus")
	}
	if _, err := r.Summaries(ctx, admin); err == nil {
		t.Error("Summaries : erreur attendue")
	}
	if _, err := r.Certificates(ctx, 1); err == nil {
		t.Error("Certificates : erreur attendue")
	}
	if _, err := r.CronJobs(ctx, 1); err == nil {
		t.Error("CronJobs : erreur attendue")
	}
	if _, err := r.FtpUsers(ctx, 1); err == nil {
		t.Error("FtpUsers : erreur attendue")
	}
	if _, err := r.Databases(ctx, 1); err == nil {
		t.Error("Databases : erreur attendue")
	}
	if _, err := r.PHPSettingsOf(ctx, 1); err == nil {
		t.Error("PHPSettingsOf : erreur attendue")
	}
	if _, err := r.NodejsSettingsOf(ctx, 1); err == nil {
		t.Error("NodejsSettingsOf : erreur attendue")
	}
}

// OPS-07 (G-376) : Lock prend le verrou du site puis le relit ; un site supprimé pendant
// l'attente rend sitelock.ErrGone et le verrou est rendu. Un appel imbriqué avec le contexte
// rendu ne le reprend pas.
func TestLockRereadsSite(t *testing.T) {
	old := sitelock.Dir
	sitelock.Dir = t.TempDir()
	t.Cleanup(func() { sitelock.Dir = old })
	r := openRepo(t)
	id := addSite(t, r, "php", "lock.example", "lockex", "2026-01-01 00:00:00")
	s, err := r.ByID(ctx, id)
	if err != nil || s == nil {
		t.Fatal(err)
	}
	// Site changé pendant l'attente du verrou : *s est rechargé (ARC2-042).
	mustExec(t, r, `UPDATE site SET vhost_template = 'nouveau', domain_name = 'new.example' WHERE id = ?`, id)
	lctx, unlock, err := r.Lock(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if s.VhostTemplate != "nouveau" || s.DomainName != "new.example" {
		t.Fatalf("site non rechargé sous le verrou : %+v", s)
	}
	// Appel imbriqué : verrou non repris, copie de l'appelant gardée (migration des noms).
	named := *s
	named.NamesByAccount = !s.NamesByAccount
	_, unlock2, err := r.Lock(lctx, &named)
	if err != nil {
		t.Fatalf("appel imbriqué : %v", err)
	}
	if named.NamesByAccount == s.NamesByAccount {
		t.Fatal("copie de l'appelant rechargée par un appel imbriqué")
	}
	unlock2()
	unlock()
	mustExec(t, r, `DELETE FROM site WHERE id = ?`, id)
	if _, _, err := r.Lock(ctx, s); !errors.Is(err, sitelock.ErrGone) {
		t.Fatalf("site supprimé : %v", err)
	}
	free, err := sitelock.Lock(ctx, s.User, 0)
	if err != nil {
		t.Fatalf("verrou gardé après ErrGone : %v", err)
	}
	free()
}
