package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/legacyname"
)

//go:embed testdata/php_reference_schema.sql
var phpReferenceSchema string

var ctx = context.Background()

func openNew(t *testing.T) *DB {
	t.Helper()
	db, err := Open(ctx, Options{Path: filepath.Join(t.TempDir(), "db.sq3"), BusyTimeout: time.Second, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func count(t *testing.T, db *DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOpenMissingWithoutCreateFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.sq3")
	_, err := Open(ctx, Options{Path: path})
	if !errors.Is(err, ErrMissing) {
		t.Fatalf("une base absente ne doit pas être créée implicitement : %v", err)
	}
}

func TestBaseTablesCount(t *testing.T) {
	// 28 tables de base (+ doctrine_migration_versions, créée à part par Doctrine = 29 de l'audit).
	if got := len(BaseTables()); got != 28 {
		t.Fatalf("tables de base : %d", got)
	}
}

func TestMigrateFreshDatabase(t *testing.T) {
	db := openNew(t)
	now := time.Date(2026, 11, 13, 8, 0, 0, 0, time.UTC)
	report, err := Migrate(ctx, db, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(report) == 0 || report[0].Outcome != OutcomeCreated {
		t.Fatalf("rapport : %+v", report)
	}
	if n := count(t, db, "SELECT COUNT(*) FROM timezone"); n != 419 {
		t.Fatalf("fuseaux horaires : %d", n)
	}
	if n := count(t, db, "SELECT COUNT(*) FROM firewall_rule"); n != 8 {
		t.Fatalf("règles de pare-feu : %d", n)
	}
	// Index des mesures du serveur (AX-29) : les moyennes par période s'en servent.
	var plan string
	db.QueryRowContext(ctx, "EXPLAIN QUERY PLAN SELECT AVG(value) FROM instance_disk_usage WHERE disk = 'sda' AND created_at BETWEEN '2026-01-01' AND '2026-01-02'").Scan(new(int), new(int), new(int), &plan)
	if !strings.Contains(plan, "w3panel_idx_instance_disk_usage_disk_created") {
		t.Fatalf("plan des mesures : %q", plan)
	}
	// Dates au format Doctrine (Y-m-d H:i:s).
	var created string
	db.QueryRowContext(ctx, "SELECT CAST(created_at AS TEXT) FROM firewall_rule LIMIT 1").Scan(&created)
	if !regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$`).MatchString(created) {
		t.Fatalf("format de date : %q", created)
	}
	r, err := Check(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if errs := r.Errors(); len(errs) > 0 {
		t.Fatalf("écarts sur une base neuve : %+v", errs)
	}
	// Idempotent.
	again, err := Migrate(ctx, db, now)
	if err != nil || len(again) != 0 {
		t.Fatalf("seconde migration : %+v %v", again, err)
	}
	if n := count(t, db, "SELECT COUNT(*) FROM timezone"); n != 419 {
		t.Fatalf("données initiales dupliquées : %d", n)
	}
}

// Base créée par le PHP (schéma réellement stocké par SQLite) : reconnue sans être
// modifiée, données conservées, aucun écart.
func TestMigrateAdoptsPHPDatabase(t *testing.T) {
	db := openNew(t)
	if _, err := db.ExecContext(ctx, phpReferenceSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO timezone (id, name) VALUES (1, 'UTC');
		INSERT INTO user (id, timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, 1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'admin', 'A', 'B', 'a@b.c', '$2y$13$x', 'ROLE_ADMIN', 0, 'ABCDEFGHIJKLMNOP', 1)`); err != nil {
		t.Fatal(err)
	}
	report, err := Migrate(ctx, db, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if report[0].Outcome != OutcomeAdopted {
		t.Fatalf("base PHP non reconnue : %+v", report)
	}
	if n := count(t, db, "SELECT COUNT(*) FROM timezone"); n != 1 {
		t.Fatalf("les données initiales ne doivent pas être ajoutées à une base existante : %d", n)
	}
	if n := count(t, db, "SELECT COUNT(*) FROM user WHERE user_name = 'admin'"); n != 1 {
		t.Fatal("données utilisateur perdues")
	}
	r, err := Check(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if errs := r.Errors(); len(errs) > 0 {
		t.Fatalf("la base PHP doit être conforme : %+v", errs)
	}
}

func TestMigrateRefusesPartialSchema(t *testing.T) {
	db := openNew(t)
	db.ExecContext(ctx, "CREATE TABLE timezone (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, name VARCHAR(64) NOT NULL)")
	_, err := Migrate(ctx, db, time.Now())
	if !errors.Is(err, ErrPartialSchema) {
		t.Fatalf("schéma partiel accepté : %v", err)
	}
	if n := count(t, db, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"); n != 1 {
		t.Fatalf("une base partielle ne doit pas être modifiée (%d tables)", n)
	}
}

// Base d'avant 0.40.0 (table de suivi sous l'ancien nom) : refusée, rien n'est créé à côté.
func TestMigrateRefusesLegacySchema(t *testing.T) {
	db := openNew(t)
	db.ExecContext(ctx, "CREATE TABLE "+legacyname.MigrationsTable+" (version INTEGER PRIMARY KEY, name TEXT, applied_at TEXT)")
	if _, err := Migrate(ctx, db, time.Now()); !errors.Is(err, ErrLegacySchema) {
		t.Fatalf("base d'avant 0.40.0 acceptée : %v", err)
	}
	if _, err := Pending(ctx, db); !errors.Is(err, ErrLegacySchema) {
		t.Fatalf("Pending : %v", err)
	}
	if n := count(t, db, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"); n != 1 {
		t.Fatalf("une base d'avant 0.40.0 ne doit pas être modifiée (%d tables)", n)
	}
}

func TestCheckReportsDrift(t *testing.T) {
	db := openNew(t)
	if _, err := Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	db.ExecContext(ctx, "DROP INDEX UNIQ_D48A2F7C8A90ABA9")       // unicité de config.key
	db.ExecContext(ctx, "DROP TABLE api_token")                   // table absente
	db.ExecContext(ctx, "CREATE TABLE extra_thing (id INTEGER)")  // table en plus : toléré
	db.ExecContext(ctx, "ALTER TABLE site ADD COLUMN extra TEXT") // colonne en plus : tolérée
	r, err := Check(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	all := ""
	for _, d := range r.Drifts {
		all += d.Severity + " " + d.Message + "\n"
	}
	for _, want := range []string{
		"erreur index absent : UNIQ_D48A2F7C8A90ABA9",
		"erreur table absente : api_token",
		"info table supplémentaire : extra_thing",
		"info site : colonne supplémentaire : extra",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("écart non signalé : %q\n%s", want, all)
		}
	}
}

func TestForeignKeysEnforcedOnEveryConnection(t *testing.T) {
	db := openNew(t)
	if _, err := Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Plusieurs connexions du pool : la contrainte doit s'appliquer sur chacune.
	for i := 0; i < 4; i++ {
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = conn.ExecContext(ctx, `INSERT INTO announcement (user_id, created_at, updated_at, hash, subject, url, is_read)
			VALUES (999, '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'h', 's', 'u', 0)`)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "foreign key") {
			t.Fatalf("connexion %d : clé étrangère non contrôlée : %v", i, err)
		}
		defer conn.Close()
	}
}

func TestJournalModeUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.sq3")
	raw, err := sql.Open("sqlite", "file:"+path+"?mode=rwc")
	if err != nil {
		t.Fatal(err)
	}
	var mode string
	raw.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode) // seul WAL persiste dans le fichier
	raw.Close()

	db, err := Open(ctx, Options{Path: path, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.JournalMode(ctx); got != "wal" {
		t.Fatalf("mode de journal modifié : %s", got)
	}
}

func TestReadOnlyCannotWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.sq3")
	db, _ := Open(ctx, Options{Path: path, Create: true})
	Migrate(ctx, db, time.Now())
	db.Close()
	ro, err := Open(ctx, Options{Path: path, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if _, err := ro.ExecContext(ctx, "DELETE FROM timezone"); err == nil {
		t.Fatal("écriture acceptée en lecture seule")
	}
}

// Une date écrite avec FormatTime est stockée telle quelle (texte au format Doctrine) et
// relue en time.Time UTC par le pilote.
func TestDateRoundTrip(t *testing.T) {
	db := openNew(t)
	Migrate(ctx, db, time.Now())
	ts := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	if _, err := db.ExecContext(ctx, "INSERT INTO api_token (created_at, updated_at, name, token) VALUES (?, ?, 'n', 't')", FormatTime(ts), FormatTime(ts)); err != nil {
		t.Fatal(err)
	}
	var raw string
	var parsed time.Time
	db.QueryRowContext(ctx, "SELECT CAST(created_at AS TEXT), created_at FROM api_token").Scan(&raw, &parsed)
	if raw != "2026-03-04 05:06:07" || !parsed.Equal(ts) {
		t.Fatalf("stocké %q, relu %v", raw, parsed)
	}
}

func TestTimeFormat(t *testing.T) {
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("CET", 3600))
	if s := FormatTime(ts); s != "2026-01-02 02:04:05" {
		t.Fatalf("format UTC : %s", s)
	}
	back, err := ParseTime("2026-01-02 02:04:05")
	if err != nil || !back.Equal(ts) {
		t.Fatalf("lecture : %v %v", back, err)
	}
}

func TestInTxRollsBack(t *testing.T) {
	db := openNew(t)
	Migrate(ctx, db, time.Now())
	err := db.InTx(ctx, func(tx *sql.Tx) error {
		tx.ExecContext(ctx, "DELETE FROM timezone")
		return errors.New("échec métier")
	})
	if err == nil {
		t.Fatal("erreur attendue")
	}
	if n := count(t, db, "SELECT COUNT(*) FROM timezone"); n != 419 {
		t.Fatalf("transaction non annulée : %d", n)
	}
}

// Migration 18 (G-188) : les sites existants gardent leurs accès : SSH et SFTP ouverts s'ils ont
// de tels comptes, FTP en FTPS.
func TestMigrationSiteAccessKeepsExistingSites(t *testing.T) {
	db := openNew(t)
	if _, err := Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE w3panel_site_access`, `DELETE FROM ` + MigrationsTable + ` WHERE version = 18`,
		`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01', '2024-01-01', 'php', 'a.test', 'a.test', 'a', 0, 'x', 0, 0), ('2024-01-01', '2024-01-01', 'php', 'b.test', 'b.test', 'b', 0, 'x', 0, 0)`,
		`INSERT INTO ssh_user (site_id, created_at, updated_at, user_name) SELECT id, '2024-01-01', '2024-01-01', 'a-ssh' FROM site WHERE domain_name = 'a.test'`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s : %v", q, err)
		}
	}
	if _, err := Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM w3panel_site_access a JOIN site s ON s.id = a.site_id WHERE (s.domain_name = 'a.test' AND a.ssh = 1 AND a.sftp = 0 AND a.ftp = 'ftps')
		OR (s.domain_name = 'b.test' AND a.ssh = 0 AND a.sftp = 0 AND a.ftp = 'ftps')`); n != 2 {
		t.Fatalf("accès des sites existants : %d ligne(s) conforme(s)", n)
	}
}

// AG-23 (G-197), migration 21 : les exclusions de la sauvegarde distante d'un compte qui n'est
// plus celui d'un site sont retirées (dossier, sous-dossier, barre finale, échappement « \/ »
// du PHP) ; celles des sites existants restent, dans leur ordre ; plus aucune : valeur vide.
// Valeur vide ou illisible : laissée telle quelle.
func TestMigrationRemoteBackupOrphanExcludes(t *testing.T) {
	for _, c := range []struct{ before, after string }{
		{`["\/home\/a","\/home\/gone\/tmp","\/home\/ab","\/home\/b\/htdocs\/cache","\/home\/gone\/","\/home\/gone"]`, `["/home/a","/home/b/htdocs/cache"]`},
		{`["/home/gone","/home/gone/x"]`, ``},
		{``, ``},
		{`pas du json`, `pas du json`},
	} {
		db := openNew(t)
		if _, err := Migrate(ctx, db, time.Now()); err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{`DELETE FROM ` + MigrationsTable + ` WHERE version = 21`,
			`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01', '2024-01-01', 'php', 'a.test', 'a.test', 'a', 0, 'x', 0, 0), ('2024-01-01', '2024-01-01', 'php', 'b.test', 'b.test', 'b', 0, 'x', 0, 0)`} {
			if _, err := db.ExecContext(ctx, q); err != nil {
				t.Fatalf("%s : %v", q, err)
			}
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES ('remote_backup_excludes', ?)`, c.before); err != nil {
			t.Fatal(err)
		}
		if _, err := Migrate(ctx, db, time.Now()); err != nil {
			t.Fatal(err)
		}
		var got string
		db.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = 'remote_backup_excludes'`).Scan(&got)
		if got != c.after {
			t.Errorf("%s : %q, attendu %q", c.before, got, c.after)
		}
	}
}

// AG-05 (G-214), migration 23 : sites Node.js et Python existants passés au socket (choix de
// l'utilisateur : bascule d'office), port gardé ; port unique pour les seuls sites en mode
// port (plusieurs sites en socket au port 0) ; schéma conforme ensuite (index retirés du
// schéma de base).
func TestMigrationAppSocket(t *testing.T) {
	db := openNew(t)
	if _, err := Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP INDEX nodejs_settings_port_idx`, `DROP INDEX python_settings_port_idx`,
		`ALTER TABLE nodejs_settings DROP COLUMN app_socket`, `ALTER TABLE python_settings DROP COLUMN app_socket`,
		`CREATE UNIQUE INDEX UNIQ_5EE5CF5243915DCC ON nodejs_settings (port)`, `CREATE UNIQUE INDEX UNIQ_E02B3E9C43915DCC ON python_settings (port)`,
		`DELETE FROM ` + MigrationsTable + ` WHERE version = 23`,
		`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01', '2024-01-01', 'nodejs', 'n.test', 'n.test', 'n', 0, 'x', 0, 0), ('2024-01-01', '2024-01-01', 'python', 'p.test', 'p.test', 'p', 0, 'x', 0, 0)`,
		`INSERT INTO nodejs_settings (site_id, created_at, updated_at, nodejs_version, port) SELECT id, '2024-01-01', '2024-01-01', '22', 3000 FROM site WHERE domain_name = 'n.test'`,
		`INSERT INTO python_settings (site_id, created_at, updated_at, python_version, port) SELECT id, '2024-01-01', '2024-01-01', '3.12', 8090 FROM site WHERE domain_name = 'p.test'`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s : %v", q, err)
		}
	}
	if _, err := Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT (SELECT COUNT(*) FROM nodejs_settings WHERE app_socket = 1 AND port = 3000) + (SELECT COUNT(*) FROM python_settings WHERE app_socket = 1 AND port = 8090)`); n != 2 {
		t.Fatalf("sites existants : %d passé(s) au socket", n)
	}
	r, err := Check(ctx, db)
	if err != nil || len(r.Errors()) > 0 {
		t.Fatalf("schéma : %v %v", r.Errors(), err)
	}
	ins := `INSERT INTO nodejs_settings (site_id, created_at, updated_at, nodejs_version, port, app_socket) VALUES (?, '2024-01-01', '2024-01-01', '22', ?, ?)`
	for i, c := range []struct {
		port, socket int
		ok           bool
	}{{0, 1, true}, {0, 1, true}, {3000, 1, true}, {4000, 0, true}, {4000, 0, false}, {4000, 1, true}} {
		res, err := db.ExecContext(ctx, `INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01', '2024-01-01', 'nodejs', ?, '', ?, 0, 'x', 0, 0)`, fmt.Sprintf("s%d.test", i), fmt.Sprintf("s%d", i))
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		_, err = db.ExecContext(ctx, ins, id, c.port, c.socket)
		if (err == nil) != c.ok {
			t.Errorf("port %d, socket %d : %v", c.port, c.socket, err)
		}
	}
}

// LP-AUDIT-233 : chaque fichier sql/NNNN_<nom>.sql (après le schéma de base) est enregistré dans
// Migrations sous le même numéro, le même nom et le même contenu ; un fichier oublié serait
// ignoré sans erreur (son //go:embed et sa ligne dans la liste sont écrits à la main).
func TestEveryMigrationFileRegistered(t *testing.T) {
	files, err := os.ReadDir("sql")
	if err != nil {
		t.Fatal(err)
	}
	byVersion := map[int]Migration{}
	for _, m := range Migrations {
		byVersion[m.Version] = m
	}
	seen := 0
	for _, f := range files {
		m := regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`).FindStringSubmatch(f.Name())
		if m == nil {
			t.Errorf("fichier de migration mal nommé : %s", f.Name())
			continue
		}
		v, _ := strconv.Atoi(m[1])
		if v == 1 {
			continue // schéma et données de base, appliqués à part
		}
		seen++
		reg, ok := byVersion[v]
		if !ok {
			t.Errorf("%s : migration %d absente de Migrations", f.Name(), v)
			continue
		}
		body, _ := os.ReadFile(filepath.Join("sql", f.Name()))
		if reg.Name != m[2] || reg.SQL != string(body) {
			t.Errorf("%s : enregistrée sous le nom %q ou avec un autre contenu", f.Name(), reg.Name)
		}
	}
	if seen < 30 {
		t.Fatalf("%d fichiers de migration seulement", seen)
	}
	for v := range byVersion {
		if v > 1 && !slices.ContainsFunc(files, func(f os.DirEntry) bool { return strings.HasPrefix(f.Name(), fmt.Sprintf("%04d_", v)) }) {
			t.Errorf("migration %d sans fichier", v)
		}
	}
}

// TST-4 (audit du 3 déc. 2026, G-383) : bases créées par les paquets publiés 0.5.0, 0.10.0 et
// 0.11.0 (« w3panel db migrate --create » du paquet, puis trois sites, un compte, une base,
// une tâche cron, des comptes SSH et SFTP ou des accès par site), figées en texte dans testdata.
// Chacune est migrée jusqu'à la dernière version : schéma sans écart (Check), données gardées, et
// valeurs posées par les migrations de données (18, 26 à 28, 39) vérifiées.
func TestMigrateFromPublishedVersions(t *testing.T) {
	type access struct {
		ssh, sftp, password int
		ftp                 string
	}
	for _, tc := range []struct {
		version string
		access  map[string]access
		logins  int
	}{
		// 0.5.0 : ni accès par site ni connexion du compte. Migration 18 : SSH pour le site qui
		// avait un compte SSH, SFTP pour celui qui avait un compte SFTP ; 27 : mot de passe permis
		// comme l'ancien réglage global (« sftp_password_auth » à 1) ; 28 : SSH et SFTP réunis.
		// 26 n'ouvre aucune connexion : aucune ligne dans w3panel_site_login.
		{"0.5.0", map[string]access{
			"a.example.test": {1, 1, 1, "ftps"},
			"b.example.test": {0, 0, 1, "ftps"},
			"c.example.test": {1, 1, 1, "ftps"},
		}, 0},
		// 0.10.0 et 0.11.0 : accès et connexion déjà propres à chaque site, gardés tels quels.
		{"0.10.0", map[string]access{
			"a.example.test": {1, 1, 1, "ftps"},
			"b.example.test": {0, 0, 0, "off"},
			"c.example.test": {0, 1, 0, "ftp"},
		}, 1},
		{"0.11.0", map[string]access{
			"a.example.test": {1, 1, 1, "ftps"},
			"b.example.test": {0, 0, 0, "off"},
			"c.example.test": {0, 1, 0, "ftp"},
		}, 1},
	} {
		t.Run(tc.version, func(t *testing.T) {
			dump, err := os.ReadFile(filepath.Join("testdata", "db-"+tc.version+".sql"))
			if err != nil {
				t.Fatal(err)
			}
			db := openNew(t)
			if _, err := db.ExecContext(ctx, string(dump)); err != nil {
				t.Fatal(err)
			}
			if _, err := Migrate(ctx, db, time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)); err != nil {
				t.Fatal(err)
			}
			r, err := Check(ctx, db)
			if err != nil {
				t.Fatal(err)
			}
			if errs := r.Errors(); len(errs) > 0 {
				t.Fatalf("écarts après migration : %+v", errs)
			}
			if again, err := Migrate(ctx, db, time.Now()); err != nil || len(again) != 0 {
				t.Fatalf("seconde migration : %+v %v", again, err)
			}
			for q, want := range map[string]int{
				"SELECT COUNT(*) FROM site":     3,
				"SELECT COUNT(*) FROM user":     1,
				"SELECT COUNT(*) FROM database": 1,
				"SELECT COUNT(*) FROM cron_job": 1,
				"SELECT COUNT(*) FROM timezone": 419,
				// Migration 39 : les sites d'avant gardent leurs fichiers au nom du domaine jusqu'à
				// « wpanelctl site:names:migrate ».
				"SELECT COUNT(*) FROM site WHERE names_by_account = 0 AND fpm_by_account = 0": 3,
				"SELECT COUNT(*) FROM w3panel_site_login":                                     tc.logins,
			} {
				if n := count(t, db, q); n != want {
					t.Errorf("%s : %d, attendu %d", q, n, want)
				}
			}
			for domain, want := range tc.access {
				var got access
				if err := db.QueryRowContext(ctx, `SELECT a.ssh, a.sftp, a.password, a.ftp FROM w3panel_site_access a JOIN site s ON s.id = a.site_id
					WHERE s.domain_name = ?`, domain).Scan(&got.ssh, &got.sftp, &got.password, &got.ftp); err != nil {
					t.Fatalf("%s : %v", domain, err)
				}
				if got != want {
					t.Errorf("%s : accès %+v, attendu %+v", domain, got, want)
				}
			}
			if tc.logins == 1 {
				var hash string
				db.QueryRowContext(ctx, `SELECT ssh_password_hash FROM w3panel_site_login`).Scan(&hash)
				if hash != "$6$essai$hash" {
					t.Errorf("mot de passe SSH du site perdu : %q", hash)
				}
			}
		})
	}
}

// PERF-03 : purge par lots de PurgeBatch, chacun validé à part ; seules les lignes visées
// partent, quel que soit leur nombre (lot plein, lot partiel, aucun lot).
func TestDeleteInBatches(t *testing.T) {
	ctx := context.Background()
	db := openNew(t)
	if _, err := db.Exec(`CREATE TABLE purge_test (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	old := 2*PurgeBatch + 7
	err := db.InTx(ctx, func(tx *sql.Tx) error {
		for i := 0; i < old; i++ {
			if _, err := tx.Exec(`INSERT INTO purge_test (created_at) VALUES ('2026-01-01 00:00:00')`); err != nil {
				return err
			}
		}
		_, err := tx.Exec(`INSERT INTO purge_test (created_at) VALUES ('2026-12-01 00:00:00'), ('2026-12-02 00:00:00')`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	n, err := db.DeleteInBatches(ctx, "purge_test", `created_at < ?`, "2026-06-01 00:00:00")
	if err != nil || n != int64(old) {
		t.Fatalf("%d lignes effacées sur %d (%v)", n, old, err)
	}
	var left int
	db.QueryRow(`SELECT COUNT(*) FROM purge_test`).Scan(&left)
	if left != 2 {
		t.Fatalf("%d lignes restantes, 2 attendues", left)
	}
	if n, err := db.DeleteInBatches(ctx, "purge_test", `created_at < ?`, "2026-06-01 00:00:00"); err != nil || n != 0 {
		t.Fatalf("seconde purge : %d (%v)", n, err)
	}
	// Contexte annulé entre deux lots : arrêt sans erreur de la base.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := db.DeleteInBatches(cctx, "purge_test", `created_at < ?`, "2026-12-31 00:00:00"); err == nil {
		t.Fatal("contexte annulé ignoré")
	}
}
