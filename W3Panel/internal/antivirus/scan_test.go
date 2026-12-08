package antivirus

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/store"
	"w3panel/internal/system"
)

// scriptRunner : exécuteur simulé, réponse calculée par commande, appels notés.
type scriptRunner struct {
	mu    sync.Mutex
	calls []system.Cmd
	fn    func(system.Cmd) (system.Result, error)
}

func (r *scriptRunner) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	r.mu.Lock()
	r.calls = append(r.calls, c)
	r.mu.Unlock()
	if r.fn == nil {
		return system.Result{}, nil
	}
	return r.fn(c)
}

func (r *scriptRunner) names() []string {
	var n []string
	for _, c := range r.calls {
		n = append(n, c.Name)
	}
	return n
}

func (r *scriptRunner) count(name string) int {
	n := 0
	for _, c := range r.calls {
		if c.Name == name {
			n++
		}
	}
	return n
}

const (
	cmdList = "antivirus : liste des fichiers"
	cmdScan = "antivirus : analyse"
	enabled = "installed=yes\nmode=on-demand\nengine=ClamAV 1.4.3/27831/Sat Nov 22 08:23:02 2026\nsignatures=yes\n"
)

type scanFixture struct {
	db    *store.DB
	run   *scriptRunner
	sc    *Scanner
	svc   *Service
	clock time.Time
	// listing et scanOut : sortie de find et de clamdscan par compte.
	listing map[string]string
	scanOut map[string]string
	info    string
}

func newScanFixture(t *testing.T) *scanFixture {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	f := &scanFixture{db: db, clock: time.Date(2026, 11, 24, 1, 30, 0, 0, time.UTC), listing: map[string]string{}, scanOut: map[string]string{}, info: enabled}
	f.run = &scriptRunner{fn: func(c system.Cmd) (system.Result, error) {
		switch c.Name {
		case "clamav info":
			return system.Result{Stdout: []byte(f.info)}, nil
		case cmdList:
			return system.Result{Stdout: []byte(f.listing[c.As])}, nil
		case cmdScan:
			out := f.scanOut[c.As]
			if strings.Contains(out, " FOUND") {
				return system.Result{Stdout: []byte(out), Code: 1}, nil
			}
			return system.Result{Stdout: []byte(out)}, nil
		}
		return system.Result{}, nil
	}}
	f.svc = &Service{Run: f.run}
	f.sc = &Scanner{DB: db, Run: f.run, Now: func() time.Time { return f.clock }}
	return f
}

func (f *scanFixture) addSite(t *testing.T, domain, user string) int64 {
	t.Helper()
	res, err := f.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, '', ?, 0, '', 0, 0)`, domain, user)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

// entry : ligne de find (mtime ctime taille chemin), dates en secondes Unix.
func entry(mtime, ctime time.Time, size int, p string) string {
	return fmt.Sprintf("%d.123 %d.5 %d %s\x00", mtime.Unix(), ctime.Unix(), size, p)
}

func (f *scanFixture) scanRows(t *testing.T, siteID int64) []string {
	t.Helper()
	rows, err := f.db.Query(`SELECT kind, status, files, skipped, found, COALESCE(message, '') FROM antivirus_scan WHERE site_id = ? ORDER BY id`, siteID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var kind, status, msg string
		var files, skipped, found int
		rows.Scan(&kind, &status, &files, &skipped, &found, &msg)
		out = append(out, fmt.Sprintf("%s %s %d/%d/%d %s", kind, status, files, skipped, found, msg))
	}
	return out
}

func (f *scanFixture) findings(t *testing.T, siteID int64) []string {
	t.Helper()
	rows, _ := f.db.Query(`SELECT path, signature, status FROM antivirus_finding WHERE site_id = ? ORDER BY id`, siteID)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p, sig, st string
		rows.Scan(&p, &sig, &st)
		out = append(out, p+" "+sig+" "+st)
	}
	return out
}

func notifications(t *testing.T, db *store.DB, subject string) int {
	t.Helper()
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM notification WHERE subject = ?`, subject).Scan(&n)
	return n
}

// Antivirus désactivé (par défaut) : aucune commande au-delà de l'état ; demandes du panneau
// closes. Passe « --queued » sans demande : aucune commande du tout.
func TestScanDisabledAndNothingQueued(t *testing.T) {
	f := newScanFixture(t)
	f.addSite(t, "a.test", "ua")
	if _, err := f.sc.Scan(ctx, f.svc, Options{Queued: true}); err != nil || len(f.run.calls) != 0 {
		t.Fatalf("rien en attente : %v %v", err, f.run.names())
	}
	f.info = "installed=no\nmode=off\n"
	id := f.addSite(t, "b.test", "ub")
	if _, err := f.sc.Queue(ctx, id, "admin"); err != nil {
		t.Fatal(err)
	}
	_, err := f.sc.Scan(ctx, f.svc, Options{Queued: true})
	if !errors.Is(err, ErrDisabled) || !slices.Equal(f.run.names(), []string{"clamav info"}) {
		t.Fatalf("désactivé : %v %v", err, f.run.names())
	}
	if rows := f.scanRows(t, id); len(rows) != 1 || !strings.HasPrefix(rows[0], "full error 0/0/0 The antivirus is disabled.") {
		t.Fatalf("demande : %v", rows)
	}
	if _, err := f.sc.Scan(ctx, f.svc, Options{}); !errors.Is(err, ErrDisabled) || f.run.count(cmdList) != 0 {
		t.Fatalf("passe complète désactivée : %v %v", err, f.run.names())
	}
}

// Passe complète : démon chargé avant le premier site et arrêté après le dernier ; liste et
// analyse sous l'identité de chaque site ; fichier trop gros non analysé ; détection
// enregistrée (chemin relatif), notification pour le site touché seulement.
func TestScanFull(t *testing.T) {
	f := newScanFixture(t)
	a := f.addSite(t, "a.test", "ua")
	b := f.addSite(t, "b.test", "ub")
	old := f.clock.Add(-48 * time.Hour)
	f.listing["ua"] = entry(old, old, 120, "/home/ua/htdocs/a.test/index.php") + entry(old, old, 68, "/home/ua/htdocs/a.test/up/shell.php") +
		entry(old, old, 30<<20, "/home/ua/htdocs/a.test/big.zip") + entry(old, old, 1, "/home/ub/htdocs/b.test/autre.php")
	f.scanOut["ua"] = "/home/ua/htdocs/a.test/up/shell.php: Php.Webshell-1 FOUND\nERROR: Can't access file /home/ua/tmp/x\n/etc/passwd: Faux FOUND\n"
	f.listing["ub"] = entry(old, old, 10, "/home/ub/htdocs/b.test/index.html")
	sum, err := f.sc.Scan(ctx, f.svc, Options{Full: true})
	if err != nil || sum.Sites != 2 || sum.Infected != 1 || sum.Failed != 0 {
		t.Fatalf("%+v %v", sum, err)
	}
	names := f.run.names()
	if names[0] != "clamav info" || names[1] != "clamav daemon start" || names[len(names)-1] != "clamav daemon stop" {
		t.Fatalf("ordre : %v", names)
	}
	for _, c := range f.run.calls {
		switch c.Name {
		case cmdList:
			if c.Program != system.ProgFind || !slices.Contains(c.Args, "/home/"+c.As+"/htdocs") || !slices.Contains(c.Args, "/home/"+c.As+"/tmp") || !slices.Contains(c.Args, "-xdev") || c.Args[0] != "-P" {
				t.Errorf("liste : %+v", c)
			}
		case cmdScan:
			// G-269 : fichiers en arguments, envoyés au démon par clamdscan (--stream).
			if c.Program != system.ProgClamdScan || !slices.Contains(c.Args, "--stream") || slices.Contains(c.Args, "--fdpass") || c.As == system.AsRoot || c.As == system.AsPanel || len(c.Stdin) != 0 {
				t.Errorf("analyse : %+v", c)
			}
			if c.As == "ua" && strings.Join(scanFiles(c), "\n") != "/home/ua/htdocs/a.test/index.php\n/home/ua/htdocs/a.test/up/shell.php" {
				t.Errorf("fichiers analysés : %q", scanFiles(c))
			}
		}
	}
	if rows := f.scanRows(t, a); len(rows) != 1 || !strings.HasPrefix(rows[0], "full infected 2/1/1 1 file(s) could not be read") {
		t.Errorf("analyse de a : %v", rows)
	}
	if rows := f.scanRows(t, b); len(rows) != 1 || rows[0] != "full clean 1/0/0 " {
		t.Errorf("analyse de b : %v", rows)
	}
	if got := f.findings(t, a); !slices.Equal(got, []string{"htdocs/a.test/up/shell.php Php.Webshell-1 detected"}) {
		t.Errorf("détections : %v", got)
	}
	if notifications(t, f.db, "Malware detected on a.test") != 1 || notifications(t, f.db, "Malware detected on b.test") != 0 {
		t.Error("notifications")
	}
	// Seconde passe complète : la même détection est mise à jour, pas dupliquée.
	f.clock = f.clock.Add(24 * time.Hour)
	if _, err := f.sc.Scan(ctx, f.svc, Options{Full: true, Domain: "a.test"}); err != nil {
		t.Fatal(err)
	}
	if got := f.findings(t, a); len(got) != 1 {
		t.Errorf("détection dupliquée : %v", got)
	}
}

// Incrémentale : seuls les fichiers modifiés ou changés (ctime) depuis le début de la dernière
// analyse réussie ; site jamais analysé : complète ; rien de nouveau : pas d'appel à clamdscan.
func TestScanIncremental(t *testing.T) {
	f := newScanFixture(t)
	a := f.addSite(t, "a.test", "ua")
	old := f.clock.Add(-48 * time.Hour)
	f.listing["ua"] = entry(old, old, 10, "/home/ua/htdocs/a.test/index.php")
	if _, err := f.sc.Scan(ctx, f.svc, Options{}); err != nil { // jamais analysé : complète
		t.Fatal(err)
	}
	f.clock = f.clock.Add(24 * time.Hour)
	f.run.calls = nil
	if _, err := f.sc.Scan(ctx, f.svc, Options{}); err != nil {
		t.Fatal(err)
	}
	if f.run.count(cmdScan) != 0 {
		t.Error("clamdscan lancé sans fichier modifié")
	}
	// Fichier antidaté par le site (mtime ancien) mais changé depuis (ctime) : analysé.
	recent := f.clock.Add(time.Hour) // après le début de la seconde passe
	f.listing["ua"] += entry(recent, recent, 10, "/home/ua/htdocs/a.test/new.php") + entry(old, recent, 10, "/home/ua/htdocs/a.test/antidate.php")
	f.clock = f.clock.Add(24 * time.Hour)
	f.run.calls = nil
	if _, err := f.sc.Scan(ctx, f.svc, Options{}); err != nil {
		t.Fatal(err)
	}
	var scanned []string
	for _, c := range f.run.calls {
		if c.Name == cmdScan {
			scanned = scanFiles(c)
		}
	}
	if strings.Join(scanned, "\n") != "/home/ua/htdocs/a.test/antidate.php\n/home/ua/htdocs/a.test/new.php" {
		t.Errorf("incrémentale : %q", scanned)
	}
	if rows := f.scanRows(t, a); len(rows) != 3 || !strings.HasPrefix(rows[0], "full clean 1/0/0") || !strings.HasPrefix(rows[1], "incremental clean 0/0/0") || !strings.HasPrefix(rows[2], "incremental clean 2/0/0") {
		t.Errorf("analyses : %v", rows)
	}
}

// Mémoire insuffisante (code 5) ou signatures absentes (code 6) : rien n'est analysé,
// demandes closes « reportées », avertissement.
func TestScanPostponed(t *testing.T) {
	for code, want := range map[int]error{5: ErrPostponed, 6: ErrNoSignatures} {
		f := newScanFixture(t)
		a := f.addSite(t, "a.test", "ua")
		base := f.run.fn
		f.run.fn = func(c system.Cmd) (system.Result, error) {
			if c.Name == "clamav daemon start" {
				return system.Result{Code: code}, &system.Error{Name: c.Name, Code: code}
			}
			return base(c)
		}
		if _, err := f.sc.Queue(ctx, a, "admin"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.sc.Scan(ctx, f.svc, Options{Queued: true}); !errors.Is(err, want) || f.run.count(cmdList) != 0 {
			t.Fatalf("code %d : %v %v", code, err, f.run.names())
		}
		if rows := f.scanRows(t, a); len(rows) != 1 || !strings.HasPrefix(rows[0], "full postponed") {
			t.Errorf("code %d : %v", code, rows)
		}
		if notifications(t, f.db, "Antivirus scans postponed") != 1 {
			t.Errorf("code %d : pas d'avertissement", code)
		}
	}
}

// Demande du panneau : une seule en attente ou en cours par site ; lancée par la passe
// « --queued », qui reprend sa ligne.
func TestScanQueue(t *testing.T) {
	f := newScanFixture(t)
	a := f.addSite(t, "a.test", "ua")
	if _, err := f.sc.Queue(ctx, a, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sc.Queue(ctx, a, "admin"); !errors.Is(err, ErrScanPending) {
		t.Fatalf("seconde demande : %v", err)
	}
	f.listing["ua"] = entry(f.clock, f.clock, 10, "/home/ua/htdocs/a.test/index.php")
	if sum, err := f.sc.Scan(ctx, f.svc, Options{Queued: true}); err != nil || sum.Sites != 1 {
		t.Fatalf("%+v %v", sum, err)
	}
	if rows := f.scanRows(t, a); len(rows) != 1 || !strings.HasPrefix(rows[0], "full clean 1/0/0") {
		t.Errorf("%v", rows)
	}
	if _, err := f.sc.Queue(ctx, a, "admin"); err != nil {
		t.Fatalf("nouvelle demande après la fin : %v", err)
	}
}

// Site supprimé pendant son analyse : l'analyse échoue sans arrêter la passe ; les lignes de
// l'antivirus partent avec le site.
func TestScanSiteDeletedDuringScan(t *testing.T) {
	f := newScanFixture(t)
	a := f.addSite(t, "a.test", "ua")
	b := f.addSite(t, "b.test", "ub")
	f.listing["ua"] = entry(f.clock, f.clock, 10, "/home/ua/htdocs/a.test/x.php")
	f.listing["ub"] = entry(f.clock, f.clock, 10, "/home/ub/htdocs/b.test/y.php")
	f.scanOut["ua"] = "/home/ua/htdocs/a.test/x.php: Eicar-Test-Signature FOUND\n"
	base := f.run.fn
	f.run.fn = func(c system.Cmd) (system.Result, error) {
		if c.Name == cmdScan && c.As == "ua" {
			if _, err := f.db.Exec(`DELETE FROM site WHERE id = ?`, a); err != nil {
				t.Error(err)
			}
		}
		return base(c)
	}
	sum, err := f.sc.Scan(ctx, f.svc, Options{Full: true})
	if err != nil || sum.Sites != 2 || sum.Failed != 1 {
		t.Fatalf("%+v %v", sum, err)
	}
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM antivirus_scan WHERE site_id = ?`, a).Scan(&n)
	if n != 0 || len(f.findings(t, a)) != 0 {
		t.Error("lignes du site supprimé gardées")
	}
	if rows := f.scanRows(t, b); len(rows) != 1 || !strings.HasPrefix(rows[0], "full clean") {
		t.Errorf("site suivant : %v", rows)
	}
}

// Exclusions : chemins sous htdocs ou tmp, sans « .. » ni motif de find ; écartées de la liste
// par -prune.
func TestExclusions(t *testing.T) {
	got, err := ParseExclusions("htdocs/a.test/node_modules/\n\n  tmp/cache \nhtdocs/a.test/node_modules\r\n")
	if err != nil || !slices.Equal(got, []string{"htdocs/a.test/node_modules", "tmp/cache"}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"/etc", "htdocs/../../ub", "logs/x", "htdocs/a/*", "htdocs/a/[x]", "htdocs/./a", "htdocs", "htdocs/a?b", "../x"} {
		if _, err := ParseExclusions(bad); !errors.Is(err, ErrExclusion) {
			t.Errorf("%q accepté", bad)
		}
	}
	if _, err := ParseExclusions(strings.Repeat("htdocs/x\n", 1) + strings.Join(func() []string {
		var l []string
		for i := range MaxExclusions + 1 {
			l = append(l, fmt.Sprintf("htdocs/d%d", i))
		}
		return l
	}(), "\n")); !errors.Is(err, ErrExclusion) {
		t.Error("trop d'exclusions acceptées")
	}
	f := newScanFixture(t)
	a := f.addSite(t, "a.test", "ua")
	if err := SetExclusions(ctx, f.db, a, []string{"htdocs/a.test/node_modules", "tmp/cache"}, f.clock); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sc.Scan(ctx, f.svc, Options{Full: true}); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.run.calls {
		if c.Name == cmdList {
			args := strings.Join(c.Args, " ")
			if !strings.Contains(args, "( -path /home/ua/htdocs/a.test/node_modules -o -path /home/ua/tmp/cache ) -prune -o -type f") {
				t.Errorf("find : %s", args)
			}
		}
	}
}

// Lecture des sorties : chemins hors du dossier du compte ignorés, « : » dans un nom, erreurs
// comptées ; nom avec un saut de ligne écarté de la liste.
func TestParseOutputs(t *testing.T) {
	found, unreadable, global := parseScan([]byte("/home/ua/htdocs/a: b.php: Sig.A FOUND\n/home/ub/x.php: Sig.B FOUND\nERROR: Can't access file /home/ua/y\n/home/ua/../ub/z: Sig.C FOUND\n/home/ua/w: Not a regular file ERROR\nautre\n"), "/home/ua")
	if len(found) != 1 || found[0] != (detection{"htdocs/a: b.php", "Sig.A"}) || unreadable != 2 || global != "" {
		t.Fatalf("%v %d %q", found, unreadable, global)
	}
	// G-269 : erreurs qui ne nomment pas un fichier : l'analyse échoue.
	for _, out := range []string{"ERROR: --file-list: Can't open file /dev/stdin\n", "ERROR: Could not connect to clamd on LocalSocket /run/w3panel-clamav/clamd.sock: No such file or directory\n", "/home/ua/x.php: no reply from clamd\n"} {
		if _, _, global := parseScan([]byte(out), "/home/ua"); global == "" {
			t.Errorf("erreur globale non vue : %q", out)
		}
	}
	now := time.Now()
	files, skipped := selectFiles([]byte(entry(now, now, 1, "/home/ua/htdocs/ok.php")+entry(now, now, 1, "/home/ua/htdocs/bad\nname.php")+"cassé\x00"), "/home/ua", time.Time{}, 100)
	if !slices.Equal(files, []string{"/home/ua/htdocs/ok.php"}) || skipped != 1 {
		t.Fatalf("%v %d", files, skipped)
	}
}

// Commandes : comptes réservés et chemins relatifs refusés.
func TestScanCommandsChecked(t *testing.T) {
	if _, err := system.ClamAVListFiles("root", SiteDirs("root"), nil); err == nil {
		t.Error("liste en root acceptée")
	}
	if _, err := system.ClamAVListFiles("ua", []string{"htdocs"}, nil); err == nil {
		t.Error("chemin relatif accepté")
	}
	if _, err := system.ClamAVListFiles("ua", SiteDirs("ua"), []string{"/home/ua/../ub"}); err == nil {
		t.Error("exclusion avec .. acceptée")
	}
	if _, err := system.ClamdScan("wpanel", nil, 0); err == nil {
		t.Error("analyse sous wpanel acceptée")
	}
	if _, err := system.ClamdScan("ua", []string{"relatif.php"}, 0); err == nil {
		t.Error("chemin relatif accepté")
	}
	if _, err := system.ClamdScan("ua", []string{"/home/ua/a\nb"}, 0); err == nil {
		t.Error("chemin avec saut de ligne accepté")
	}
	if _, err := system.ClamAVDaemon("restart"); err == nil {
		t.Error("action du démon hors liste acceptée")
	}
}

// Sortie réelle de WP-CLI 2.12 (site d'essai de adebian, 23 nov. 2026, raccourcie) : fichier
// modifié détecté ; fichiers absents ou en trop comptés en information seulement ; chemins
// douteux écartés ; pas une installation de WordPress : rien.
func TestParseWPChecksums(t *testing.T) {
	out := "Warning: File doesn't exist: wp-includes/php-ai-client/src/Providers/Contracts/ProviderWithOperationsHandlerInterface.php\n" +
		"Warning: File should not exist: wp-includes/php-ai-client/src/Providers/Contracts/ProviderWithOperationsHandlerInterface.p\n" +
		"Warning: File should not exist: wp-includes/php-ai-client/third-party/Http/Discovery/Strategy/CommonPsr17ClassesStrategy.p\n" +
		"Warning: File doesn't verify against checksum: wp-includes/version.php\n" +
		"Warning: File doesn't verify against checksum: ../../etc/passwd\n" +
		"Warning: File doesn't verify against checksum: /etc/passwd\n" +
		"Warning: File doesn't verify against checksum: wp-admin/a\x1b[31m.php\n" +
		"Error: WordPress installation doesn't verify against checksums.\n"
	r := parseWPChecksums(out, "htdocs/wp.test")
	if len(r.found) != 1 || r.found[0] != (detection{path: "htdocs/wp.test/wp-includes/version.php", signature: WPSignature}) || r.missing != 1 || r.extra != 2 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.note, "1 core file(s) missing and 2 unexpected file(s)") || strings.Contains(r.note, "not checked") {
		t.Errorf("note : %q", r.note)
	}
	if r := parseWPChecksums("Success: WordPress installation verifies against checksums.\n", "htdocs/x"); len(r.found) != 0 || r.note != "" {
		t.Errorf("succès : %+v", r)
	}
	if r := parseWPChecksums("Error: This does not seem to be a WordPress install.\nPass --path=`path/to/wordpress` or run `wp core download`.\n", "htdocs/x"); r.note != "" || len(r.found) != 0 {
		t.Errorf("pas WordPress : %+v", r)
	}
	if r := parseWPChecksums("Error: Couldn't get checksums from WordPress.org.\x07\n", "htdocs/x"); r.note != "WordPress core files not checked: Couldn't get checksums from WordPress.org." {
		t.Errorf("empreintes indisponibles : %q", r.note)
	}
}

// Analyse d'un site PHP : WP-CLI lancé sous l'identité du site sur la racine du site ; fichier
// du cœur modifié enregistré et notifié comme une détection ; site statique : pas de contrôle.
func TestScanWordPressCore(t *testing.T) {
	f := newScanFixture(t)
	id := f.addSite(t, "wp.test", "uwp")
	f.db.Exec(`UPDATE site SET root_directory = 'wp.test' WHERE id = ?`, id)
	static := f.addSite(t, "static.test", "ust")
	f.db.Exec(`UPDATE site SET type = 'static' WHERE id = ?`, static)
	scan := f.run.fn
	f.run.fn = func(c system.Cmd) (system.Result, error) {
		if c.Name == "antivirus : empreintes de WordPress" {
			return system.Result{Code: 1, Stderr: []byte("Warning: File doesn't verify against checksum: wp-login.php\nError: WordPress installation doesn't verify against checksums.\n")}, nil
		}
		return scan(c)
	}
	sum, err := f.sc.Scan(ctx, f.svc, Options{Full: true})
	if err != nil || sum.Infected != 1 || sum.Sites != 2 {
		t.Fatalf("%+v %v", sum, err)
	}
	var wp []system.Cmd
	for _, c := range f.run.calls {
		if c.Name == "antivirus : empreintes de WordPress" {
			wp = append(wp, c)
		}
	}
	if len(wp) != 1 || wp[0].As != "uwp" || wp[0].Program != system.ProgWp ||
		!slices.Equal(wp[0].Args, []string{"--path=/home/uwp/htdocs/wp.test", "--no-color", "core", "verify-checksums"}) {
		t.Fatalf("commandes : %+v", wp)
	}
	if got := f.findings(t, id); len(got) != 1 || got[0] != "htdocs/wp.test/wp-login.php WordPress.ModifiedCoreFile detected" {
		t.Errorf("détections : %v", got)
	}
	if notifications(t, f.db, "Malware detected on wp.test") != 1 {
		t.Error("pas de notification")
	}
	// Chemin hors du site refusé avant tout lancement.
	if _, err := system.WPVerifyChecksums("uwp", "/home/autre/htdocs/x"); err == nil {
		t.Error("racine d'un autre compte acceptée")
	}
}

// scanFiles : fichiers passés à clamdscan (arguments après « -- »).
func scanFiles(c system.Cmd) []string {
	for i, a := range c.Args {
		if a == "--" {
			return c.Args[i+1:]
		}
	}
	return nil
}

// G-269 : démon injoignable pendant l'analyse : l'analyse échoue, le site n'est pas déclaré sain.
func TestScanFailsWhenDaemonUnreachable(t *testing.T) {
	f := newScanFixture(t)
	a := f.addSite(t, "a.test", "ua")
	old := f.clock.Add(-48 * time.Hour)
	f.listing["ua"] = entry(old, old, 120, "/home/ua/htdocs/a.test/index.php")
	f.scanOut["ua"] = "ERROR: Could not connect to clamd on LocalSocket /run/w3panel-clamav/clamd.sock: No such file or directory\n"
	sum, _ := f.sc.Scan(ctx, f.svc, Options{Full: true})
	if sum.Failed != 1 || sum.Infected != 0 {
		t.Fatalf("%+v", sum)
	}
	if rows := f.scanRows(t, a); len(rows) != 1 || !strings.HasPrefix(rows[0], "full error") {
		t.Fatalf("analyses : %v", rows)
	}
}
