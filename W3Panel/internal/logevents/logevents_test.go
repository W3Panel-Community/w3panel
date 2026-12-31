package logevents

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// readSample découpe un échantillon en entrées, comme le fera la lecture, et les analyse.
func readSample(t *testing.T, id, file string, loc *time.Location) []Event {
	t.Helper()
	src, ok := ByID(id)
	if !ok {
		t.Fatalf("source inconnue : %s", id)
	}
	b, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	var entries []string
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if len(entries) == 0 || src.NewEntry(l) {
			entries = append(entries, l)
		} else {
			entries[len(entries)-1] += "\n" + l
		}
	}
	var out []Event
	for _, x := range entries {
		e, ok := src.Event(Raw{Text: x, Loc: loc})
		if !ok {
			t.Fatalf("entrée refusée : %q", x)
		}
		if e.Service == "" || e.Category == "" || e.Message == "" || e.Timestamp.IsZero() || e.Level.Rank() < 0 {
			t.Errorf("champ obligatoire vide : %+v", e)
		}
		out = append(out, e)
	}
	return out
}

func levels(evs []Event) string {
	var out []string
	for _, e := range evs {
		out = append(out, string(e.Level))
	}
	return strings.Join(out, " ")
}

func eq[T comparable](t *testing.T, what string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s : %#v, attendu %#v", what, got, want)
	}
}

func utc(s string) time.Time {
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return v.UTC()
}

func TestParseNginxErrorLog(t *testing.T) {
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Skip("fuseaux absents")
	}
	evs := readSample(t, "nginx-log", "nginx-error.log", paris)
	eq(t, "niveaux", levels(evs), "INFO CRITICAL ERROR ERROR WARNING")
	eq(t, "date", evs[2].Timestamp, utc("2026-12-30T23:04:27Z"))
	eq(t, "message", evs[2].Message, "connect() failed (111: Connection refused) while connecting to upstream")
	eq(t, "site", evs[2].Site, "app.example.com")
	eq(t, "client", evs[2].Metadata["client"], "192.0.2.10")
	eq(t, "requête", evs[2].Metadata["request"], "GET /?token=[masked] HTTP/1.1")
	eq(t, "pid", evs[2].PID, 646104)
	// Erreur PHP transmise par FastCGI : une seule entrée sur quatre lignes.
	eq(t, "site", evs[3].Site, "shop.example.com")
	if !strings.HasPrefix(evs[3].Stack, "Stack trace:\n#0 {main}") || strings.Contains(evs[3].Message, "\n") {
		t.Errorf("pile mal séparée : %+v", evs[3])
	}
	if _, ok := mustSource(t, "nginx-log").Event(Raw{Text: "#0 {main}"}); ok {
		t.Error("fragment accepté comme entrée")
	}
}

func mustSource(t *testing.T, id string) Source {
	t.Helper()
	s, ok := ByID(id)
	if !ok {
		t.Fatalf("source inconnue : %s", id)
	}
	return s
}

func TestParsePHPSiteLog(t *testing.T) {
	evs := readSample(t, "site-php-error", "php-site-error.log", nil)
	eq(t, "niveaux", levels(evs), "ERROR WARNING INFO INFO ERROR")
	eq(t, "date avec fuseau", evs[0].Timestamp, utc("2026-12-31T07:00:00Z"))
	eq(t, "fichier", evs[0].Metadata["file"], "/home/shop/htdocs/db.php")
	eq(t, "ligne", evs[0].Line, 42)
	if !strings.Contains(evs[0].Message, "(using password: YES)") {
		t.Errorf("indication utile masquée : %q", evs[0].Message)
	}
	if !strings.HasPrefix(evs[0].Stack, "Stack trace:") || !strings.Contains(evs[0].Stack, "thrown in") {
		t.Errorf("pile : %q", evs[0].Stack)
	}
	eq(t, "fichier avec espace", evs[1].Metadata["file"], "/home/shop/htdocs/a b.php")
	eq(t, "secret", evs[3].Message, "note de l'application, password=[masked]")
	eq(t, "jeton de syntaxe", evs[4].Message, `syntax error, unexpected token "}" in /home/shop/htdocs/d.php on line 1`)
}

func TestParsePHPFPM(t *testing.T) {
	evs := readSample(t, "php-fpm-log", "php-fpm.log", nil)
	eq(t, "niveaux", levels(evs), "INFO WARNING ERROR CRITICAL")
	eq(t, "pool", evs[1].Metadata["pool"], "www")
	eq(t, "message", evs[0].Message, "ready to handle connections")
}

func TestParsePostgreSQL(t *testing.T) {
	evs := readSample(t, "postgresql-log", "postgresql.log", nil)
	eq(t, "niveaux", levels(evs), "INFO ERROR ERROR ERROR CRITICAL")
	eq(t, "date", evs[1].Timestamp, utc("2026-12-26T07:59:48.902Z"))
	eq(t, "base", evs[1].Metadata["database"], "shopdb")
	eq(t, "requête", evs[1].Metadata["statement"], "-- ajout de la clé\nCREATE UNIQUE INDEX uk_code_region  ON c_regions  (code_region)")
	eq(t, "détail du même processus", evs[2].Metadata["detail"], "User does not have CONNECT privilege.")
	if !strings.Contains(evs[2].Stack, "autre processus") {
		t.Errorf("ligne d'un autre processus perdue : %+v", evs[2])
	}
	eq(t, "mot de passe SQL", evs[3].Metadata["statement"], "CREATE ROLE bob LOGIN PASSWORD '[masked]'")
}

func TestPostgresTimezone(t *testing.T) {
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Skip("fuseaux absents")
	}
	for _, c := range []struct {
		date, abbr string
		want       string
	}{
		{"2026-07-01 12:00:00.5", "CEST", "2026-07-01T10:00:00.5Z"},
		{"2026-12-01 12:00:00", "CET", "2026-12-01T11:00:00Z"},
		{"2026-10-25 02:30:00", "CEST", "2026-10-25T00:30:00Z"}, // heure répétée : l'abréviation tranche
		{"2026-10-25 02:30:00", "CET", "2026-10-25T01:30:00Z"},
		{"2026-12-01 12:00:00", "UTC", "2026-12-01T12:00:00Z"},
		{"2026-12-01 12:00:00", "XYZ", "2026-12-01T11:00:00Z"}, // inconnue : fuseau du serveur
	} {
		got, err := postgresTime(c.date, c.abbr, paris)
		if err != nil || !got.Equal(utc(c.want)) {
			t.Errorf("%s %s : %v (%v), attendu %s", c.date, c.abbr, got.UTC(), err, c.want)
		}
	}
}

func TestParseProFTPD(t *testing.T) {
	evs := readSample(t, "proftpd-log", "proftpd.log", nil)
	eq(t, "niveaux", levels(evs), "INFO WARNING")
	eq(t, "client", evs[1].Metadata["client"], "192.0.2.5[192.0.2.5]")
}

// Entrées de journald : source, service, niveau et message.
func TestJournalEntries(t *testing.T) {
	now := utc("2026-12-31T18:14:32.125Z")
	for _, c := range []struct {
		name            string
		raw             Raw
		source, service string
		level           Level
		message         string
	}{
		{"panneau", Raw{Unit: "w3panel.service", Identifier: "w3panel", Priority: 6, Text: `time=2026-12-31T18:14:32Z level=ERROR msg="dump : import refusé" ip=192.0.2.1 base=shop erreur="secret \"x\""`}, "panel", "w3panel", Error, "dump : import refusé"},
		{"accès du panneau", Raw{Unit: "w3panel.service", Identifier: "w3panel", Priority: 6, Text: `time=2026-12-31T18:14:32Z level=INFO msg=requête ip=127.0.0.1 méthode=GET chemin=/healthz statut=200 octets=43 durée_ms=0`}, "panel", "w3panel", Info, "GET /healthz 200"},
		{"sudo sous l'unité du panneau", Raw{Unit: "w3panel.service", Identifier: "sudo", Priority: 6, Text: "session opened"}, "linux", "sudo", Info, "session opened"},
		{"cron du panneau", Raw{Unit: "cron.service", Identifier: "w3panel-cron", Priority: 6, Text: "Disk quotas are inactive: nothing to check."}, "panel-cron", "w3panel-cron", Info, "Disk quotas are inactive: nothing to check."},
		{"nginx, niveau du texte", Raw{Unit: "nginx.service", Identifier: "nginx", Priority: 6, Text: "2026/12/31 07:45:39 [emerg] 29601#29601: bind() to 0.0.0.0:80 failed"}, "nginx", "nginx", Critical, "bind() to 0.0.0.0:80 failed"},
		{"nginx -t, sans pid", Raw{Unit: "nginx.service", Identifier: "nginx", Priority: 6, Text: "nginx: configuration file /etc/nginx/nginx.conf test failed"}, "nginx", "nginx", Info, "nginx: configuration file /etc/nginx/nginx.conf test failed"},
		{"MariaDB, niveau du texte", Raw{Unit: "mariadb.service", Identifier: "mariadbd", Priority: 6, Text: "2026-12-26  7:47:21 0 [ERROR] InnoDB: Operating system error number 28"}, "mariadb", "mariadb", Error, "InnoDB: Operating system error number 28"},
		{"PHP-FPM d'un site", Raw{Unit: "w3panel-php-fpm@8.4-shop.service", Identifier: "php-fpm-shop", Priority: 4, Text: "[WARNING] [pool shop] server reached pm.max_children setting (5)"}, "php-fpm", "php-fpm", Warning, "server reached pm.max_children setting (5)"},
		{"ssh, robot", Raw{Unit: "ssh.service", Identifier: "sshd-session", Priority: 2, Text: "fatal: userauth_pubkey: parse publickey packet: incomplete message [preauth]"}, "ssh", "ssh", Warning, "fatal: userauth_pubkey: parse publickey packet: incomplete message [preauth]"},
		{"ssh, robot sans [preauth]", Raw{Unit: "ssh.service", Identifier: "sshd-session", Priority: 3, Text: "error: kex_exchange_identification: read: Connection reset by peer"}, "ssh", "ssh", Warning, "error: kex_exchange_identification: read: Connection reset by peer"},
		{"Redis d'un site", Raw{Unit: "w3panel-redis@shop.service", Identifier: "redis-server", Priority: 6, Text: "360039:M 31 Dec 2026 10:20:00.122 # Can't save in background: fork: Cannot allocate memory"}, "panel-services", "redis-server", Warning, "Can't save in background: fork: Cannot allocate memory"},
		{"ssh, panne", Raw{Unit: "ssh.service", Identifier: "sshd", Priority: 2, Text: "fatal: Cannot bind any address."}, "ssh", "ssh", Critical, "fatal: Cannot bind any address."},
		{"pare-feu", Raw{Identifier: "kernel", Transport: "kernel", Priority: 4, Text: "[UFW BLOCK] IN=ens3 OUT= SRC=192.0.2.9 DST=198.51.100.1 LEN=40 PROTO=TCP SPT=33609 DPT=10051 SYN URGP=0 "}, "firewall", "firewall", Info, "UFW BLOCK TCP 192.0.2.9 → 198.51.100.1 port 10051"},
		{"noyau", Raw{Identifier: "kernel", Transport: "kernel", Priority: 3, Text: "Out of memory: Killed process 12"}, "linux", "kernel", Error, "Out of memory: Killed process 12"},
		{"module, JSON", Raw{Unit: "w3panel-mod-demo.service", Identifier: "demo", Priority: 6, Text: `{"level":"error","message":"boom","service":"nginx","site":"autre.example","request_id":"req-1","metadata":{"n":3}}`}, "module", "module-demo", Error, "boom"},
		{"module, texte", Raw{Unit: "w3panel-mod-demo.service", Identifier: "demo", Priority: 6, Text: "bonjour"}, "module", "module-demo", Info, "bonjour"},
		// Un compte quelconque peut écrire « logger -t nginx -p crit » : la source ne le croit pas.
		{"nom de service usurpé", Raw{Unit: "session-4.scope", Identifier: "nginx", Priority: 2, UID: 1005, Text: "2026/12/31 07:45:39 [emerg] 1#1: faux"}, "linux", "nginx", Critical, "2026/12/31 07:45:39 [emerg] 1#1: faux"},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.raw.Journal, c.raw.Time, c.raw.PID = true, now, 77
			src := ForJournal(c.raw)
			eq(t, "source", src.ID, c.source)
			e, ok := src.Event(c.raw)
			if !ok {
				t.Fatal("entrée refusée")
			}
			eq(t, "service", e.Service, c.service)
			eq(t, "niveau", e.Level, c.level)
			eq(t, "message", e.Message, c.message)
			eq(t, "date", e.Timestamp, now)
			if e.Site == "autre.example" {
				t.Error("un module a choisi son site")
			}
		})
	}
}

func TestMask(t *testing.T) {
	const s = "S3cr3tValeur"
	for _, in := range []string{
		"password=" + s, "DB_PASSWORD: " + s, `"password":"` + s + `"`, `{\"password\":\"` + s + `\"}`, "'passwd' => '" + s + "'",
		"db.pass=" + s, "MYSQL_PWD=" + s, "MYSQL_PWD=/" + s, "pwd=/" + s, "x: api_key=" + s, "client-secret = " + s, "accessToken:" + s,
		"Authorization: Basic " + s + "==", "Authorization: Digest username=bob, response=" + s, "authorization: bearer " + s,
		"Cookie: a=1; session=" + s, "Set-Cookie: PHPSESSID=" + s + "; path=/", `"Cookie: a=1; b=` + s + `"`,
		"GET /reset?code=" + s + "&x=1", "/dl?X-Amz-Signature=" + s, "/x?a=1&key=" + s,
		"mysql://bob:" + s + "@db/x", "https://bob:p@" + s + "@host/chemin", "--password " + s, "--password=" + s,
		"IDENTIFIED BY '" + s + "'", "IDENTIFIED BY PASSWORD '" + s + "'", "ALTER ROLE x PASSWORD '" + s + "'", "PASSWORD('" + s + "')", "IDENTIFIED BY 'a''" + s + "'",
		`password="a b ` + s + `"`, `password="a b ` + s, `password="a\" ` + s + `"`, "password=ab,cd)" + s, `"password": ["` + s + `"]`, `"token":{"v":"` + s + `"}`, `a\npwd=` + s,
		"-----BEGIN OPENSSH PRIVATE KEY-----\n" + s + "\n-----END OPENSSH PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\n" + s,
		"jeton ghp_abcdefghij" + s, "lpk_abcdefghijkl" + s, "lpmcp_0123456789ab_abcdefghijklmnopqrst" + s, "eyJhbGciOiJIUzI1.eyJzdWIiOiIx." + s, "enc:abcdefgh" + s,
	} {
		got := Mask(in)
		if strings.Contains(got, s) || !strings.Contains(got, Masked) {
			t.Errorf("secret visible : %q → %q", in, got)
		}
		if again := Mask(got); again != got {
			t.Errorf("deuxième passage différent : %q → %q", got, again)
		}
	}
	eq(t, "identifiant public gardé", Mask("lpmcp_0123456789ab_abcdefghijklmnopqrstuvwxyz"), "lpmcp_0123456789ab_"+Masked)
	eq(t, "JSON encore lisible", Mask(`{"password":"x","a":1}`), `{"password":"[masked]","a":1}`)
	for _, in := range []string{
		"Failed password for root from 192.0.2.1 port 22 ssh2", "Access denied for user 'a'@'b' (using password: YES)",
		"bypass=1 compass=nord", "wpanel :  PWD=/ ; USER=root ; COMMAND=/usr/bin/find", `unexpected token "=", expecting ";"`, "https://example.com:8443/a@b", "GET /?page=2&sort=asc", "clé de tri : nom",
	} {
		eq(t, "texte ordinaire", Mask(in), in)
	}
}

// Le secret ne doit être visible dans aucun champ, quel que soit l'analyseur.
func TestEventNeverLeaksSecret(t *testing.T) {
	const s = "S3cr3tValeur"
	for _, src := range Sources() {
		for _, text := range []string{
			`time=x level=INFO msg="a\npwd=` + s + `" token=` + s, `{"level":"info","msg":"x","metadata":{"api_key":"` + s + `"},"password":["` + s + `"]}`,
			`2026/12/31 00:00:00 [error] 1#1: *1 x, client: 192.0.2.1, server: a, request: "GET /?token=` + s + ` HTTP/1.1"`,
			"[31-Dec-2026 07:00:00 UTC] PHP Warning:  password=" + s + " in /a.php on line 1", "[31-Dec-2026 07:00:00] WARNING: password=" + s,
			"2026-12-31 07:00:00.000 UTC [1] a@b ERROR:  x\n2026-12-31 07:00:00.000 UTC [1] a@b STATEMENT:  SET PASSWORD = '" + s + "'",
		} {
			// Nom écrit avec un échappement : visible seulement une fois le JSON décodé.
			if strings.HasPrefix(text, "{") && (src.ID == "panel" || src.ID == "module") {
				text = strings.Replace(text, `"password"`, `"\u0070assword"`, 1)
			}
			e, ok := src.Event(Raw{Text: text, Journal: src.Kind == Journal, Time: time.Unix(1, 0)})
			if !ok {
				continue
			}
			b, _ := json.Marshal(e)
			if strings.Contains(string(b), s) {
				t.Errorf("%s : secret visible : %s", src.ID, b)
			}
		}
	}
}

func TestCleanAndBounds(t *testing.T) {
	eq(t, "nettoyage", Clean("\x1b[31mrouge\x1b[0m\x07 a\x00b\tc\nd \u202eexe\xff\x1b]0;titre\x07fin"), "rouge ab\tc\nd exe\uFFFDfin")
	src := mustSource(t, "linux")
	var meta strings.Builder
	for i := range 40 {
		fmt.Fprintf(&meta, " c%02d=%s", i, strings.Repeat("é", 550))
	}
	e, ok := mustSource(t, "panel").Event(Raw{Journal: true, Time: time.Unix(1, 0), Text: `level=INFO msg="` + strings.Repeat("é", MaxMessage) + `"` + meta.String()})
	if !ok || !e.Truncated || len(e.Message) > MaxMessage || !utf8.ValidString(e.Message) || len(e.Metadata) != MaxMetadata {
		t.Errorf("bornes : ok=%v coupé=%v message=%d métadonnées=%d", ok, e.Truncated, len(e.Message), len(e.Metadata))
	}
	for k, v := range e.Metadata {
		if len(v) > MaxMetaValue || !utf8.ValidString(v) {
			t.Errorf("valeur de %s : %d octets", k, len(v))
		}
	}
	e, _ = src.Event(Raw{Journal: true, Time: time.Unix(1, 0), Text: "a\n" + strings.Repeat("x", 2*MaxRaw)})
	if !e.Truncated || len(e.Stack) > MaxStack {
		t.Errorf("pile : %d octets", len(e.Stack))
	}
	if _, ok := src.Event(Raw{Journal: true, Time: time.Unix(1, 0), Text: " \x00\n"}); ok {
		t.Error("entrée vide acceptée")
	}
}

func TestRegistry(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range Sources() {
		if s.ID == "" || seen[s.ID] || s.parse == nil || (s.Kind == Journal) != (s.match != nil) {
			t.Errorf("source mal déclarée : %+v", s)
		}
		seen[s.ID] = true
		known := false
		for _, c := range Categories {
			known = known || c == s.Category
		}
		if !known {
			t.Errorf("%s : catégorie inconnue %q", s.ID, s.Category)
		}
		if s.Scope == Site && s.Kind != File {
			t.Errorf("%s : une source de site se lit dans un fichier du site", s.ID)
		}
	}
	for w, want := range map[string]Level{"WARN": Warning, "ERROR+2": Error, "emerg": Critical, "Note": Info, "DEBUG-4": Debug, "PANIC": Critical} {
		if l, ok := ParseLevel(w); !ok || l != want {
			t.Errorf("niveau %s : %s", w, l)
		}
	}
	for i := range 2 * maxZones {
		zone(fmt.Sprintf("Faux/Fuseau%d", i), time.UTC)
	}
	if len(zones.m) > maxZones {
		t.Errorf("fuseaux gardés : %d", len(zones.m))
	}
}

// Aucun texte ne fait échouer une source ni ne sort de l'UTF-8 ou des bornes.
func FuzzEvent(f *testing.F) {
	for _, name := range []string{"nginx-error.log", "php-site-error.log", "php-fpm.log", "postgresql.log", "proftpd.log"} {
		b, _ := os.ReadFile(filepath.Join("testdata", name))
		f.Add(string(b))
	}
	f.Add(`time=x level=INFO msg="a" k="\xff" token=`)
	f.Add(`{"msg":"a","metadata":{"b":null}}`)
	f.Fuzz(func(t *testing.T, text string) {
		for _, s := range registry {
			s.NewEntry(text)
			e, ok := s.Event(Raw{Text: text, Journal: s.Kind == Journal, Time: time.Unix(1, 0)})
			if ok && (!utf8.ValidString(e.Message) || len(e.Message) > MaxMessage || len(e.Stack) > MaxStack || strings.ContainsAny(e.Message, "\x00\x1b\n")) {
				t.Errorf("%s : événement mal formé : %+v", s.ID, e)
			}
		}
	})
}

func BenchmarkEvent(b *testing.B) {
	line := `time=2026-12-31T18:14:32Z level=INFO msg=requête ip=127.0.0.1 méthode=GET chemin=/healthz statut=200 octets=43 durée_ms=0`
	secret := `2026/12/31 00:04:27 [error] 1#1: *2 connect() failed, client: 192.0.2.10, server: a.example, request: "GET /?token=abcdef HTTP/1.1", host: "a.example"`
	panel, _ := ByID("panel")
	nginx, _ := ByID("nginx-log")
	b.Run("panneau", func(b *testing.B) {
		for b.Loop() {
			panel.Event(Raw{Text: line, Journal: true, Time: time.Unix(1, 0)})
		}
	})
	long := strings.Repeat("password a.b_c-d ", MaxRaw/17)
	b.Run("entrée la plus longue", func(b *testing.B) {
		for b.Loop() {
			nginx.Event(Raw{Text: long})
			panel.Event(Raw{Text: long, Journal: true, Time: time.Unix(1, 0)})
		}
	})
	b.Run("nginx avec secret", func(b *testing.B) {
		for b.Loop() {
			nginx.Event(Raw{Text: secret})
		}
	})
}
