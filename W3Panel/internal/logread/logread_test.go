package logread

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"w3panel/internal/logevents"
)

var base = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

// machine : arborescence de journaux et faux journalctl.
type machine struct {
	*Env
	t *testing.T
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	d := t.TempDir()
	m := &machine{t: t, Env: &Env{LogDir: filepath.Join(d, "log"), Loc: time.UTC, Now: func() time.Time { return base }, Poll: 5 * time.Millisecond}}
	m.Journalctl = filepath.Join(d, "journalctl")
	m.journal("exit 0")
	for _, x := range []string{"nginx", "postgresql", "proftpd", "w3panel/nginx/shop", "w3panel/nginx/blog"} {
		if err := os.MkdirAll(filepath.Join(m.LogDir, x), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func (m *machine) journal(script string) {
	m.t.Helper()
	if err := os.WriteFile(m.Journalctl, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) write(name, text string) {
	m.t.Helper()
	f, err := os.OpenFile(filepath.Join(m.LogDir, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		m.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) rename(from, to string) {
	m.t.Helper()
	if err := os.Rename(filepath.Join(m.LogDir, from), filepath.Join(m.LogDir, to)); err != nil {
		m.t.Fatal(err)
	}
}

func nginxLine(at time.Time, level, msg string) string {
	return at.Format("2006/01/02 15:04:05") + " [" + level + "] 1#1: " + msg + "\n"
}

func request(sources ...string) Request {
	return Request{Sources: sources, Since: base.Add(-24 * time.Hour), Until: base}
}

// lines exécute une demande et sépare les événements de la fin.
func (m *machine) lines(mode string, r Request) ([]logevents.Event, End) {
	m.t.Helper()
	var out bytes.Buffer
	if err := Run(context.Background(), m.Env, mode, r, &out); err != nil {
		m.t.Fatal(err)
	}
	return parseLines(m.t, out.Bytes())
}

func parseLines(t *testing.T, b []byte) (evs []logevents.Event, end End) {
	t.Helper()
	ended := false
	dec := json.NewDecoder(bytes.NewReader(b))
	for {
		var l Line
		if err := dec.Decode(&l); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if l.Event != nil {
			evs = append(evs, *l.Event)
		}
		if l.End != nil {
			end, ended = *l.End, true
		}
	}
	if !ended {
		t.Error("ligne de fin absente")
	}
	return evs, end
}

func messages(evs []logevents.Event) []string {
	out := make([]string, len(evs))
	for i, e := range evs {
		out[i] = e.Message
	}
	return out
}

// Pages successives sur plusieurs journaux, avec une rotation entre deux pages : rien ne manque,
// rien n'est rendu deux fois, l'ordre est respecté.
func TestQueryPagesSurviveRotation(t *testing.T) {
	for _, rotation := range []string{"aucune", "renommage", "copie"} {
		t.Run(rotation, func(t *testing.T) {
			m := newMachine(t)
			const n = 400
			for i := range n {
				at := base.Add(time.Duration(i-n) * time.Minute)
				msg := fmt.Sprintf("m%03d", i)
				switch i % 3 {
				case 0:
					m.write("nginx/error.log", nginxLine(at, "error", msg))
				case 1:
					m.write("w3panel/nginx/shop/error.log", nginxLine(at, "warn", msg+"\nsuite "+strings.Repeat("x", i)))
				case 2:
					m.write("postgresql/postgresql-18-main.log", at.Format("2006-01-02 15:04:05.000")+" UTC [7] a@b ERROR:  "+msg+"\n"+at.Format("2006-01-02 15:04:05.000")+" UTC [7] a@b STATEMENT:  SELECT 1\n")
				}
				if i == 150 { // rotation d'avant : des entrées plus anciennes dans un autre fichier
					m.rename("nginx/error.log", "nginx/error.log.1")
					os.Chtimes(filepath.Join(m.LogDir, "nginx/error.log.1"), at, at)
				}
			}
			r := request("nginx-log", "site-nginx-error", "postgresql-log")
			r.Limit = 37
			var got []string
			for page := 0; ; page++ {
				evs, end := m.lines(ModeQuery, r)
				got = append(got, messages(evs)...)
				if !end.More {
					break
				}
				if page > 50 {
					t.Fatal("pagination sans fin")
				}
				r.Cursors = end.Cursors
				if page == 2 && rotation != "aucune" {
					for _, f := range []string{"nginx/error.log", "w3panel/nginx/shop/error.log", "postgresql/postgresql-18-main.log"} {
						if f == "nginx/error.log" {
							m.rename("nginx/error.log.1", "nginx/error.log.2")
						}
						p := filepath.Join(m.LogDir, f)
						if rotation == "copie" {
							b, _ := os.ReadFile(p)
							m.write(f+".1", string(b))
							if err := os.Truncate(p, 0); err != nil {
								t.Fatal(err)
							}
							continue
						}
						m.rename(f, f+".1")
						m.write(f, nginxLine(base, "error", "nouveau"))
					}
				}
			}
			if len(got) != n {
				t.Errorf("%d entrées, %d attendues", len(got), n)
			}
			for i, g := range got {
				if want := fmt.Sprintf("m%03d", n-1-i); g != want {
					t.Fatalf("rang %d : %s, attendu %s", i, g, want)
				}
			}
		})
	}
}

func TestQueryFiltersAndCounts(t *testing.T) {
	m := newMachine(t)
	at := base.Add(-time.Hour)
	m.write("nginx/error.log", nginxLine(base.Add(-30*time.Hour), "error", "trop ancien")+nginxLine(at, "error", "Connection REFUSED par password=hunter2")+nginxLine(at, "warn", "avertissement")+nginxLine(base.Add(time.Hour), "error", "futur"))
	m.write("w3panel/nginx/shop/error.log", nginxLine(at, "crit", "panne, client: 192.0.2.1, server: shop.example"))
	m.write("w3panel/nginx/blog/error.log", nginxLine(at, "error", "autre site"))
	src := []string{"nginx-log", "site-nginx-error"}

	all, end := m.lines(ModeQuery, request(src...))
	if len(all) != 4 || end.More || end.Partial {
		t.Errorf("période : %q %+v", messages(all), end)
	}
	_, end = m.lines(ModeCount, func() Request { r := request(src...); r.Levels = []logevents.Level{logevents.Critical}; return r }())
	if end.Counts[logevents.Error] != 2 || end.Counts[logevents.Warning] != 1 || end.Counts[logevents.Critical] != 1 {
		t.Errorf("compteurs : %v (le filtre de niveau ne les change pas)", end.Counts)
	}
	for _, c := range []struct {
		name string
		set  func(*Request)
		want string
	}{
		{"mots, sans casse", func(r *Request) { r.Search = "refused CONNECTION" }, "Connection REFUSED par password=[masked]"},
		{"niveau", func(r *Request) { r.Levels = []logevents.Level{logevents.Warning} }, "avertissement"},
		{"site par compte", func(r *Request) { r.Account = "blog" }, "autre site"},
		{"site par domaine", func(r *Request) { r.Names = []string{"shop.example"} }, "panne"},
		{"secret introuvable", func(r *Request) { r.Search = "hunter2" }, ""},
		{"autre service", func(r *Request) { r.Service = "mariadb" }, ""},
		{"autre catégorie", func(r *Request) { r.Category = "auth" }, ""},
	} {
		r := request(src...)
		c.set(&r)
		evs, _ := m.lines(ModeQuery, r)
		if got := strings.Join(messages(evs), "|"); got != c.want {
			t.Errorf("%s : %q, attendu %q", c.name, got, c.want)
		}
	}
}

func TestRequestRefused(t *testing.T) {
	m := newMachine(t)
	site := *m.Env
	site.Account, site.Home = "shop", t.TempDir()
	for name, c := range map[string]struct {
		env *Env
		set func(*Request)
	}{
		"root lit le PHP d'un site":      {m.Env, func(r *Request) { r.Sources = []string{"site-php-error"} }},
		"site lit le journal du système": {&site, func(r *Request) { r.Sources = []string{"linux"} }},
		"site lit nginx global":          {&site, func(r *Request) { r.Sources = []string{"nginx-log"} }},
		"source inconnue":                {m.Env, func(r *Request) { r.Sources = []string{"../../etc/passwd"} }},
		"compte":                         {m.Env, func(r *Request) { r.Account = "../shop" }},
		"position":                       {m.Env, func(r *Request) { r.Cursors = map[string]string{"nginx-log/error.log": "1:2"} }},
		"position du journal":            {m.Env, func(r *Request) { r.Cursors = map[string]string{"journal": "--file=/etc/shadow"} }},
		"période trop longue":            {m.Env, func(r *Request) { r.Since = base.Add(-30 * 24 * time.Hour) }},
		"période vide":                   {m.Env, func(r *Request) { r.Since = time.Time{} }},
		"limite":                         {m.Env, func(r *Request) { r.Limit = MaxPage + 1 }},
		"niveau":                         {m.Env, func(r *Request) { r.Levels = []logevents.Level{"FATAL"} }},
		"recherche":                      {m.Env, func(r *Request) { r.Search = strings.Repeat("a", maxSearch+1) }},
	} {
		r := request("nginx-log")
		if c.env == &site {
			r = request("site-nginx-error")
		}
		c.set(&r)
		if err := Run(context.Background(), c.env, ModeQuery, r, io.Discard); !errors.Is(err, ErrRequest) {
			t.Errorf("%s : %v", name, err)
		}
	}
}

// Un compte de site lit ses deux journaux, pas ceux du voisin.
func TestSiteAccount(t *testing.T) {
	m := newMachine(t)
	m.Account, m.Home = "shop", t.TempDir()
	if err := os.MkdirAll(filepath.Join(m.Home, "logs/php"), 0o755); err != nil {
		t.Fatal(err)
	}
	at := base.Add(-time.Hour)
	os.WriteFile(filepath.Join(m.Home, "logs/php/error.log"), []byte(at.Format("[02-Jan-2006 15:04:05 UTC]")+" PHP Warning:  oups in /home/shop/a.php on line 3\n"), 0o640)
	m.write("w3panel/nginx/shop/error.log", nginxLine(at.Add(time.Second), "error", "à moi"))
	m.write("w3panel/nginx/blog/error.log", nginxLine(at, "error", "au voisin"))
	r := request()
	r.Account = "blog" // un filtre, pas un droit
	if evs, _ := m.lines(ModeQuery, r); len(evs) != 0 {
		t.Errorf("voisin lu : %q", messages(evs))
	}
	evs, _ := m.lines(ModeQuery, request())
	if got := strings.Join(messages(evs), "|"); got != "à moi|oups in /home/shop/a.php on line 3" {
		t.Errorf("journaux du site : %q", got)
	}
}

// Liens, tubes et dossiers modifiables : jamais lus, et les autres journaux restent lisibles.
func TestUnsafeFiles(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte(nginxLine(base.Add(-time.Hour), "error", "SECRET")), 0o600)
	for name, prepare := range map[string]func(m *machine, p string) error{
		"lien symbolique": func(_ *machine, p string) error { return os.Symlink(secret, p) },
		"lien physique":   func(_ *machine, p string) error { return os.Link(secret, p) },
		"tube nommé":      func(_ *machine, p string) error { return syscall.Mkfifo(p, 0o600) },
		"dossier modifiable": func(m *machine, p string) error {
			m.write("w3panel/nginx/shop/error.log", nginxLine(base.Add(-time.Hour), "error", "SECRET"))
			return os.Chmod(filepath.Dir(p), 0o777)
		},
		"dossier lié": func(_ *machine, p string) error {
			os.RemoveAll(filepath.Dir(p))
			return os.Symlink(filepath.Dir(secret), filepath.Dir(p))
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.write("nginx/error.log", nginxLine(base.Add(-time.Hour), "error", "bon"))
			if err := prepare(m, filepath.Join(m.LogDir, "w3panel/nginx/shop/error.log")); err != nil {
				t.Skip(err)
			}
			evs, _ := m.lines(ModeQuery, request("nginx-log", "site-nginx-error"))
			if got := strings.Join(messages(evs), "|"); got != "bon" {
				t.Errorf("lu : %q", got)
			}
		})
	}
}

func journalJSON(cursor string, at time.Time, unit, ident string, prio int, message string) string {
	b, _ := json.Marshal(map[string]string{"__CURSOR": cursor, "__REALTIME_TIMESTAMP": fmt.Sprint(at.UnixMicro()), "_SYSTEMD_UNIT": unit, "SYSLOG_IDENTIFIER": ident, "PRIORITY": fmt.Sprint(prio), "_PID": "12", "_UID": "0", "MESSAGE": message})
	return string(b) + "\n"
}

// journald : deux lectures qui se partagent les sources, sans doublon ; champs en octets.
func TestJournal(t *testing.T) {
	m := newMachine(t)
	at := base.Add(-time.Hour)
	dump := filepath.Join(m.LogDir, "journal.json")
	os.WriteFile(dump, []byte(
		journalJSON("s=1;i=4", at.Add(3*time.Second), "nginx.service", "nginx", 6, at.Format("2006/01/02 15:04:05")+" [emerg] 1#1: bind")+
			journalJSON("s=1;i=3", at.Add(2*time.Second), "cron.service", "CRON", 6, "routine")+
			"illisible\n"+
			`{"__CURSOR":"s=1;i=2","__REALTIME_TIMESTAMP":"`+fmt.Sprint(at.UnixMicro())+`","_UID":"1005","_SYSTEMD_UNIT":"user@1005.service","SYSLOG_IDENTIFIER":["nginx","x"],"PRIORITY":"2","MESSAGE":[111,107,255]}`+"\n"+
			journalJSON("s=1;i=1", base.Add(-48*time.Hour), "ssh.service", "sshd", 2, "hors période")), 0o600)
	m.journal(`echo "$@" >> ` + m.LogDir + `/args; cat ` + dump)
	r := request()
	r.Quiet = true
	evs, end := m.lines(ModeQuery, r)
	if got := strings.Join(messages(evs), "|"); got != "bind|ok\uFFFD" || end.More || len(end.Failed) > 0 {
		t.Fatalf("%q %+v", got, end)
	}
	if evs[0].Level != logevents.Critical || evs[1].Metadata["uid"] != "1005" || evs[1].Service != "nginx" || evs[0].ID != "journal-text|s=1;i=4" || evs[1].ID != "journal|s=1;i=2" {
		t.Errorf("%+v", evs)
	}
	os.Remove(m.LogDir + "/args")
	r.Levels = []logevents.Level{logevents.Error, logevents.Critical}
	r.Cursors = map[string]string{"journal": "s=1;i=9"}
	m.lines(ModeQuery, r)
	b, _ := os.ReadFile(m.LogDir + "/args")
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		text := strings.Contains(l, "--unit=nginx.service") || strings.Contains(l, "=w3panel-cron")
		if text == strings.Contains(l, "--priority=3") || text == strings.Contains(l, "--after-cursor=s=1;i=9") || !strings.Contains(l, "--all") {
			t.Errorf("arguments : %s", l)
		}
		if strings.Contains(l, "--since=") && strings.Contains(l, "--after-cursor") {
			t.Errorf("journalctl refuse --since avec une position : %s", l)
		}
	}
	m.journal(`echo "No journal files were opened due to insufficient permissions." >&2; exit 1`)
	if _, end := m.lines(ModeQuery, request("linux")); len(end.Failed) != 1 {
		t.Errorf("échec de journalctl non signalé : %+v", end)
	}
	m.journal("exit 1") // aucune entrée
	if _, end := m.lines(ModeQuery, request("linux")); len(end.Failed) != 0 {
		t.Errorf("journal vide pris pour un échec : %+v", end)
	}
}

// Budget : une lecture bloquée rend ce qu'elle a, et le dit.
func TestBudget(t *testing.T) {
	old := budgets[ModeQuery]
	budgets[ModeQuery] = budget{300 * time.Millisecond, 200 << 10}
	defer func() { budgets[ModeQuery] = old }()
	m := newMachine(t)
	m.journal("sleep 30")
	line := nginxLine(base.Add(-time.Hour), "error", strings.Repeat("a", 90))
	m.write("nginx/error.log", nginxLine(base.Add(-time.Hour), "error", "aiguille")+strings.Repeat(line, 5000))
	r := request("linux", "nginx-log")
	r.Search = "aiguille"
	start := time.Now()
	evs, end := m.lines(ModeQuery, r)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("durée : %v", d)
	}
	if len(evs) != 0 || !end.Partial || !end.More || len(end.Failed) != 0 {
		t.Fatalf("%q %+v", messages(evs), end)
	}
	// La recherche se poursuit d'où elle s'est arrêtée.
	m.journal("exit 0")
	for range 10 {
		r.Cursors = end.Cursors
		if evs, end = m.lines(ModeQuery, r); len(evs) > 0 {
			return
		}
	}
	t.Error("recherche jamais finie")
}

// Un flux où rien ne correspond n'empêche pas de rendre ce que les autres ont trouvé ; à l'arrêt sur
// le budget, rien n'est rendu au-delà de ce que tous les flux ont lu, et la suite reprend de là.
func TestBudgetSparseStream(t *testing.T) {
	old := budgets[ModeQuery]
	budgets[ModeQuery] = budget{700 * time.Millisecond, 10 << 20}
	defer func() { budgets[ModeQuery] = old }()
	m := newMachine(t)
	// Journal : 10 entrées sans rapport par minute sur 20 minutes, puis plus rien ne vient.
	var j strings.Builder
	for i := range 200 {
		j.WriteString(journalJSON(fmt.Sprintf("s=1;i=%d", 1000-i), base.Add(-time.Duration(i)*6*time.Second), "x.service", "x", 6, "sans rapport"))
	}
	dump := filepath.Join(m.LogDir, "journal.json")
	os.WriteFile(dump, []byte(j.String()), 0o600)
	m.journal("cat " + dump + "; exec sleep 30")
	for i := 30; i > 0; i-- {
		m.write("nginx/error.log", nginxLine(base.Add(-time.Duration(i)*time.Minute), "error", fmt.Sprintf("aiguille %d", i)))
	}
	r := request("linux", "nginx-log")
	r.Search = "aiguille"
	evs, end := m.lines(ModeQuery, r)
	if len(evs) != 19 || evs[18].Message != "aiguille 19" || !end.Partial || !end.More || !end.Reached.Equal(base.Add(-199*6*time.Second)) {
		t.Fatalf("%q %+v", messages(evs), end)
	}
	m.journal("exit 0")
	r.Cursors = end.Cursors
	if evs, end = m.lines(ModeQuery, r); len(evs) != 11 || evs[0].Message != "aiguille 20" || end.Partial || !end.Reached.IsZero() {
		t.Errorf("suite : %q %+v", messages(evs), end)
	}
}

func TestArchivesSignaled(t *testing.T) {
	m := newMachine(t)
	m.write("nginx/error.log", nginxLine(base.Add(-time.Hour), "error", "x"))
	m.write("nginx/error.log.2.gz", "xx")
	m.write("nginx/error.log.bak", nginxLine(base.Add(-time.Hour), "error", "pas une rotation"))
	p := filepath.Join(m.LogDir, "nginx/error.log.2.gz")
	os.Chtimes(p, base.Add(-48*time.Hour), base.Add(-48*time.Hour))
	if evs, end := m.lines(ModeQuery, request("nginx-log")); end.Archives || len(evs) != 1 {
		t.Errorf("archive hors période signalée : %+v", end)
	}
	os.Chtimes(p, base.Add(-2*time.Hour), base.Add(-2*time.Hour))
	if _, end := m.lines(ModeQuery, request("nginx-log")); !end.Archives {
		t.Error("archive de la période non signalée")
	}
}

// Lecture à l'envers comparée à une lecture simple, avec lignes longues et sans saut final.
func TestReverseMatchesForward(t *testing.T) {
	src, _ := logevents.ByID("nginx-log")
	for _, size := range []int{0, 1, 100, chunk - 30, chunk, 3 * chunk} {
		var want []string
		var b strings.Builder
		b.WriteString("suite du fichier d'avant\n")
		for i := range 40 {
			x := nginxLine(base, "error", fmt.Sprintf("%d %s", i, strings.Repeat("é", (size*i)%(2*chunk)/2)))
			if i%4 == 0 {
				x += "\n\tligne deux\n"
			}
			want = append(want, strings.TrimSuffix(x, "\n"))
			b.WriteString(x)
		}
		b.WriteString(base.Format("2006/01/02 15:04:05") + " [error] en cours d'écriture")
		p := filepath.Join(t.TempDir(), "f")
		os.WriteFile(p, []byte(b.String()), 0o600)
		f, _ := os.Open(p)
		defer f.Close()
		left := int64(1 << 40)
		r, err := newReverse(f, int64(b.Len()), &left)
		if err != nil {
			t.Fatal(err)
		}
		for i := len(want) - 1; i >= 0; i-- {
			text, start, end, err := r.entry(src.NewEntry)
			if err != nil || text != want[i] || b.String()[start:end] != want[i]+"\n" {
				t.Fatalf("taille %d, entrée %d : %v, %d octets, attendu %d", size, i, err, len(text), len(want[i]))
			}
		}
		if _, _, _, err := r.entry(src.NewEntry); !errors.Is(err, io.EOF) {
			t.Errorf("fin : %v", err)
		}
	}
}

// Entrée géante : son début est gardé, la mémoire reste bornée.
func TestHugeEntry(t *testing.T) {
	m := newMachine(t)
	at := base.Add(-time.Hour)
	m.write("nginx/error.log", nginxLine(at, "error", "avant")+strings.TrimSuffix(nginxLine(at, "error", "géante "), "\n")+strings.Repeat("z", 5<<20)+"\n"+strings.Repeat("suite\n", 100000)+nginxLine(at, "error", "après"))
	evs, _ := m.lines(ModeQuery, request("nginx-log"))
	if len(evs) != 3 || evs[0].Message != "après" || !strings.HasPrefix(evs[1].Message, "géante z") || !evs[1].Truncated || evs[2].Message != "avant" {
		t.Errorf("%d entrées", len(evs))
	}
}

// since : reprise exacte entre deux passages, malgré les rotations.
func TestSinceResumes(t *testing.T) {
	for _, rotation := range []string{"aucune", "renommage", "copie"} {
		m := newMachine(t)
		r := request("nginx-log")
		r.Since = base.Add(-time.Hour)
		m.write("nginx/error.log", nginxLine(base.Add(-2*time.Hour), "error", "ancien")+nginxLine(base.Add(-time.Minute), "error", "a1")+nginxLine(base, "error", "a2"))
		evs, end := m.lines(ModeSince, r)
		got := messages(evs)
		m.write("nginx/error.log", nginxLine(base, "error", "b1\nsuite"))
		switch p := filepath.Join(m.LogDir, "nginx/error.log"); rotation {
		case "renommage":
			m.rename("nginx/error.log", "nginx/error.log.1")
		case "copie":
			b, _ := os.ReadFile(p)
			m.write("nginx/error.log.1", string(b))
			os.Truncate(p, 0)
		}
		m.write("nginx/error.log", nginxLine(base, "error", "b2"))
		for range 2 { // le second passage ne rend rien
			r.Cursors = end.Cursors
			evs, end = m.lines(ModeSince, r)
			got = append(got, messages(evs)...)
		}
		if s := strings.Join(got, "|"); s != "a1|a2|b1|b2" {
			t.Errorf("%s : %s", rotation, s)
		}
	}
}

type syncBuffer struct {
	sync.Mutex
	bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.Lock()
	defer b.Unlock()
	return b.Buffer.Write(p)
}

func (b *syncBuffer) text() string {
	b.Lock()
	defer b.Unlock()
	return b.String()
}

// follow : nouvelles entrées, rotation, fin à l'annulation, journalctl arrêté.
func TestFollow(t *testing.T) {
	m := newMachine(t)
	m.journal("exec sleep 60")
	m.write("nginx/error.log", nginxLine(base.Add(-2*time.Hour), "error", "ancien"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := &syncBuffer{}
	done := make(chan error, 1)
	r := request("nginx-log", "linux")
	r.Since = base.Add(-time.Second)
	go func() { done <- Run(ctx, m.Env, ModeFollow, r, out) }()
	wait := func(s string) {
		t.Helper()
		for range 1000 {
			if strings.Contains(out.text(), `"message":"`+s+`"`) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("%s jamais reçu : %s", s, out.text())
	}
	m.write("nginx/error.log", nginxLine(base, "error", "un"))
	wait("un")
	m.write("nginx/error.log", nginxLine(base, "error", "deux\nligne 2"))
	m.rename("nginx/error.log", "nginx/error.log.1")
	m.write("nginx/error.log", nginxLine(base, "error", "trois"))
	wait("deux")
	wait("trois")
	os.Truncate(filepath.Join(m.LogDir, "nginx/error.log"), 0)
	time.Sleep(50 * time.Millisecond)
	m.write("nginx/error.log", nginxLine(base, "error", "4"))
	wait("4")
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("follow ne s'arrête pas")
	}
	for _, s := range []string{"un", "deux", "trois", "4"} {
		if n := strings.Count(out.text(), `"message":"`+s+`"`); n != 1 {
			t.Errorf("%s reçu %d fois", s, n)
		}
	}
	if strings.Contains(out.text(), "ancien") {
		t.Error("entrée d'avant l'ouverture envoyée")
	}
}

func TestFollowRate(t *testing.T) {
	m := newMachine(t)
	m.write("nginx/error.log", "")
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	m.write("nginx/error.log", strings.Repeat(nginxLine(base, "error", "flot"), 5*maxRate))
	out := &syncBuffer{}
	r := request("nginx-log")
	if err := Run(ctx, m.Env, ModeFollow, r, out); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.text(), `"event"`); n > 2*maxRate || !strings.Contains(out.text(), `"dropped":`) {
		t.Errorf("%d événements envoyés", n)
	}
}

// 500 000 lignes : une page et une période au milieu restent rapides, la mémoire reste petite.
func TestVolume(t *testing.T) {
	if testing.Short() {
		t.Skip("volume")
	}
	m := newMachine(t)
	const n = 500000
	var b bytes.Buffer
	for i := range n {
		b.WriteString(nginxLine(base.Add(time.Duration(i-n)*150*time.Millisecond), "error", "connect() failed (111: Connection refused) while connecting to upstream, client: 192.0.2.1, server: a.example"))
	}
	m.write("nginx/error.log", b.String())
	b = bytes.Buffer{}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	r := request("nginx-log")
	r.Limit = 100
	start := time.Now()
	evs, end := m.lines(ModeQuery, r)
	recent := time.Since(start)
	r.Until = base.Add(-10 * time.Hour)
	start = time.Now()
	mid, _ := m.lines(ModeQuery, r)
	middle := time.Since(start)
	runtime.ReadMemStats(&after)
	if len(evs) != 100 || !end.More || len(mid) != 100 || mid[0].Timestamp.After(r.Until) || r.Until.Sub(mid[0].Timestamp) > time.Second {
		t.Errorf("pages : %d et %d", len(evs), len(mid))
	}
	start = time.Now()
	_, end = m.lines(ModeCount, request("nginx-log"))
	t.Logf("page récente %v, page au milieu %v, compteurs %v (%v, partiel %v), %d Mio alloués pour les deux pages", recent, middle, time.Since(start), end.Counts, end.Partial, (after.TotalAlloc-before.TotalAlloc)>>20)
	if recent > 2*time.Second || middle > 2*time.Second {
		t.Errorf("trop lent : %v, %v", recent, middle)
	}
	if after.TotalAlloc-before.TotalAlloc > 64<<20 {
		t.Errorf("mémoire : %d Mio", (after.TotalAlloc-before.TotalAlloc)>>20)
	}
}

// journald écarte lui-même ce qui n'est pas demandé : lire tout le journal pour un seul service
// épuisait le budget sur une machine réelle.
func TestJournalGroups(t *testing.T) {
	e := &Env{Now: func() time.Time { return base }}
	groups := func(set func(*Request)) string {
		r := request()
		set(&r)
		sources, err := r.check(ModeQuery, e)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, g := range journalGroups(sources, r.Levels, r.Service) {
			out = append(out, g.key+" ["+strings.Join(append(slices.Clone(g.units), g.matches...), " ")+"]")
		}
		return strings.Join(out, ", ")
	}
	const cron = "journal-cron [_SYSTEMD_UNIT=cron.service SYSLOG_IDENTIFIER=w3panel-cron]"
	for name, c := range map[string]struct {
		set  func(*Request)
		want string
	}{
		"service":           {func(r *Request) { r.Service = "mariadb" }, "journal-match [SYSLOG_IDENTIFIER=mariadb + _SYSTEMD_UNIT=mariadb.service], journal-text [w3panel-mod-*.service mariadb.service w3panel-*.service]"},
		"ssh":               {func(r *Request) { r.Service = "ssh" }, "journal [ssh.service], journal-match [SYSLOG_IDENTIFIER=ssh + _SYSTEMD_UNIT=ssh.service], journal-text [w3panel-mod-*.service w3panel-*.service]"},
		"catégorie":         {func(r *Request) { r.Category = "firewall" }, "journal-match [_TRANSPORT=kernel]"},
		"base de données":   {func(r *Request) { r.Category = "database" }, "journal-text [mariadb.service]"},
		"tâches du panneau": {func(r *Request) { r.Sources = []string{"panel-cron"} }, cron},
		"sans nom":          {func(r *Request) { r.Service, r.Sources = "system", []string{"linux"} }, "journal []"},
	} {
		if got := groups(c.set); got != c.want {
			t.Errorf("%s :\n%s\nattendu :\n%s", name, got, c.want)
		}
	}
	if got := groups(func(*Request) {}); !strings.HasPrefix(got, "journal [], journal-text [") || !strings.HasSuffix(got, cron) {
		t.Errorf("tout : %s", got)
	}
	for _, s := range logevents.Sources() {
		if s.Kind == logevents.Journal && s.TextLevel && len(s.Units) == 0 {
			t.Errorf("%s : sans unité, tout le journal serait lu", s.ID)
		}
	}
	// Un nom de service ne peut pas devenir une option de journalctl.
	for _, a := range (journalGroups([]logevents.Source{{ID: "linux"}}, nil, "--file=/etc/shadow")[0]).args() {
		if strings.HasPrefix(a, "--file") {
			t.Errorf("option : %s", a)
		}
	}
}

// Coût de lecture d'une entrée de journald (page sans résultat : tout le budget y passe).
func BenchmarkJournalEntry(b *testing.B) {
	lines := [][]byte{
		[]byte(strings.TrimSpace(journalJSON("s=0123456789abcdef0123456789abcdef;i=4f2;b=0123456789abcdef0123456789abcdef;m=1;t=2;x=3", base, "cron.service", "sudo", 6, "  wpanel : PWD=/ ; USER=root ; COMMAND=/usr/lib/w3panel/libexec/w3panel-root service status nginx"))),
		[]byte(strings.TrimSpace(journalJSON("s=0123456789abcdef0123456789abcdef;i=4f3;b=0123456789abcdef0123456789abcdef;m=1;t=2;x=3", base, "w3panel.service", "w3panel", 6, "time=2026-12-31T12:00:00.000Z level=INFO msg=requête ip=192.0.2.1 méthode=GET chemin=/dashboard statut=200 octets=5120 durée_ms=12 request_id=0123456789abcdef"))),
	}
	r := request()
	r.words = []string{"aiguille"}
	g := journalGroups(logevents.Sources(), nil, "")
	for i := range b.N {
		x, _, _ := g[i%2].decode(lines[i%2], time.UTC, true)
		if x.ok && r.match(&x.event, true) {
			b.Fatal("trouvé")
		}
	}
}

// Le suivi lit tout le journal : journalctl fige la liste des unités d'un motif à son démarrage.
func TestFollowSeesNewUnits(t *testing.T) {
	m := newMachine(t)
	args := filepath.Join(m.LogDir, "args")
	m.journal(`echo "$@" >> ` + args + `; case "$*" in *--follow*) exec sleep 60;; esac`)
	r := request()
	m.lines(ModeSince, r)
	if b, _ := os.ReadFile(args); !strings.Contains(string(b), "--unit=nginx.service") {
		t.Errorf("reprise : unités attendues : %s", b)
	}
	os.Remove(args)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, m.Env, ModeFollow, r, io.Discard) }()
	var b []byte
	for range 1000 {
		if b, _ = os.ReadFile(args); strings.Count(string(b), "\n") >= 3 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if s := string(b); strings.Count(s, "--follow") != 3 || strings.Contains(s, "--unit") || strings.Contains(s, "_SYSTEMD_UNIT=") {
		t.Errorf("suivi : %s", s)
	}
}
