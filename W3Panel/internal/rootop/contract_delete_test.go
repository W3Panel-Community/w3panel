package rootop_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Contrat de la suppression d'un site (ARC2-038) : siteops.DeleteSite, jouée contre les vraies
// règles de w3panel-root, doit pouvoir être rejouée après un échec survenu après userdel. Le
// faux exécuteur des essais de siteops accepte tout : le refus de root d'un retrait nommé par
// un compte qui n'existe plus n'y était pas visible, et le site ne pouvait plus être supprimé.

// deleteRunner : exécuteur du panneau branché sur rootop.Host. Les programmes que root
// lancerait sont simulés : userdel retire le compte du fichier des comptes et des listes de
// membres, groupdel retire le groupe.
type deleteRunner struct {
	t             *testing.T
	h             *rootop.Host
	passwd, group string
	fail          map[string]error // échec provoqué, une fois, par nom de commande
	names         []string         // commandes lancées par le panneau
	refused       []string         // commandes refusées par root
}

func (r *deleteRunner) launch(program string, args []string, _ []byte) (int, error) {
	rewrite := func(file string, keep func(fields []string) (string, bool)) {
		data, err := os.ReadFile(file)
		if err != nil {
			r.t.Fatal(err)
		}
		var out []string
		for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
			if l, ok := keep(strings.Split(line, ":")); ok {
				out = append(out, l)
			}
		}
		if err := os.WriteFile(file, []byte(strings.Join(out, "\n")+"\n"), 0o644); err != nil {
			r.t.Fatal(err)
		}
	}
	name := args[len(args)-1]
	switch filepath.Base(program) {
	case "userdel":
		rewrite(r.passwd, func(f []string) (string, bool) { return strings.Join(f, ":"), f[0] != name })
		rewrite(r.group, func(f []string) (string, bool) {
			members := slices.DeleteFunc(strings.Split(f[3], ","), func(m string) bool { return m == name })
			f[3] = strings.Join(members, ",")
			return strings.Join(f, ":"), true
		})
	case "groupdel":
		rewrite(r.group, func(f []string) (string, bool) { return strings.Join(f, ":"), f[0] != name })
	}
	return 0, nil
}

func (r *deleteRunner) Run(_ context.Context, c system.Cmd) (system.Result, error) {
	// Retrait d'un fichier : le libellé ne porte pas le chemin, il est ajouté ici.
	label := c.Name
	if c.Name == "rm" {
		label += " " + c.Args[len(c.Args)-1]
	}
	r.names = append(r.names, label)
	if err := r.fail[label]; err != nil {
		delete(r.fail, label)
		return system.Result{}, err
	}
	if c.Program != system.ProgRoot {
		return system.Result{}, nil // synchronisation du pare-feu applicatif : hors du contrat
	}
	var (
		code int
		err  error
		out  bytes.Buffer
	)
	stdin := bytes.NewReader(c.Stdin)
	switch domain, rest := c.Args[0], c.Args[1:]; domain {
	case "account":
		code, err = r.h.Account(rest, stdin)
	case "service":
		code, err = r.h.Service(rest)
	case "unit":
		code, err = r.h.Unit(rest)
	case "file":
		code, err = r.h.File(rest, stdin)
	case "quota":
		code, err = r.h.Quota(rest, &out, &out)
	case "proftpd":
		code, err = r.h.Proftpd(rest, stdin, &out)
	default:
		r.t.Fatalf("domaine %q non prévu par l'essai (%s)", domain, c.Name)
	}
	ok := c.OKCodes
	if len(ok) == 0 {
		ok = []int{0}
	}
	if !slices.Contains(ok, code) {
		if code == rootop.CodeRefused {
			r.refused = append(r.refused, label)
		}
		return system.Result{Code: code}, &system.Error{Name: c.Name, Code: code, Stderr: fmt.Sprint(err)}
	}
	return system.Result{Code: code, Stdout: out.Bytes()}, nil
}

// deleteFixture : site PHP « example », nommé par son compte (G-358), avec un seuil de disque,
// sur une machine où le compte existe.
func deleteFixture(t *testing.T) (*siteops.Ops, *deleteRunner, *site.Site) {
	t.Helper()
	ctx := context.Background()
	h := contractHost(t)
	r := &deleteRunner{t: t, h: h, passwd: h.PasswdFile, group: h.GroupFile, fail: map[string]error{}}
	h.Run = r.launch
	h.Combined = func(string, []string) ([]byte, int, error) { return nil, 0, nil }
	// Quotas pas actifs sur cette machine d'essai (findmnt ne rend rien) : « quota set » ne pose
	// rien, mais contrôle toujours le compte.
	h.Capture = func(string, []string) ([]byte, int, error) { return nil, 1, nil }
	h.Chown = func(string, int, int) error { return nil }
	for _, f := range []string{"/etc/nginx/sites-enabled/example.conf", "/etc/nginx/ssl-certificates/example.crt", "/etc/nginx/ssl-certificates/example.key"} {
		os.MkdirAll(filepath.Dir(filepath.Join(h.FSRoot, f)), 0o755)
		os.WriteFile(filepath.Join(h.FSRoot, f), []byte("x\n"), 0o644)
	}
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache, names_by_account, fpm_by_account)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'www.example.com', '', 'example', 0, 'server {}', 0, 0, 1, 1)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	if _, err := db.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.3', 0, '512M', '60', '60', '10000', '64M', '64M', '')`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO w3panel_site_limits (site_id, memory_mb, cpu_percent, tasks_max, disk_mb, updated_at) VALUES (?, 0, 0, 0, 2048, '2024-01-01 00:00:00')`, id); err != nil {
		t.Fatal(err)
	}
	old := sitelock.Dir
	sitelock.Dir = t.TempDir()
	t.Cleanup(func() { sitelock.Dir = old })
	s, err := site.Repo{DB: db}.ByDomain(ctx, "www.example.com")
	if err != nil || s == nil {
		t.Fatalf("site : %v", err)
	}
	ops := &siteops.Ops{DB: db, Run: r, VhostDir: "/etc/nginx/sites-enabled", PHPRoot: t.TempDir(), PasswdFile: h.PasswdFile,
		Now: func() time.Time { return time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC) }}
	return ops, r, s
}

func siteRows(t *testing.T, db *store.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Échec après userdel, à deux endroits : le groupe du site est encore là (échec de groupdel),
// ou il a disparu lui aussi (échec du retrait des clés). Dans les deux cas le second essai
// termine la suppression, alors que root refuse des retraits nommés par le compte disparu.
func TestContractDeleteSiteReplayAfterUserdel(t *testing.T) {
	for _, failAt := range []string{"groupdel example", "rm /etc/ssh/w3panel-keys/example"} {
		t.Run(failAt, func(t *testing.T) {
			ctx := context.Background()
			ops, r, s := deleteFixture(t)
			r.fail[failAt] = errors.New("panne provoquée")
			dropped := 0
			drop := func(context.Context) error { dropped++; return nil }
			if err := ops.DeleteSite(ctx, s, drop); err == nil {
				t.Fatal("premier essai : échec attendu")
			}
			if len(r.refused) != 0 {
				t.Fatalf("premier essai, compte présent : refus de root %v", r.refused)
			}
			if !slices.Contains(r.names, "userdel example") || siteRows(t, ops.DB) != 1 || dropped != 1 {
				t.Fatalf("premier essai : userdel lancé, site gardé et bases supprimées attendus (%v, bases %d)", r.names, dropped)
			}
			passwd, _ := os.ReadFile(r.passwd)
			if strings.Contains(string(passwd), "example:") {
				t.Fatal("montage : le compte devrait avoir disparu")
			}
			if _, err := os.Stat(filepath.Join(r.h.FSRoot, "/etc/nginx/sites-enabled/example.conf")); err == nil {
				t.Fatal("premier essai : vhost resté")
			}
			// Second essai : le compte n'existe plus.
			r.names = nil
			if err := ops.DeleteSite(ctx, s, drop); err != nil {
				t.Fatalf("second essai : %v (refus de root : %v)", err, r.refused)
			}
			if siteRows(t, ops.DB) != 0 {
				t.Fatal("second essai : site encore enregistré")
			}
			// Sans ces refus, l'essai ne prouverait rien : les règles de root ont bien joué.
			for _, want := range []string{"rm /etc/nginx/sites-enabled/example.conf", "rm /etc/nginx/ssl-certificates/example.crt", "quota de example"} {
				if !slices.Contains(r.refused, want) {
					t.Errorf("refus de root attendu au rejeu pour %q (refus : %v)", want, r.refused)
				}
			}
		})
	}
}

// Le rejeu ne masque rien tant que le compte existe : un refus de root arrête la suppression
// et garde le site, comme avant.
func TestContractDeleteSiteRefusalWithAccount(t *testing.T) {
	ctx := context.Background()
	ops, r, s := deleteFixture(t)
	r.fail["rm /etc/nginx/sites-enabled/example.conf"] = &system.Error{Name: "rm", Code: system.RootRefusedCode}
	if err := ops.DeleteSite(ctx, s, func(context.Context) error { return nil }); err == nil {
		t.Fatal("refus de root, compte présent : échec attendu")
	}
	if siteRows(t, ops.DB) != 1 || slices.Contains(r.names, "userdel example") {
		t.Fatalf("site supprimé ou compte retiré malgré le refus : %v", r.names)
	}
}
