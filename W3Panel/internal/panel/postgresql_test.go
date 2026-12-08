package panel

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/databases"
	"w3panel/internal/pginstall"
	"w3panel/internal/secret"
	"w3panel/internal/system"
)

// Installation de PostgreSQL depuis Admin > Serveurs de bases de données (G-064) : encadré tant
// qu'aucun serveur PostgreSQL n'est enregistré, lancement en arrière-plan (JSON) ou par
// formulaire, jeton, journal d'audit, suivi, échec affiché avec le journal, encadré retiré une
// fois le serveur enregistré.
func TestAdminPostgreSQLInstall(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	c, _ := secret.New([]byte("app-secret"))
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now}
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	bin := t.TempDir() // outils présents : seul le serveur est en jeu ici
	for _, tool := range []string{"psql", "pg_dump"} {
		os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/true\n"), 0o755)
	}
	e.p.PGInstall = &pginstall.Service{Run: fake, DB: e.p.DB, BinDir: bin, PHPDir: t.TempDir()}
	e.login(t, "admin", "admin123!")

	resp0, body := e.get(t, "/admin/database-servers")
	if resp0.StatusCode != 200 {
		t.Fatalf("page : %d %.400s", resp0.StatusCode, body)
	}
	for _, want := range []string{`data-pg-install data-status-url="/admin/postgresql/status"`, `action="/admin/postgresql/install"`, `data-pg-install-action`, `data-pg-job hidden`} {
		if !strings.Contains(body, want) {
			t.Errorf("page : %q absent", want)
		}
	}
	m := regexp.MustCompile(`action="/admin/postgresql/install"[^>]*>\s*<input type="hidden" name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("jeton absent")
	}
	token := m[1]

	call := func(tok string) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/admin/postgresql/install", strings.NewReader(url.Values{"_token": {tok}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		resp, err := e.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var v map[string]any
		json.NewDecoder(resp.Body).Decode(&v)
		return resp.StatusCode, v
	}
	started := func() int {
		n := 0
		for _, c := range fake.Calls {
			if c.Name == "postgresql install" {
				n++
			}
		}
		return n
	}

	if code, _ := call("faux"); code != 403 || started() != 0 {
		t.Fatal("jeton invalide accepté")
	}
	if code, v := call(token); code != 200 || v["ok"] != true {
		t.Fatalf("installation : %d %v", code, v)
	}
	if c := fake.Calls[len(fake.Calls)-1]; c.Program != system.ProgPostgreSQL || !slices.Equal(c.Args, []string{"start", "install"}) || c.As != system.AsRoot {
		t.Fatalf("commande : %+v", c)
	}
	if eventCount(e, pginstall.EventInstall) != 1 {
		t.Error("événement d'installation absent")
	}

	// Installation en cours : nouvelle demande refusée ; page et suivi la montrent.
	fake.Responses["postgresql status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("action=install\nversion=18\nstatus=running\nstarted=2026-11-15T10:00:00Z\n--\n")}}
	if code, v := call(token); code != 409 || v["message"] != pginstall.ErrBusy.Error() {
		t.Errorf("installation concurrente : %d %v", code, v)
	}
	if _, body := e.get(t, "/admin/database-servers"); !strings.Contains(body, "data-job-running") || strings.Contains(body, "data-pg-job hidden") ||
		!regexp.MustCompile(`data-pg-install-action[^>]*disabled`).MatchString(body) {
		t.Error("page : installation en cours non affichée")
	}
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/admin/postgresql/status", nil)
	resp, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		OK  bool `json:"ok"`
		Job struct {
			Running bool   `json:"running"`
			Version string `json:"version"`
		} `json:"job"`
	}
	json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if !st.OK || !st.Job.Running || st.Job.Version != "18" {
		t.Errorf("suivi : %+v", st)
	}

	// Échec : message et journal affichés, bouton de nouveau proposé ; formulaire sans
	// JavaScript : retour à la page.
	fake.Responses["postgresql status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("action=install\nversion=18\nstatus=failed\nmessage=installation des paquets impossible\n--\nE: Unable to locate package\n")}}
	if _, body := e.get(t, "/admin/database-servers"); !strings.Contains(body, "installation des paquets impossible") || !strings.Contains(body, "E: Unable to locate package") ||
		!strings.Contains(body, `action="/admin/postgresql/install"`) {
		t.Error("échec non affiché")
	}
	if resp := e.post(t, "/admin/postgresql/install", url.Values{"_token": {token}}); resp.Header.Get("Location") != "/admin/database-servers" || started() != 2 {
		t.Errorf("formulaire : %d %s (%d lancements)", resp.StatusCode, resp.Header.Get("Location"), started())
	}

	// Serveur enregistré (installé, ou distant ajouté à la main) : plus d'encadré, refus.
	fake.Responses["postgresql status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("action=install\nversion=18\nstatus=success\n--\nPostgreSQL 18 installé.\n")}}
	if _, err := e.p.DB.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 0, 'PostgreSQL', '18', '127.0.0.1', 'w3panel', 'x', 5432)`); err != nil {
		t.Fatal(err)
	}
	if _, body := e.get(t, "/admin/database-servers"); strings.Contains(body, "data-pg-install") {
		t.Error("encadré affiché avec un serveur PostgreSQL enregistré")
	}
	if code, v := call(token); code != 409 || v["message"] != pginstall.ErrInstalled.Error() || started() != 2 {
		t.Errorf("serveur déjà enregistré : %d %v", code, v)
	}
}

// Outils seuls pour un serveur distant (G-065) : encadré quand un serveur PostgreSQL est
// enregistré et que psql, pg_dump ou l'extension pgsql d'un PHP manquent ; liste des
// manquants ; lancement de « start client » ; événement ; encadré retiré quand tout est là.
func TestAdminPostgreSQLClientTools(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	c, _ := secret.New([]byte("app-secret"))
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now}
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	bin, phpDir := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(phpDir, "8.4", "fpm"), 0o755)
	e.p.PGInstall = &pginstall.Service{Run: fake, DB: e.p.DB, BinDir: bin, PHPDir: phpDir}
	e.login(t, "admin", "admin123!")

	// Sans serveur PostgreSQL : seul le serveur est proposé.
	if _, body := e.get(t, "/admin/database-servers"); strings.Contains(body, `action="/admin/postgresql/client"`) || !strings.Contains(body, `action="/admin/postgresql/install"`) {
		t.Fatal("outils proposés sans serveur PostgreSQL")
	}
	if _, err := e.p.DB.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 0, 'PostgreSQL', '17', 'pg.example.test', 'admin', 'x', 5432)`); err != nil {
		t.Fatal(err)
	}
	_, body := e.get(t, "/admin/database-servers")
	if !strings.Contains(body, `action="/admin/postgresql/client"`) || strings.Contains(body, `action="/admin/postgresql/install"`) ||
		!strings.Contains(body, `data-pg-missing>psql, pg_dump, php8.4-pgsql</span>`) {
		t.Fatalf("encadré des outils : %.2000s", body[strings.Index(body, "data-pg-install"):])
	}
	m := regexp.MustCompile(`action="/admin/postgresql/client"[^>]*>\s*<input type="hidden" name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("jeton absent")
	}
	if resp := e.post(t, "/admin/postgresql/client", url.Values{"_token": {"faux"}}); resp.StatusCode != 403 {
		t.Fatal("jeton invalide accepté")
	}
	if resp := e.post(t, "/admin/postgresql/client", url.Values{"_token": {m[1]}}); resp.Header.Get("Location") != "/admin/database-servers" {
		t.Fatalf("lancement : %d", resp.StatusCode)
	}
	if c := fake.Calls[len(fake.Calls)-1]; c.Program != system.ProgPostgreSQL || !slices.Equal(c.Args, []string{"start", "client"}) {
		t.Fatalf("commande : %+v", c)
	}
	if eventCount(e, pginstall.EventClientInstall) != 1 || eventCount(e, pginstall.EventInstall) != 0 {
		t.Error("événement des outils")
	}
	// Installation en cours : bandeau des outils seuls.
	fake.Responses["postgresql status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("action=client\nversion=18\nstatus=running\n--\n")}}
	if _, body := e.get(t, "/admin/database-servers"); !strings.Contains(body, "data-pg-job-label>PostgreSQL 18: client tools</span>") || !strings.Contains(body, "data-job-running") {
		t.Error("bandeau des outils absent")
	}
	// Tout est là : plus d'encadré.
	delete(fake.Responses, "postgresql status")
	for _, tool := range []string{"psql", "pg_dump"} {
		os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/true\n"), 0o755)
	}
	os.MkdirAll(filepath.Join(phpDir, "8.4", "mods-available"), 0o755)
	os.WriteFile(filepath.Join(phpDir, "8.4", "mods-available", "pgsql.ini"), nil, 0o644)
	if _, body := e.get(t, "/admin/database-servers"); strings.Contains(body, "data-pg-install") {
		t.Error("encadré affiché avec les outils présents")
	}
}
