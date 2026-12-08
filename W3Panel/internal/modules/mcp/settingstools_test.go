package mcp

import (
	"strings"
	"testing"
)

// settingsSetup : site PHP 8.4 sans Node.js, comme ceux du panneau.
func settingsSetup(t *testing.T) *siteEnv {
	t.Helper()
	s := siteSetup(t)
	if _, err := s.db.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.4', 17000, '512M', '60', '60', '10000', '64M', '64M', '')`, s.site); err != nil {
		t.Fatal(err)
	}
	return s
}

// G-426 : get_site_info rend le type, les versions et Redis ; ni PHP ni Python ne se changent
// par MCP (décisions D2, D3).
func TestGetSiteInfo(t *testing.T) {
	s := settingsSetup(t)
	text, isErr, _ := s.toolAs(s.tok, "get_site_info", nil)
	for _, want := range []string{`"type": "php"`, `"version": "8.4"`, `"26"`, `"12"`, `"enabled": false`, `"aliases": []`, `"suspended": false`} {
		if isErr || !strings.Contains(text, want) {
			t.Errorf("get_site_info sans %s : %q %v", want, text, isErr)
		}
	}
	for _, tok := range []string{s.tok, s.admin} {
		if got := s.toolNames(tok); !strings.Contains(got, "get_site_info,set_nodejs_version,set_redis") || strings.Contains(got, "php_version") || strings.Contains(got, "python") {
			t.Errorf("outils : %s", got)
		}
	}
}

// G-426 : set_nodejs_version installe par nvm sous le compte du site, seulement une version de
// la liste ; échec de nvm : version inchangée ; site statique refusé. Audit noté.
func TestSetNodejsVersion(t *testing.T) {
	s := settingsSetup(t)
	version := func() string {
		var v string
		s.db.QueryRow(`SELECT nodejs_version FROM php_settings WHERE site_id = ?`, s.site).Scan(&v)
		return v
	}
	for _, args := range []map[string]any{{}, {"version": "99"}, {"version": ""}, {"version": "22; rm -rf ~"}} {
		if text, isErr, logged := s.toolAs(s.tok, "set_nodejs_version", args); !isErr || logged != "invalid_arguments" || len(s.rec.cmds) != 0 {
			t.Errorf("%v : %q %v %q, %d commandes", args, text, isErr, logged, len(s.rec.cmds))
		}
	}

	s.rec.fail = "nvm install"
	if text, isErr, logged := s.toolAs(s.tok, "set_nodejs_version", map[string]any{"version": "24"}); !isErr || logged != "failed" || version() != "" {
		t.Errorf("nvm en échec : %q %v %q, version %q", text, isErr, logged, version())
	}
	s.rec.fail = ""

	text, isErr, _ := s.toolAs(s.tok, "set_nodejs_version", map[string]any{"version": "24"})
	if isErr || !strings.Contains(text, "Node.js 24 is installed") || version() != "24" {
		t.Fatalf("set_nodejs_version : %q %v, version %q", text, isErr, version())
	}
	s.rec.mu.Lock()
	for _, c := range s.rec.cmds {
		if c.Name == "nvm install" && c.As != "example" {
			t.Errorf("nvm lancé sous %q", c.As)
		}
	}
	s.rec.mu.Unlock()
	var data string
	s.db.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_PHP_NODEJS_UPDATE'`).Scan(&data)
	if !strings.Contains(data, `"mcp":true`) || !strings.Contains(data, `"nodejsVersion":"24"`) {
		t.Errorf("audit : %s", data)
	}

	s.db.Exec(`UPDATE site SET type = 'static' WHERE id = ?`, s.site)
	if _, isErr, logged := s.toolAs(s.tok, "set_nodejs_version", map[string]any{"version": "22"}); !isErr || logged != "invalid_arguments" {
		t.Errorf("site statique : %v %q", isErr, logged)
	}
}

// G-426 : set_redis active puis désactive le Redis du site (D1), avec la limite de
// l'administrateur, jamais changée ; argument absent refusé.
func TestSetRedis(t *testing.T) {
	s := settingsSetup(t)
	if _, isErr, logged := s.toolAs(s.tok, "set_redis", map[string]any{}); !isErr || logged != "invalid_arguments" {
		t.Errorf("sans enabled : %v %q", isErr, logged)
	}
	rows := func() int {
		var n int
		s.db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_redis WHERE site_id = ?`, s.site).Scan(&n)
		return n
	}
	text, isErr, logged := s.toolAs(s.tok, "set_redis", map[string]any{"enabled": true, "max_memory_mb": 4096})
	if isErr || logged != "ok" || rows() != 1 || !strings.Contains(text, "memory limit") {
		t.Fatalf("activation : %q %v %q, %d ligne(s)", text, isErr, logged, rows())
	}
	var mb int
	s.db.QueryRow(`SELECT max_memory_mb FROM w3panel_site_redis WHERE site_id = ?`, s.site).Scan(&mb)
	if mb == 4096 {
		t.Errorf("limite prise de la requête : %d", mb)
	}
	if text, isErr, _ := s.toolAs(s.tok, "get_site_info", nil); isErr || !strings.Contains(text, `"enabled": true`) || !strings.Contains(text, "/example/redis.sock") {
		t.Errorf("get_site_info après activation : %q", text)
	}
	if text, isErr, _ := s.toolAs(s.tok, "set_redis", map[string]any{"enabled": false}); isErr || rows() != 0 {
		t.Errorf("désactivation : %q %v, %d ligne(s)", text, isErr, rows())
	}
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'SITE_REDIS_SETTINGS_UPDATE' AND event_data LIKE '%"mcp":true%'`).Scan(&n)
	if n != 2 {
		t.Errorf("audit : %d événement(s)", n)
	}
}
