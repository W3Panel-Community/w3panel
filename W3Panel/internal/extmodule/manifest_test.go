package extmodule

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// manifestMap : manifeste du module Dolibarr de la spécification, à modifier par cas.
func manifestMap() map[string]any {
	return map[string]any{
		"manifest_version":    1,
		"id":                  "dolibarr",
		"name":                "Dolibarr",
		"description":         map[string]any{"en": "Dolibarr ERP/CRM sites, installed in one click.", "fr": "Sites Dolibarr ERP/CRM, installés en un clic."},
		"version":             "1.0.0",
		"min_w3panel_version": "0.51.0",
		"architecture":        []any{"amd64", "arm64"},
		"protocol":            map[string]any{"min": 1, "max": 1},
		"ui":                  map[string]any{"min": 1, "max": 1},
		"entrypoint":          "bin/dolibarr",
		"permissions": []any{"server.php.read", "databases.servers.read", "clients.read", "net.fetch", "sites.create",
			"site.databases.create", "site.databases.execute", "site.archive.deploy", "site.files.read",
			"site.files.write", "site.php.run", "sites.assign", "mail.send", "audit.write"},
		"hosts":           map[string]any{"fetch": []any{"api.github.com"}, "archives": []any{"github.com", "codeload.github.com"}},
		"vhost_templates": []any{"Dolibarr"},
		"hooks": []any{map[string]any{"type": "new_site_card", "label": map[string]any{"en": "Create a Dolibarr Site"}, "badge": "ERP",
			"route": "new", "roles": []any{"admin", "site_manager"}}},
		"api": []any{
			map[string]any{"method": "GET", "path": "options", "scope": "read", "min_role": "site_manager"},
			map[string]any{"method": "POST", "path": "sites", "scope": "write", "min_role": "site_manager", "schema": map[string]any{"type": "object"}},
		},
	}
}

func encode(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// O1 : le manifeste de la spécification est accepté ; ressources par défaut.
func TestParseManifest(t *testing.T) {
	m, err := ParseManifest(encode(t, manifestMap()))
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "dolibarr" || !m.Has("site.php.run") || m.Has("server.read") || len(m.API) != 2 || m.API[1].Site {
		t.Errorf("manifeste : %+v", m)
	}
	if m.Resources != (Resources{MemoryMB: DefaultMemoryMB, CPUPercent: DefaultCPUPercent, Tasks: DefaultTasks}) {
		t.Errorf("ressources par défaut : %+v", m.Resources)
	}
	// Module minimal : aucune permission, aucun point d'accroche.
	min := manifestMap()
	for _, k := range []string{"permissions", "hosts", "vhost_templates", "hooks", "api"} {
		delete(min, k)
	}
	min["resources"] = map[string]any{"memory_mb": 64}
	if m, err := ParseManifest(encode(t, min)); err != nil || m.Resources.MemoryMB != 64 || m.Resources.Tasks != DefaultTasks {
		t.Errorf("manifeste minimal : %v %+v", err, m)
	}
}

func settingsHook(route string) map[string]any {
	return map[string]any{"type": HookSettingsPage, "route": route}
}

func link(url string) map[string]any {
	return map[string]any{"label": map[string]any{"en": "Documentation"}, "url": url}
}

// G-448 : page de réglages et liens d'information.
func TestParseManifestSettings(t *testing.T) {
	m := manifestMap()
	if got, err := ParseManifest(encode(t, m)); err != nil || got.SettingsRoute() != "" {
		t.Errorf("sans réglages : %v", err)
	}
	m["hooks"] = append(m["hooks"].([]any), settingsHook("config"))
	m["links"] = []any{link("https://wiki.example.org/index.php?a=b")}
	got, err := ParseManifest(encode(t, m))
	if err != nil || got.SettingsRoute() != "config" || len(got.Links) != 1 {
		t.Errorf("réglages : %v %+v", err, got)
	}
}

// O1 : chaque règle du manifeste refuse ce qu'elle doit refuser.
func TestParseManifestRefusals(t *testing.T) {
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	hook := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) { m["hooks"].([]any)[0].(map[string]any)[k] = v }
	}
	api := func(i int, k string, v any) func(map[string]any) {
		return func(m map[string]any) { m["api"].([]any)[i].(map[string]any)[k] = v }
	}
	cases := map[string]func(map[string]any){
		"champ inconnu":            set("extra", true),
		"manifest_version 2":       set("manifest_version", 2),
		"id réservé":               set("id", "git"),
		"id d'une page du cœur":    set("id", "wordpress"),
		"id trop long":             set("id", "abcdefghijklmnopqrstu"),
		"id majuscule":             set("id", "Dolibarr"),
		"nom vide":                 set("name", ""),
		"nom avec contrôle":        set("name", "Doli\nbarr"),
		"description sans anglais": set("description", map[string]any{"fr": "x"}),
		"langue invalide":          set("description", map[string]any{"en": "x", "FR": "y"}),
		"version 1.0":              set("version", "1.0"),
		"version 01.0.0":           set("version", "01.0.0"),
		"version suffixée":         set("version", "1.0.0-beta"),
		"min_w3panel_version":      set("min_w3panel_version", "latest"),
		"architecture vide":        set("architecture", []any{}),
		"architecture inconnue":    set("architecture", []any{"riscv64"}),
		"architecture en double":   set("architecture", []any{"amd64", "amd64"}),
		"protocole 2 seulement":    set("protocol", map[string]any{"min": 2, "max": 2}),
		"ui inversée":              set("ui", map[string]any{"min": 2, "max": 1}),
		"entrypoint ailleurs":      set("entrypoint", "bin/autre"),
		"entrypoint remontant":     set("entrypoint", "../bin/dolibarr"),
		"permission inconnue":      set("permissions", []any{"root"}),
		"permission en double":     set("permissions", []any{"audit.write", "audit.write"}),
		"site sans sites.create":   set("permissions", []any{"site.php.run"}),
		"hôte sans net.fetch": func(m map[string]any) {
			m["permissions"] = []any{"sites.create", "site.archive.deploy"}
		},
		"net.fetch sans hôte":        set("hosts", map[string]any{"archives": []any{"github.com"}}),
		"hôte avec port":             set("hosts", map[string]any{"fetch": []any{"api.github.com:443"}, "archives": []any{"github.com"}}),
		"hôte IP":                    set("hosts", map[string]any{"fetch": []any{"140.82.121.4"}, "archives": []any{"github.com"}}),
		"hôte joker":                 set("hosts", map[string]any{"fetch": []any{"*.github.com"}, "archives": []any{"github.com"}}),
		"sites.create sans modèle":   set("vhost_templates", []any{}),
		"modèle invalide":            set("vhost_templates", []any{"../Dolibarr"}),
		"mémoire au-delà du plafond": set("resources", map[string]any{"memory_mb": 4096}),
		"tâches trop peu":            set("resources", map[string]any{"tasks": 1}),
		"point d'accroche inconnu":   hook("type", "main_menu"),
		"carte pour les clients":     hook("roles", []any{"client"}),
		"carte sans rôle":            hook("roles", []any{}),
		"carte sans libellé anglais": hook("label", map[string]any{"fr": "Créer"}),
		"carte au libellé trop long": hook("label", map[string]any{"en": strings.Repeat("x", 33)}),
		"route de carte invalide":    hook("route", "../new"),
		"GET en écriture":            api(0, "scope", "write"),
		"POST en lecture":            api(1, "scope", "read"),
		"méthode inconnue":           api(0, "method", "TRACE"),
		"chemin vide":                api(0, "path", ""),
		"chemin remontant":           api(0, "path", "../sites"),
		"chemin avec {site}":         api(0, "path", "{site}/x"),
		"rôle minimal inconnu":       api(0, "min_role", "root"),
		"schéma qui n'est pas objet": api(1, "schema", []any{1}),
		"route en double":            func(m map[string]any) { m["api"] = append(m["api"].([]any), m["api"].([]any)[0]) },
		"permission pour une carte": func(m map[string]any) {
			delete(m, "vhost_templates")
			m["permissions"] = []any{"audit.write"}
			delete(m, "hosts")
		},
		"deux cartes":                 func(m map[string]any) { m["hooks"] = append(m["hooks"].([]any), m["hooks"].([]any)[0]) },
		"ressources en texte":         set("resources", map[string]any{"memory_mb": "64"}),
		"badge trop long":             hook("badge", "ENTERPRISE"),
		"description avec U+2028":     set("description", map[string]any{"en": "a\u2028b"}),
		"nom avec espaces en bordure": set("name", " Dolibarr"),
		"deux pages de réglages": func(m map[string]any) {
			m["hooks"] = append(m["hooks"].([]any), settingsHook("config"), settingsHook("config2"))
		},
		"réglages sur la page de la carte": func(m map[string]any) { m["hooks"] = append(m["hooks"].([]any), settingsHook("new")) },
		"réglages sur installed":           func(m map[string]any) { m["hooks"] = append(m["hooks"].([]any), settingsHook("installed")) },
		"réglages avec des rôles": func(m map[string]any) {
			h := settingsHook("config")
			h["roles"] = []any{"site_manager"}
			m["hooks"] = append(m["hooks"].([]any), h)
		},
		"lien http":                 set("links", []any{link("http://example.org/")}),
		"lien javascript":           set("links", []any{link("javascript:alert(1)")}),
		"lien avec identifiants":    set("links", []any{link("https://a:b@example.org/")}),
		"lien avec port":            set("links", []any{link("https://example.org:8443/")}),
		"lien sans libellé anglais": set("links", []any{map[string]any{"label": map[string]any{"fr": "x"}, "url": "https://example.org/"}}),
	}
	for name, mutate := range cases {
		m := manifestMap()
		mutate(m)
		if _, err := ParseManifest(encode(t, m)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s : accepté (%v)", name, err)
		}
	}
	// Module intégré enregistré sous un autre nom : refusé aussi.
	if _, err := ParseManifest(encode(t, manifestMap()), "dolibarr"); !errors.Is(err, ErrInvalid) {
		t.Errorf("identifiant d'un module intégré accepté : %v", err)
	}
}

// O1 : lecture stricte du texte JSON (clé en double, contenu en trop, taille).
func TestParseManifestStrictJSON(t *testing.T) {
	good := string(encode(t, manifestMap()))
	for name, data := range map[string]string{
		"clé en double":           strings.Replace(good, `"id":"dolibarr"`, `"id":"dolibarr","id":"autre"`, 1),
		"clé en double imbriquée": strings.Replace(good, `"min":1`, `"min":1,"min":1`, 1),
		"deux objets":             good + "{}",
		"texte après":             good + " x",
		"trop grand":              good[:len(good)-1] + `,"x":"` + strings.Repeat("a", MaxManifestSize) + `"}`,
		"UTF-8 invalide":          strings.Replace(good, "Dolibarr ERP", "Dolibarr \xff", 1),
		"tableau":                 "[" + good + "]",
	} {
		if _, err := ParseManifest([]byte(data)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s : accepté (%v)", name, err)
		}
	}
	if _, err := ParseManifest([]byte(good + "\n")); err != nil {
		t.Errorf("fin de ligne refusée : %v", err)
	}
}

// O1 : identifiants et noms dérivés (§4).
func TestNames(t *testing.T) {
	if err := ValidID("dolibarr"); err != nil {
		t.Error(err)
	}
	for _, id := range []string{"a", "1abc", "doli-barr", "doli_barr", "abcdefghijklmnopqrstu", "mcp", "console", "new"} {
		if ValidID(id) == nil {
			t.Errorf("identifiant %q accepté", id)
		}
	}
	long := "abcdefghijklmnopqrst" // 20 caractères : nom de compte de 32
	if ValidID(long) != nil || len(AccountName(long)) != 32 {
		t.Errorf("identifiant de 20 caractères : %v, compte %q", ValidID(long), AccountName(long))
	}
	got := []string{AccountName("dolibarr"), UnitName("dolibarr", "service"), SocketPath("dolibarr"), CodeDir("dolibarr", "1.0.0"),
		CurrentLink("dolibarr"), StateDir("dolibarr"), BackupDir("dolibarr"), PackageFileName("dolibarr", "1.0.0", "amd64"),
		PackageURL("https://w3panel.siladel.fr/modules/", "dolibarr", "1.0.0", "amd64")}
	want := []string{"w3panel-mod-dolibarr", "w3panel-mod-dolibarr.service", "/run/w3panel-mod-dolibarr/api.sock", "/usr/lib/w3panel/modules/dolibarr/1.0.0",
		"/usr/lib/w3panel/modules/dolibarr/current", "/var/lib/w3panel-mod-dolibarr", "/var/backups/w3panel-mod-dolibarr", "w3panel-mod-dolibarr_1.0.0_amd64.tar.gz",
		"https://w3panel.siladel.fr/modules/dolibarr/w3panel-mod-dolibarr_1.0.0_amd64.tar.gz"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("nom %d : %q, attendu %q", i, got[i], want[i])
		}
	}
}

// O1 : versions MAJEUR.MINEUR.CORRECTIF.
func TestVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0}, {"1.0.10", "1.0.9", 1}, {"0.9.0", "0.10.0", -1}, {"2.0.0", "1.99.99", 1},
		{"x", "0.0.1", -1}, {"0.0.1", "x", 1}, {"x", "y", 0},
	} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s ? %s : %d, attendu %d", c.a, c.b, got, c.want)
		}
	}
	if v, err := ParseVersion("12.3.0"); err != nil || v.String() != "12.3.0" {
		t.Errorf("ParseVersion : %v %v", v, err)
	}
	for _, s := range []string{"", "1", "1.2", "1.2.3.4", "v1.2.3", "1.2.03", "1234567.0.0", " 1.2.3"} {
		if _, err := ParseVersion(s); err == nil {
			t.Errorf("version %q acceptée", s)
		}
	}
}
