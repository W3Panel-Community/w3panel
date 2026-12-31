package panel

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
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
	"w3panel/internal/mysqladmin"
	"w3panel/internal/secret"
	"w3panel/internal/siteops"
	"w3panel/internal/system"
)

// G-286 : onglet Paramètres > Resources (cgroups). Limites par défaut appliquées aux sites qui
// les suivent, limites propres d'un site, retour au défaut ; refus hors bornes.
func TestAdminResources(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System = fake
	e.seedSite(t)                  // www.example.test (compte example)
	e.addSite(t, "b.example.test") // compte bexampletest
	mem := filepath.Join(t.TempDir(), "meminfo")
	os.WriteFile(mem, []byte("MemTotal:        2000000 kB\nMemAvailable:    1000000 kB\n"), 0o644)
	old := meminfoPath
	meminfoPath = mem
	t.Cleanup(func() { meminfoPath = old })
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")

	resp, body := e.get(t, "/admin/settings/resources")
	if resp.StatusCode != 200 || !strings.Contains(body, `href="/admin/settings/resources" aria-current="page"`) || !strings.Contains(body, `data-resources-site="www.example.test"`) ||
		!strings.Contains(body, `data-resources-site="b.example.test"`) || !strings.Contains(body, `data-host-memory>1.91 GB<`) || !strings.Contains(body, `data-total-memory>2 GB<`) ||
		!strings.Contains(body, "data-resources-overcommit") || !strings.Contains(body, `id="resources_default_memory" name="memory" value="1"`) {
		t.Fatalf("onglet : %d\n%s", resp.StatusCode, body)
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	ops := e.p.siteOperations()

	// Limites propres de b : enregistrées, posées sur sa tranche.
	fake.Calls = nil
	if r, _ := e.postForm(t, "/admin/settings/resources/site/b.example.test", url.Values{"_token": {tok}, "memory": {"0.5"}, "cpu": {"50"}, "tasks": {"100"}, "disk": {"0"}}); r.StatusCode != http.StatusFound {
		t.Fatalf("limites du site : %d", r.StatusCode)
	}
	var bID int64
	e.p.DB.QueryRow(`SELECT id FROM site WHERE domain_name = 'b.example.test'`).Scan(&bID)
	if l, _ := ops.SiteLimits(t.Context(), bID); l != (siteops.Limits{MemoryMiB: 512, CPUPercent: 50, Tasks: 100}) || eventCount(e, EventSiteLimits) != 1 {
		t.Fatalf("limites de b : %+v", l)
	}
	if !strings.Contains(strings.Join(fake.Names(), "|"), "limites de bexampletest") {
		t.Fatalf("limites non posées : %v", fake.Names())
	}
	// Hors bornes : refusé, rien de changé.
	e.postForm(t, "/admin/settings/resources/site/b.example.test", url.Values{"_token": {tok}, "memory": {"0.0625"}, "cpu": {"50"}, "tasks": {"100"}, "disk": {"0"}})
	if l, _ := ops.SiteLimits(t.Context(), bID); l.MemoryMiB != 512 {
		t.Fatalf("hors bornes accepté : %+v", l)
	}
	// Défaut changé : appliqué au seul site qui le suit (www), pas à b.
	if r, _ := e.postForm(t, "/admin/settings/resources", url.Values{"_token": {tok}, "memory": {"0.75"}, "cpu": {"150"}, "tasks": {"300"}, "disk": {"0"}}); r.StatusCode != http.StatusFound {
		t.Fatalf("défaut : %d", r.StatusCode)
	}
	if def, _ := ops.DefaultLimits(t.Context()); def != (siteops.Limits{MemoryMiB: 768, CPUPercent: 150, Tasks: 300}) {
		t.Fatalf("défaut : %+v", def)
	}
	if _, body := e.get(t, "/admin/settings/resources"); !strings.Contains(body, "applied to 1 site(s)") {
		t.Fatal("message du défaut absent")
	}
	if l, _ := ops.SiteLimits(t.Context(), bID); l.MemoryMiB != 512 {
		t.Fatalf("défaut appliqué à un site qui a ses limites : %+v", l)
	}
	if names := strings.Join(fake.Names(), "|"); !strings.Contains(names, "limites de example") || strings.Count(names, "limites de bexampletest") != 1 {
		t.Fatalf("défaut posé : %s", names)
	}
	// Retour au défaut.
	e.postForm(t, "/admin/settings/resources/site/b.example.test", url.Values{"_token": {tok}, "action": {"reset"}})
	if l, _ := ops.SiteLimits(t.Context(), bID); l.MemoryMiB != 768 || eventCount(e, EventSiteLimitsReset) != 1 {
		t.Fatalf("retour au défaut : %+v", l)
	}
	// Jeton faux : 403.
	if r, _ := e.postForm(t, "/admin/settings/resources", url.Values{"_token": {"faux"}, "memory": {"0.75"}, "cpu": {"150"}, "tasks": {"300"}, "disk": {"0"}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("jeton faux : %d", r.StatusCode)
	}
}

// G-299 (lot Q1 des quotas de disque) : carte de l'onglet. État lu par « w3panel-root quota
// status » ; activation et désactivation journalisées ; partition non prise en charge : raison,
// aucun bouton.
func TestAdminResourcesDiskQuota(t *testing.T) {
	e := setup(t)
	status := "state=inactive\nreason=\ntarget=/\nsource=/dev/sda1\nfstype=ext4\nfstab=no\nmounted=no\non=no\n"
	fake := &system.Fake{}
	fake.OnRun = func(c system.Cmd) {
		if c.Name == system.QuotaEnable().Name {
			status = strings.NewReplacer("state=inactive", "state=active", "=no", "=yes").Replace(status)
		}
		if c.Name == system.QuotaDisable().Name {
			status = strings.NewReplacer("state=active", "state=inactive", "=yes", "=no").Replace(status)
		}
		fake.Responses = map[string]system.FakeResponse{system.QuotaStatus().Name: {Result: system.Result{Stdout: []byte(status)}}}
	}
	e.p.System = fake
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")

	_, body := e.get(t, "/admin/settings/resources")
	if !strings.Contains(body, `data-disk-quota="inactive"`) || !strings.Contains(body, "data-disk-quota-enable") || strings.Contains(body, "data-disk-quota-disable") ||
		!strings.Contains(body, `data-disk-quota-target>/<`) {
		t.Fatalf("carte inactive :\n%s", body)
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]

	if r, _ := e.postForm(t, "/admin/settings/resources/quota", url.Values{"_token": {tok}, "action": {"enable"}}); r.StatusCode != http.StatusFound {
		t.Fatalf("activation : %d", r.StatusCode)
	}
	_, body = e.get(t, "/admin/settings/resources")
	if !strings.Contains(body, `data-disk-quota="active"`) || !strings.Contains(body, "Disk quotas are active on /; the disk limits of 0 site(s) have been applied.") || !strings.Contains(body, "data-disk-quota-disable") ||
		strings.Contains(body, "data-disk-quota-enable") || eventCount(e, EventDiskQuotaEnable) != 1 {
		t.Fatalf("après activation :\n%s", body)
	}
	if !slices.Contains(fake.Names(), system.QuotaEnable().Name) {
		t.Fatalf("activation non lancée : %q", fake.Names())
	}

	e.postForm(t, "/admin/settings/resources/quota", url.Values{"_token": {tok}, "action": {"disable"}})
	if _, body = e.get(t, "/admin/settings/resources"); !strings.Contains(body, `data-disk-quota="inactive"`) || eventCount(e, EventDiskQuotaDisable) != 1 {
		t.Fatalf("après désactivation :\n%s", body)
	}

	// Action inconnue ou jeton faux : rien de lancé.
	fake.Calls = nil
	e.postForm(t, "/admin/settings/resources/quota", url.Values{"_token": {tok}, "action": {"format"}})
	if r, _ := e.postForm(t, "/admin/settings/resources/quota", url.Values{"_token": {"faux"}, "action": {"enable"}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("jeton faux : %d", r.StatusCode)
	}
	for _, n := range fake.Names() {
		if n == system.QuotaEnable().Name || n == system.QuotaDisable().Name {
			t.Fatalf("%q lancé", n)
		}
	}

	// Échec de l'activation : message, pas d'événement.
	fake.OnRun = nil
	fake.Responses = map[string]system.FakeResponse{
		system.QuotaStatus().Name: {Result: system.Result{Stdout: []byte(status)}},
		system.QuotaEnable().Name: {Err: errors.New("quotacheck : code 1")},
	}
	e.postForm(t, "/admin/settings/resources/quota", url.Values{"_token": {tok}, "action": {"enable"}})
	if _, body = e.get(t, "/admin/settings/resources"); !strings.Contains(body, "quotacheck : code 1") || eventCount(e, EventDiskQuotaEnable) != 1 {
		t.Fatalf("échec de l'activation :\n%s", body)
	}

	// xfs : raison affichée, aucun bouton.
	fake.Responses = map[string]system.FakeResponse{system.QuotaStatus().Name: {Result: system.Result{Stdout: []byte("state=unsupported\nreason=fstype\ntarget=/home\nsource=/dev/sdb1\nfstype=xfs\n")}}}
	_, body = e.get(t, "/admin/settings/resources")
	if !strings.Contains(body, `data-disk-quota-reason="fstype"`) || !strings.Contains(body, "uses xfs") || strings.Contains(body, "data-disk-quota-enable") || strings.Contains(body, "data-disk-quota-disable") {
		t.Fatalf("xfs :\n%s", body)
	}
	// État illisible : message, aucun bouton.
	fake.Responses = map[string]system.FakeResponse{system.QuotaStatus().Name: {Err: errors.New("sudo")}}
	_, body = e.get(t, "/admin/settings/resources")
	if !strings.Contains(body, "data-disk-quota-error") || strings.Contains(body, "data-disk-quota-enable") {
		t.Fatalf("état illisible :\n%s", body)
	}
}

// G-301 (lot Q2) : seuil de disque d'un site saisi dans l'onglet, posé par « w3panel-root
// quota set », limite dure affichée ; quotas inactifs : avertissement ; activation : seuils
// enregistrés posés ; formulaire sans le champ disque refusé.
func TestAdminResourcesDiskLimit(t *testing.T) {
	e := setup(t)
	status := "state=inactive\ntarget=/\nsource=/dev/sda1\nfstype=ext4\nfstab=no\nmounted=no\non=no\n"
	fake := &system.Fake{}
	fake.OnRun = func(c system.Cmd) {
		if c.Name == system.QuotaEnable().Name {
			status = strings.NewReplacer("state=inactive", "state=active", "=no", "=yes").Replace(status)
		}
		fake.Responses = map[string]system.FakeResponse{system.QuotaStatus().Name: {Result: system.Result{Stdout: []byte(status)}}}
	}
	e.p.System = fake
	e.seedSite(t) // www.example.test (compte example)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/admin/settings/resources")
	if !strings.Contains(body, `id="resources_default_disk" name="disk" value="0"`) || strings.Contains(body, "data-disk-quota-not-enforced") {
		t.Fatalf("onglet :\n%s", body)
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	quotaCalls := func() []string {
		var out []string
		for _, c := range fake.Snapshot() {
			if len(c.Args) > 1 && c.Args[1] == "set" {
				out = append(out, strings.Join(c.Args, " "))
			}
		}
		return out
	}

	fake.Calls = nil
	e.postForm(t, "/admin/settings/resources/site/www.example.test", url.Values{"_token": {tok}, "memory": {"1"}, "cpu": {"100"}, "tasks": {"200"}, "disk": {"5"}})
	if got := quotaCalls(); !slices.Equal(got, []string{"quota set example 5120"}) {
		t.Fatalf("seuil : %q", got)
	}
	_, body = e.get(t, "/admin/settings/resources")
	if !strings.Contains(body, `name="disk" value="5"`) || !strings.Contains(body, `data-disk-hard="5.5"`) || !strings.Contains(body, "Hard limit: 5.5 GB") || !strings.Contains(body, "data-disk-quota-not-enforced") || !strings.Contains(body, "1 site(s) have a disk limit") {
		t.Fatalf("après le seuil :\n%s", body)
	}
	// Formulaire sans le champ disque : refusé, seuil gardé.
	fake.Calls = nil
	e.postForm(t, "/admin/settings/resources/site/www.example.test", url.Values{"_token": {tok}, "memory": {"1"}, "cpu": {"100"}, "tasks": {"200"}})
	if len(quotaCalls()) != 0 {
		t.Fatalf("seuil changé sans champ : %q", quotaCalls())
	}
	var disk int
	e.p.DB.QueryRow(`SELECT disk_mb FROM w3panel_site_limits`).Scan(&disk)
	if disk != 5120 {
		t.Fatalf("seuil en base : %d", disk)
	}
	// Activation : seuil enregistré posé.
	fake.Calls = nil
	e.postForm(t, "/admin/settings/resources/quota", url.Values{"_token": {tok}, "action": {"enable"}})
	if got := quotaCalls(); !slices.Equal(got, []string{"quota set example 5120"}) {
		t.Fatalf("réapplication : %q", got)
	}
	if _, body = e.get(t, "/admin/settings/resources"); !strings.Contains(body, "the disk limits of 1 site(s) have been applied") || strings.Contains(body, "data-disk-quota-not-enforced") {
		t.Fatalf("après activation :\n%s", body)
	}
}

// Mémoire et disque saisis en Go (29 nov. 2026) : décimales, virgule, arrondi au Mio ; refus
// au-delà du maximum, négatif ou illisible ; sous les minimums (0,125 Go de mémoire, 0,25 Go de
// disque), refus par la validation des limites.
func TestParseGB(t *testing.T) {
	for _, c := range []struct {
		in   string
		want int
		ok   bool
	}{
		{"0", 0, true}, {"1", 1024, true}, {" 1.5 ", 1536, true}, {"1,5", 1536, true}, {"0.25", 256, true}, {"0.125", 128, true},
		{"0.29296875", 300, true}, {"16384", 16777216, true},
		{"16385", 0, false}, {"-1", 0, false}, {"", 0, false}, {"1 Go", 0, false}, {"NaN", 0, false},
	} {
		got, ok := parseGB(c.in, siteops.MaxDiskMiB)
		if got != c.want || ok != c.ok {
			t.Errorf("parseGB(%q) = %d, %v ; attendu %d, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	if _, ok := parseGB("1025", siteops.MaxMemoryMiB); ok {
		t.Error("mémoire au-delà de 1024 Go acceptée")
	}
	// Une limite de 300 Mio posée par la CLI revient telle quelle d'un formulaire non modifié.
	if mib, _ := parseGB(gb(300, true), siteops.MaxDiskMiB); mib != 300 {
		t.Errorf("aller-retour de 300 Mio : %d", mib)
	}
	if gb(1126, false) != "1.1" || gb(5632, false) != "5.5" || gb(0, true) != "0" {
		t.Errorf("affichage : %s %s %s", gb(1126, false), gb(5632, false), gb(0, true))
	}
	for _, form := range []string{
		"memory=0.5&cpu=50&tasks=100&disk=0.1", // disque sous 0,25 Go
		"memory=0.1&cpu=50&tasks=100&disk=0",   // mémoire sous 0,125 Go
		"memory=512&cpu=50&tasks=100&disk=0",   // 512 Go de mémoire : accepté (sous 1024 Go)
	} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_, ok := parseLimits(r)
		if want := strings.HasPrefix(form, "memory=512"); ok != want {
			t.Errorf("%s : accepté %v", form, ok)
		}
	}
	// Le message du panneau donne la mémoire et le disque en Go.
	if !strings.Contains(limitsFormError, "memory 0.125 to 1024 GB") || !strings.Contains(limitsFormError, "disk 0 (unlimited) or 0.25 to 16384 GB") {
		t.Errorf("message : %s", limitsFormError)
	}
}

// ARC-17 (audit du 3 déc. 2026) : plafond de connexions des utilisateurs SQL, 30 par défaut,
// réglé dans l'onglet et appliqué aussitôt à tous les utilisateurs existants ; hors bornes refusé.
func TestAdminResourcesDatabaseConnections(t *testing.T) {
	e := setup(t)
	e.p.System = &system.Fake{}
	c, _ := secret.New([]byte("app-secret"))
	la := &connLimitAdmin{}
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) { return la, nil }}
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	resp, body := e.get(t, "/admin/settings/resources")
	if resp.StatusCode != 200 || !strings.Contains(body, `id="resources_database_connections" name="connections" value="30"`) {
		t.Fatalf("carte des connexions : %d\n%s", resp.StatusCode, body)
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	for _, bad := range []string{"-1", "x", "10001"} {
		e.postForm(t, "/admin/settings/resources/database-connections", url.Values{"_token": {tok}, "connections": {bad}})
		if n := e.p.Databases.MaxUserConnections(t.Context()); n != 30 {
			t.Fatalf("%s accepté : %d", bad, n)
		}
	}
	if r, _ := e.postForm(t, "/admin/settings/resources/database-connections", url.Values{"_token": {tok}, "connections": {"50"}}); r.StatusCode != http.StatusFound {
		t.Fatalf("enregistrement : %d", r.StatusCode)
	}
	if n := e.p.Databases.MaxUserConnections(t.Context()); n != 50 || eventCount(e, EventDatabaseConnections) != 1 {
		t.Fatalf("plafond : %d", n)
	}
	if r, _ := e.postForm(t, "/admin/settings/resources/database-connections", url.Values{"_token": {"faux"}, "connections": {"5"}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("sans jeton : %d", r.StatusCode)
	}
}

// connLimitAdmin : moteur SQL factice qui sait plafonner les connexions.
type connLimitAdmin struct{ max int }

func (a *connLimitAdmin) HasDatabase(context.Context, string) (bool, error) { return false, nil }
func (a *connLimitAdmin) CreateDatabase(context.Context, string) error      { return nil }
func (a *connLimitAdmin) DropDatabase(context.Context, string) error        { return nil }
func (a *connLimitAdmin) CreateUser(context.Context, string, string, string, string) error {
	return nil
}
func (a *connLimitAdmin) DropUser(context.Context, string, string) error { return nil }
func (a *connLimitAdmin) SuspendUser(context.Context, string) error      { return nil }
func (a *connLimitAdmin) ReplaceUser(context.Context, string, string, string, string) error {
	return nil
}
func (a *connLimitAdmin) Close() error                                            { return nil }
func (a *connLimitAdmin) SetMaxUserConnections(n int)                             { a.max = n }
func (a *connLimitAdmin) LimitUserConnections(context.Context, string, int) error { return nil }
