package panel

import (
	"errors"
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
	"w3panel/internal/appversions"
	"w3panel/internal/system"
)

// Onglet Paramètres > Applications (G-138).

const applicationsDpkg = "nginx\t1.26.3-3+deb13u11\tii \nphp8.3-fpm\t8.3.37-2+debsuryorg13.1+php+1\tii \nphp8.3-cli\t8.3.37-2+debsuryorg13.1+php+1\tii \nmariadb-server\t1:11.8.10+maria~deb13\tii \nw3panel\t0.5.0\tii \n"

const applicationsPolicy = `nginx:
  Installed: 1.26.3-3+deb13u11
  Candidate: 1.26.3-3+deb13u12
  Version table:
     1.26.3-3+deb13u12 500
        500 mirror+file:/etc/apt/mirrors/debian-security.list trixie-security/main amd64 Packages
 *** 1.26.3-3+deb13u11 100
        100 /var/lib/dpkg/status
php8.3-fpm:
  Installed: 8.3.37-2+debsuryorg13.1+php+1
  Candidate: 8.3.37-2+debsuryorg13.1+php+1
  Version table:
 *** 8.3.37-2+debsuryorg13.1+php+1 500
        500 https://packages.sury.org/php trixie/main amd64 Packages
        100 /var/lib/dpkg/status
mariadb-server:
  Installed: 1:11.8.10+maria~deb13
  Candidate: 1:11.8.10+maria~deb13
  Version table:
 *** 1:11.8.10+maria~deb13 500
        500 https://dlm.mariadb.com/repo/mariadb-server/11.8/repo/debian trixie/main amd64 Packages
        100 /var/lib/dpkg/status
`

// applicationsTimer : « systemctl show apt-daily.timer » relevé sur la VM Ubuntu (G-150).
const applicationsTimer = "ActiveState=active\nUnitFileState=enabled\nTimersCalendar={ OnCalendar=*-*-* 06,18:00:00 ; next_elapse=@1795197600 }\nNextElapseUSecRealtime=@1795227867\nLastTriggerUSec=@1795155802\nRandomizedDelayUSec=12h\n"

// applicationsEnv : administrateur connecté, faux système qui répond à dpkg-query, apt-cache,
// systemctl show (minuteur apt-daily) et apt-config.
func applicationsEnv(t *testing.T) (*env, *system.Fake) {
	t.Helper()
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	run := &system.Fake{Responses: map[string]system.FakeResponse{
		"dpkg-query":                     {Result: system.Result{Stdout: []byte(applicationsDpkg)}},
		"apt-cache policy":               {Result: system.Result{Stdout: []byte(applicationsPolicy)}},
		"systemctl show apt-daily.timer": {Result: system.Result{Stdout: []byte(applicationsTimer)}},
		"apt-config periodic":            {Result: system.Result{Stdout: []byte("UPDATE='1'\n")}},
		"apps status":                    {Result: system.Result{Stdout: []byte(`{"operations":[]}`)}},
	}}
	e.p.System = run
	dir := t.TempDir()
	osRelease := filepath.Join(dir, "os-release")
	if err := os.WriteFile(osRelease, []byte("PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Date des listes de paquets présente, comme sur un vrai serveur : sans l'utilisateur passé au
	// gabarit, la page renvoyait une erreur 500, puis la date sortait dans le fuseau du serveur au
	// lieu de celui du compte (VM Debian 13, 20 nov. 2026). Fuseau du compte loin de celui de la
	// machine d'essai, pour que le test ne passe pas par hasard.
	if res, err := e.p.DB.Exec(`UPDATE user SET timezone_id = (SELECT id FROM timezone WHERE name = 'Asia/Tokyo') WHERE user_name = 'admin'`); err != nil {
		t.Fatal(err)
	} else if n, _ := res.RowsAffected(); n != 1 {
		t.Fatal("fuseau du compte d'essai non changé")
	}
	stamp := filepath.Join(dir, "update-success-stamp")
	when := time.Date(2026, 11, 20, 3, 4, 0, 0, time.UTC)
	if err := os.WriteFile(stamp, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(stamp, when, when); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "absent")
	e.p.Applications = &appversions.Service{OSRelease: osRelease, WAFVersions: missing, Adminer: missing, UpdateStamp: stamp, ListsDir: missing}
	e.login(t, "admin", "admin123!")
	return e, run
}

// Le tableau : cinq colonnes, une ligne par application installée, avec le dépôt, la version,
// la mise à jour disponible et la commande à copier ; une application à jour n'a pas d'action.
func TestApplicationsTab(t *testing.T) {
	e, run := applicationsEnv(t)
	resp, body := e.get(t, "/admin/settings/applications")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `href="/admin/settings/applications" aria-current="page"`) {
		t.Fatalf("onglet : %d\n%s", resp.StatusCode, body)
	}
	head := body[strings.Index(body, "<thead>"):strings.Index(body, "</thead>")]
	if strings.Count(head, "<th ") != 6 {
		t.Errorf("colonnes : %s", head)
	}
	for i, col := range []string{"Application", "Repository", "Version", "Update available", "Result", "Action"} {
		if !strings.Contains(head, ">"+col+"</th>") {
			t.Errorf("colonne %d (%s) absente : %s", i+1, col, head)
		}
	}
	row := func(name string) string {
		start := strings.Index(body, `<tr data-application="`+name+`">`)
		if start < 0 {
			t.Fatalf("ligne %q absente :\n%s", name, body)
		}
		return body[start : start+strings.Index(body[start:], "</tr>")]
	}
	nginx := row("nginx")
	for _, want := range []string{">Debian<", "trixie-security/main", "1.26.3-3+deb13u11", "1.26.3-3+deb13u12",
		`data-copy="sudo apt-get install --only-upgrade nginx"`, ">CLI</button>", `aria-label="CLI : Copy the command"`} {
		if !strings.Contains(nginx, want) {
			t.Errorf("nginx : %q absent :\n%s", want, nginx)
		}
	}
	// Versions coupées au premier « + » ou « ~ », version complète dans une info-bulle.
	for _, want := range []string{`data-app-version="1.26.3-3+deb13u11">1.26.3-3<button`, `data-tooltip-target="app-version-`, `data-app-candidate="1.26.3-3+deb13u12">1.26.3-3</span>`, `data-tooltip-target="app-candidate-`, `aria-label="Full version"`} {
		if !strings.Contains(nginx, want) {
			t.Errorf("nginx, version : %q absent :\n%s", want, nginx)
		}
	}
	if !regexp.MustCompile(`id="app-candidate-[0-9]+" role="tooltip"[^>]*>1\.26\.3-3\+deb13u12<`).MatchString(body) {
		t.Error("info-bulle de la version proposée absente")
	}
	if lp := row("W3Panel"); strings.Contains(lp, "data-app-version") {
		t.Errorf("W3Panel : version sans « + » coupée :\n%s", lp)
	}
	php := row("PHP 8.3")
	if !strings.Contains(php, ">Sury<") || !strings.Contains(php, "packages.sury.org") || !strings.Contains(php, "php8.3-fpm") ||
		!strings.Contains(php, "Up to date") || strings.Contains(php, "data-copy") {
		t.Errorf("PHP 8.3 :\n%s", php)
	}
	if mariadb := row("MariaDB"); !strings.Contains(mariadb, ">MariaDB<") || !strings.Contains(mariadb, "dlm.mariadb.com") || strings.Contains(mariadb, "data-copy") {
		t.Errorf("MariaDB :\n%s", mariadb)
	}
	if lp := row("W3Panel"); !strings.Contains(lp, ">W3Panel package<") {
		t.Errorf("W3Panel :\n%s", lp)
	}
	if !strings.Contains(body, `id="applications-updates"`) || !strings.Contains(body, "Updates available: 1") || !strings.Contains(body, "Debian GNU/Linux 13 (trixie)") ||
		!strings.Contains(body, "Package lists updated on Nov 20, 2026 12:04.") { // 03:04 UTC, à Tokyo
		t.Errorf("résumé :\n%s", body[strings.Index(body, `id="applications"`):])
	}
	// Affichage en lecture seule : quatre commandes sous l'identité du panneau (relevé des paquets ;
	// minuteur et option d'apt, G-150) et, en root, la seule lecture de l'état des mises à jour
	// (« w3panel-root apps status », lot M3).
	calls := run.Snapshot()
	if len(calls) != 5 {
		t.Fatalf("commandes : %v", run.Names())
	}
	for _, c := range calls {
		if !readOnlyApplicationsCmd(c) {
			t.Errorf("commande inattendue : %+v", c)
		}
	}
	// Aucun formulaire : nginx n'est pas mis à jour par le panneau (lot M4), PHP 8.3 est à jour.
	// Plus de simulation affichée (G-152). Un POST sur l'onglet lui-même est refusé.
	if strings.Contains(body, `action="/admin/settings/applications`) || strings.Contains(body, "Simulate") {
		t.Error("formulaire « Mettre à jour » ou « Simuler » inattendu")
	}
	if resp, _ := e.postForm(t, "/admin/settings/applications", nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST : %d", resp.StatusCode)
	}
}

// dpkg-query en panne : la page s'affiche avec un message, sans tableau à moitié rempli.
func TestApplicationsTabFailure(t *testing.T) {
	e, run := applicationsEnv(t)
	run.Responses["dpkg-query"] = system.FakeResponse{Err: errors.New("panne")}
	resp, body := e.get(t, "/admin/settings/applications")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "could not be listed") || strings.Contains(body, "data-application=") {
		t.Fatalf("%d\n%s", resp.StatusCode, body)
	}
}

// L'onglet est dans la barre des paramètres, juste après « General ».
func TestApplicationsTabInSettingsNav(t *testing.T) {
	e, _ := applicationsEnv(t)
	_, body := e.get(t, "/admin/settings/ssh")
	general, apps, db := strings.Index(body, `>General</a>`), strings.Index(body, `href="/admin/settings/applications"`), strings.Index(body, `>Database Servers</a>`)
	if general < 0 || apps < general || db < apps {
		t.Fatalf("ordre des onglets : %d %d %d", general, apps, db)
	}
}

// applicationsSimulation : simulation de nginx (« apt-get -s »).
const applicationsSimulation = "Inst nginx [1.26.3-3+deb13u11] (1.26.3-3+deb13u12 Debian-Security:13/stable-security [amd64])\n" +
	"Inst nginx-common [1.26.3-3+deb13u11] (1.26.3-3+deb13u12 Debian-Security:13/stable-security [all])\n"

// readOnlyApplicationsCmd : commande de lecture de l'onglet (relevé sous l'identité du panneau,
// ou « w3panel-root apps status » en root, exactement).
func readOnlyApplicationsCmd(c system.Cmd) bool {
	if c.As == system.AsRoot {
		return c.Program == system.ProgRoot && slices.Equal(c.Args, []string{"apps", "status"})
	}
	return c.As == system.AsPanel && (c.Program == system.ProgDpkgQuery || c.Program == system.ProgAptCache || c.Program == system.ProgSystemctl || c.Program == system.ProgAptConfig)
}

// G-152 : la simulation n'est plus affichée ; l'ancienne adresse ne lance rien.
func TestApplicationSimulateRemoved(t *testing.T) {
	e, run := applicationsEnv(t)
	run.Responses["apt-get simulation"] = system.FakeResponse{Result: system.Result{Stdout: []byte(applicationsSimulation)}}
	run.Calls = nil
	if resp, _ := e.postForm(t, "/admin/settings/applications/simulate", url.Values{"package": {"nginx"}}); resp.StatusCode == http.StatusOK {
		t.Errorf("simulation encore ouverte : %d", resp.StatusCode)
	}
	for _, c := range run.Snapshot() {
		if c.Program == system.ProgAptGet {
			t.Fatal("apt-get lancé")
		}
	}
}

// G-150 : le panneau ne lance pas « apt-get update » ; l'onglet montre le minuteur apt-daily et
// APT::Periodic::Update-Package-Lists, et avertit quand les listes ont plus de 48 h ou que le
// minuteur ne les rafraîchit plus. Dates dans le fuseau du compte (Tokyo).
func TestApplicationsListsRefresh(t *testing.T) {
	stamp := time.Date(2026, 11, 20, 3, 4, 0, 0, time.UTC) // date des listes posée par applicationsEnv
	section := func(t *testing.T, body string) string {
		start := strings.Index(body, `id="lists-refresh"`)
		if start < 0 {
			t.Fatalf("carte du minuteur absente :\n%s", body)
		}
		return body[start : start+strings.Index(body[start:], "</section>")]
	}

	t.Run("minuteur actif, listes récentes", func(t *testing.T) {
		e, _ := applicationsEnv(t)
		e.p.Now = func() time.Time { return stamp.Add(47 * time.Hour) }
		_, body := e.get(t, "/admin/settings/applications")
		card := section(t, body)
		for _, want := range []string{`data-lists-timer="active"`, ">Active<", "started at boot", "*-*-* 06,18:00:00", "(plus a random delay of up to 12h)",
			"Nov 20, 2026 15:23", // dernier passage : 06:23:22 UTC, à Tokyo
			"Nov 21, 2026 11:24", // prochain : 02:24:27 UTC
			`data-lists-periodic="1"`, "Every day", "Updated on Nov 20, 2026 12:04.", "sudo apt-get update"} {
			if !strings.Contains(card, want) {
				t.Errorf("%q absent :\n%s", want, card)
			}
		}
		if strings.Contains(body, "data-lists-warning") || strings.Contains(card, "More than 48 hours old") {
			t.Error("avertissement sur des listes de moins de 48 h")
		}
	})

	t.Run("listes de plus de 48 h", func(t *testing.T) {
		e, _ := applicationsEnv(t)
		e.p.Now = func() time.Time { return stamp.Add(49 * time.Hour) }
		_, body := e.get(t, "/admin/settings/applications")
		if !strings.Contains(body, "data-lists-stale") || !strings.Contains(body, "The package lists have not been updated for more than 48 hours") ||
			!strings.Contains(section(t, body), "More than 48 hours old") {
			t.Errorf("avertissement absent :\n%s", body)
		}
		warn := body[strings.Index(body, "data-lists-warning"):]
		warn = warn[:strings.Index(warn, "</div>")]
		if !strings.Contains(warn, "<code class=\"font-mono text-xs\">sudo apt-get update</code>") || strings.Contains(warn, "data-lists-timer-off") || strings.Contains(warn, "data-lists-periodic-off") {
			t.Errorf("avertissement :\n%s", warn)
		}
	})

	t.Run("minuteur arrêté et option à 0", func(t *testing.T) {
		e, run := applicationsEnv(t)
		e.p.Now = func() time.Time { return stamp.Add(time.Hour) }
		run.Responses["systemctl show apt-daily.timer"] = system.FakeResponse{Result: system.Result{Stdout: []byte("ActiveState=inactive\nUnitFileState=disabled\nLastTriggerUSec=@1795155802\nNextElapseUSecRealtime=\n")}}
		run.Responses["apt-config periodic"] = system.FakeResponse{Result: system.Result{Stdout: []byte("UPDATE='0'\n")}}
		_, body := e.get(t, "/admin/settings/applications")
		for _, want := range []string{"data-lists-warning", "data-lists-timer-off", "The apt-daily.timer timer is not active", "sudo systemctl enable --now apt-daily.timer",
			"data-lists-periodic-off", `data-lists-timer="inactive"`, ">Stopped<", "not started at boot", `data-lists-periodic="0"`, ">Disabled<"} {
			if !strings.Contains(body, want) {
				t.Errorf("%q absent", want)
			}
		}
		if strings.Contains(body, "data-lists-stale") || strings.Contains(body, "systemctl unmask") {
			t.Error("listes récentes annoncées vieilles, ou « unmask » pour un minuteur seulement arrêté")
		}
	})

	t.Run("minuteur masqué ou absent", func(t *testing.T) {
		for state, want := range map[string]string{"masked": "sudo systemctl unmask apt-daily.timer", "": "The apt-daily.timer timer is not installed"} {
			e, run := applicationsEnv(t)
			e.p.Now = func() time.Time { return stamp.Add(time.Hour) }
			run.Responses["systemctl show apt-daily.timer"] = system.FakeResponse{Result: system.Result{Stdout: []byte("ActiveState=inactive\nUnitFileState=" + state + "\n")}}
			_, body := e.get(t, "/admin/settings/applications")
			if !strings.Contains(body, want) || !strings.Contains(body, "data-lists-warning") {
				t.Errorf("%q : %q absent", state, want)
			}
		}
	})

	t.Run("lecture impossible", func(t *testing.T) {
		e, run := applicationsEnv(t)
		e.p.Now = func() time.Time { return stamp.Add(time.Hour) }
		run.Responses["systemctl show apt-daily.timer"] = system.FakeResponse{Err: errors.New("dbus")}
		run.Responses["apt-config periodic"] = system.FakeResponse{Err: errors.New("absent")}
		resp, body := e.get(t, "/admin/settings/applications")
		card := section(t, body)
		if resp.StatusCode != http.StatusOK || !strings.Contains(card, `data-lists-timer="unknown"`) || strings.Count(card, "Unknown") != 2 || strings.Contains(body, "data-lists-warning") {
			t.Errorf("%d :\n%s", resp.StatusCode, card)
		}
	})
}

func TestShortVersion(t *testing.T) {
	for v, want := range map[string]string{"8.5.13-2+debsuryorg13.1+php+1": "8.5.13-2", "8.4.28-2+0~deb.sury.org.1+ubuntu26.04": "8.4.28-2",
		"1:11.8.10+maria~deb13": "1:11.8.10", "6:8.10.2-1rl1~trixie1": "6:8.10.2-1rl1", "1.26.3-3+deb13u11": "1.26.3-3", "0.5.3": "", "": "", "+x": ""} {
		if got := shortVersion(v); got != want {
			t.Errorf("shortVersion(%q) = %q, attendu %q", v, got, want)
		}
	}
}
