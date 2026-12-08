package appversions

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/system"
)

// Sorties réelles de « dpkg-query -W » et d'« apt-cache policy », relevées le 20 nov. 2026 sur
// les deux VM d'essai (W3Panel 0.5.0, Debian 13 et Ubuntu 26.04), sous le compte du panneau.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// service : relevé sur un faux système, fichiers lus dans un dossier temporaire.
func service(t *testing.T, system_ string, policy string) (*Service, *system.Fake) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	osRelease := "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n"
	if system_ == "ubuntu" {
		osRelease = "PRETTY_NAME=\"Ubuntu 26.04 LTS\"\nID=ubuntu\nVERSION_ID=\"26.04\"\n"
	}
	run := &system.Fake{Responses: map[string]system.FakeResponse{
		"dpkg-query":       {Result: system.Result{Stdout: []byte(fixture(t, "dpkg-"+system_+".txt"))}},
		"apt-cache policy": {Result: system.Result{Stdout: []byte(policy)}},
	}}
	stamp := write("update-success-stamp", "")
	when := time.Date(2026, 11, 20, 3, 0, 0, 0, time.UTC)
	if err := os.Chtimes(stamp, when, when); err != nil {
		t.Fatal(err)
	}
	return &Service{Run: run, PanelVersion: "0.5.0",
		OSRelease:   write("os-release", osRelease),
		WAFVersions: write("VERSIONS", "CRS_VERSION=4.30.0\nWORDPRESS_PLUGIN_VERSION=1.2.0\n"),
		Adminer:     write("adminer.php", "<?php\n/** Adminer - Compact database management\n* @version 6.3.0\n*/\n"),
		UpdateStamp: stamp, ListsDir: dir}, run
}

func rowsByName(inv Inventory) map[string]Row {
	m := map[string]Row{}
	for _, r := range inv.Rows {
		m[r.Name] = r
	}
	return m
}

// Relevé complet sur les deux systèmes : une ligne par application installée, dans l'ordre du
// tableau, avec le dépôt reconnu ; rien n'est annoncé quand la version candidate est
// l'installée ; un paquet absent (PostgreSQL) ou seulement « rc » n'a pas de ligne.
func TestListBothSystems(t *testing.T) {
	for _, tc := range []struct {
		system, pretty, distro, nginx, nginxOrigin, mariadbHost string
	}{
		{"debian", "Debian GNU/Linux 13 (trixie)", "Debian", "1.26.3-3+deb13u11", "trixie-security/main", "dlm.mariadb.com"},
		{"ubuntu", "Ubuntu 26.04 LTS", "Ubuntu", "1.28.3-2ubuntu1.13", "resolute-updates/main", "dlm.mariadb.com"},
	} {
		t.Run(tc.system, func(t *testing.T) {
			s, run := service(t, tc.system, fixture(t, "policy-"+tc.system+".txt"))
			inv, err := s.List(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, r := range inv.Rows {
				names = append(names, r.Name)
				if r.UpdateAvailable || r.Command != "" || r.Candidate != "" {
					t.Errorf("%s : mise à jour annoncée sans raison : %+v", r.Name, r)
				}
			}
			want := "W3Panel, nginx, ModSecurity, ModSecurity (nginx), PHP 8.1, PHP 8.2, PHP 8.3, PHP 8.4, PHP 8.5, MariaDB, Redis, ProFTPD, UFW, rclone, OWASP CRS, Adminer"
			if got := strings.Join(names, ", "); got != want {
				t.Fatalf("lignes :\n%s\nattendu :\n%s", got, want)
			}
			rows := rowsByName(inv)
			for name, want := range map[string]Row{
				"W3Panel":     {Package: "w3panel", Repository: "W3Panel package", Version: "0.5.0"},
				"nginx":       {Package: "nginx", Repository: tc.distro, Origin: tc.nginxOrigin, Version: tc.nginx},
				"PHP 8.3":     {Package: "php8.3-fpm", Repository: "Sury", Origin: "packages.sury.org", Version: rows["PHP 8.3"].Version},
				"MariaDB":     {Package: "mariadb-server", Repository: "MariaDB", Origin: tc.mariadbHost, Version: rows["MariaDB"].Version},
				"Redis":       {Package: "redis-server", Repository: "Redis", Origin: "packages.redis.io", Version: rows["Redis"].Version},
				"OWASP CRS":   {Repository: "W3Panel package", Version: "4.30.0", Bundled: true},
				"Adminer":     {Repository: "W3Panel package", Version: "6.3.0", Bundled: true},
				"ModSecurity": {Package: "libmodsecurity3t64", Repository: tc.distro, Origin: rows["ModSecurity"].Origin, Version: rows["ModSecurity"].Version},
			} {
				want.Name = name
				if rows[name] != want {
					t.Errorf("%s :\n%+v\nattendu :\n%+v", name, rows[name], want)
				}
			}
			if !strings.HasPrefix(rows["PHP 8.3"].Version, "8.3.37-2+debsuryorg") || !strings.HasPrefix(rows["MariaDB"].Version, "1:11.8.10+maria~") {
				t.Errorf("versions : %q, %q", rows["PHP 8.3"].Version, rows["MariaDB"].Version)
			}
			if inv.System != tc.pretty || !inv.ListsUpdatedAt.Equal(time.Date(2026, 11, 20, 3, 0, 0, 0, time.UTC)) {
				t.Errorf("système %q, listes %v", inv.System, inv.ListsUpdatedAt)
			}
			// Lecture seule, sous l'identité du panneau : deux commandes, jamais en root.
			calls := run.Snapshot()
			if len(calls) != 2 || calls[0].Program != system.ProgDpkgQuery || calls[1].Program != system.ProgAptCache || calls[0].As != system.AsPanel || calls[1].As != system.AsPanel {
				t.Fatalf("commandes : %+v", calls)
			}
			// apt-cache ne reçoit que les paquets de référence installés (ni postgresql, ni php8.30-faux).
			if got := strings.Join(calls[1].Args, " "); got != "policy -- nginx libmodsecurity3t64 libnginx-mod-http-modsecurity php8.1-fpm php8.2-fpm php8.3-fpm php8.4-fpm php8.5-fpm mariadb-server redis-server proftpd-core ufw rclone" {
				t.Errorf("apt-cache : %s", got)
			}
		})
	}
}

// Mise à jour disponible : la version candidate diffère de l'installée. La commande ne met à
// jour que des paquets déjà installés ; pour PHP, tous ceux de la version (les extensions ont
// leurs propres numéros), sans ceux d'une autre version au nom voisin.
func TestUpdateAvailable(t *testing.T) {
	policy := fixture(t, "policy-debian.txt")
	policy = strings.Replace(policy, "php8.3-fpm:\n  Installed: 8.3.37-2+debsuryorg13.1+php+1\n  Candidate: 8.3.37-2+debsuryorg13.1+php+1", "php8.3-fpm:\n  Installed: 8.3.37-2+debsuryorg13.1+php+1\n  Candidate: 8.3.38-1+debsuryorg13.1+php+1", 1)
	policy = strings.Replace(policy, "nginx:\n  Installed: 1.26.3-3+deb13u11\n  Candidate: 1.26.3-3+deb13u11", "nginx:\n  Installed: 1.26.3-3+deb13u11\n  Candidate: 1.26.3-3+deb13u12", 1)
	if strings.Count(policy, "8.3.38-1") != 1 || strings.Count(policy, "deb13u12") != 1 {
		t.Fatal("données d'essai : remplacement manqué")
	}
	s, _ := service(t, "debian", policy)
	s.PanelUpdate, s.PanelUpdateCommand = "0.5.1", "curl -fsSL https://exemple.test/release/install | sudo bash -s -- --update"
	inv, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rows := rowsByName(inv)
	for name, want := range map[string][2]string{
		"nginx":   {"1.26.3-3+deb13u12", "sudo apt-get install --only-upgrade nginx"},
		"PHP 8.3": {"8.3.38-1+debsuryorg13.1+php+1", "sudo apt-get install --only-upgrade php8.3-cli php8.3-fpm php8.3-mysql php8.3-redis"},
		"W3Panel": {"0.5.1", "curl -fsSL https://exemple.test/release/install | sudo bash -s -- --update"},
	} {
		r := rows[name]
		if !r.UpdateAvailable || r.Candidate != want[0] || r.Command != want[1] {
			t.Errorf("%s : %+v", name, r)
		}
	}
	updates := 0
	for _, r := range inv.Rows {
		if r.UpdateAvailable {
			updates++
		}
	}
	if updates != 3 || rows["PHP 8.2"].UpdateAvailable || rows["OWASP CRS"].UpdateAvailable {
		t.Errorf("%d mises à jour annoncées", updates)
	}
}

// Échec de dpkg-query ou d'apt-cache : erreur renvoyée, aucun tableau à moitié rempli.
func TestListErrors(t *testing.T) {
	for _, failing := range []string{"dpkg-query", "apt-cache policy"} {
		s, run := service(t, "debian", fixture(t, "policy-debian.txt"))
		run.Responses[failing] = system.FakeResponse{Err: errors.New("panne")}
		if inv, err := s.List(context.Background()); err == nil || len(inv.Rows) != 0 {
			t.Errorf("%s en panne : %v, %d lignes", failing, err, len(inv.Rows))
		}
	}
}

// Serveur sans les fichiers du paquet (développement) ni aucun paquet suivi : la ligne de
// W3Panel seule, aucun appel à apt-cache.
func TestListEmptyServer(t *testing.T) {
	run := &system.Fake{Responses: map[string]system.FakeResponse{"dpkg-query": {Result: system.Result{Stdout: []byte("bash\t5.2\tii \n")}}}}
	missing := filepath.Join(t.TempDir(), "absent")
	s := &Service{Run: run, PanelVersion: "0.5.0", OSRelease: missing, WAFVersions: missing, Adminer: missing, UpdateStamp: missing, ListsDir: missing}
	inv, err := s.List(context.Background())
	if err != nil || len(inv.Rows) != 1 || inv.Rows[0].Name != "W3Panel" || inv.System != "" || !inv.ListsUpdatedAt.IsZero() || len(run.Snapshot()) != 1 {
		t.Fatalf("%v, %+v, %d commandes", err, inv, len(run.Snapshot()))
	}
}

func TestParsePolicy(t *testing.T) {
	p := ParsePolicy(fixture(t, "policy-ubuntu.txt"))
	// Paquet installé publié par deux dépôts de la distribution, puis une version plus ancienne.
	if got := p["nginx"]; got.Installed != "1.28.3-2ubuntu1.13" || got.Candidate != "1.28.3-2ubuntu1.13" ||
		strings.Join(got.InstalledOrigins, " | ") != "http://nova.clouds.archive.ubuntu.com/ubuntu resolute-updates/main | http://security.ubuntu.com/ubuntu resolute-security/main" {
		t.Errorf("nginx : %+v", got)
	}
	// Paquet connu d'apt mais pas installé : pas de version installée, pas d'origine.
	if got := p["postgresql-18"]; got.Installed != "" || got.Candidate != "18.6-0ubuntu0.26.04.1" || len(got.InstalledOrigins) != 0 {
		t.Errorf("postgresql-18 : %+v", got)
	}
	// Paquet installé depuis un fichier : seule origine, la base de dpkg, qui n'est pas un dépôt.
	if got := p["w3panel"]; got.Installed != "0.5.0" || len(got.InstalledOrigins) != 0 {
		t.Errorf("w3panel : %+v", got)
	}
	// Le dépôt de MariaDB publie la version installée ; celle de la distribution, plus ancienne, ne compte pas.
	if got := p["mariadb-server"]; len(got.InstalledOrigins) != 1 || !strings.HasPrefix(got.InstalledOrigins[0], "https://dlm.mariadb.com/repo/mariadb-server/11.8/repo/ubuntu ") {
		t.Errorf("mariadb-server : %+v", got)
	}
	// Mise à jour disponible : le dépôt ne publie plus la version installée (connue de dpkg
	// seulement) ; l'origine est alors celle de la version candidate.
	upd := ParsePolicy("nginx:\n  Installed: 1.26.3-3+deb13u11\n  Candidate: 1.26.3-3+deb13u12\n  Version table:\n     1.26.3-3+deb13u12 500\n        500 mirror+file:/etc/apt/mirrors/debian-security.list trixie-security/main amd64 Packages\n *** 1.26.3-3+deb13u11 100\n        100 /var/lib/dpkg/status\n     1.26.3-3+deb13u7 500\n        500 mirror+file:/etc/apt/mirrors/debian.list trixie/main amd64 Packages\n")["nginx"]
	if len(upd.InstalledOrigins) != 0 || strings.Join(upd.Origins(), "|") != "mirror+file:/etc/apt/mirrors/debian-security.list trixie-security/main" {
		t.Errorf("mise à jour disponible : %+v", upd)
	}
	if len(ParsePolicy("")) != 0 || len(ParsePolicy("N: Unable to locate package x\n")) != 0 {
		t.Error("sortie vide ou message d'apt pris pour un paquet")
	}
}

func TestParseInstalled(t *testing.T) {
	m := ParseInstalled("nginx\t1.26.3-3\tii \nancien\t1.0\trc \nabsent\t\tun \nligne sans tabulation\n\nphp8.3-fpm\t8.3.37\tii \n")
	if len(m) != 2 || m["nginx"] != "1.26.3-3" || m["php8.3-fpm"] != "8.3.37" {
		t.Errorf("%v", m)
	}
}

// Paquet installé qui n'est plus publié par aucun dépôt : « — », pas la distribution.
func TestRepositoryOf(t *testing.T) {
	if name, detail := repositoryOf(nil, nil, "debian"); name != "—" || detail != "" {
		t.Errorf("%q %q", name, detail)
	}
	if name, detail := repositoryOf([]string{"http://exemple.test/depot stable/main"}, nil, "autre"); name != "Distribution" || detail != "stable/main" {
		t.Errorf("%q %q", name, detail)
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range [][2]string{{"8.1", "8.2"}, {"8.5", "8.10"}, {"9", "18"}, {"8", "8.1"}} {
		if !versionLess(c[0], c[1]) || versionLess(c[1], c[0]) {
			t.Errorf("%s < %s", c[0], c[1])
		}
	}
}
