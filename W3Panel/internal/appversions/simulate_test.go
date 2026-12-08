package appversions

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// Lot M1 de docs/todo_mise-a-jour-applications.md : simulation d'une mise à jour, sans root.

// Sorties réelles d'« apt-get -s » relevées sous le compte du panneau sur les VM du 20 nov. 2026 :
// nginx (Ubuntu 26.04, dépôt de sécurité) et PHP 8.5 (Debian 13, Sury), puis un exemple fabriqué
// avec un paquet nouveau et un paquet retiré.
func TestParseSimulation(t *testing.T) {
	up, added, removed := ParseSimulation(fixture(t, "simulate-ubuntu-nginx.txt"))
	if len(up) != 2 || len(added) != 0 || len(removed) != 0 {
		t.Fatalf("nginx : %v %v %v", up, added, removed)
	}
	if up[0] != (PackageChange{Name: "nginx", Current: "1.28.3-2ubuntu1.13", New: "1.28.3-2ubuntu1.14", Origin: "Ubuntu:26.04/resolute-security"}) || up[1].Name != "nginx-common" {
		t.Fatalf("nginx : %+v", up)
	}
	up, added, removed = ParseSimulation(fixture(t, "simulate-debian-php85.txt"))
	if len(up) != 13 || len(added) != 0 || len(removed) != 0 || up[0].Current != "8.5.13-2+0~deb.sury.org.1+debian13" || up[0].New != "8.5.13-2+debsuryorg13.1+php+1" || up[0].Origin != "trixie" {
		t.Fatalf("PHP 8.5 : %d %+v", len(up), up[:1])
	}
	if up, added, removed = ParseSimulation(fixture(t, "simulate-debian-mariadb-uptodate.txt")); len(up)+len(added)+len(removed) != 0 {
		t.Fatalf("MariaDB à jour : %v %v %v", up, added, removed)
	}
	up, added, removed = ParseSimulation(fixture(t, "simulate-new-and-removed.txt"))
	if len(up) != 2 || len(added) != 1 || len(removed) != 1 || added[0] != (PackageChange{Name: "libfoo2", New: "2.0-1", Origin: "packages.sury.org:13/trixie"}) || removed[0] != (PackageChange{Name: "libfoo1", Current: "1.0-1"}) {
		t.Fatalf("nouveau et retiré : %v %v %v", up, added, removed)
	}
}

// Empreinte : indépendante de l'ordre des lignes d'apt, change dès qu'une version, un paquet ou
// l'application change.
func TestFingerprint(t *testing.T) {
	a := []PackageChange{{Name: "nginx", Current: "1", New: "2"}, {Name: "nginx-common", Current: "1", New: "2"}}
	b := []PackageChange{a[1], a[0]}
	f := Fingerprint("nginx", a, nil, nil)
	if len(f) != 64 || f != Fingerprint("nginx", b, nil, nil) {
		t.Fatal("empreinte dépendante de l'ordre")
	}
	for name, other := range map[string]string{
		"version":     Fingerprint("nginx", []PackageChange{{Name: "nginx", Current: "1", New: "3"}, a[1]}, nil, nil),
		"application": Fingerprint("php8.4-fpm", a, nil, nil),
		"ajout":       Fingerprint("nginx", a, []PackageChange{{Name: "libx", New: "1"}}, nil),
		"retrait":     Fingerprint("nginx", a, nil, []PackageChange{{Name: "libx", Current: "1"}}),
	} {
		if other == f {
			t.Errorf("%s : même empreinte", name)
		}
	}
}

// simulateService : relevé Debian, simulation et apt-cache policy simulés.
func simulateService(t *testing.T, simulation, policy string) (*Service, *system.Fake) {
	t.Helper()
	s, run := service(t, "debian", policy)
	run.Responses["apt-get simulation"] = system.FakeResponse{Result: system.Result{Stdout: []byte(simulation)}}
	s.AptArchives = t.TempDir()
	return s, run
}

// Simulate : les paquets passés à apt sont calculés par le panneau d'après les paquets installés
// (tous ceux de PHP 8.3, pas ceux de « php8.30-faux »), jamais reçus du navigateur ; effet,
// niveau de risque et retour arrière. La sortie d'apt est celle de PHP 8.5 sur la VM Debian.
func TestSimulate(t *testing.T) {
	policy := "php8.5-zip:\n  Installed: 8.5.13-2+0~deb.sury.org.1+debian13\n  Candidate: 8.5.13-2+debsuryorg13.1+php+1\n  Version table:\n" +
		"     8.5.13-2+debsuryorg13.1+php+1 500\n        500 https://packages.sury.org/php trixie/main amd64 Packages\n" +
		" *** 8.5.13-2+0~deb.sury.org.1+debian13 100\n        100 /var/lib/dpkg/status\n"
	s, run := simulateService(t, fixture(t, "simulate-debian-php85.txt"), policy)
	sim, err := s.Simulate(context.Background(), "php8.3-fpm")
	if err != nil {
		t.Fatal(err)
	}
	if sim.Application != "PHP 8.3" || sim.Package != "php8.3-fpm" || len(sim.Upgraded) != 13 || sim.Refused() || sim.Empty() || sim.Risk != RiskLow || sim.Database || sim.Effect != effectPHP {
		t.Fatalf("%+v", sim)
	}
	var args string
	for _, c := range run.Snapshot() {
		if c.Name == "apt-get simulation" {
			if c.As != system.AsPanel || c.Args[0] != "-s" {
				t.Fatalf("simulation lancée hors du compte du panneau ou sans -s : %+v", c)
			}
			args = strings.Join(c.Args, " ")
		}
	}
	if !strings.HasSuffix(args, " -- php8.3-cli php8.3-fpm php8.3-mysql php8.3-redis") {
		t.Fatalf("paquets passés à apt : %q", args)
	}
	if sim.Command != "sudo apt-get install --only-upgrade php8.3-cli php8.3-fpm php8.3-mysql php8.3-redis" || sim.Fingerprint != Fingerprint("php8.3-fpm", sim.Upgraded, nil, nil) {
		t.Fatalf("commande ou empreinte : %q %q", sim.Command, sim.Fingerprint)
	}
	// Ancienne version publiée nulle part et absente du cache : retour arrière impossible.
	if sim.Rollback {
		t.Fatal("retour arrière annoncé sans ancienne version disponible")
	}
	// Ancienne version de chaque paquet dans le cache d'apt (« : » écrit « %3a ») : possible.
	for _, c := range sim.Upgraded {
		name := filepath.Join(s.AptArchives, c.Name+"_"+strings.ReplaceAll(c.Current, ":", "%3a")+"_amd64.deb")
		if err := os.WriteFile(name, []byte("deb"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if sim, _ = s.Simulate(context.Background(), "php8.3-fpm"); !sim.Rollback {
		t.Fatal("ancienne version dans le cache d'apt : retour arrière annoncé impossible")
	}
}

// Retour arrière par le dépôt : la version installée y est encore publiée (apt-cache policy).
func TestSimulateRollbackFromRepository(t *testing.T) {
	sim := "Inst nginx [1.26.3-3+deb13u11] (1.26.3-3+deb13u12 Debian-Security:13/stable-security [amd64])\n"
	policy := "nginx:\n  Installed: 1.26.3-3+deb13u11\n  Candidate: 1.26.3-3+deb13u12\n  Version table:\n" +
		"     1.26.3-3+deb13u12 500\n        500 http://security.debian.org/debian-security trixie-security/main amd64 Packages\n" +
		" *** 1.26.3-3+deb13u11 500\n        500 http://deb.debian.org/debian trixie/main amd64 Packages\n        100 /var/lib/dpkg/status\n"
	s, _ := simulateService(t, sim, policy)
	got, err := s.Simulate(context.Background(), "nginx")
	if err != nil || !got.Rollback || !got.Upgraded[0].Rollback || got.Risk != RiskMedium {
		t.Fatalf("%+v %v", got, err)
	}
}

// Refus strict (décision de l'utilisateur) : paquet nouveau ou retiré ; MariaDB : serveur de bases
// de données, avertissement obligatoire, risque élevé.
func TestSimulateRefusedAndDatabase(t *testing.T) {
	s, _ := simulateService(t, fixture(t, "simulate-new-and-removed.txt"), "")
	sim, err := s.Simulate(context.Background(), "php8.4-fpm")
	if err != nil || !sim.Refused() || len(sim.New) != 1 || len(sim.Removed) != 1 || sim.Command == "" {
		t.Fatalf("%+v %v", sim, err)
	}
	s, _ = simulateService(t, "Inst mariadb-server [1:11.8.10+maria~deb13] (1:11.8.11+maria~deb13 mariadb:13/trixie [amd64])\n", "")
	if sim, err = s.Simulate(context.Background(), "mariadb-server"); err != nil || !sim.Database || sim.Risk != RiskHigh || sim.Effect != effectDatabase {
		t.Fatalf("MariaDB : %+v %v", sim, err)
	}
	// Plus rien à mettre à jour (listes changées depuis l'affichage).
	s, _ = simulateService(t, fixture(t, "simulate-debian-mariadb-uptodate.txt"), "")
	if sim, err = s.Simulate(context.Background(), "mariadb-server"); err != nil || !sim.Empty() {
		t.Fatalf("MariaDB à jour : %+v %v", sim, err)
	}
}

// Application inconnue, non installée, W3Panel, nom forgé : refusés sans lancer apt-get.
func TestSimulateRefusesUnknown(t *testing.T) {
	for _, ref := range []string{"", "w3panel", "openssh-server", "php8.4-cli", "php9.9-fpm", "nginx;id", "-s", "--reinstall", "postgresql-17"} {
		s, run := simulateService(t, "", "")
		if _, err := s.Simulate(context.Background(), ref); !errors.Is(err, ErrNotSimulable) {
			t.Errorf("%q : %v", ref, err)
		}
		for _, n := range run.Names() {
			if n == "apt-get simulation" {
				t.Errorf("%q : apt-get lancé", ref)
			}
		}
	}
	// Échec d'apt-get (paquet sans candidat) : erreur rendue, pas de résultat.
	s, run := simulateService(t, "", "")
	run.Responses["apt-get simulation"] = system.FakeResponse{Err: errors.New("code 100")}
	if _, err := s.Simulate(context.Background(), "nginx"); err == nil {
		t.Fatal("échec d'apt-get ignoré")
	}
}
