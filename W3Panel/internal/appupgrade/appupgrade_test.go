package appupgrade

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Liste fermée des applications (AG-65, lot 19) : chaque paquet de référence installé donne
// son application et, pour PHP et PostgreSQL, la version ; un paquet absent ou non suivi, rien.
func TestLookup(t *testing.T) {
	installed := map[string]string{"nginx": "1.26", "php8.4-fpm": "8.4.1", "postgresql-17": "17.2", "redis-server": "7", "curl": "8"}
	for _, c := range []struct {
		ref, key, instance string
		ok                 bool
	}{
		{"nginx", KeyNginx, "", true},
		{"php8.4-fpm", KeyPHP, "8.4", true},
		{"postgresql-17", KeyPostgreSQL, "17", true},
		{"redis-server", KeyRedis, "", true},
		{"curl", "", "", false},           // installé mais non suivi
		{"mariadb-server", "", "", false}, // suivi mais absent
		{"php8.3-fpm", "", "", false},     // version non installée
	} {
		a, inst, ok := Lookup(c.ref, installed)
		if ok != c.ok || a.Key != c.key || inst != c.instance {
			t.Fatalf("%s : %q %q %v", c.ref, a.Key, inst, ok)
		}
	}
	// Bases de données : avertissement obligatoire, mise à jour depuis l'onglet non proposée.
	if a, _, _ := Lookup("postgresql-17", installed); !a.Database || a.Upgradable || a.Risk != RiskHigh {
		t.Fatalf("PostgreSQL : %+v", a)
	}
	// Clés de Tracked toutes connues de w3panel-root, paquets de référence bien formés.
	keys := map[string]bool{KeyNginx: true, KeyModSecurity: true, KeyPHP: true, KeyMariaDB: true, KeyPostgreSQL: true,
		KeyRedis: true, KeyProFTPD: true, KeyUFW: true, KeyRclone: true}
	// Varnish n'est plus suivi (cache de pages par nginx, todo_cache-nginx.md, lot C5).
	if _, _, ok := Lookup("varnish", map[string]string{"varnish": "7.7.0"}); ok {
		t.Fatal("Varnish encore suivi par l'onglet Applications")
	}
	for _, a := range Tracked {
		if !keys[a.Key] || a.Effect == "" || (a.Package == "") == (a.Pattern == nil) {
			t.Fatalf("application mal décrite : %+v", a)
		}
		if a.Package != "" && !PackageNameRe.MatchString(a.Package) {
			t.Fatalf("paquet de référence invalide : %q", a.Package)
		}
	}
}

// Paquets passés à apt : le paquet de référence seul, ou tous ceux de la version de PHP (sans
// ceux d'une autre version au préfixe proche), triés.
func TestUpgradePackages(t *testing.T) {
	installed := map[string]string{"php8.4": "1", "php8.4-fpm": "1", "php8.4-mysql": "1", "php8.40-x": "1", "php8.3-fpm": "1", "redis-server": "1"}
	php, inst, _ := Lookup("php8.4-fpm", installed)
	if got := UpgradePackages(php, "php8.4-fpm", inst, installed); !reflect.DeepEqual(got, []string{"php8.4", "php8.4-fpm", "php8.4-mysql"}) {
		t.Fatalf("PHP : %v", got)
	}
	redis, _, _ := Lookup("redis-server", installed)
	if got := UpgradePackages(redis, "redis-server", "", installed); !reflect.DeepEqual(got, []string{"redis-server"}) {
		t.Fatalf("Redis : %v", got)
	}
}

// Sortie de dpkg-query : seuls les paquets installés et configurés (« ii ») comptent ; lignes
// incomplètes ignorées.
func TestParseInstalled(t *testing.T) {
	out := "nginx\t1.26.0-1\tii \nphp8.4-fpm\t8.4.1\trc\nbroken\t\tii\nshort\tii\n\nufw\t0.36\tii\n"
	if got := ParseInstalled(out); !reflect.DeepEqual(got, map[string]string{"nginx": "1.26.0-1", "ufw": "0.36"}) {
		t.Fatalf("paquets : %v", got)
	}
}

// Simulation d'apt-get -s : mises à jour, paquets nouveaux et retirés ; le reste est ignoré.
func TestParseSimulation(t *testing.T) {
	out := strings.Join([]string{
		"Reading package lists...",
		"Inst redis-server [7.0.1] (7.0.2 Debian:13/trixie-security [amd64])",
		"Inst libnew (1.0 Debian:13/trixie [amd64])",
		"Inst bare [1] (2 [amd64])",
		"Remv oldpkg [0.9]",
		"Remv noversion",
		"Conf redis-server (7.0.2 Debian:13/trixie-security [amd64])",
	}, "\n")
	up, add, rm := ParseSimulation(out)
	wantUp := []PackageChange{
		{Name: "redis-server", Current: "7.0.1", New: "7.0.2", Origin: "Debian:13/trixie-security"},
		{Name: "bare", Current: "1", New: "2"},
	}
	if !reflect.DeepEqual(up, wantUp) {
		t.Fatalf("mises à jour : %+v", up)
	}
	if !reflect.DeepEqual(add, []PackageChange{{Name: "libnew", New: "1.0", Origin: "Debian:13/trixie"}}) {
		t.Fatalf("nouveaux : %+v", add)
	}
	if !reflect.DeepEqual(rm, []PackageChange{{Name: "oldpkg", Current: "0.9"}, {Name: "noversion"}}) {
		t.Fatalf("retirés : %+v", rm)
	}
}

// Empreinte d'un plan : indépendante de l'ordre des paquets et de leur origine, différente dès
// qu'une version, un paquet ou la référence change (w3panel-root refuse alors le plan).
func TestFingerprint(t *testing.T) {
	a := PackageChange{Name: "a", Current: "1", New: "2", Origin: "x"}
	b := PackageChange{Name: "b", Current: "1", New: "3"}
	add := []PackageChange{{Name: "n", New: "1"}}
	rm := []PackageChange{{Name: "r", Current: "1"}}
	base := Fingerprint("redis-server", []PackageChange{a, b}, add, rm)
	if !FingerprintRe.MatchString(base) {
		t.Fatalf("forme : %q", base)
	}
	a2 := a
	a2.Origin = "autre dépôt"
	if Fingerprint("redis-server", []PackageChange{b, a2}, add, rm) != base {
		t.Fatal("empreinte dépendante de l'ordre ou de l'origine")
	}
	b2 := b
	b2.New = "4"
	for name, fp := range map[string]string{
		"référence": Fingerprint("nginx", []PackageChange{a, b}, add, rm),
		"version":   Fingerprint("redis-server", []PackageChange{a, b2}, add, rm),
		"ajout":     Fingerprint("redis-server", []PackageChange{a, b}, nil, rm),
		"retrait":   Fingerprint("redis-server", []PackageChange{a, b}, add, nil),
		// Un paquet mis à jour n'a pas la même empreinte qu'un paquet nouveau.
		"nature": Fingerprint("redis-server", []PackageChange{a}, []PackageChange{{Name: "b", New: "3"}}, rm),
	} {
		if fp == base {
			t.Fatalf("empreinte inchangée (%s)", name)
		}
	}
}

// Contrat d'une opération : états terminaux, identifiant, noms de paquets ; JSON sans fin tant
// qu'elle tourne.
func TestOperationContract(t *testing.T) {
	for _, s := range []string{StatusSucceeded, StatusAborted, StatusRolledBack, StatusFailed, StatusRollbackFailed} {
		if !Finished(s) || (Operation{Status: s}).Running() {
			t.Fatalf("état terminal %q", s)
		}
	}
	if Finished(StatusRunning) || Finished("") || !(Operation{Status: StatusRunning}).Running() {
		t.Fatal("état en cours")
	}
	for id, ok := range map[string]bool{"20261123T101500Z-0a1b2c": true, "20261123T101500Z-0A1B2C": false, "../etc/passwd": false, "20261123-0a1b2c": false} {
		if OperationIDRe.MatchString(id) != ok {
			t.Fatalf("identifiant %q", id)
		}
	}
	for name, ok := range map[string]bool{"php8.4-fpm": true, "libstdc++6": true, "-rf": false, "A": false, "a": false, "nginx;rm": false} {
		if PackageNameRe.MatchString(name) != ok {
			t.Fatalf("paquet %q", name)
		}
	}
	raw, err := json.Marshal(Operation{ID: "x", Status: StatusRunning, Started: time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)})
	if err != nil || strings.Contains(string(raw), "finished") || !strings.Contains(string(raw), `"rollback":false`) {
		t.Fatalf("JSON : %s %v", raw, err)
	}
}
