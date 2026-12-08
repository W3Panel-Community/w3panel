package rootop

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/hostadmin"
)

// domainRun exécute une opération d'un domaine (service, nginx, firewall, timezone) sur la
// machine d'essai d'account_test.go, avec un dossier de fuseaux d'essai.
func domainRun(t *testing.T, domain string, args ...string) (int, []call, error) {
	t.Helper()
	h, calls := newHost(t, 0)
	zones := t.TempDir()
	if err := os.MkdirAll(filepath.Join(zones, "Europe"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, z := range []string{"UTC", "Europe/Paris"} {
		if err := os.WriteFile(filepath.Join(zones, z), []byte("TZif"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h.ZoneinfoDir = zones
	var (
		code int
		err  error
	)
	switch domain {
	case "service":
		code, err = h.Service(args)
	case "nginx":
		code, err = h.Nginx(args)
	case "firewall":
		code, err = h.Firewall(args)
	case "timezone":
		code, err = h.Timezone(args)
	default:
		t.Fatalf("domaine %q", domain)
	}
	return code, *calls, err
}

// domainAllowed attend une opération acceptée : un seul programme, avec ces arguments exacts.
func domainAllowed(t *testing.T, program, wantArgs, domain string, args ...string) {
	t.Helper()
	code, calls, err := domainRun(t, domain, args...)
	if err != nil || code != 0 || len(calls) != 1 || calls[0].program != program || calls[0].args != wantArgs || calls[0].stdin != "" {
		t.Errorf("%s %v : code %d, erreur %v, appels %+v", domain, args, code, err, calls)
	}
}

// domainRefused attend un refus : code 2, erreur ErrRefused, aucun programme lancé.
func domainRefused(t *testing.T, domain string, args ...string) {
	t.Helper()
	code, calls, err := domainRun(t, domain, args...)
	if !errors.Is(err, ErrRefused) || code != CodeRefused || len(calls) != 0 {
		t.Errorf("%s %v : accepté (code %d, erreur %v, appels %+v)", domain, args, code, err, calls)
	}
}

// AE-7, lot 2 : les services dont le panneau se sert, avec les seules opérations qu'il lance.
func TestServiceAllowed(t *testing.T) {
	const systemctl = "/usr/bin/systemctl"
	for want, args := range map[string][]string{
		"reload -- nginx":                        {"reload", "nginx"},
		"restart -- nginx":                       {"restart", "nginx"},
		"restart -- mariadb":                     {"restart", "mariadb"},
		"restart -- postgresql":                  {"restart", "postgresql"},
		"restart -- proftpd":                     {"restart", "proftpd"},
		"restart -- redis-server":                {"restart", "redis-server"},
		"disable --now -- redis-server":          {"disable-now", "redis-server"},
		"reload -- php8.4-fpm":                   {"reload", "php8.4-fpm"},
		"restart -- php7.4-fpm":                  {"restart", "php7.4-fpm"},
		"enable --now -- w3panel-redis@example":  {"enable-now", "w3panel-redis@example"},
		"restart -- w3panel-redis@shop":          {"restart", "w3panel-redis@shop"},
		"disable --now -- w3panel-redis@example": {"disable-now", "w3panel-redis@example"},
		// Arrêt rejouable : le compte du site est déjà supprimé.
		"disable --now -- w3panel-redis@gone": {"disable-now", "w3panel-redis@gone"},
		"reboot":                              {"reboot"},
		// Adminer des bases SQLite liées d'un site.
		"enable --now -- w3panel-adminer-sqlite@example":  {"enable-now", "w3panel-adminer-sqlite@example"},
		"restart -- w3panel-adminer-sqlite@shop":          {"restart", "w3panel-adminer-sqlite@shop"},
		"disable --now -- w3panel-adminer-sqlite@example": {"disable-now", "w3panel-adminer-sqlite@example"},
		"disable --now -- w3panel-adminer-sqlite@gone":    {"disable-now", "w3panel-adminer-sqlite@gone"},
		// Serveur ACME-DNS (G-191) : activé, arrêté ou relancé depuis Paramètres > ACME-DNS.
		"enable --now -- w3panel-acmedns":  {"enable-now", "w3panel-acmedns"},
		"disable --now -- w3panel-acmedns": {"disable-now", "w3panel-acmedns"},
		"restart -- w3panel-acmedns":       {"restart", "w3panel-acmedns"},
	} {
		domainAllowed(t, systemctl, want, "service", args...)
	}
}

// Les actions que l'API propose pour un service (hostadmin.Actions, POST
// /host/services/{service}/actions) sont toutes acceptées du côté root : jamais d'action
// offerte au client que w3panel-root refuserait.
func TestServiceActionsOfferedAreAllowed(t *testing.T) {
	php := t.TempDir()
	for _, v := range []string{"8.3", "8.4"} {
		os.Mkdir(filepath.Join(php, v), 0o755)
	}
	pg := t.TempDir()
	s := &hostadmin.Service{PHPDir: php, PostgreSQLDir: pg}
	n := 0
	for _, u := range s.Units() {
		for _, action := range s.Actions(u.ServiceName) {
			domainAllowed(t, "/usr/bin/systemctl", action+" -- "+u.ServiceName, "service", action, u.ServiceName)
			n++
		}
	}
	if n < 10 { // 7 services, dont 3 qui se rechargent (nginx, deux PHP-FPM) ; plus de Varnish (G-330)
		t.Fatalf("%d actions vérifiées", n)
	}
}

// Tout le reste de systemctl est refusé : autres opérations, autres unités, opération non
// prévue pour l'unité, options glissées à la place d'un nom.
func TestServiceRefused(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"reload"},
		{"reboot", "now"},
		{"poweroff"},
		{"daemon-reload"},
		// Opérations qui donneraient root : unité prise dans un fichier de wpanel, ou réécrite.
		{"link", "/home/wpanel/evil.service"},
		{"edit", "nginx"},
		{"set-property", "nginx", "ExecStart=/bin/sh"},
		{"start", "nginx"},
		{"stop", "nginx"},
		{"mask", "nginx"},
		{"isolate", "rescue.target"},
		{"enable", "nginx"},
		// Varnish retiré (cache de pages par nginx, todo_cache-nginx.md, lot C5).
		{"restart", "varnish"},
		// Opération hors de celles de l'unité.
		{"enable-now", "nginx"},
		{"disable-now", "nginx"},
		{"reload", "mariadb"},
		{"disable-now", "mariadb"},
		{"enable-now", "redis-server"},
		{"enable-now", "php8.4-fpm"},
		{"disable-now", "php8.4-fpm"},
		{"reload", "w3panel-redis@example"},
		{"reload", "w3panel-adminer-sqlite@example"},
		{"try-reload", "w3panel-adminer-sqlite@example"},
		// Unités hors de la liste : le panneau lui-même, l'accès à la machine, le système.
		{"reload", "w3panel-acmedns"},
		{"try-reload", "w3panel-acmedns"},
		{"restart", "w3panel"},
		{"restart", "w3paneld"},
		{"restart", "w3panel-api"},
		{"restart", "ssh"},
		{"restart", "sshd"},
		{"restart", "cron"},
		{"restart", "ufw"},
		{"restart", "systemd-logind"},
		{"restart", "getty@tty1"},
		{"restart", "nginx.service"},
		{"restart", "nginx mariadb"},
		{"restart", "php8.4-fpm.service"},
		{"restart", "php-fpm"},
		{"restart", "php84-fpm"},
		{"restart", "xphp8.4-fpm"},
		{"restart", "/etc/systemd/system/x.service"},
		{"restart", "../nginx"},
		{"restart", ""},
		{"restart", "--now"},
		{"restart", "-H"},
		{"restart", "nginx\nssh"},
		{"restart", "nginx", "ssh"},
		{"restart", "--", "ssh"},
	} {
		domainRefused(t, "service", args...)
	}
}

// Le Redis d'un site tourne sous le compte donné après « @ » : seul le compte d'un site est
// accepté. « w3panel-redis@root » lancerait un Redis en root ; le compte d'une personne, un
// compte SSH ou FTP, un compte hors du groupe ne sont pas des sites.
func TestServiceRedisInstanceIsSiteAccount(t *testing.T) {
	for _, account := range []string{"root", "wpanel", "nginx", "postgres", "nobody", "ubuntu", "legacy", "bob-ssh", "bob-ftp", "Example", "example.conf", "example/x", ""} {
		for _, verb := range []string{"enable-now", "restart", "disable-now"} {
			domainRefused(t, "service", verb, RedisUnitPrefix+account)
		}
	}
	// Compte absent : rien à lancer ; seul l'arrêt est accepté.
	domainRefused(t, "service", "enable-now", RedisUnitPrefix+"gone")
	domainRefused(t, "service", "restart", RedisUnitPrefix+"gone")
	// Autre unité modèle : jamais.
	domainRefused(t, "service", "enable-now", "getty@example")
	domainRefused(t, "service", "enable-now", "w3panel-redis@example@x")
	domainRefused(t, "service", "enable-now", "xw3panel-redis@example")
}

// Adminer SQLite d'un site : comme son Redis, sous le compte donné après « @ », qui doit être
// celui d'un site (« w3panel-adminer-sqlite@root » lancerait Adminer en root).
func TestServiceAdminerSQLiteInstanceIsSiteAccount(t *testing.T) {
	for _, account := range []string{"root", "wpanel", "w3panel-adminer", "nginx", "nobody", "ubuntu", "bob-ssh", "Example", "example.service", "example/x", ""} {
		for _, verb := range []string{"enable-now", "restart", "disable-now"} {
			domainRefused(t, "service", verb, AdminerSQLiteUnitPrefix+account)
		}
	}
	domainRefused(t, "service", "enable-now", AdminerSQLiteUnitPrefix+"gone")
	domainRefused(t, "service", "restart", AdminerSQLiteUnitPrefix+"gone")
	domainRefused(t, "service", "enable-now", "xw3panel-adminer-sqlite@example")
	domainRefused(t, "service", "enable-now", "w3panel-adminer-sqlite@example@x")
}

// Porte de l'application d'un site (G-217, LP-AUDIT-002) : activée ou arrêtée pour le compte
// d'un site seulement, le relais étant lancé sous ce compte (« w3panel-app@root.socket »
// lancerait un relais en root). À l'arrêt, le relais encore en vie est arrêté aussi. Arrêt
// rejouable après la suppression du compte.
func TestServiceAppProxyIsSiteAccount(t *testing.T) {
	const systemctl = "/usr/bin/systemctl"
	domainAllowed(t, systemctl, "enable --now -- w3panel-app@example.socket", "service", "enable-now", "w3panel-app@example.socket")
	for account, wantStop := range map[string]string{"example": "stop -- w3panel-app@example.service", "gone": "stop -- w3panel-app@gone.service"} {
		code, calls, err := domainRun(t, "service", "disable-now", AppProxyUnitPrefix+account+AppProxyUnitSuffix)
		if err != nil || code != 0 || len(calls) != 2 || calls[0].program != systemctl || calls[0].args != "disable --now -- w3panel-app@"+account+".socket" ||
			calls[1].program != systemctl || calls[1].args != wantStop {
			t.Errorf("arrêt de la porte de %s : %d %v %+v", account, code, err, calls)
		}
	}
	for _, account := range []string{"root", "wpanel", "nginx", "postgres", "nobody", "ubuntu", "legacy", "bob-ssh", "bob-ftp", "Example", "example/x", ""} {
		for _, verb := range []string{"enable-now", "disable-now"} {
			domainRefused(t, "service", verb, AppProxyUnitPrefix+account+AppProxyUnitSuffix)
		}
	}
	// Compte absent : rien à lancer ; autres opérations et autres unités : jamais.
	domainRefused(t, "service", "enable-now", "w3panel-app@gone.socket")
	for _, verb := range []string{"restart", "reload", "try-reload"} {
		domainRefused(t, "service", verb, "w3panel-app@example.socket")
	}
	for _, unit := range []string{"w3panel-app@example.service", "w3panel-app@example", "w3panel-app@example.socket.service", "xw3panel-app@example.socket", "w3panel-app@example@x.socket"} {
		domainRefused(t, "service", "enable-now", unit)
	}
}

// nginx : le contrôle de configuration, sans aucune option.
func TestNginxTestOnly(t *testing.T) {
	domainAllowed(t, "/usr/sbin/nginx", "-t", "nginx", "test")
	for _, args := range [][]string{
		nil,
		{"-t"},
		{"test", "-c", "/home/wpanel/nginx.conf"},
		{"test", "-g", "user root;"},
		{"-c", "/home/wpanel/nginx.conf"},
		{"-s", "stop"},
		{"-T"},
		{"reload"},
		{"test\n"},
	} {
		domainRefused(t, "nginx", args...)
	}
}

// Pare-feu : état, activation, et une seule forme de règle (allow proto … from … to any
// port …), posée, essayée à blanc ou retirée.
func TestFirewallAllowed(t *testing.T) {
	const ufw = "/usr/sbin/ufw"
	for want, args := range map[string][]string{
		"status":          {"status"},
		"--force enable":  {"enable"},
		"--force disable": {"disable"},
		"allow proto tcp from 203.0.113.7 to any port 22":                {"allow", "tcp", "203.0.113.7", "22"},
		"allow proto tcp from 0.0.0.0/0 to any port 8000:8100":           {"allow", "tcp", "0.0.0.0/0", "8000:8100"},
		"allow proto udp from ::/0 to any port 443":                      {"allow", "udp", "::/0", "443"},
		"--dry-run allow proto tcp from 2001:db8::/32 to any port 65535": {"check", "tcp", "2001:db8::/32", "65535"},
		"delete allow proto tcp from 203.0.113.0/24 to any port 80":      {"delete", "tcp", "203.0.113.0/24", "80"},
	} {
		domainAllowed(t, ufw, want, "firewall", args...)
	}
}

func TestFirewallRefused(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"reset"},
		{"--force", "reset"},
		{"reload"},
		{"default", "allow"},
		{"status", "verbose"},
		{"enable", "disable"},
		{"logging", "off"},
		{"app", "list"},
		// Autres formes de règle.
		{"allow", "22"},
		{"deny", "tcp", "203.0.113.7", "22"},
		{"reject", "tcp", "203.0.113.7", "22"},
		{"route", "tcp", "203.0.113.7", "22"},
		{"insert", "tcp", "203.0.113.7", "22"},
		// Protocole.
		{"allow", "any", "203.0.113.7", "22"},
		{"allow", "TCP", "203.0.113.7", "22"},
		{"allow", "", "203.0.113.7", "22"},
		// Source : jamais un nom, une zone ni un mot-clé.
		{"allow", "tcp", "any", "22"},
		{"allow", "tcp", "example.com", "22"},
		{"allow", "tcp", "fe80::1%eth0", "22"},
		{"allow", "tcp", "203.0.113.7/33", "22"},
		{"allow", "tcp", "203.0.113.7 app OpenSSH", "22"},
		{"allow", "tcp", "--dry-run", "22"},
		{"allow", "tcp", "", "22"},
		// Ports.
		{"allow", "tcp", "203.0.113.7", "0"},
		{"allow", "tcp", "203.0.113.7", "65536"},
		{"allow", "tcp", "203.0.113.7", "22,80"},
		{"allow", "tcp", "203.0.113.7", "22-80"},
		{"allow", "tcp", "203.0.113.7", "22:80:90"},
		{"allow", "tcp", "203.0.113.7", "ssh"},
		{"allow", "tcp", "203.0.113.7", "22 comment x"},
		{"allow", "tcp", "203.0.113.7", "22\n"},
		{"allow", "tcp", "203.0.113.7", ""},
		{"allow", "tcp", "203.0.113.7", "22", "comment"},
	} {
		domainRefused(t, "firewall", args...)
	}
}

// Fuseau horaire : un nom connu de la machine, jamais un chemin.
func TestTimezone(t *testing.T) {
	const timedatectl = "/usr/bin/timedatectl"
	domainAllowed(t, timedatectl, "set-timezone Europe/Paris", "timezone", "set", "Europe/Paris")
	domainAllowed(t, timedatectl, "set-timezone UTC", "timezone", "set", "UTC")
	for _, args := range [][]string{
		nil,
		{"set"},
		{"Europe/Paris"},
		{"set", "Europe/Paris", "x"},
		{"set-ntp", "false"},
		{"set-ntp", "UTC"}, // autre opération de timedatectl, avec un fuseau valide
		{"set-local-rtc", "UTC"},
		{"set-time", "2020-01-01"},
		{"set", "Europe/Atlantis"},
		{"set", "Europe"}, // dossier
		{"set", "../../etc/passwd"},
		{"set", "/etc/passwd"},
		{"set", "Europe/../UTC"},
		{"set", "-h"},
		{"set", "--no-ask-password"},
		{"set", "UTC\n"},
		{"set", ""},
	} {
		domainRefused(t, "timezone", args...)
	}
}

// Les programmes lancés par ces domaines sont fixes : jamais un chemin reçu.
func TestServiceDomainsLaunchFixedPrograms(t *testing.T) {
	for domain, tc := range map[string]struct {
		args    []string
		program string
	}{
		"service":  {[]string{"restart", "nginx"}, progSystemctl},
		"nginx":    {[]string{"test"}, progNginx},
		"firewall": {[]string{"status"}, progUfw},
		"timezone": {[]string{"set", "UTC"}, progTimedatectl},
	} {
		_, calls, err := domainRun(t, domain, tc.args...)
		if err != nil || len(calls) != 1 || calls[0].program != tc.program || !strings.HasPrefix(tc.program, "/usr/") {
			t.Errorf("%s : %+v, %v", domain, calls, err)
		}
	}
}

// G-268 : service PHP-FPM d'un site : lancé, rechargé, relancé ou arrêté seulement si son pool
// existe dans PHPFPMSiteDir et appartient au compte d'un site ; pool absent : seul l'arrêt ;
// limites posées par set-property, dans les bornes ; même limites sur la tranche utilisateur du
// compte d'un site seulement.
func TestServiceSitePHPFPM(t *testing.T) {
	const systemctl = "/usr/bin/systemctl"
	h, calls := newHost(t, 0)
	h.FSRoot = t.TempDir()
	pool := func(version, domain, user string) {
		p := filepath.Join(h.FSRoot, PHPFPMSiteDir, version, domain+".conf")
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("["+domain+"]\nuser = "+user+"\n"), 0o644)
	}
	pool("8.4", "www.example.com", "example")
	pool("8.4", "evil.example.com", "root")
	unit := "w3panel-php-fpm@8.4-www.example.com.service"
	for _, verb := range []string{"enable-now", "reload", "restart", "disable-now"} {
		*calls = nil
		if code, err := h.Service([]string{verb, unit}); code != 0 || err != nil || len(*calls) != 1 || (*calls)[0].program != systemctl {
			t.Errorf("%s : %d %v %+v", verb, code, err, *calls)
		}
	}
	*calls = nil
	if code, err := h.Service([]string{"limits", unit, "1024", "100", "200"}); code != 0 || err != nil || len(*calls) != 1 ||
		(*calls)[0].args != "set-property -- "+unit+" MemoryMax=1024M CPUQuota=100% TasksMax=200" {
		t.Fatalf("limites : %d %v %+v", code, err, *calls)
	}
	*calls = nil
	for _, args := range [][]string{
		{"enable-now", "w3panel-php-fpm@8.4-evil.example.com.service"}, // pool d'un compte qui n'est pas un site
		{"enable-now", "w3panel-php-fpm@8.4-absent.example.com.service"},
		{"try-reload", unit},
		{"enable-now", "w3panel-php-fpm@9.9-www.example.com.service"},
		{"enable-now", "w3panel-php-fpm@8.4-www.example.com.socket"},
		{"limits", unit, "64", "100", "200"},
		{"limits", unit, "1024", "100", "200x"},
		{"limits", "nginx", "1024", "100", "200"},
	} {
		if code, err := h.Service(args); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%v accepté : %d %v", args, code, err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("lancé malgré un refus : %+v", *calls)
	}
	if code, err := h.Service([]string{"disable-now", "w3panel-php-fpm@8.4-absent.example.com.service"}); code != 0 || err != nil {
		t.Fatalf("arrêt d'un service sans pool : %d %v", code, err)
	}
	// L368 (G-366) : pool orphelin, dont le compte n'existe plus du tout (site supprimé) :
	// arrêt et suppression permis, rien d'autre ; compte présent qui n'est pas celui d'un site
	// (ubuntu, legacy, root), ou nom réservé : toujours refusé.
	pool("8.4", "gone", "gone")
	pool("8.4", "ubuntu", "ubuntu")
	pool("8.4", "legacy", "legacy")
	pool("8.4", "wpanel", "wpanel")
	*calls = nil
	if code, err := h.Service([]string{"disable-now", "w3panel-php-fpm@8.4-gone.service"}); code != 0 || err != nil || len(*calls) != 1 {
		t.Fatalf("arrêt d'un pool orphelin : %d %v %+v", code, err, *calls)
	}
	*calls = nil
	for _, args := range [][]string{
		{"enable-now", "w3panel-php-fpm@8.4-gone.service"},
		{"restart", "w3panel-php-fpm@8.4-gone.service"},
		{"reload", "w3panel-php-fpm@8.4-gone.service"},
		{"limits", "w3panel-php-fpm@8.4-gone.service", "1024", "100", "200"},
		{"disable-now", "w3panel-php-fpm@8.4-ubuntu.service"},
		{"disable-now", "w3panel-php-fpm@8.4-legacy.service"},
		{"disable-now", "w3panel-php-fpm@8.4-wpanel.service"},
		{"disable-now", "w3panel-php-fpm@8.4-evil.example.com.service"},
	} {
		if code, err := h.Service(args); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%v accepté : %d %v", args, code, err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("lancé malgré un refus : %+v", *calls)
	}
	for _, key := range []string{"gone", "ubuntu", "legacy", "wpanel"} {
		p := PHPFPMSiteDir + "/8.4/" + key + ".conf"
		code, err := h.File([]string{"remove", p}, nil)
		_, statErr := os.Stat(h.fs(p))
		if key == "gone" {
			if code != 0 || err != nil || statErr == nil {
				t.Errorf("pool orphelin gardé : %d %v", code, err)
			}
		} else if code != CodeRefused || !errors.Is(err, ErrRefused) || statErr != nil {
			t.Errorf("pool de %s retiré : %d %v", key, code, err)
		}
	}
	// Jamais écrit au nom d'un compte absent.
	if code, err := h.File([]string{"write", PHPFPMSiteDir + "/8.4/gone.conf"}, strings.NewReader("[gone]\nuser = gone\n")); code != CodeRefused || !errors.Is(err, ErrRefused) {
		t.Errorf("pool écrit pour un compte absent : %d %v", code, err)
	}
	// Tranche utilisateur (compte d'un site seulement).
	*calls = nil
	if code, err := h.Account([]string{"site-limits", "example", "2048", "150", "300"}, nil); code != 0 || err != nil || len(*calls) != 1 ||
		(*calls)[0].args != "set-property -- user-1001.slice MemoryMax=2048M CPUQuota=150% TasksMax=300" {
		t.Fatalf("tranche utilisateur : %d %v %+v", code, err, *calls)
	}
	for _, user := range []string{"root", "ubuntu", "bob-ssh", "absent"} {
		refused(t, "", "site-limits", user, "1024", "100", "200")
	}
	refused(t, "", "site-limits", "example", "99999999", "100", "200")
	// LP-AUDIT-184 : limites retirées (suppression du site) ; compte absent : rien ; jamais un
	// compte qui n'est pas celui d'un site.
	*calls = nil
	if code, err := h.Account([]string{"site-limits-clear", "example"}, nil); code != 0 || err != nil || len(*calls) != 1 ||
		(*calls)[0].args != "revert -- user-1001.slice" {
		t.Fatalf("limites retirées : %d %v %+v", code, err, *calls)
	}
	*calls = nil
	if code, err := h.Account([]string{"site-limits-clear", "absent"}, nil); code != CodeNothing || err != nil || len(*calls) != 0 {
		t.Fatalf("compte absent : %d %v %+v", code, err, *calls)
	}
	for _, user := range []string{"root", "ubuntu", "bob-ssh"} {
		refused(t, "", "site-limits-clear", user)
	}
}
