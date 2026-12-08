package hostadmin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"w3panel/internal/htpasswd"
	"w3panel/internal/system"
)

func TestUnitsAndStatus(t *testing.T) {
	php := t.TempDir()
	for _, v := range []string{"8.3", "7.4", "notes"} {
		os.Mkdir(filepath.Join(php, v), 0o755)
	}
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"systemctl is-active": {Result: system.Result{Stdout: []byte("active\n")}}}}
	s := &Service{Run: fake, PHPDir: php}
	var names []string
	for _, u := range s.Status(context.Background()) {
		if !u.Running {
			t.Fatalf("%s non actif", u.Name)
		}
		names = append(names, u.ServiceName)
	}
	if strings.Join(names, ",") != "mariadb,nginx,php7.4-fpm,php8.3-fpm,proftpd,redis-server" { // MariaDB seulement (G-039) ; ProFTPD (G-084) ; plus de Varnish (lot C5 du cache de pages)
		t.Fatalf("services : %v", names)
	}
	for _, c := range fake.Snapshot() {
		if c.As != system.AsPanel {
			t.Fatal("état d'un service lu par sudo")
		}
	}
	if ok, err := s.RestartService(context.Background(), "ssh"); ok || err != nil {
		t.Fatal("service hors liste redémarré")
	}
	if ok, err := s.RestartService(context.Background(), "php8.3-fpm"); !ok || err != nil {
		t.Fatal(err)
	}
}

// Actions permises par service et rechargement (API, POST /host/services/{service}/actions) :
// reload pour nginx et PHP-FPM seulement, comme la liste de w3panel-root.
func TestActionsReloadAndUnitStatus(t *testing.T) {
	php := t.TempDir()
	os.Mkdir(filepath.Join(php, "8.3"), 0o755)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"systemctl is-active": {Result: system.Result{Stdout: []byte("active\n")}}}}
	s := &Service{Run: fake, PHPDir: php}
	for name, want := range map[string]string{"nginx": "restart,reload", "php8.3-fpm": "restart,reload", "mariadb": "restart", "proftpd": "restart",
		"redis-server": "restart", "varnish": "", "ssh": "", "php8.4-fpm": "", "w3panel": ""} {
		if got := strings.Join(s.Actions(name), ","); got != want {
			t.Errorf("%s : %q, attendu %q", name, got, want)
		}
	}
	ctx := context.Background()
	if ok, err := s.ReloadService(ctx, "nginx"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := s.ReloadService(ctx, "php8.3-fpm"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	calls := fake.Snapshot()
	if len(calls) != 2 || calls[0].Name != "systemctl reload nginx" || calls[0].Program != system.ProgRoot || strings.Join(calls[1].Args, " ") != "service reload php8.3-fpm" {
		t.Fatalf("%+v", calls)
	}
	// Service qui ne se recharge pas, service hors liste : aucune commande.
	if ok, err := s.ReloadService(ctx, "mariadb"); !ok || !errors.Is(err, ErrReloadUnsupported) {
		t.Fatalf("mariadb : %v %v", ok, err)
	}
	if ok, err := s.ReloadService(ctx, "ssh"); ok || err != nil {
		t.Fatalf("ssh : %v %v", ok, err)
	}
	if len(fake.Snapshot()) != 2 {
		t.Fatalf("commande lancée pour un rechargement refusé : %+v", fake.Snapshot()[2:])
	}
	if u, ok := s.UnitStatus(ctx, "nginx"); !ok || !u.Running || u.Name != "NGINX" {
		t.Fatalf("%+v %v", u, ok)
	}
	if _, ok := s.UnitStatus(ctx, "ssh"); ok {
		t.Fatal("état d'un service hors liste")
	}
	fake.Responses["systemctl is-active"] = system.FakeResponse{Result: system.Result{Stdout: []byte("inactive\n")}}
	if u, ok := s.UnitStatus(ctx, "proftpd"); !ok || u.Running {
		t.Fatalf("%+v %v", u, ok)
	}
}

// AE-7, lot 3 : le panneau ne donne que l'adresse à w3panel-root, qui relit et réécrit
// proftpd.conf du côté root (rootop : TestProftpdMasquerade) ; le fichier n'est plus écrit en
// entier par le panneau.
func TestSetMasquerade(t *testing.T) {
	fake := &system.Fake{}
	if err := (&Service{Run: fake}).SetMasquerade(context.Background(), "8.8.4.4"); err != nil {
		t.Fatal(err)
	}
	calls := fake.Snapshot()
	if len(calls) != 2 || calls[0].Program != system.ProgRoot || strings.Join(calls[0].Args, " ") != "file proftpd-masquerade 8.8.4.4" || calls[0].Stdin != nil ||
		calls[1].Name != "systemctl restart proftpd" {
		t.Fatalf("commandes : %+v", calls)
	}
	// Refus de w3panel-root : ProFTPD n'est pas redémarré.
	fake = &system.Fake{Responses: map[string]system.FakeResponse{"proftpd MasqueradeAddress": {Err: os.ErrPermission}}}
	if err := (&Service{Run: fake}).SetMasquerade(context.Background(), "8.8.4.4"); err == nil || len(fake.Snapshot()) != 1 {
		t.Fatalf("redémarrage après un refus : %v %v", err, fake.Names())
	}
	for _, bad := range []string{"1.2.3.4/x;e", "::1", "exemple.com", ""} {
		fake := &system.Fake{}
		if err := (&Service{Run: fake}).SetMasquerade(context.Background(), bad); err == nil || len(fake.Snapshot()) != 0 {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestReboot(t *testing.T) {
	fake := &system.Fake{}
	var delay time.Duration
	var later func()
	s := &Service{Run: fake, After: func(d time.Duration, f func()) { delay, later = d, f }}
	s.Reboot(nil)
	if delay != 5*time.Second || len(fake.Snapshot()) != 0 {
		t.Fatal("redémarrage immédiat")
	}
	later()
	if c := fake.Snapshot(); len(c) != 1 || c[0].Program != system.ProgRoot || strings.Join(c[0].Args, " ") != "service reboot" || c[0].As != system.AsRoot {
		t.Fatalf("commande : %+v", c)
	}
}

func TestBasicAuthFileAndVerify(t *testing.T) {
	file := filepath.Join(t.TempDir(), "credentials")
	fake := &system.Fake{}
	s := &Service{Run: fake, BasicAuthFile: file, BcryptCost: 4}
	if s.BasicAuthEnabled() {
		t.Fatal("activé sans fichier")
	}
	if err := s.EnableBasicAuth(context.Background(), "admin", "secret"); err != nil {
		t.Fatal(err)
	}
	c := fake.Snapshot()[0]
	if !VerifyLine(string(c.Stdin), "admin", "secret") || VerifyLine(string(c.Stdin), "admin", "autre") || VerifyLine(string(c.Stdin), "Admin", "secret") {
		t.Fatalf("ligne écrite : %q", c.Stdin)
	}
	if strings.Contains(strings.Join(c.Args, " "), "secret") || !strings.Contains(strings.Join(c.Args, " "), "640") {
		t.Fatalf("arguments : %v", c.Args)
	}
	// Hachages du PHP (bcrypt $2y$) et SHA-512 crypt.
	php, _ := bcrypt.GenerateFromPassword([]byte("pw"), 4)
	if !VerifyLine("u:$2y$"+string(php[4:]), "u", "pw") {
		t.Fatal("bcrypt $2y$ refusé")
	}
	h, _ := htpasswd.Hash("pw")
	if !VerifyLine("u:"+h, "u", "pw") || VerifyLine("u:"+h, "u", "pW") || VerifyLine("u:plain", "u", "plain") {
		t.Fatal("SHA-512 crypt")
	}
	for in, n := range map[[2]string]int{{"", ""}: 2, {"a:b", "x"}: 1, {"a\nb", "x"}: 1, {"admin", "x"}: 0} {
		if got := len(ValidateBasicAuth(in[0], in[1])); got != n {
			t.Errorf("%q : %d violations", in, got)
		}
	}
	os.WriteFile(file, []byte("x"), 0o640)
	if err := s.DisableBasicAuth(context.Background()); err != nil || fake.Snapshot()[len(fake.Snapshot())-1].Program != system.ProgRm {
		t.Fatal("désactivation")
	}
	// AE-7, lot 3 : fichier du panneau, dans son propre dossier : écrit et retiré sous son
	// identité, jamais en root.
	for _, c := range fake.Snapshot() {
		if c.As != system.AsPanel {
			t.Errorf("basic auth du panneau hors de l'identité du panneau : %+v", c)
		}
	}
}

// TestSystemTimezone : L182. Fuseau de la machine lu sur /etc/localtime (lien) puis
// /etc/timezone, alias de UTC ramenés au nom de la table timezone.
func TestSystemTimezone(t *testing.T) {
	dir := t.TempDir()
	link := func(target string) string {
		p := filepath.Join(dir, "localtime-"+strings.ReplaceAll(target, "/", "_"))
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tzFile := filepath.Join(dir, "timezone")
	os.WriteFile(tzFile, []byte("America/New_York\n"), 0o644)
	for _, c := range []struct{ localtime, want string }{
		{link("../usr/share/zoneinfo/Europe/Paris"), "Europe/Paris"},
		{link("/usr/share/zoneinfo/Etc/UTC"), "UTC"},
		{link("../usr/share/zoneinfo/UTC"), "UTC"},
		{link("../usr/share/zoneinfo/Universal"), "UTC"},
		{filepath.Join(dir, "absent"), "America/New_York"},
	} {
		s := &Service{LocaltimeFile: c.localtime, TimezoneFile: tzFile}
		if got := s.SystemTimezone(); got != c.want {
			t.Errorf("%s : %q, attendu %q", c.localtime, got, c.want)
		}
	}
	s := &Service{LocaltimeFile: filepath.Join(dir, "absent"), TimezoneFile: filepath.Join(dir, "absent2")}
	if got := s.SystemTimezone(); got != "" {
		t.Errorf("rien : %q", got)
	}
}
