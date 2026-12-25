package rootop

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/module"
	"w3panel/internal/phpfpm"
	systemdunits "w3panel/packaging/systemd"
)

// unitHost : machine d'essai (comptes d'account_test.go) avec un pool pour www.example.com
// (compte example) et un pour evil.example.com (root).
func unitHost(t *testing.T) (*Host, *[]call) {
	t.Helper()
	h, calls := newHost(t, 0)
	h.FSRoot = t.TempDir()
	h.Chown = func(string, int, int) error { return nil }
	for domain, user := range map[string]string{"www.example.com": "example", "evil.example.com": "root"} {
		p := filepath.Join(h.FSRoot, PHPFPMSiteDir, "8.4", domain+".conf")
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("["+domain+"]\nuser = "+user+"\n"), 0o644)
	}
	os.MkdirAll(filepath.Join(h.FSRoot, SiteUnitDir), 0o755)
	return h, calls
}

func readFS(t *testing.T, h *Host, path string) string {
	t.Helper()
	b, err := os.ReadFile(h.fs(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func callArgs(calls []call) []string {
	var out []string
	for _, c := range calls {
		out = append(out, c.args)
	}
	return out
}

// todo_sites-autonomes.md (S1) : l'unité PHP-FPM d'un site lance php-fpm de la distribution
// directement sur un fichier principal écrit sur disque, sans programme de W3Panel ; le reste
// (durcissement, limites, dossier d'exécution) est celui du modèle du paquet.
func TestPHPFPMSiteUnitContent(t *testing.T) {
	got, err := PHPFPMSiteUnit("8.4", "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	main := "/etc/w3panel/php-fpm-main/8.4-www.example.com.conf"
	for _, want := range []string{
		"\nExecStart=/usr/sbin/php-fpm8.4 --nodaemonize --fpm-config " + main + "\n",
		"\nExecReload=/usr/sbin/php-fpm8.4 -t --fpm-config " + main + "\n",
		"\nExecReload=/bin/kill -USR2 $MAINPID\n",
		"\nRuntimeDirectory=w3panel-php-fpm/%i\n",
		"\nOOMPolicy=continue\n", "\nNoNewPrivileges=yes\n", "\nMemoryMax=1G\n",
		// Métadonnées de l'hébergeur (SYS-02, G-375) : même liste que la console et git.
		"\nIPAddressDeny=" + module.MetadataDeny + "\n",
		"\nWantedBy=multi-user.target\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("unité : %q absent", want)
		}
	}
	// Règle du plan (§2) : rien sous /usr/lib/w3panel, /usr/share/w3panel ni /usr/bin/w3panel.
	for _, banned := range []string{"/usr/lib/w3panel", "/usr/share/w3panel", "/usr/bin/w3panel"} {
		if strings.Contains(got, banned) {
			t.Errorf("unité du site dépendante du paquet : %q", banned)
		}
	}
	if !strings.HasPrefix(got, siteUnitHeader+"[Unit]\n") {
		t.Errorf("en-tête : %q", got[:min(len(got), 200)])
	}
	// Même texte que le modèle, à l'en-tête et aux deux lignes Exec près.
	tmpl := unitBody(systemdunits.PHPFPM)
	tmpl = strings.Replace(tmpl, "ExecStart=/usr/lib/w3panel/libexec/w3panel-php-fpm %i", "ExecStart=/usr/sbin/php-fpm8.4 --nodaemonize --fpm-config "+main, 1)
	tmpl = strings.Replace(tmpl, "ExecReload=/usr/lib/w3panel/libexec/w3panel-php-fpm check %i", "ExecReload=/usr/sbin/php-fpm8.4 -t --fpm-config "+main, 1)
	if got != siteUnitHeader+tmpl {
		t.Error("unité différente du modèle du paquet hors des lignes Exec")
	}
	// Le modèle qui changerait ses lignes Exec sans ce code : refus net, pas une unité fausse.
	if _, err := replaceLine("A\nB\n", "C", "D"); err == nil {
		t.Error("ligne absente acceptée")
	}
	if _, err := replaceLine("A\nA\n", "A", "D"); err == nil {
		t.Error("ligne en double acceptée")
	}
}

// Le fichier principal garde le chemin du PID de l'ancien script (reprise sans redémarrage) et
// inclut le pool du site.
func TestPHPFPMMainConf(t *testing.T) {
	want := "; Écrit par W3Panel avec le pool du site : ne pas modifier.\n[global]\n" +
		"pid = /run/w3panel-php-fpm/8.4-www.example.com/8.4-www.example.com.pid\n" +
		"error_log = syslog\nsyslog.ident = php-fpm-www.example.com\ndaemonize = no\n" +
		"include = /etc/w3panel/php-fpm/8.4/www.example.com.conf\n"
	if got := phpfpm.MainConf("8.4", "www.example.com"); got != want {
		t.Errorf("fichier principal :\n%s", got)
	}
	script, err := os.ReadFile("../../packaging/libexec/w3panel-php-fpm")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "pid = $run/$inst.pid") {
		t.Error("le script ne pose plus le PID au même endroit : la migration sans redémarrage ne tient plus")
	}
}

func TestUnitWritePHPFPM(t *testing.T) {
	h, calls := unitHost(t)
	unit := "w3panel-php-fpm@8.4-www.example.com.service"
	// Activé sur le modèle du paquet : le lien sera repointé.
	wants := filepath.Join(h.FSRoot, SiteUnitDir, "multi-user.target.wants")
	os.MkdirAll(wants, 0o755)
	os.Symlink("/usr/lib/systemd/system/w3panel-php-fpm@.service", filepath.Join(wants, unit))

	if code, err := h.Unit([]string{"write", unit}); code != 0 || err != nil {
		t.Fatalf("write : %d %v", code, err)
	}
	if got := callArgs(*calls); strings.Join(got, "|") != "daemon-reload|reenable -- "+unit {
		t.Fatalf("appels : %q", got)
	}
	want, _ := PHPFPMSiteUnit("8.4", "www.example.com")
	if readFS(t, h, SiteUnitDir+"/"+unit) != want {
		t.Error("unité écrite différente")
	}
	if readFS(t, h, phpfpm.MainFile("8.4", "www.example.com")) != phpfpm.MainConf("8.4", "www.example.com") {
		t.Error("fichier principal différent")
	}
	for _, p := range []string{SiteUnitDir + "/" + unit, phpfpm.MainFile("8.4", "www.example.com")} {
		if st, _ := os.Stat(h.fs(p)); st == nil || st.Mode().Perm() != 0o644 {
			t.Errorf("%s : mode %v", p, st)
		}
	}

	// Rejouable : tout en place (lien compris, repointé par le vrai systemctl), rien n'est lancé.
	os.Remove(filepath.Join(wants, unit))
	os.Symlink(SiteUnitDir+"/"+unit, filepath.Join(wants, unit))
	*calls = nil
	if code, err := h.Unit([]string{"write", unit}); code != 0 || err != nil || len(*calls) != 0 {
		t.Fatalf("relance : %d %v %q", code, err, callArgs(*calls))
	}
	// Fichier modifié à la main : remis, systemd rechargé ; service non activé : pas de reenable.
	os.WriteFile(h.fs(SiteUnitDir+"/"+unit), []byte("[Service]\nExecStart=/bin/sh\n"), 0o644)
	os.Remove(filepath.Join(wants, unit))
	*calls = nil
	if code, err := h.Unit([]string{"write", unit}); code != 0 || err != nil || strings.Join(callArgs(*calls), "|") != "daemon-reload" {
		t.Fatalf("remise : %d %v %q", code, err, callArgs(*calls))
	}
	if readFS(t, h, SiteUnitDir+"/"+unit) != want {
		t.Error("unité modifiée à la main non remise")
	}
	// Un lien posé à la place de l'unité est remplacé, jamais suivi.
	victim := filepath.Join(h.FSRoot, "victime")
	os.WriteFile(victim, []byte("intact"), 0o644)
	os.Remove(h.fs(SiteUnitDir + "/" + unit))
	os.Symlink(victim, h.fs(SiteUnitDir+"/"+unit))
	if code, err := h.Unit([]string{"write", unit}); code != 0 || err != nil {
		t.Fatalf("lien : %d %v", code, err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "intact" {
		t.Error("lien suivi à l'écriture")
	}
	if st, _ := os.Lstat(h.fs(SiteUnitDir + "/" + unit)); st == nil || !st.Mode().IsRegular() {
		t.Error("lien non remplacé")
	}

	// Retrait : unité, fichier principal et limites de ce service (G-444), pas celles d'un autre,
	// puis daemon-reload ; rejouable sans rien lancer.
	limits, other := siteControlDir+"/"+unit+".d", siteControlDir+"/w3panel-php-fpm@8.4-other.example.com.service.d"
	for _, d := range []string{limits, other} {
		if err := os.MkdirAll(h.fs(d), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.fs(d+"/50-MemoryMax.conf"), []byte("[Service]\nMemoryMax=1073741824\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	*calls = nil
	if code, err := h.Unit([]string{"remove", unit}); code != 0 || err != nil || strings.Join(callArgs(*calls), "|") != "daemon-reload" {
		t.Fatalf("remove : %d %v %q", code, err, callArgs(*calls))
	}
	for _, p := range []string{SiteUnitDir + "/" + unit, phpfpm.MainFile("8.4", "www.example.com")} {
		if _, err := os.Lstat(h.fs(p)); err == nil {
			t.Errorf("%s encore présent", p)
		}
	}
	if _, err := os.Lstat(h.fs(limits)); err == nil {
		t.Error("limites du service encore présentes")
	}
	if _, err := os.Lstat(h.fs(other + "/50-MemoryMax.conf")); err != nil {
		t.Error("limites d'un autre site retirées")
	}
	*calls = nil
	if code, err := h.Unit([]string{"remove", unit}); code != 0 || err != nil || len(*calls) != 0 {
		t.Fatalf("remove rejoué : %d %v %q", code, err, callArgs(*calls))
	}
}

func TestUnitWriteRedisAndApp(t *testing.T) {
	h, calls := unitHost(t)
	for unit, tmpl := range map[string]string{
		"w3panel-redis@example.service": systemdunits.Redis,
		"w3panel-app@example.socket":    systemdunits.AppSocket,
		"w3panel-app@example.service":   systemdunits.AppService,
	} {
		*calls = nil
		if code, err := h.Unit([]string{"write", unit}); code != 0 || err != nil || strings.Join(callArgs(*calls), "|") != "daemon-reload" {
			t.Errorf("%s : %d %v %q", unit, code, err, callArgs(*calls))
			continue
		}
		got := readFS(t, h, SiteUnitDir+"/"+unit)
		if got != siteUnitHeader+unitBody(tmpl) {
			t.Errorf("%s : contenu différent du modèle", unit)
		}
		for _, banned := range []string{"/usr/lib/w3panel", "/usr/share/w3panel", "/usr/bin/w3panel"} {
			if strings.Contains(got, banned) {
				t.Errorf("%s dépendante du paquet : %q", unit, banned)
			}
		}
	}
	// Porte activée sur le modèle : repointée (sockets.target).
	wants := filepath.Join(h.FSRoot, SiteUnitDir, "sockets.target.wants")
	os.MkdirAll(wants, 0o755)
	os.Symlink("/usr/lib/systemd/system/w3panel-app@.socket", filepath.Join(wants, "w3panel-app@example.socket"))
	*calls = nil
	if code, err := h.Unit([]string{"write", "w3panel-app@example.socket"}); code != 0 || err != nil || strings.Join(callArgs(*calls), "|") != "reenable -- w3panel-app@example.socket" {
		t.Errorf("porte activée : %d %v %q", code, err, callArgs(*calls))
	}
}

func TestUnitRefused(t *testing.T) {
	h, calls := unitHost(t)
	for _, args := range [][]string{
		{"write"},
		{"write", "w3panel-php-fpm@8.4-www.example.com.service", "x"},
		{"edit", "w3panel-php-fpm@8.4-www.example.com.service"},
		{"write", "w3panel-php-fpm@8.4-evil.example.com.service"},   // pool d'un compte qui n'est pas un site
		{"write", "w3panel-php-fpm@8.4-absent.example.com.service"}, // pas de pool
		{"write", "w3panel-php-fpm@9.9-www.example.com.service"},
		{"write", "w3panel-redis@root.service"},
		{"write", "w3panel-redis@ubuntu.service"}, // compte qui n'est pas un site
		{"write", "w3panel-redis@gone.service"},
		{"write", "w3panel-app@root.socket"},
		{"write", "w3panel-app-port@example.socket"}, // mode port : relais de W3Panel (D3)
		{"write", "w3panel.service"},
		{"write", "nginx.service"},
		{"write", "w3panel-redis@../x.service"},
		{"write", "w3panel-redis@example.service\n"},
		{"remove", "nginx.service"},
		{"remove", "w3panel-app-port@example.service"},
	} {
		if code, err := h.Unit(args); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%q accepté : %d %v", args, code, err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("lancé malgré un refus : %q", callArgs(*calls))
	}
	entries, _ := os.ReadDir(filepath.Join(h.FSRoot, SiteUnitDir))
	if len(entries) != 0 {
		t.Errorf("fichiers écrits malgré un refus : %v", entries)
	}
	// Retrait d'un site déjà supprimé (compte absent) : permis, rejouable.
	if code, err := h.Unit([]string{"remove", "w3panel-redis@gone.service"}); code != 0 || err != nil {
		t.Errorf("retrait d'un site supprimé : %d %v", code, err)
	}
}
