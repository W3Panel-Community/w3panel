package packaging

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/repos"
)

// Pare-feu applicatif : règles (OWASP CRS) livrées par le paquet et chargées par
// libexec/w3panel-nginx-modules avec un filet de sécurité. Depuis G-135, le module
// ModSecurity de nginx et sa bibliothèque viennent de la distribution : rien n'est compilé.

// wafVersions lit packaging/waf/versions (clé=valeur).
func wafVersions(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, line := range strings.Split(read(t, "waf/versions"), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("waf/versions : ligne invalide %q", line)
		}
		out[k] = v
	}
	return out
}

// Versions et empreintes figées des règles ; plus aucune source du moteur (nginx,
// libmodsecurity, connecteur) : il vient de la distribution, par le catalogue des dépôts.
func TestWAFVersionsPinned(t *testing.T) {
	v := wafVersions(t)
	version := regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	sha := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, name := range []string{"CRS", "WORDPRESS_PLUGIN", "NEXTCLOUD_PLUGIN", "DRUPAL_PLUGIN"} {
		if !version.MatchString(v[name+"_VERSION"]) {
			t.Errorf("%s_VERSION invalide : %q", name, v[name+"_VERSION"])
		}
		if !sha.MatchString(v[name+"_SHA256"]) {
			t.Errorf("%s_SHA256 invalide : %q", name, v[name+"_SHA256"])
		}
	}
	for _, gone := range []string{"NGINX_VERSION", "NGINX_SHA256", "MODSECURITY_VERSION", "MODSECURITY_SHA256", "CONNECTOR_VERSION", "CONNECTOR_SHA256"} {
		if _, ok := v[gone]; ok {
			t.Errorf("waf/versions : %s encore présent (le moteur n'est plus compilé, G-135)", gone)
		}
	}
	// Bibliothèque des deux systèmes pris en charge : les règles livrées ont été chargées avec
	// elle (essai du 20 nov. 2026). Une valeur plus haute ferait refuser l'un des deux systèmes
	// par check-rules.sh.
	if v["LIBMODSECURITY_MIN"] != "3.0.14" {
		t.Errorf("LIBMODSECURITY_MIN %q : 3.0.14 attendu (Debian 13 et Ubuntu 26.04)", v["LIBMODSECURITY_MIN"])
	}
	// CRS 4.25.1 et 4.25.2 (LTS) exigent libmodsecurity 3.0.16 : refusées par le moteur de la
	// distribution (constats des 17 et 20 nov. 2026).
	if v["CRS_VERSION"] == "4.25.1" || v["CRS_VERSION"] == "4.25.2" {
		t.Errorf("CRS %s exige libmodsecurity 3.0.16 : nginx refuserait les règles", v["CRS_VERSION"])
	}
	cat, err := repos.LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if got := cat.DistributionPackages["waf"]; len(got) != 1 || got[0] != "libnginx-mod-http-modsecurity" {
		t.Errorf("catalogue, groupe waf : %v", got)
	}
	if got := cat.DistributionPackages["web"]; len(got) != 1 || got[0] != "nginx" {
		t.Errorf("catalogue, groupe web : %v", got)
	}
}

// Plus de compilation (G-135) : scripts retirés, paquet sans module, crochet d'apt réduit au
// contrôle des règles après dpkg ; les règles sont essayées avec le moteur de chaque système
// par check-rules.sh, que la CI lance dans les deux systèmes pris en charge.
func TestWAFNoCompilation(t *testing.T) {
	for _, gone := range []string{"waf/build-module.sh", "waf/build-all.sh"} {
		if _, err := os.Stat(gone); err == nil {
			t.Errorf("%s : encore présent", gone)
		}
	}
	build := read(t, "build-deb.sh")
	for _, gone := range []string{"--require-waf", "nginx-modsecurity", "BUILDINFO", "build/waf"} {
		if strings.Contains(build, gone) {
			t.Errorf("build-deb.sh : %q encore présent", gone)
		}
	}
	if !strings.Contains(read(t, "debian/conffiles"), "/etc/apt/apt.conf.d/90w3panel-nginx-modules\n") {
		t.Error("crochet d'apt absent des conffiles")
	}
	if !strings.Contains(build, `"$PKG/apt/w3panel-nginx-modules" "$STAGE/etc/apt/apt.conf.d/90w3panel-nginx-modules"`) {
		t.Error("build-deb.sh : crochet d'apt non livré")
	}
	// G-150 : date des listes de paquets après tout « apt-get update » réussi (Debian n'a pas
	// le crochet d'Ubuntu) ; jamais d'échec d'apt, rien d'autre que la marque.
	if !strings.Contains(read(t, "debian/conffiles"), "/etc/apt/apt.conf.d/15w3panel-update-stamp\n") ||
		!strings.Contains(build, `"$PKG/apt/w3panel-update-stamp" "$STAGE/etc/apt/apt.conf.d/15w3panel-update-stamp"`) {
		t.Error("crochet de date des listes non livré")
	}
	stampHook := read(t, "apt/w3panel-update-stamp")
	var directives []string
	for _, line := range strings.Split(stampHook, "\n") {
		if l := strings.TrimSpace(line); l != "" && !strings.HasPrefix(l, "//") {
			directives = append(directives, l)
		}
	}
	if len(directives) != 1 || directives[0] != `APT::Update::Post-Invoke-Success { "touch /var/lib/apt/periodic/update-success-stamp 2>/dev/null || true"; };` {
		t.Errorf("crochet de date des listes : %q", directives)
	}
	hook := read(t, "apt/w3panel-nginx-modules")
	for _, want := range []string{"DPkg::Post-Invoke", "w3panel-nginx-modules sync", "|| true"} {
		if !strings.Contains(hook, want) {
			t.Errorf("crochet d'apt : %q absent", want)
		}
	}
	if strings.Contains(hook, "Pre-Install-Pkgs") || strings.Contains(hook, "pre-install") {
		t.Error("crochet d'apt : pre-install encore lancé (action retirée du script)")
	}
	if !strings.Contains(read(t, "debian/control"), "libnginx-mod-http-modsecurity") {
		t.Error("control : module ModSecurity de la distribution absent des paquets recommandés")
	}
	check := read(t, "waf/check-rules.sh")
	for _, want := range []string{
		"libnginx-mod-http-modsecurity", `"$WAF/stage-rules.sh"`, "nginx -t", "LIBMODSECURITY_MIN", "/usr/lib/w3panel",
		"modsecurity_rules_file $SHARE/waf/main.conf", "for profile in wordpress nextcloud drupal", "expect 403", "expect 200", "trap cleanup EXIT",
	} {
		if !strings.Contains(check, want) {
			t.Errorf("check-rules.sh : %q absent", want)
		}
	}
	if st, err := os.Stat("waf/check-rules.sh"); err != nil || st.Mode().Perm()&0o111 == 0 {
		t.Errorf("check-rules.sh non exécutable : %v", err)
	}
	// CI (absente d'un export du seul dossier W3Panel) : règles essayées dans les deux systèmes.
	if ci, err := os.ReadFile("../../.github/workflows/ci.yml"); err == nil {
		for _, want := range []string{"waf-rules:", `image: "debian:13"`, `image: "ubuntu:26.04"`, "packaging/waf/check-rules.sh", "needs: waf-rules"} {
			if !strings.Contains(string(ci), want) {
				t.Errorf("ci.yml : %q absent", want)
			}
		}
		for _, gone := range []string{"build-module.sh", "--require-waf", "debian:12", "ubuntu:22.04", "ubuntu:24.04\""} {
			if strings.Contains(string(ci), gone) {
				t.Errorf("ci.yml : %q encore présent", gone)
			}
		}
	}
}

// wafEnv : faux système pour w3panel-nginx-modules. STUB_NGINX_T_FAIL (nginx -t refuse
// tout), STUB_NGINX_T_FAIL_RULES (nginx -t refuse les règles), STUB_NGINX_T_FAIL_SITE (nginx -t
// refuse un site marqué SITE_INVALIDE), STUB_LIB_VERSION (version de la bibliothèque de la
// distribution), STUB_NGINX_FAILED (nginx arrêté sur un échec).
type wafEnv struct {
	root, log string
	env       []string
}

// wafNginxConf : nginx.conf de la distribution (extrait) ; le script ne doit jamais y toucher.
const wafNginxConf = "user www-data;\ninclude /etc/nginx/modules-enabled/*.conf;\nhttp {\n\tinclude /etc/nginx/conf.d/*.conf;\n\tinclude /etc/nginx/sites-enabled/*;\n}\n"

// wafModuleFile : fichier posé dans modules-enabled par le paquet libnginx-mod-http-modsecurity.
const wafModuleFile = "etc/nginx/modules-enabled/50-mod-http-modsecurity.conf"

func newWAFEnv(t *testing.T, withModule bool) *wafEnv {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(t.TempDir(), "bin")
	stubs := map[string]string{
		"nginx": `case "$1" in
  -v) echo "nginx version: nginx/1.26.3" >&2 ;;
  -t) [ -z "$STUB_NGINX_T_FAIL" ] || { echo "nginx: [emerg] unknown directive" >&2; exit 1; }
      if [ -n "$STUB_NGINX_T_FAIL_SITE" ] && grep -qs SITE_INVALIDE "$W3PANEL_TEST_ROOT"/etc/nginx/modsecurity/active/*.conf; then
        echo "nginx: [emerg] site error" >&2; exit 1
      fi
      if [ -n "$STUB_NGINX_T_FAIL_RULES" ] && grep -q '^modsecurity_rules_file' "$W3PANEL_TEST_ROOT/etc/nginx/conf.d/w3panel-modsecurity.conf" 2>/dev/null; then
        echo "nginx: [emerg] Rules error" >&2; exit 1
      fi ;;
esac`,
		"systemctl": `case "$1" in
  is-active) [ -z "$STUB_NGINX_FAILED" ] || exit 3 ;;
  is-failed) [ -n "$STUB_NGINX_FAILED" ] || exit 1 ;;
esac`,
		// Un paquet retiré mais non purgé (rc) ne compte pas.
		"dpkg-query": `printf 'ii |libnginx-mod-http-modsecurity 1.0.3-2+b2\nii |libmodsecurity3t64 %s\nrc |libmodsecurity3 3.0.9-1\n' "${STUB_LIB_VERSION:-3.0.14-1+deb13u1}"`,
	}
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range stubs {
		script := "#!/bin/bash\necho \"" + name + " $*\" >> \"$STUB_LOG\"\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e := &wafEnv{root: root, log: filepath.Join(t.TempDir(), "log")}
	e.env = []string{"W3PANEL_TEST_ROOT=" + root, "STUB_LOG=" + e.log, "PATH=" + bin + ":/usr/bin:/bin"}
	e.write(t, "etc/nginx/nginx.conf", wafNginxConf)
	e.write(t, "etc/nginx/modules-enabled/10-mod-http-ndk.conf", "load_module modules/ndk_http_module.so;\n")
	e.write(t, "run/systemd/system/.keep", "")
	e.write(t, "etc/nginx/modsecurity/sites/site1.conf", "modsecurity on;\n")
	e.write(t, "usr/share/w3panel/waf/main.conf", "Include /etc/nginx/modsecurity/settings.conf\n")
	e.write(t, "usr/share/w3panel/waf/settings.conf", wafDefaultSettings)
	e.write(t, "usr/share/w3panel/waf/VERSIONS", "CRS_VERSION=4.30.0\n")
	if withModule {
		e.write(t, wafModuleFile, wafModuleLine)
	}
	return e
}

// write pose un fichier sous la fausse racine.
func (e *wafEnv) write(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(e.root, filepath.Dir(p)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, p), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// run lance le script et exige le code de sortie 0.
func (e *wafEnv) run(t *testing.T, stdin string, args []string, env ...string) (log, stdout, stderr string) {
	t.Helper()
	return e.runCode(t, 0, stdin, args, env...)
}

// runCode lance le script et exige le code de sortie donné (1 : quelque chose a été refusé).
func (e *wafEnv) runCode(t *testing.T, code int, stdin string, args []string, env ...string) (log, stdout, stderr string) {
	t.Helper()
	_ = os.Remove(e.log)
	cmd := exec.Command("bash", append([]string{"libexec/w3panel-nginx-modules"}, args...)...)
	cmd.Env = append(append(os.Environ(), e.env...), env...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	got := 0
	if exit, ok := err.(*exec.ExitError); ok {
		got = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if got != code {
		t.Fatalf("w3panel-nginx-modules %v : code %d, attendu %d\n%s", args, got, code, errb.String())
	}
	b, _ := os.ReadFile(e.log)
	return string(b), out.String(), errb.String()
}

func (e *wafEnv) file(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.root, p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// httpConf : fichier du contexte http (règles chargées ou commentaire).
func (e *wafEnv) httpConf(t *testing.T) string {
	t.Helper()
	return e.file(t, "etc/nginx/conf.d/w3panel-modsecurity.conf")
}

// untouched : le script n'a touché ni à nginx.conf ni au fichier du module (ils appartiennent
// aux paquets de la distribution), et n'a rien posé d'autre dans modules-enabled.
func (e *wafEnv) untouched(t *testing.T, withModule bool) {
	t.Helper()
	if got := e.file(t, "etc/nginx/nginx.conf"); got != wafNginxConf {
		t.Errorf("nginx.conf modifié : %q", got)
	}
	entries, _ := os.ReadDir(filepath.Join(e.root, "etc/nginx/modules-enabled"))
	want := 1
	if withModule {
		want = 2
		if got := e.file(t, wafModuleFile); got != wafModuleLine {
			t.Errorf("fichier du module modifié : %q", got)
		}
	}
	if len(entries) != want {
		t.Errorf("modules-enabled : %d fichiers, %d attendus", len(entries), want)
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/nginx/w3panel-modules")); err == nil {
		t.Error("ancien dossier w3panel-modules créé")
	}
}

const (
	wafModuleLine      = "load_module modules/ngx_http_modsecurity_module.so;\n"
	wafDefaultSettings = "SecAction \"id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=1\"\n"
	wafRulesLines      = "modsecurity off;\nmodsecurity_rules_file /usr/share/w3panel/waf/main.conf;\n"
	wafHTTPUnused      = "# Aucun site n'utilise le pare-feu applicatif : règles non chargées (mémoire de nginx épargnée).\n"
	wafHTTPOff         = "# Module ModSecurity non chargé (paquet libnginx-mod-http-modsecurity absent ou désactivé) : pare-feu applicatif indisponible.\n"
	wafEngineLine      = "\n# Moteur de la distribution : libmodsecurity3t64 3.0.14-1+deb13u1, libnginx-mod-http-modsecurity 1.0.3-2+b2\n"
	wafStatusLoaded    = "loaded nginx=1.26.3 modsecurity=3.0.14 "
)

// Module de la distribution chargé, nginx d'accord : règles chargées, nginx rechargé, sans
// toucher à nginx.conf ni à modules-enabled ; un second passage ne fait rien.
func TestNginxModulesLoadsRules(t *testing.T) {
	e := newWAFEnv(t, true)
	log, _, _ := e.run(t, "", []string{"sync"})
	e.untouched(t, true)
	if !strings.Contains(log, "nginx -t") || !strings.Contains(log, "systemctl reload nginx") {
		t.Errorf("contrôle puis rechargement attendus : %s", log)
	}
	// Règles chargées une fois au niveau http, aucun site analysé par défaut ; le fichier porte
	// l'empreinte des règles et la version du moteur ; réglages globaux posés depuis le modèle ;
	// dossier du journal d'audit créé, fermé aux autres comptes.
	if got := e.httpConf(t); !strings.HasSuffix(got, wafRulesLines) || strings.Count(got, "\nmodsecurity") != 2 ||
		!regexp.MustCompile(`\n# Empreinte des règles livrées : [0-9a-f]{64}\n`).MatchString(got) || !strings.Contains(got, wafEngineLine) {
		t.Errorf("w3panel-modsecurity.conf : %q", got)
	}
	if got := e.file(t, "etc/nginx/modsecurity/settings.conf"); got != wafDefaultSettings {
		t.Errorf("settings.conf : %q", got)
	}
	if st, err := os.Stat(filepath.Join(e.root, "var/log/w3panel/modsecurity")); err != nil || st.Mode().Perm() != 0o750 {
		t.Errorf("dossier du journal d'audit : %v %v", st, err)
	}
	log, _, _ = e.run(t, "", []string{"sync"})
	if strings.Contains(log, "reload") || strings.Contains(log, "nginx -t") {
		t.Errorf("second passage : rien à faire, journal %s", log)
	}
	if _, out, _ := e.run(t, "", []string{"status"}); out != wafStatusLoaded+"crs=4.30.0\n" {
		t.Errorf("status : %q", out)
	}
	// Mise à jour du paquet qui change les règles : contrôle et rechargement.
	e.write(t, "usr/share/w3panel/waf/main.conf", "Include /etc/nginx/modsecurity/settings.conf\n# 4.31.0\n")
	if log, _, _ = e.run(t, "", []string{"sync"}); !strings.Contains(log, "nginx -t") || !strings.Contains(log, "systemctl reload nginx") {
		t.Errorf("règles changées : contrôle puis rechargement attendus, journal %s", log)
	}
	// Plus aucun site analysé : règles retirées (mémoire) ; un site de nouveau : règles remises.
	sites := filepath.Join(e.root, "etc/nginx/modsecurity/sites")
	if err := os.Rename(filepath.Join(sites, "site1.conf"), filepath.Join(sites, "site1.conf.off")); err != nil {
		t.Fatal(err)
	}
	if log, _, _ = e.run(t, "", []string{"sync"}); e.httpConf(t) != wafHTTPUnused || !strings.Contains(log, "systemctl reload nginx") {
		t.Errorf("aucun site : %q, journal %s", e.httpConf(t), log)
	}
	if _, out, _ := e.run(t, "", []string{"status"}); out != wafStatusLoaded+"rules=unused\n" {
		t.Errorf("status : %q", out)
	}
	if err := os.Rename(filepath.Join(sites, "site1.conf.off"), filepath.Join(sites, "site1.conf")); err != nil {
		t.Fatal(err)
	}
	if e.run(t, "", []string{"sync"}); !strings.HasSuffix(e.httpConf(t), wafRulesLines) {
		t.Errorf("site de nouveau analysé : règles non remises (%q)", e.httpConf(t))
	}
	// Réglages de l'administrateur jamais écrasés par le modèle.
	custom := "SecAction \"id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=2\"\n"
	e.write(t, "etc/nginx/modsecurity/settings.conf", custom)
	if err := os.Remove(filepath.Join(e.root, wafModuleFile)); err != nil {
		t.Fatal(err)
	}
	e.run(t, "", []string{"sync"})
	e.write(t, wafModuleFile, wafModuleLine)
	e.run(t, "", []string{"sync"})
	if got := e.file(t, "etc/nginx/modsecurity/settings.conf"); got != custom {
		t.Errorf("réglages écrasés : %q", got)
	}
	e.untouched(t, true)
}

// Mise à jour du moteur par la distribution (bibliothèque ou module) : le fichier des règles
// change, donc les règles sont recontrôlées ; acceptées : nginx rechargé ; refusées par le
// nouveau moteur : retirées, nginx reste en service.
func TestNginxModulesEngineUpdate(t *testing.T) {
	e := newWAFEnv(t, true)
	e.run(t, "", []string{"sync"})
	log, _, _ := e.run(t, "", []string{"sync"}, "STUB_LIB_VERSION=3.0.14-1+deb13u2")
	if !strings.Contains(log, "nginx -t") || !strings.Contains(log, "systemctl reload nginx") {
		t.Errorf("bibliothèque mise à jour : contrôle puis rechargement attendus, journal %s", log)
	}
	if got := e.httpConf(t); !strings.Contains(got, "libmodsecurity3t64 3.0.14-1+deb13u2,") || !strings.HasSuffix(got, wafRulesLines) {
		t.Errorf("w3panel-modsecurity.conf : %q", got)
	}
	if log, _, _ = e.run(t, "", []string{"sync"}, "STUB_LIB_VERSION=3.0.14-1+deb13u2"); strings.Contains(log, "nginx -t") {
		t.Errorf("même moteur : rien à contrôler, journal %s", log)
	}
	_, _, stderr := e.runCode(t, 1, "", []string{"sync"}, "STUB_LIB_VERSION=3.0.15-1", "STUB_NGINX_T_FAIL_RULES=1")
	if got := e.httpConf(t); strings.Contains(got, "\nmodsecurity") || !strings.Contains(got, "refusées par « nginx -t »") {
		t.Errorf("règles refusées par le nouveau moteur : gardées (%q)", got)
	}
	if !strings.Contains(stderr, "règles du pare-feu applicatif refusées") {
		t.Errorf("avertissement : %q", stderr)
	}
	if _, out, _ := e.run(t, "", []string{"status"}, "STUB_LIB_VERSION=3.0.15-1"); out != "loaded nginx=1.26.3 modsecurity=3.0.15 rules=unavailable\n" {
		t.Errorf("status : %q", out)
	}
}

// Règles refusées par nginx -t : règles retirées, nginx rechargé ; un passage suivant réessaie
// sans recharger nginx tant que rien ne change. Le module de la distribution n'est jamais
// retiré : si nginx -t refuse encore sans les règles, la cause est ailleurs et le script le dit.
func TestNginxModulesRulesRefused(t *testing.T) {
	e := newWAFEnv(t, true)
	log, _, stderr := e.runCode(t, 1, "", []string{"sync"}, "STUB_NGINX_T_FAIL_RULES=1")
	if got := e.httpConf(t); strings.Contains(got, "\nmodsecurity") || !strings.Contains(got, "refusées par « nginx -t »") {
		t.Errorf("règles gardées : %q", got)
	}
	if !strings.Contains(stderr, "règles du pare-feu applicatif refusées") || !strings.Contains(log, "systemctl reload nginx") {
		t.Errorf("avertissement ou rechargement manquant : %q\n%s", stderr, log)
	}
	if _, out, _ := e.run(t, "", []string{"status"}); out != wafStatusLoaded+"rules=unavailable\n" {
		t.Errorf("status : %q", out)
	}
	log, _, _ = e.runCode(t, 1, "", []string{"sync"}, "STUB_NGINX_T_FAIL_RULES=1")
	if !strings.Contains(log, "nginx -t") || strings.Contains(log, "reload") {
		t.Errorf("second passage : contrôle sans rechargement attendu, journal %s", log)
	}
	// Règles de nouveau acceptées : remises.
	e.run(t, "", []string{"sync"})
	if got := e.httpConf(t); !strings.HasSuffix(got, wafRulesLines) {
		t.Errorf("règles non remises : %q", got)
	}
	e.untouched(t, true)

	// nginx -t refuse tout, même sans les règles : règles retirées quand même, module laissé.
	e = newWAFEnv(t, true)
	_, _, stderr = e.runCode(t, 1, "", []string{"sync"}, "STUB_NGINX_T_FAIL=1")
	if got := e.httpConf(t); strings.Contains(got, "\nmodsecurity") {
		t.Errorf("règles gardées alors que nginx -t refuse : %q", got)
	}
	if !strings.Contains(stderr, "la cause est ailleurs") {
		t.Errorf("avertissement : %q", stderr)
	}
	e.untouched(t, true)
}

// Désinstallation de W3Panel : règles retirées, sites en commentaire, nginx rechargé ; le
// module de la distribution reste ; sans configuration posée, rien.
func TestNginxModulesDisable(t *testing.T) {
	e := newWAFEnv(t, true)
	e.run(t, "", []string{"sync"})
	log, _, _ := e.run(t, "", []string{"disable"})
	if got := e.httpConf(t); strings.Contains(got, "\nmodsecurity") || !strings.HasPrefix(got, "# W3Panel désinstallé") {
		t.Errorf("règles encore chargées : %q", got)
	}
	if got := e.file(t, "etc/nginx/modsecurity/active/site1.conf"); !strings.HasPrefix(got, "# ") {
		t.Errorf("site encore analysé : %q", got)
	}
	if !strings.Contains(log, "nginx -t") || !strings.Contains(log, "systemctl reload nginx") {
		t.Errorf("contrôle puis rechargement attendus : %s", log)
	}
	if log, _, _ = e.run(t, "", []string{"disable"}); strings.Contains(log, "reload") {
		t.Errorf("second passage : rien à faire, journal %s", log)
	}
	e.untouched(t, true)
	if !strings.Contains(read(t, "debian/prerm"), `"$1" = "remove" ] && [ -x /usr/lib/w3panel/libexec/w3panel-nginx-modules ]; then
  /usr/lib/w3panel/libexec/w3panel-nginx-modules disable || true`) {
		t.Error("prerm : w3panel-nginx-modules disable non lancé à la suppression")
	}
	// Action retirée avec le module compilé.
	if _, _, stderr := e.runCode(t, 2, "", []string{"pre-install"}); !strings.Contains(stderr, "usage") {
		t.Errorf("pre-install encore accepté : %q", stderr)
	}
}

// Module de la distribution absent ou désactivé : aucune directive du pare-feu n'est chargée
// (nginx ne les connaîtrait pas), les sites sont servis sans analyse, et l'état le dit.
func TestNginxModulesWithoutModule(t *testing.T) {
	cases := map[string]string{
		"paquet absent":       "",
		"module désactivé":    "# load_module modules/ngx_http_modsecurity_module.so;\n",
		"fichier d'un autre":  "load_module modules/ngx_http_geoip_module.so;\n",
		"fichier vide":        "\n",
		"ligne non terminale": "  # commentaire\n#load_module modules/ngx_http_modsecurity_module.so;\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			e := newWAFEnv(t, false)
			if content != "" {
				e.write(t, wafModuleFile, content)
			}
			_, _, stderr := e.run(t, "", []string{"sync"})
			if got := e.httpConf(t); got != wafHTTPOff {
				t.Errorf("w3panel-modsecurity.conf : %q (directives inconnues sans le module)", got)
			}
			if got := e.file(t, "etc/nginx/modsecurity/active/site1.conf"); !strings.HasPrefix(got, "# Pare-feu applicatif indisponible") {
				t.Errorf("site : %q", got)
			}
			if !strings.Contains(stderr, "libnginx-mod-http-modsecurity absent ou désactivé") {
				t.Errorf("avertissement : %q", stderr)
			}
			if _, out, _ := e.run(t, "", []string{"status"}); out != "unavailable module ModSecurity de nginx non chargé (paquet libnginx-mod-http-modsecurity absent ou désactivé)\n" {
				t.Errorf("status : %q", out)
			}
		})
	}
	// Le paquet du module arrive (ou revient) : règles et sites remis.
	e := newWAFEnv(t, false)
	e.run(t, "", []string{"sync"})
	e.write(t, wafModuleFile, "\tload_module modules/ngx_http_modsecurity_module.so;\n")
	e.run(t, "", []string{"sync"})
	if got := e.httpConf(t); !strings.HasSuffix(got, wafRulesLines) || e.file(t, "etc/nginx/modsecurity/active/site1.conf") != "modsecurity on;\n" {
		t.Errorf("module revenu : règles ou site non remis (%q)", got)
	}

	// Paquet du module retiré alors que les règles étaient chargées : nginx s'est arrêté sur
	// des directives devenues inconnues ; elles sont retirées et nginx est relancé.
	if err := os.Remove(filepath.Join(e.root, wafModuleFile)); err != nil {
		t.Fatal(err)
	}
	log, _, _ := e.run(t, "", []string{"sync"}, "STUB_NGINX_FAILED=1")
	if e.httpConf(t) != wafHTTPOff || !strings.Contains(log, "systemctl restart nginx") || strings.Contains(log, "systemctl reload nginx") {
		t.Errorf("nginx arrêté sur un échec : relance attendue, %q, journal %s", e.httpConf(t), log)
	}
	// nginx refuse encore sa configuration : pas de relance.
	e.write(t, wafModuleFile, wafModuleLine)
	e.run(t, "", []string{"sync"})
	if err := os.Remove(filepath.Join(e.root, wafModuleFile)); err != nil {
		t.Fatal(err)
	}
	if log, _, _ = e.run(t, "", []string{"sync"}, "STUB_NGINX_FAILED=1", "STUB_NGINX_T_FAIL=1"); strings.Contains(log, "systemctl restart nginx") {
		t.Errorf("nginx relancé malgré le refus de nginx -t : %s", log)
	}
}

// w3panel-setup (postinst) lance le chargement des règles et rend sans effet le pool
// « www » des paquets PHP-FPM (G-134).
func TestSetupSyncsNginxModules(t *testing.T) {
	e := newEnv(t)
	for name, tag := range map[string]string{"w3panel-nginx-modules": "nginx-modules", "w3panel-php": "php-helper"} {
		script := filepath.Join(e.root, "usr/lib/w3panel/libexec", name)
		if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(script, []byte("#!/bin/bash\necho \""+tag+" $*\" >> \"$STUB_LOG\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	log, _ := e.run(t)
	if !strings.Contains(log, "nginx-modules sync\n") {
		t.Errorf("w3panel-nginx-modules sync non lancé :\n%s", log)
	}
	if !strings.Contains(log, "php-helper default-pool\n") {
		t.Errorf("w3panel-php default-pool non lancé :\n%s", log)
	}
}

// stageRules lance waf/stage-rules.sh dans un arbre neuf et rend la racine de l'arbre.
func stageRules(t *testing.T, script string) (string, error) {
	t.Helper()
	dest := t.TempDir()
	out, err := exec.Command("bash", script, dest).CombinedOutput()
	if err != nil {
		return dest, fmt.Errorf("%v : %s", err, out)
	}
	return dest, nil
}

// Archives des règles figées : empreintes de waf/versions ; une archive modifiée est refusée.
func TestWAFRulesArchivesPinned(t *testing.T) {
	v := wafVersions(t)
	for _, a := range []struct{ file, sum string }{
		{"coreruleset-" + v["CRS_VERSION"] + "-minimal.tar.gz", v["CRS_SHA256"]},
		{"wordpress-rule-exclusions-plugin-" + v["WORDPRESS_PLUGIN_VERSION"] + ".tar.gz", v["WORDPRESS_PLUGIN_SHA256"]},
		{"nextcloud-rule-exclusions-plugin-" + v["NEXTCLOUD_PLUGIN_VERSION"] + ".tar.gz", v["NEXTCLOUD_PLUGIN_SHA256"]},
		{"drupal-rule-exclusions-plugin-" + v["DRUPAL_PLUGIN_VERSION"] + ".tar.gz", v["DRUPAL_PLUGIN_SHA256"]},
	} {
		b, err := os.ReadFile(filepath.Join("waf/sources", a.file))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(b)); got != a.sum {
			t.Errorf("%s : empreinte %s, attendu %s", a.file, got, a.sum)
		}
	}
	// Copie de packaging/waf avec l'archive de CRS altérée : stage-rules.sh refuse.
	dir := t.TempDir()
	if out, err := exec.Command("cp", "-a", "waf/.", dir).CombinedOutput(); err != nil {
		t.Fatalf("%v : %s", err, out)
	}
	archive := filepath.Join(dir, "sources", "coreruleset-"+v["CRS_VERSION"]+"-minimal.tar.gz")
	f, err := os.OpenFile(archive, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("x")
	f.Close()
	if dest, err := stageRules(t, filepath.Join(dir, "stage-rules.sh")); err == nil || !strings.Contains(err.Error(), "empreinte différente") {
		t.Errorf("archive altérée acceptée : %v", err)
	} else if _, err := os.Stat(filepath.Join(dest, "usr/share/w3panel/waf")); err == nil {
		t.Error("archive altérée : règles quand même installées")
	}
}

// Règles livrées : chaque Include de main.conf trouve ses fichiers dans l'arbre du paquet
// (réglages globaux : modèle livré), dans l'ordre que CRS exige ; configuration de base avec
// les règles 200000 à 200007 ; règle 920280 levée pour HTTP/3 (10011) ; version de la
// configuration de CRS et numéros des règles de W3Panel cohérents.
func TestWAFRulesStaged(t *testing.T) {
	dest, err := stageRules(t, "waf/stage-rules.sh")
	if err != nil {
		t.Fatal(err)
	}
	v := wafVersions(t)
	waf := filepath.Join(dest, "usr/share/w3panel/waf")
	mainConf, err := os.ReadFile(filepath.Join(waf, "main.conf"))
	if err != nil {
		t.Fatal(err)
	}
	var includes []string
	for _, line := range strings.Split(string(mainConf), "\n") {
		if strings.HasPrefix(line, "Include ") {
			includes = append(includes, strings.TrimPrefix(line, "Include "))
		}
	}
	want := []string{
		"/usr/share/w3panel/waf/modsecurity.conf", "/usr/share/w3panel/waf/crs-setup.conf",
		"/etc/nginx/modsecurity/settings.conf", "/usr/share/w3panel/waf/plugins.conf",
		"/usr/share/w3panel/waf/crs/plugins/*-config.conf", "/usr/share/w3panel/waf/crs/plugins/*-before.conf",
		"/usr/share/w3panel/waf/crs/rules/*.conf", "/usr/share/w3panel/waf/crs/plugins/*-after.conf",
	}
	if strings.Join(includes, "\n") != strings.Join(want, "\n") {
		t.Fatalf("Include de main.conf :\n%s", strings.Join(includes, "\n"))
	}
	for _, inc := range includes {
		local := filepath.Join(dest, inc)
		if inc == "/etc/nginx/modsecurity/settings.conf" {
			local = filepath.Join(waf, "settings.conf")
		}
		if m, _ := filepath.Glob(local); len(m) == 0 {
			t.Errorf("Include %s : aucun fichier", inc)
		}
	}
	rules, _ := filepath.Glob(filepath.Join(waf, "crs/rules/*.conf"))
	if len(rules) < 20 {
		t.Errorf("règles de CRS : %d fichiers", len(rules))
	}
	for _, name := range []string{"REQUEST-901-INITIALIZATION.conf", "REQUEST-942-APPLICATION-ATTACK-SQLI.conf", "REQUEST-949-BLOCKING-EVALUATION.conf", "lfi-os-files.data"} {
		if _, err := os.Stat(filepath.Join(waf, "crs/rules", name)); err != nil {
			t.Errorf("CRS : %s absent", name)
		}
	}
	if m, _ := filepath.Glob(filepath.Join(waf, "crs/rules/*.example")); len(m) != 0 {
		t.Errorf("modèles de CRS livrés : %v", m)
	}
	for _, name := range []string{"unicode.mapping", "crs/LICENSE", "crs/plugins/LICENSE-wordpress", "crs/plugins/LICENSE-nextcloud", "crs/plugins/LICENSE-drupal"} {
		if _, err := os.Stat(filepath.Join(waf, name)); err != nil {
			t.Errorf("%s absent", name)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(waf, "VERSIONS")); !strings.Contains(string(b), "CRS_VERSION="+v["CRS_VERSION"]+"\n") {
		t.Errorf("VERSIONS : %q", b)
	}

	base := read(t, "waf/conf/modsecurity.conf")
	for _, want := range []string{
		"\nSecRuleEngine On\n", "\nSecRequestBodyAccess On\n", "ctl:requestBodyProcessor=XML", "ctl:requestBodyProcessor=JSON",
		"id:'200000'", "id:'200001'", "id:'200002'", "id:'200003'", "id:'200004'", "id:'200005'", "id:'200007'",
		"\nSecRequestBodyLimitAction ProcessPartial\n", "\nSecResponseBodyAccess Off\n", "\nSecAuditEngine RelevantOnly\n",
		"\nSecAuditLogFormat JSON\n",
		"\nSecUnicodeMapFile /usr/share/w3panel/waf/unicode.mapping 20127\n",
	} {
		if !strings.Contains(base, want) {
			t.Errorf("modsecurity.conf : %q absent", want)
		}
	}
	// Moteur de la distribution (libmodsecurity 3.0.14, G-135) : la variable
	// MULTIPART_DUPLICATE_PART_HEADER, inconnue de cette version, faisait refuser toute la
	// configuration (essai du 20 nov. 2026) ; elle ne doit apparaître dans aucune directive.
	for _, f := range []string{"waf/conf/modsecurity.conf", "waf/conf/crs-setup.conf", "waf/conf/plugins.conf", "waf/conf/settings.conf", "waf/conf/main.conf"} {
		for _, line := range strings.Split(read(t, f), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(line, "MULTIPART_DUPLICATE_PART_HEADER") {
				t.Errorf("%s : MULTIPART_DUPLICATE_PART_HEADER utilisée (refusée par libmodsecurity 3.0.14)", f)
			}
		}
	}
	// Action de la LTS 4.25.1 et 4.25.2 que la 3.0.14 refuse : absente des règles livrées.
	for _, f := range rules {
		if b, _ := os.ReadFile(f); regexp.MustCompile(`ctl:ruleRemoveTarget[A-Za-z]*=[^,"]*@`).Match(b) {
			t.Errorf("%s : action « ctl:ruleRemoveTarget…@ », refusée par libmodsecurity 3.0.14", filepath.Base(f))
		}
	}
	// Aucun journal d'audit au niveau http : il remplacerait celui de chaque site.
	if regexp.MustCompile(`(?m)^\s*SecAuditLog\s`).MatchString(base) {
		t.Error("modsecurity.conf : SecAuditLog global (écrase le journal des sites)")
	}
	// Jamais le corps des requêtes dans le journal d'audit (mots de passe).
	if m := regexp.MustCompile(`(?m)^SecAuditLogParts (\S+)$`).FindStringSubmatch(base); m == nil || strings.ContainsAny(m[1], "CIJ") {
		t.Errorf("SecAuditLogParts : %v", m)
	}
	// Gros envois : refus de corps illisible levé seulement pour un multipart tronqué.
	if !strings.Contains(base, "SecRule INBOUND_DATA_ERROR \"@eq 1\" \\\n    \"id:10010,phase:2,pass,nolog,t:none,chain\"\n    SecRule REQBODY_PROCESSOR \"@streq MULTIPART\" \\\n        \"t:none,ctl:ruleRemoveById=200002-200004\"") ||
		strings.Index(base, "id:10010") > strings.Index(base, "id:'200002'") {
		t.Error("modsecurity.conf : règle 10010 (multipart tronqué) absente ou après la 200002")
	}
	// HTTP/3 (G-136) : le connecteur de la distribution ne présente pas « :authority » comme
	// en-tête Host et la règle 920280 de CRS refusait toute requête HTTP/3 d'un site en blocage
	// (essai du 20 nov. 2026). Levée pour HTTP/3 seulement, en phase 1, avant les règles de CRS
	// (modsecurity.conf est le premier Include de main.conf).
	if !strings.Contains(base, "\nSecRule REQUEST_PROTOCOL \"@beginsWith HTTP/3\" \\\n    \"id:10011,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920280\"\n") {
		t.Error("modsecurity.conf : règle 10011 (920280 levée pour HTTP/3) absente ou modifiée")
	}
	if n := strings.Count(base, "ctl:ruleRemoveById=920280"); n != 1 {
		t.Errorf("modsecurity.conf : règle 920280 levée %d fois (attendu : une, pour HTTP/3 seulement)", n)
	}
	// « quic reuseport » : sans reuseport, un nginx à plusieurs processus perd des requêtes QUIC
	// (tâche waf-rules en échec sur les machines de GitHub, 20 nov. 2026).
	for _, want := range []string{"quic reuseport;", "--http3-only", `expect 200 "HTTP/3, page normale"`, `expect 403 "HTTP/3, lecture de fichier"`} {
		if !strings.Contains(read(t, "waf/check-rules.sh"), want) {
			t.Errorf("check-rules.sh : %q absent (essai HTTP/3)", want)
		}
	}
	setupVersion := strings.ReplaceAll(v["CRS_VERSION"], ".", "")
	crsSetup := read(t, "waf/conf/crs-setup.conf")
	if !strings.Contains(crsSetup, "setvar:tx.crs_setup_version="+setupVersion+"\"") {
		t.Errorf("crs-setup.conf : tx.crs_setup_version=%s absent", setupVersion)
	}
	// « Expect » admis (envois de curl, PHP, .NET), les autres en-têtes interdits de CRS gardés.
	if m := regexp.MustCompile(`setvar:'tx.restricted_headers_basic=([^']*)'`).FindStringSubmatch(crsSetup); m == nil ||
		strings.Contains(m[1], "/expect/") || !strings.Contains(m[1], "/proxy/ ") || !strings.Contains(m[1], "/x-middleware-subrequest/") {
		t.Errorf("crs-setup.conf : en-têtes interdits %v", m)
	}
	for _, f := range []string{"waf/conf/crs-setup.conf", "waf/conf/settings.conf"} {
		for _, m := range regexp.MustCompile(`ver:'OWASP_CRS/([0-9.]+)'`).FindAllStringSubmatch(read(t, f), -1) {
			if m[1] != v["CRS_VERSION"] {
				t.Errorf("%s : ver %s, CRS %s", f, m[1], v["CRS_VERSION"])
			}
		}
	}
	// Extensions : chacune désactivée par défaut, numéros de W3Panel uniques (10000-10099).
	plugins := read(t, "waf/conf/plugins.conf")
	for _, name := range []string{"wordpress", "nextcloud", "drupal"} {
		if !strings.Contains(plugins, "SecRule &TX:"+name+"-rule-exclusions-plugin_enabled \"@eq 0\"") ||
			!strings.Contains(plugins, "setvar:'tx."+name+"-rule-exclusions-plugin_enabled=0'") {
			t.Errorf("plugins.conf : extension %s non désactivée par défaut", name)
		}
		if _, err := os.Stat(filepath.Join(waf, "crs/plugins", name+"-rule-exclusions-before.conf")); err != nil {
			t.Errorf("extension %s absente", name)
		}
	}
	seen := map[string]string{}
	for _, f := range []string{"waf/conf/modsecurity.conf", "waf/conf/crs-setup.conf", "waf/conf/plugins.conf", "waf/conf/settings.conf"} {
		for _, m := range regexp.MustCompile(`id:'?([0-9]+)`).FindAllStringSubmatch(read(t, f), -1) {
			if prev, ok := seen[m[1]]; ok {
				t.Errorf("règle %s en double : %s et %s", m[1], prev, f)
			}
			seen[m[1]] = f
		}
	}
	for _, m := range regexp.MustCompile(`id:([0-9]+)`).FindAllStringSubmatch(plugins, -1) {
		if n := m[1]; len(n) != 5 || n[:3] != "100" {
			t.Errorf("plugins.conf : numéro %s hors de 10000-10099", n)
		}
	}
	if !strings.Contains(read(t, "build-deb.sh"), `"$PKG/waf/stage-rules.sh" "$STAGE"`) {
		t.Error("build-deb.sh : stage-rules.sh non lancé")
	}
	if !strings.Contains(read(t, "logrotate/w3panel"), "/var/log/w3panel/modsecurity/*.log {") ||
		!regexp.MustCompile(`(?s)/var/log/w3panel/modsecurity/\*\.log \{[^}]*copytruncate`).MatchString(read(t, "logrotate/w3panel")) {
		t.Error("logrotate : journal d'audit sans copytruncate")
	}
}

// Fichiers des sites (lot W2) : le vhost inclut active/<domaine>.conf, copie de
// sites/<domaine>.conf quand module et règles sont chargés, commentaire sinon ; configuration
// d'un site refusée par nginx -t : copie précédente remise, code 1, règles des autres sites
// gardées.
func TestNginxModulesSites(t *testing.T) {
	e := newWAFEnv(t, true)
	active := func(name string) string { return e.file(t, "etc/nginx/modsecurity/active/"+name+".conf") }
	writeSite := func(name, content string) {
		if err := os.WriteFile(filepath.Join(e.root, "etc/nginx/modsecurity/sites", name+".conf"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const siteOff = "# Pare-feu applicatif indisponible (w3panel-nginx-modules status) : site servi sans analyse.\n"
	detection := "modsecurity on;\nmodsecurity_rules 'SecRuleEngine DetectionOnly';\n"

	// G-107 : journal du site créé en 0600 avant nginx ; journaux existants remis en 0600.
	audit := filepath.Join(e.root, "var/log/w3panel/modsecurity")
	os.MkdirAll(audit, 0o750)
	os.WriteFile(filepath.Join(audit, "ancien.log-2026-11-16"), []byte("x"), 0o666)
	os.Chmod(filepath.Join(audit, "ancien.log-2026-11-16"), 0o666)
	e.run(t, "", []string{"sync"})
	if got := active("site1"); got != "modsecurity on;\n" {
		t.Fatalf("copie du site : %q", got)
	}
	for _, f := range []string{"site1.log", "ancien.log-2026-11-16"} {
		if st, err := os.Stat(filepath.Join(audit, f)); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("journal %s : %v %v", f, st, err)
		}
	}
	writeSite("site1", detection)
	if log, _, _ := e.run(t, "", []string{"sync"}, "STUB_NGINX_T_FAIL_SITE=1"); active("site1") != detection || !strings.Contains(log, "systemctl reload nginx") {
		t.Errorf("changement du site : %q, journal %s", active("site1"), log)
	}

	// Configuration refusée : copie précédente gardée, code 1, rien à recharger.
	writeSite("site1", "modsecurity on; # SITE_INVALIDE\n")
	log, _, stderr := e.runCode(t, 1, "", []string{"sync"}, "STUB_NGINX_T_FAIL_SITE=1")
	if active("site1") != detection || !strings.Contains(stderr, "refusée par « nginx -t » pour : site1") || strings.Contains(log, "reload") {
		t.Errorf("site refusé : %q, %q, journal %s", active("site1"), stderr, log)
	}
	if !strings.HasSuffix(e.httpConf(t), wafRulesLines) {
		t.Errorf("règles retirées pour un site refusé : %q", e.httpConf(t))
	}
	// Nouveau site refusé : commentaire, l'autre site garde sa copie.
	writeSite("site1", detection)
	writeSite("site2", "modsecurity on; # SITE_INVALIDE\n")
	_, _, stderr = e.runCode(t, 1, "", []string{"sync"}, "STUB_NGINX_T_FAIL_SITE=1")
	if active("site2") != siteOff || active("site1") != detection || !strings.Contains(stderr, "pour : site2") {
		t.Errorf("nouveau site refusé : %q / %q, %q", active("site2"), active("site1"), stderr)
	}
	if err := os.Remove(filepath.Join(e.root, "etc/nginx/modsecurity/sites/site2.conf")); err != nil {
		t.Fatal(err)
	}

	// Module indisponible (paquet de la distribution retiré) : tous les sites en commentaire
	// (le vhost les inclut encore) ; remis au retour du module.
	if err := os.Remove(filepath.Join(e.root, wafModuleFile)); err != nil {
		t.Fatal(err)
	}
	e.run(t, "", []string{"sync"})
	if active("site1") != siteOff || active("site2") != siteOff {
		t.Errorf("module indisponible : %q / %q", active("site1"), active("site2"))
	}
	e.write(t, wafModuleFile, wafModuleLine)
	e.run(t, "", []string{"sync"})
	if active("site1") != detection || active("site2") != siteOff {
		t.Errorf("module revenu : %q / %q", active("site1"), active("site2"))
	}
	// Mise à jour qui apporte des règles refusées : sites en commentaire.
	if err := os.WriteFile(filepath.Join(e.root, "usr/share/w3panel/waf/main.conf"), []byte("Include /etc/nginx/modsecurity/settings.conf\n# nouvelle version\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.runCode(t, 1, "", []string{"sync"}, "STUB_NGINX_T_FAIL_RULES=1")
	if active("site1") != siteOff {
		t.Errorf("règles refusées : %q", active("site1"))
	}
	e.run(t, "", []string{"sync"})

	// Règles absentes du paquet (module chargé) : sites en commentaire, « modsecurity on »
	// sans règle n'analyserait rien.
	mainConf := filepath.Join(e.root, "usr/share/w3panel/waf/main.conf")
	if err := os.Rename(mainConf, mainConf+".absent"); err != nil {
		t.Fatal(err)
	}
	e.run(t, "", []string{"sync"})
	if active("site1") != siteOff {
		t.Errorf("règles absentes : %q", active("site1"))
	}
	if err := os.Rename(mainConf+".absent", mainConf); err != nil {
		t.Fatal(err)
	}
	e.run(t, "", []string{"sync"})

	// Désinstallation : sites en commentaire.
	e.run(t, "", []string{"disable"})
	if active("site1") != siteOff {
		t.Errorf("disable : %q", active("site1"))
	}
	e.run(t, "", []string{"sync"})

	// Dernier site retiré : sa copie reste (commentaire), règles déchargées.
	if err := os.Remove(filepath.Join(e.root, "etc/nginx/modsecurity/sites/site1.conf")); err != nil {
		t.Fatal(err)
	}
	e.run(t, "", []string{"sync"})
	if active("site1") != siteOff || e.httpConf(t) != wafHTTPUnused {
		t.Errorf("dernier site retiré : %q / %q", active("site1"), e.httpConf(t))
	}
}

// Action audit (lot W4) : domaine contrôlé ; journal tourné de la veille (non compressé) puis
// journal courant ; archive .gz, lien symbolique et journal d'un autre site jamais lus ; fin
// du fichier seulement (1 Mo).
func TestNginxModulesAudit(t *testing.T) {
	e := newWAFEnv(t, true)
	dir := filepath.Join(e.root, "var/log/w3panel/modsecurity")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"../../etc/passwd", "a.example.test/../x", "-a.example.test", "A.example.test", "Example", "-example", ""} { // « example » : compte d'un site (G-358)
		if _, out, _ := e.runCode(t, 2, "", []string{"audit", d}); out != "" {
			t.Errorf("domaine %q : sortie %q", d, out)
		}
	}
	if _, out, _ := e.run(t, "", []string{"audit", "a.example.test"}); out != "" {
		t.Errorf("aucun journal : %q", out)
	}
	write("a.example.test.log-2026-11-19.gz", "ARCHIVE\n") // plus récente : seul le filtre .gz l'écarte
	write("a.example.test.log-2026-11-16", "AVANT-HIER\n")
	write("a.example.test.log-2026-11-17", "VEILLE\n")
	write("a.example.test.log", "COURANT\n")
	write("x.a.example.test.log", "AUTRE SITE\n")
	write("secret", "SECRET\n")
	if _, out, _ := e.run(t, "", []string{"audit", "a.example.test"}); out != "VEILLE\nCOURANT\n" {
		t.Errorf("journaux lus : %q", out)
	}
	// Lien symbolique à la place du journal courant (ou du journal tourné) : ignoré.
	if err := os.Remove(filepath.Join(dir, "a.example.test.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "secret"), filepath.Join(dir, "a.example.test.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "a.example.test.log-2026-11-17")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "secret"), filepath.Join(dir, "a.example.test.log-2026-11-18")); err != nil {
		t.Fatal(err)
	}
	if _, out, _ := e.run(t, "", []string{"audit", "a.example.test"}); strings.Contains(out, "SECRET") || out != "AVANT-HIER\n" {
		t.Errorf("lien symbolique suivi : %q", out)
	}
	// Fin du fichier seulement.
	write("b.example.test.log", strings.Repeat("x", 3<<20)+"FIN\n")
	if _, out, _ := e.run(t, "", []string{"audit", "b.example.test"}); len(out) != 1<<20 || !strings.HasSuffix(out, "FIN\n") {
		t.Errorf("taille lue : %d", len(out))
	}
}

// G-147 : à la purge du paquet, le secret applicatif est gardé tant que la base du panneau ou
// une de ses sauvegardes existe (il chiffre des mots de passe de cette base ; supprimé seul, il
// les rendait illisibles après une réinstallation). Sans base ni sauvegarde : retiré, et le
// dossier /etc/w3panel avec lui s'il est vide. « remove » ne touche jamais au secret.
// /etc/cron.d/w3panel est retiré dans les deux cas (G-382).
func TestPostrmKeepsSecretWithDatabase(t *testing.T) {
	if !strings.Contains(read(t, "build-deb.sh"), `"$PKG/debian/postrm"`) {
		t.Fatal("build-deb.sh : postrm non livré")
	}
	setup := func(files ...string) string {
		root := t.TempDir()
		for _, f := range append([]string{"etc/w3panel/app_secret", "etc/cron.d/w3panel", "etc/cron.d/w3panel-local"}, files...) {
			path := filepath.Join(root, f)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("x"), 0o640); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	run := func(root, action string) string {
		cmd := exec.Command("sh", "debian/postrm", action)
		cmd.Env = append(os.Environ(), "W3PANEL_TEST_ROOT="+root)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("postrm %s : %v %s", action, err, out)
		}
		return string(out)
	}
	exists := func(root, f string) bool { _, err := os.Stat(filepath.Join(root, f)); return err == nil }
	for name, tc := range map[string]struct {
		files  []string
		action string
		kept   bool
	}{
		"purge, base présente":             {[]string{"opt/w3panel/htdocs/app/data/db.sq3"}, "purge", true},
		"purge, sauvegarde seule":          {[]string{"opt/w3panel/backups/db-20261120-041500.sq3"}, "purge", true},
		"purge, ni base ni sauvegarde":     {nil, "purge", false},
		"purge, autre fichier des données": {[]string{"opt/w3panel/backups/note.txt"}, "purge", false},
		"remove, sans base":                {nil, "remove", true},
	} {
		root := setup(tc.files...)
		out := run(root, tc.action)
		if got := exists(root, "etc/w3panel/app_secret"); got != tc.kept {
			t.Errorf("%s : secret présent %v, attendu %v", name, got, tc.kept)
		}
		if tc.action == "purge" && tc.kept != strings.Contains(out, "secret applicatif gardé") {
			t.Errorf("%s : message %q", name, out)
		}
		// Dossier retiré seulement s'il est vide ; les données ne sont jamais touchées.
		if tc.action == "purge" && exists(root, "etc/w3panel") != tc.kept {
			t.Errorf("%s : dossier /etc/w3panel présent %v", name, !tc.kept)
		}
		for _, f := range tc.files {
			if !exists(root, f) {
				t.Errorf("%s : %s supprimé", name, f)
			}
		}
		// OPS-15 (G-382) : tâches planifiées du paquet retirées dès « remove » ; celles de
		// l'administrateur gardées.
		if exists(root, "etc/cron.d/w3panel") || !exists(root, "etc/cron.d/w3panel-local") {
			t.Errorf("%s : cron du paquet laissé, ou w3panel-local retiré", name)
		}
	}
}

// Mise à jour refusée par le paquet sur un serveur installé avec le nginx de nginx.org
// (0.4.23 ou plus ancien, G-134) : compte de nginx et module ModSecurity ne sont plus les
// mêmes, seule une machine neuve convient. Installation neuve, et mise à jour d'un serveur
// installé avec le nginx de la distribution : acceptées.
func TestPreinstRefusesNginxOrgServers(t *testing.T) {
	if !strings.Contains(read(t, "build-deb.sh"), `"$PKG/debian/preinst"`) {
		t.Fatal("build-deb.sh : preinst non livré")
	}
	run := func(root string, args ...string) (string, error) {
		cmd := exec.Command("sh", append([]string{"debian/preinst"}, args...)...)
		cmd.Env = append(os.Environ(), "W3PANEL_TEST_ROOT="+root)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	fresh := t.TempDir()
	for _, args := range [][]string{{"install"}, {"upgrade", "0.5.0"}} {
		if out, err := run(fresh, args...); err != nil {
			t.Errorf("preinst %v sur un serveur sans dépôt nginx.org : %v %s", args, err, out)
		}
	}
	old := t.TempDir()
	sources := filepath.Join(old, "etc/apt/sources.list.d")
	if err := os.MkdirAll(sources, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sources, "w3panel-nginx.sources"), []byte("Types: deb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := run(old, "upgrade", "0.4.23")
	if err == nil || !strings.Contains(out, "mise à jour refusée") || !strings.Contains(out, "Debian 13 ou Ubuntu 26.04") || !strings.Contains(out, "0.4.23") {
		t.Errorf("mise à jour d'un serveur nginx.org acceptée : %v %s", err, out)
	}
	// Installation neuve du paquet (dpkg -i sur une machine où le fichier traîne) : pas une mise
	// à jour, le contrôle ne s'applique pas.
	if out, err := run(old, "install"); err != nil {
		t.Errorf("preinst install : %v %s", err, out)
	}
}
