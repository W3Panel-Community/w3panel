package packaging

// Tests du site de distribution (packaging/release-site, décision G-053) : script d'amorçage
// servi en /release/install et publication des versions. Aucun accès réseau ni root : un
// serveur HTTP local sert les versions, w3panel-install est remplacé par un script qui note
// ses arguments.

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// releaseTree crée release/<version>/ avec un paquet factice pour l'architecture de la machine,
// un faux w3panel-install (écrit ses arguments dans <dir>/args) et SHA256SUMS.
func releaseTree(t *testing.T, version string) (root, argsFile, arch string) {
	t.Helper()
	out, err := exec.Command("dpkg", "--print-architecture").Output()
	if err != nil {
		t.Skip("dpkg absent")
	}
	arch = strings.TrimSpace(string(out))
	root = t.TempDir()
	argsFile = filepath.Join(t.TempDir(), "args")
	dir := filepath.Join(root, version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"w3panel_" + version + "_" + arch + ".deb": "paquet factice\n",
		"w3panel-install":                          "#!/bin/bash\nprintf '%s\\n' \"$@\" > " + argsFile + "\n",
	}
	var sums strings.Builder
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256([]byte(body)), name)
	}
	writeSums(t, dir, sums.String())
	if err := os.WriteFile(filepath.Join(root, "LATEST"), []byte(version+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, argsFile, arch
}

// runBootstrap exécute le script d'amorçage comme « curl … | bash -s -- args » : script lu sur
// l'entrée standard.
func runBootstrap(t *testing.T, url string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{"-s", "--"}, args...)...)
	cmd.Stdin = strings.NewReader(read(t, "release-site/install"))
	cmd.Env = append(os.Environ(), "W3PANEL_RELEASE_URL="+url, "W3PANEL_TEST_ROOT=1", "W3PANEL_TEST_KEYS="+testKey.pub)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestBootstrapInstallsLatestVersion(t *testing.T) {
	root, argsFile, arch := releaseTree(t, "9.8.7")
	srv := httptest.NewServer(http.FileServer(http.Dir(root)))
	defer srv.Close()

	out, err := runBootstrap(t, srv.URL, "--with-postgresql", "--php", "8.3 8.4")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("w3panel-install non lancé : %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(got)), "\n")
	if len(lines) != 5 || lines[0] != "--package" || !strings.HasSuffix(lines[1], "/w3panel_9.8.7_"+arch+".deb") ||
		lines[2] != "--with-postgresql" || lines[3] != "--php" || lines[4] != "8.3 8.4" {
		t.Errorf("arguments de w3panel-install : %q", lines)
	}
}

// G-391 : les paquets sont construits, publiés et déployés sous w3panel_<version>_<arch>.deb ;
// le paquet Debian s'appelle w3panel depuis 0.40.0.
func TestPackageFileNamedW3panel(t *testing.T) {
	for file, want := range map[string]string{
		"build-deb.sh":                    `readonly DEB="$OUT/w3panel_${version}_${arch}.deb"`,
		"release-site/publish-release.sh": `files=("w3panel_${version}_amd64.deb" "w3panel_${version}_arm64.deb" w3panel-install install SHA256SUMS SHA256SUMS.sig)`,
		"deploy-ssh.sh":                   `deb="w3panel_${version}_${arch}.deb"`,
	} {
		if !strings.Contains(read(t, file), want) {
			t.Errorf("%s : nom du fichier .deb attendu w3panel_<version>_<arch>.deb", file)
		}
	}
	if !strings.Contains(read(t, "build-deb.sh"), `dpkg-deb --root-owner-group --build "$STAGE" "$DEB"`) {
		t.Error("build-deb.sh : dpkg-deb doit écrire le fichier nommé, pas le nom tiré du paquet")
	}
	if !strings.Contains(read(t, "debian/control"), "Package: w3panel\n") {
		t.Error("debian/control : le paquet Debian doit s'appeler « w3panel »")
	}
}

func TestBootstrapRejectsTamperedFiles(t *testing.T) {
	for _, victim := range []string{"deb", "w3panel-install", "sums"} {
		root, argsFile, arch := releaseTree(t, "1.2.3")
		dir := filepath.Join(root, "1.2.3")
		switch victim {
		case "deb":
			os.WriteFile(filepath.Join(dir, "w3panel_1.2.3_"+arch+".deb"), []byte("modifié\n"), 0o644)
		case "w3panel-install":
			os.WriteFile(filepath.Join(dir, "w3panel-install"), []byte("#!/bin/bash\ntouch "+argsFile+"\n"), 0o644)
		case "sums": // empreinte du paquet retirée : la vérification ne doit pas l'ignorer
			body, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
			var kept []string
			for _, l := range strings.Split(strings.TrimSpace(string(body)), "\n") {
				if !strings.HasSuffix(l, ".deb") {
					kept = append(kept, l)
				}
			}
			writeSums(t, dir, strings.Join(kept, "\n")+"\n")
		}
		srv := httptest.NewServer(http.FileServer(http.Dir(root)))
		out, err := runBootstrap(t, srv.URL)
		srv.Close()
		if err == nil {
			t.Errorf("%s modifié : installation acceptée\n%s", victim, out)
		}
		if _, err := os.Stat(argsFile); err == nil {
			t.Errorf("%s modifié : w3panel-install lancé", victim)
		}
	}
}

func TestBootstrapVersionOptionAndErrors(t *testing.T) {
	root, argsFile, _ := releaseTree(t, "2.0.0")
	os.WriteFile(filepath.Join(root, "LATEST"), []byte("3.0.0\n"), 0o644) // absente : --version doit primer
	srv := httptest.NewServer(http.FileServer(http.Dir(root)))
	defer srv.Close()
	if out, err := runBootstrap(t, srv.URL, "--version", "2.0.0"); err != nil {
		t.Fatalf("--version 2.0.0 : %v\n%s", err, out)
	}
	if _, err := os.Stat(argsFile); err != nil {
		t.Error("--version 2.0.0 : w3panel-install non lancé")
	}
	for _, v := range []string{"2.0", "../2.0.0", "3.0.0"} {
		if out, err := runBootstrap(t, srv.URL, "--version", v); err == nil {
			t.Errorf("--version %q accepté\n%s", v, out)
		}
	}
	// Sans root et sans W3PANEL_TEST_ROOT : refus avant tout téléchargement.
	if os.Geteuid() != 0 {
		cmd := exec.Command("bash", "release-site/install")
		cmd.Env = append(os.Environ(), "W3PANEL_RELEASE_URL="+srv.URL, "W3PANEL_TEST_ROOT=")
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "root") {
			t.Errorf("lancé sans root : %v %s", err, out)
		}
	}
}

func TestBootstrapRunsOnlyWhenComplete(t *testing.T) {
	body := strings.TrimSpace(read(t, "release-site/install"))
	if !strings.HasSuffix(body, `main "$@"`) {
		t.Error("le script doit finir par l'appel de main (téléchargement interrompu sans effet)")
	}
	if !strings.Contains(body, "</dev/null") {
		t.Error("w3panel-install doit être lancé sans lire l'entrée standard (script reçu par tube)")
	}
}

func TestPublishRelease(t *testing.T) {
	repo, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	version := strings.TrimSpace(read(t, "VERSION"))
	build := filepath.Join(repo, "build", "deb")
	need := []string{"w3panel_" + version + "_amd64.deb", "w3panel_" + version + "_arm64.deb", "w3panel-install", "install", "SHA256SUMS", "SHA256SUMS.sig"}
	for _, f := range need {
		if _, err := os.Stat(filepath.Join(build, f)); err != nil {
			t.Skipf("%s non construit (packaging/build-deb.sh)", f)
		}
	}
	// build/deb garde la dernière version publiée ; script modifié depuis : à signer à la prochaine.
	if readFile(t, filepath.Join(build, "install")) != read(t, "release-site/install") {
		t.Skip("release-site/install modifié depuis la construction de build/deb")
	}
	dest := t.TempDir()
	publish := func(args ...string) (string, error) {
		// Contrôle de la CI essayé à part (TestPublishReleaseChecksCI).
		cmd := exec.Command("bash", append([]string{"release-site/publish-release.sh", "--force-without-ci"}, args...)...)
		cmd.Env = append(os.Environ(), "W3PANEL_RELEASE_DIR="+dest)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := publish(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, f := range need {
		if _, err := os.Stat(filepath.Join(dest, version, f)); err != nil {
			t.Errorf("%s non publié", f)
		}
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(dest, "LATEST"))); got != version {
		t.Errorf("LATEST = %q", got)
	}
	if readFile(t, filepath.Join(dest, "install")) != read(t, "release-site/install") {
		t.Error("script d'amorçage publié différent de release-site/install")
	}
	// Republier à l'identique est accepté ; une version publiée modifiée est refusée sans --force.
	if out, err := publish(); err != nil {
		t.Errorf("republication identique refusée : %v\n%s", err, out)
	}
	os.WriteFile(filepath.Join(dest, version, "SHA256SUMS"), []byte("autre\n"), 0o644)
	if out, err := publish(); err == nil {
		t.Errorf("version modifiée remplacée sans --force\n%s", out)
	}
	if out, err := publish("--force"); err != nil {
		t.Errorf("--force : %v\n%s", err, out)
	}
	matches, _ := filepath.Glob(filepath.Join(dest, "*.tmp.*"))
	if more, _ := filepath.Glob(filepath.Join(dest, version, "*.tmp.*")); len(matches)+len(more) > 0 {
		t.Errorf("fichiers temporaires restants : %v %v", matches, more)
	}
}

// TST-3 (G-378) : publish-release.sh ne publie que si la copie de W3Panel/ est propre, le tag
// existe sur GitHub avec le même arbre W3Panel/ que HEAD et la CI de son commit a réussi.
// Dépôt temporaire et faux gh.
func TestPublishReleaseChecksCI(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git absent")
	}
	root := t.TempDir()
	lp := filepath.Join(root, "W3Panel")
	deb := filepath.Join(lp, "build", "deb")
	for _, d := range []string{filepath.Join(lp, "packaging", "release-site"), deb} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(filepath.Join(lp, "packaging", "VERSION"), []byte("9.9.9\n"), 0o644)
	for _, f := range []string{"publish-release.sh", "install"} {
		os.WriteFile(filepath.Join(lp, "packaging", "release-site", f), []byte(read(t, "release-site/"+f)), 0o755)
	}
	os.WriteFile(filepath.Join(root, ".gitignore"), []byte("build/\n"), 0o644)
	var sums strings.Builder
	os.MkdirAll(filepath.Join(lp, "packaging", "keys"), 0o755)
	os.WriteFile(filepath.Join(lp, "packaging", "keys", "essai.pub"), []byte(testKey.pem()), 0o644)
	for _, f := range []string{"w3panel_9.9.9_amd64.deb", "w3panel_9.9.9_arm64.deb", "w3panel-install", "install"} {
		body := f
		if f == "install" {
			body = read(t, "release-site/install")
		}
		os.WriteFile(filepath.Join(deb, f), []byte(body), 0o644)
		sum := sha256.Sum256([]byte(body))
		fmt.Fprintf(&sums, "%x  %s\n", sum, f)
	}
	writeSums(t, deb, sums.String())
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v : %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", ".")
	git("commit", "-q", "-m", "x")
	tree := git("rev-parse", "HEAD:W3Panel")
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "gh"), []byte(`#!/bin/bash
case "$2" in
  */commits/w3panel-v9.9.9) [[ -n $STUB_TAG ]] || exit 1; echo deadbeef ;;
  */git/commits/deadbeef) echo t0 ;;
  */git/trees/t0) echo "$STUB_TREE" ;;
  *actions/runs*head_sha=deadbeef*status=success*) echo "$STUB_RUNS" ;;
  *) exit 1 ;;
esac
`), 0o755)
	publish := func(env ...string) (string, error) {
		dest := t.TempDir()
		cmd := exec.Command("bash", filepath.Join(lp, "packaging", "release-site", "publish-release.sh"))
		cmd.Env = append(os.Environ(), append([]string{"PATH=" + bin + ":" + os.Getenv("PATH"), "W3PANEL_RELEASE_DIR=" + dest}, env...)...)
		out, err := cmd.CombinedOutput()
		if _, serr := os.Stat(filepath.Join(dest, "9.9.9")); (serr == nil) != (err == nil) {
			t.Errorf("publication et code de sortie en désaccord : %v\n%s", err, out)
		}
		return string(out), err
	}
	ok := []string{"STUB_TAG=1", "STUB_TREE=" + tree, "STUB_RUNS=1"}
	if out, err := publish(ok...); err != nil || !strings.Contains(out, "CI verte") {
		t.Fatalf("CI verte : %v\n%s", err, out)
	}
	for name, env := range map[string][]string{
		"pas de CI verte": {"STUB_TAG=1", "STUB_TREE=" + tree, "STUB_RUNS=0"},
		"autre code":      {"STUB_TAG=1", "STUB_TREE=0000", "STUB_RUNS=1"},
		"pas de tag":      {"STUB_TREE=" + tree, "STUB_RUNS=1"},
	} {
		if out, err := publish(env...); err == nil {
			t.Errorf("%s : publié\n%s", name, out)
		}
	}
	// Signature absente, ou faite par une clé inconnue : pas publié (G-503).
	good := readFile(t, filepath.Join(deb, "SHA256SUMS.sig"))
	for name, sig := range map[string]string{"sans signature": "", "autre clé": string(newTestKey().sign([]byte(sums.String())))} {
		os.WriteFile(filepath.Join(deb, "SHA256SUMS.sig"), []byte(sig), 0o644)
		if out, err := publish(ok...); err == nil || !strings.Contains(out, "signé par aucune clé") {
			t.Errorf("%s : %v\n%s", name, err, out)
		}
	}
	os.WriteFile(filepath.Join(deb, "SHA256SUMS.sig"), []byte(good), 0o644)
	os.WriteFile(filepath.Join(lp, "packaging", "VERSION"), []byte("9.9.9\n\n"), 0o644)
	if out, err := publish(ok...); err == nil || !strings.Contains(out, "non commitées") {
		t.Errorf("copie modifiée : %v\n%s", err, out)
	}
}

func TestReleaseVhost(t *testing.T) {
	conf := read(t, "release-site/w3panel.siladel.fr.nginx")
	for _, want := range []string{
		"server_name w3panel.siladel.fr;",
		"location ^~ /.well-known/acme-challenge/",
		"return 301 https://w3panel.siladel.fr$request_uri;",
		"ssl_certificate /etc/letsencrypt/live/w3panel.siladel.fr/fullchain.pem;",
		"location ~ ^/release/(install|LATEST)$",
		"application/vnd.debian.binary-package deb;",
		"location ~ /\\. { return 404; }",
		// Catalogues des modules externes (lot O7) : index et signature jamais en cache.
		"location ~ ^/modules(-test)?/index\\.json$", "location ~ ^/modules(-test)?/index\\.json\\.sig$",
		"location ~ ^/modules(-test)?/ {", `add_header Cache-Control "no-cache" always;`,
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("vhost : %q absent", want)
		}
	}
	if strings.Contains(conf, "lightpanel.siladel.fr") {
		t.Error("vhost : ancienne adresse dans le vhost du nouveau site")
	}
	setup := read(t, "release-site/setup-vhost.sh")
	for _, want := range []string{"nginx -t", "certbot certonly --webroot", "--deploy-hook",
		"readonly DOMAIN=w3panel.siladel.fr", `install_conf "$here/lightpanel.siladel.fr.nginx" "$OLD_DOMAIN"`,
		`install -d -m 0755 -o "$owner" -g "$owner" "$WEB/htdocs/modules" "$WEB/htdocs/modules-test"`} {
		if !strings.Contains(setup, want) {
			t.Errorf("setup-vhost.sh : %q absent", want)
		}
	}
}

// G-429 : l'ancienne adresse du site de distribution ne sert plus rien elle-même : tout part en 301
// vers w3panel.siladel.fr (chemin et requête gardés), sauf la validation Let's Encrypt qui fait
// renouveler son certificat ; sans lui, les serveurs d'avant le nom W3Panel ne trouveraient plus
// leur mise à jour.
func TestReleaseVhostLegacyRedirect(t *testing.T) {
	conf := read(t, "release-site/lightpanel.siladel.fr.nginx")
	for _, want := range []string{
		"server_name lightpanel.siladel.fr;",
		"location ^~ /.well-known/acme-challenge/",
		"root /var/www/lightpanel.siladel.fr/htdocs;",
		"ssl_certificate /etc/letsencrypt/live/lightpanel.siladel.fr/fullchain.pem;",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("vhost de l'ancienne adresse : %q absent", want)
		}
	}
	if n := strings.Count(conf, "return 301 https://w3panel.siladel.fr$request_uri;"); n != 2 {
		t.Errorf("vhost de l'ancienne adresse : %d redirections vers w3panel.siladel.fr, 2 attendues (80 et 443)", n)
	}
	if strings.Contains(conf, "/release/") || strings.Contains(conf, "autoindex") {
		t.Error("vhost de l'ancienne adresse : il ne doit plus servir les versions lui-même")
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Mise à jour par le script d'amorçage (--update, G-058) : paquet seul installé par apt avec la
// configuration modifiée gardée, w3panel-install jamais lancé ; refus sans W3Panel
// installé, en retour en arrière, avec des options d'installation ou un paquet altéré ; rien à
// faire à la même version.
// Retour arrière automatique (G-117, revu après l'audit : AM-13 à AM-15, AF-36) : ancien paquet
// téléchargé et vérifié ; état de départ contrôlé (refus sinon) ; contrôle par /healthz, jamais
// par la page de connexion ; bases copiées à chaud, services jamais arrêtés avant l'installation ;
// échec après l'installation : bases remises (journal resté retiré, droits d'origine), ancien
// paquet réinstallé ; retour arrière raté : services relancés ; Ctrl-C ignoré pendant la phase
// critique ; journal de la mise à jour.
// Attente des tâches (G-122) : verrou des sauvegardes, tâches de l'API (nombre inconnu = occupé),
// installations de PHP ou de PostgreSQL.
func TestBootstrapUpdate(t *testing.T) {
	stubs := t.TempDir()
	aptLog := filepath.Join(stubs, "apt.log")
	sysLog := filepath.Join(stubs, "systemctl.log")
	state := filepath.Join(stubs, "installed") // version installée (lue par dpkg-query)
	// Varnish installé seulement avec STUB_VARNISH, module de purge de nginx absent avec
	// STUB_NO_PURGE (lot C5 du cache de pages) ; apt-cache trouve tout paquet.
	os.WriteFile(filepath.Join(stubs, "dpkg-query"), []byte(`#!/bin/bash
case "${@: -1}" in
  varnish) [ -n "$STUB_VARNISH" ] || exit 1 ;;
  libnginx-mod-http-cache-purge) [ -z "$STUB_NO_PURGE" ] || exit 1 ;;
  composer) [ -z "$STUB_NO_COMPOSER" ] || exit 1 ;;
  php*-sqlite3) [ -z "$STUB_NO_SQLITE" ] || exit 1 ;;
esac
v=$(cat "$STUB_STATE" 2>/dev/null); [ -n "$v" ] || exit 1
case "$2" in *Status*) printf 'install ok installed' ;; *Version*) printf '%s' "$v" ;; esac
`), 0o755)
	// apt-get : la version installée devient celle du nom du fichier ; le nouveau paquet « migre »
	// la base ; STUB_APT_FAIL : échec pour cette version ; STUB_APT_SLEEP : durée de l'installation.
	os.WriteFile(filepath.Join(stubs, "apt-get"), []byte(`#!/bin/bash
echo "$* DEBIAN_FRONTEND=$DEBIAN_FRONTEND" >> `+aptLog+`
deb="${@: -1}"
# Composer (G-386) : installation à part, après la mise à jour ; STUB_COMPOSER_FAIL : échec.
if [ "$deb" = composer ]; then [ -z "$STUB_COMPOSER_FAIL" ]; exit; fi
v=$(basename "$deb"); v=${v#w3panel_}; v=${v#w3panel_}; v=${v%%_*}
[ -n "$STUB_APT_SLEEP" ] && sleep "$STUB_APT_SLEEP"
if [ "$v" = "9.8.7" ]; then printf 'base migrée' > "$STUB_DB"; printf 'journal chaud' > "$STUB_DB-journal"; fi
[ "$v" = "$STUB_APT_FAIL" ] && exit 100
printf '%s' "$v" > "$STUB_STATE"
`), 0o755)
	// systemctl : tout est actif, sauf les unités d'installation (STUB_BUSY_UNIT : l'une tourne)
	// et l'unité de STUB_DOWN.
	os.WriteFile(filepath.Join(stubs, "systemctl"), []byte(`#!/bin/bash
echo "$*" >> `+sysLog+`
unit="${@: -1}"
if [ "$1" = is-active ]; then
  case "$unit" in w3panel-php|w3panel-postgresql|w3panel-clamav) [ "$unit" = "$STUB_BUSY_UNIT" ]; exit ;; esac
  [ "$unit" = "$STUB_DOWN" ] && exit 3
fi
exit 0
`), 0o755)
	os.WriteFile(filepath.Join(stubs, "nginx"), []byte("#!/bin/bash\nexit 0\n"), 0o755)
	os.WriteFile(filepath.Join(stubs, "apt-cache"), []byte("#!/bin/bash\nexit 0\n"), 0o755)

	root, argsFile, arch := releaseTree(t, "9.8.7")
	addRelease(t, root, "9.8.6", arch)
	// /healthz : 503 si la version installée est dans broken ; /login : toujours 401 (panneau sous
	// authentification HTTP, AM-13) : le script ne doit pas s'y fier.
	var mu sync.Mutex
	broken := map[string]bool{}
	setBroken := func(versions ...string) {
		mu.Lock()
		defer mu.Unlock()
		broken = map[string]bool{}
		for _, v := range versions {
			broken[v] = true
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			v, _ := os.ReadFile(state)
			mu.Lock()
			bad := broken[string(v)]
			mu.Unlock()
			if bad {
				w.WriteHeader(503)
			}
		case "/login":
			w.WriteHeader(401)
		default:
			http.FileServer(http.Dir(root)).ServeHTTP(w, r)
		}
	}))
	defer srv.Close()
	dataDir := t.TempDir()
	panelDB, apiDB := filepath.Join(dataDir, "db.sq3"), filepath.Join(dataDir, "api.sq3")
	conf := filepath.Join(stubs, "config.toml")
	os.WriteFile(conf, []byte("[server]\nlisten = \":8443\"\n[database]\npath = \""+panelDB+"\"\n[api]\nlisten = \":8444\"\ndatabase_path = \""+apiDB+"\"\n"), 0o640)
	preUpdate := filepath.Join(stubs, "pre-update")
	updateLog := filepath.Join(stubs, "update.log")
	jobsCmd := "echo 0"                                           // tâches de l'API en cours (G-122)
	snapshotCmd := `cp -- "$STUB_DB" "$STUB_APIDB" "$1/"`         // copie à chaud des bases
	env := map[string]string{}                                    // variables propres à un essai
	command := func(installed string, args ...string) *exec.Cmd { // prépare l'état et la commande
		os.Remove(aptLog)
		os.Remove(sysLog)
		os.Remove(panelDB + "-journal")
		if installed == "" {
			os.Remove(state)
		} else {
			os.WriteFile(state, []byte(installed), 0o644)
		}
		os.WriteFile(panelDB, []byte("base du panneau "+installed), 0o600)
		os.WriteFile(apiDB, []byte("base de l'API "+installed), 0o640)
		cmd := exec.Command("bash", append([]string{"-s", "--"}, args...)...)
		cmd.Stdin = strings.NewReader(read(t, "release-site/install"))
		cmd.Env = append(os.Environ(), "W3PANEL_RELEASE_URL="+srv.URL, "W3PANEL_TEST_ROOT=1", "W3PANEL_TEST_KEYS="+testKey.pub,
			"PATH="+stubs+":"+os.Getenv("PATH"), "STUB_STATE="+state, "STUB_DB="+panelDB, "STUB_APIDB="+apiDB,
			"W3PANEL_CONFIG="+conf, "W3PANEL_STATE_DIR="+preUpdate, "W3PANEL_PANEL_URL="+srv.URL+"/healthz", "W3PANEL_HEALTH_TRIES=1",
			"W3PANEL_JOBS_CMD="+jobsCmd, "W3PANEL_SNAPSHOT_CMD="+snapshotCmd, "W3PANEL_WAIT_POLL=1", "W3PANEL_UPDATE_LOG="+updateLog)
		for k, v := range env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		return cmd
	}
	run := func(installed string, args ...string) (string, error) {
		out, err := command(installed, args...).CombinedOutput()
		return string(out), err
	}
	apt := func() string { b, _ := os.ReadFile(aptLog); return string(b) }
	systemctl := func() string { b, _ := os.ReadFile(sysLog); return string(b) }
	installed := func() string { b, _ := os.ReadFile(state); return string(b) }
	content := func(path string) string { b, _ := os.ReadFile(path); return string(b) }
	unchanged := func(name, out string, err error) {
		t.Helper()
		if err == nil || apt() != "" || installed() != "9.8.6" || strings.Contains(systemctl(), "stop") || content(panelDB) != "base du panneau 9.8.6" {
			t.Errorf("%s : quelque chose a changé (%v, apt %q, systemctl %q)\n%s", name, err, apt(), systemctl(), out)
		}
	}

	// AM-13 : le contrôle par défaut vise /healthz du panneau, jamais la page de connexion.
	if script := read(t, "release-site/install"); !strings.Contains(script, `"https://127.0.0.1:${port:-8443}/healthz"`) || strings.Contains(script, "/login") {
		t.Error("contrôle de santé : /healthz attendu par défaut, sans /login")
	}

	// Mise à jour réussie.
	out, err := run("9.8.6", "--update")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if a := apt(); !strings.Contains(a, "install -y --no-install-recommends -o DPkg::Lock::Timeout=1800 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold /tmp/w3panel-install.") ||
		!strings.Contains(a, "/w3panel_9.8.7_"+arch+".deb DEBIAN_FRONTEND=noninteractive") || strings.Contains(a, "9.8.6") {
		t.Errorf("apt-get : %q", a)
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Error("w3panel-install lancé par une mise à jour")
	}
	// Cache de pages par nginx (lot C5) : Varnish désinstallé et module de purge installé dans la
	// même opération d'apt que le paquet, rien de plus quand c'est déjà fait (ci-dessus).
	env["STUB_VARNISH"], env["STUB_NO_PURGE"] = "1", "1"
	if out, err := run("9.8.6", "--update"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if a := apt(); !strings.Contains(a, "--force-confold libnginx-mod-http-cache-purge varnish- /tmp/w3panel-install.") {
		t.Errorf("apt-get, Varnish installé et module de purge absent : %q", a)
	}
	delete(env, "STUB_VARNISH")
	delete(env, "STUB_NO_PURGE")
	// Bases SQLite liées : extension SQLite3 du PHP d'Adminer installée avec le paquet quand elle
	// manque ; rien quand elle est là.
	fpmLink := filepath.Join(stubs, "php-fpm-link")
	os.Symlink("/usr/sbin/php-fpm8.4", fpmLink)
	env["W3PANEL_ADMINER_FPM"], env["STUB_NO_SQLITE"] = fpmLink, "1"
	if out, err := run("9.8.6", "--update"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if a := apt(); !strings.Contains(a, "--force-confold php8.4-sqlite3 /tmp/w3panel-install.") {
		t.Errorf("apt-get, extension SQLite3 absente : %q", a)
	}
	delete(env, "STUB_NO_SQLITE")
	if out, err := run("9.8.6", "--update"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if a := apt(); strings.Contains(a, "sqlite3") {
		t.Errorf("apt-get, extension SQLite3 présente : %q", a)
	}
	delete(env, "W3PANEL_ADMINER_FPM")
	// G-386 : Composer absent : installé à part après la mise à jour réussie ; échec de cette
	// installation : avertissement, mise à jour réussie quand même ; déjà là : rien.
	env["STUB_NO_COMPOSER"] = "1"
	out, err = run("9.8.6", "--update")
	if a := apt(); err != nil || !strings.Contains(a, "install -y --no-install-recommends -o DPkg::Lock::Timeout=1800 composer DEBIAN_FRONTEND=noninteractive") ||
		strings.Index(a, "composer DEBIAN") < strings.Index(a, ".deb DEBIAN") || !strings.Contains(out, "Composer installé") {
		t.Fatalf("Composer absent : %v %q\n%s", err, a, out)
	}
	env["STUB_COMPOSER_FAIL"] = "1"
	out, err = run("9.8.6", "--update")
	if err != nil || !strings.Contains(out, "installation de Composer impossible") || installed() != "9.8.7" {
		t.Fatalf("échec de Composer : %v\n%s", err, out)
	}
	delete(env, "STUB_NO_COMPOSER")
	delete(env, "STUB_COMPOSER_FAIL")
	out, err = run("9.8.6", "--update")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "9.8.6 → 9.8.7") || !strings.Contains(out, "W3Panel 9.8.7 installé.") || installed() != "9.8.7" {
		t.Errorf("sortie : %s", out)
	}
	// Copie avant la mise à jour : bases en 0600,
	// ancien paquet ; aucun service arrêté ni relancé par le script (AM-14).
	if content(filepath.Join(preUpdate, "db.sq3")) != "base du panneau 9.8.6" || content(filepath.Join(preUpdate, "api.sq3")) != "base de l'API 9.8.6" {
		t.Error("copie des bases")
	}
	if st, err := os.Stat(filepath.Join(preUpdate, "api.sq3")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("droits de la copie : %v %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(preUpdate, "w3panel_9.8.6_"+arch+".deb")); err != nil {
		t.Error("ancien paquet non gardé")
	}
	if s := systemctl(); strings.Contains(s, "stop") || strings.Contains(s, "start") {
		t.Errorf("services arrêtés ou relancés par une mise à jour réussie : %q", s)
	}
	// LP-AUDIT-180 : journal en 0600 (il recopie la sortie des scripts du paquet).
	if st, err := os.Stat(updateLog); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("journal de la mise à jour : %v %v (0600 attendu)", st, err)
	}
	if l := content(updateLog); !strings.Contains(l, "W3Panel 9.8.6 → 9.8.7") || !strings.Contains(l, "W3Panel 9.8.7 installé.") {
		t.Errorf("journal de la mise à jour : %q", l)
	}
	if m, _ := filepath.Glob(filepath.Join(os.TempDir(), "w3panel-install.*", "update-tools.*")); len(m) != 0 {
		t.Errorf("dossier de travail laissé : %v", m)
	}

	// Paquet installé mais panneau en panne : bases remises (journal resté retiré, droits
	// d'origine), ancien paquet réinstallé, code 1.
	setBroken("9.8.7")
	out, err = run("9.8.6", "--update")
	if err == nil || !strings.Contains(out, "retour arrière vers 9.8.6") || !strings.Contains(out, "W3Panel 9.8.6 rétabli") || installed() != "9.8.6" {
		t.Fatalf("retour arrière : %v %q\n%s", err, installed(), out)
	}
	if a := apt(); !strings.Contains(a, "--allow-downgrades "+filepath.Join(preUpdate, "w3panel_9.8.6_"+arch+".deb")) {
		t.Errorf("ancien paquet non réinstallé : %q", a)
	}
	if !strings.Contains(out, "le panneau ne répond pas") {
		t.Errorf("cause non affichée : %s", out)
	}
	if content(panelDB) != "base du panneau 9.8.6" {
		t.Errorf("base migrée non remise : %q", content(panelDB))
	}
	if _, err := os.Stat(panelDB + "-journal"); err == nil {
		t.Error("journal de la base gardé : il serait rejoué sur la base remise")
	}
	if st, _ := os.Stat(apiDB); st.Mode().Perm() != 0o640 {
		t.Errorf("droits de la base de l'API après le retour arrière : %v", st.Mode().Perm())
	}
	if s := systemctl(); !strings.Contains(s, "stop w3panel w3panel-api w3paneld\n") {
		t.Errorf("services non arrêtés avant de remettre les bases : %q", s)
	}
	// apt-get en échec : même retour arrière.
	setBroken()
	env = map[string]string{"STUB_APT_FAIL": "9.8.7"}
	if out, err := run("9.8.6", "--update"); err == nil || !strings.Contains(out, "W3Panel 9.8.6 rétabli") || installed() != "9.8.6" || content(panelDB) != "base du panneau 9.8.6" {
		t.Fatalf("échec d'apt : %v\n%s", err, out)
	}
	env = map[string]string{}
	// Retour arrière raté (l'ancienne version ne répond pas non plus après coup) : services relancés.
	setBroken("9.8.7")
	env = map[string]string{"W3PANEL_PANEL_URL": srv.URL + "/healthz"}
	cmd := command("9.8.6", "--update")
	go func() { // l'ancienne version tombe en panne pendant la mise à jour
		for i := 0; i < 200 && installed() != "9.8.7"; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		setBroken("9.8.7", "9.8.6")
	}()
	b, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(b), "retour arrière incomplet") || !strings.Contains(systemctl(), "start w3panel w3paneld\n") {
		t.Errorf("retour arrière raté : %v, systemctl %q\n%s", err, systemctl(), b)
	}
	setBroken()
	env = map[string]string{}

	// AM-13 : état de départ en défaut (service arrêté, panneau en panne) : refus avant tout
	// changement ; --no-rollback : mise à jour quand même.
	env = map[string]string{"STUB_DOWN": "nginx"}
	out, err = run("9.8.6", "--update")
	unchanged("nginx arrêté au départ", out, err)
	if !strings.Contains(out, "service nginx arrêté") || !strings.Contains(out, "rien n'a été changé") {
		t.Errorf("refus mal expliqué : %s", out)
	}
	env = map[string]string{}
	setBroken("9.8.6")
	out, err = run("9.8.6", "--update")
	unchanged("panneau en panne au départ", out, err)
	if out, err := run("9.8.6", "--update", "--no-rollback"); err != nil || installed() != "9.8.7" {
		t.Errorf("--no-rollback avec un état de départ en défaut : %v\n%s", err, out)
	}
	setBroken()

	// AM-15 : copie des bases impossible ou incomplète : refus avant tout changement.
	for name, c := range map[string]string{"commande en échec": "exit 1", "copie absente": `cp -- "$STUB_APIDB" "$1/"`, "lien à la place de la copie": `cp -- "$STUB_APIDB" "$1/"; ln -s /etc/passwd "$1/db.sq3"`} {
		saved := snapshotCmd
		snapshotCmd = c
		out, err := run("9.8.6", "--update")
		unchanged("copie des bases : "+name, out, err)
		snapshotCmd = saved
	}

	// AM-14 : Ctrl-C (SIGINT au groupe) pendant l'installation : ignoré, la mise à jour se termine.
	env = map[string]string{"STUB_APT_SLEEP": "2"}
	cmd = command("9.8.6", "--update")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var buf strings.Builder
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500 && apt() == ""; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	syscall.Kill(-cmd.Process.Pid, syscall.SIGINT)
	syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP)
	if err := cmd.Wait(); err != nil || installed() != "9.8.7" || !strings.Contains(buf.String(), "W3Panel 9.8.7 installé.") {
		t.Errorf("Ctrl-C pendant l'installation : %v, installée %q\n%s", err, installed(), buf.String())
	}
	env = map[string]string{}

	// G-122 : sauvegarde ou restauration distante en cours (verrou tenu) : attente ; délai
	// dépassé : abandon sans rien changer ; --no-wait : mise à jour quand même.
	if _, err := exec.LookPath("flock"); err == nil {
		holder := exec.Command("flock", filepath.Join(dataDir, "remote-backup.lock"), "sleep", "30")
		holder.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // groupe tué en entier (sleep garde le verrou)
		if err := holder.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
		out, err := run("9.8.6", "--update", "--wait-timeout=2")
		unchanged("verrou tenu", out, err)
		if !strings.Contains(out, "sauvegarde ou restauration distante") || !strings.Contains(out, "rien n'a été changé") {
			t.Errorf("verrou tenu : %s", out)
		}
		if out, err := run("9.8.6", "--update", "--no-wait"); err != nil || installed() != "9.8.7" {
			t.Errorf("--no-wait : %v\n%s", err, out)
		}
		syscall.Kill(-holder.Process.Pid, syscall.SIGKILL)
		holder.Wait()
	}
	// LP-AUDIT-194 : verrou remplacé par un lien : jamais ouvert à travers le lien (en root, flock
	// le suivait et créait sa cible) ; lien vers un fichier : traité comme occupé, abandon sans
	// rien changer ; lien vers un chemin absent : aucun verrou, rien n'est créé.
	{
		lock := filepath.Join(dataDir, "remote-backup.lock")
		dir := t.TempDir()
		witness, absent := filepath.Join(dir, "temoin"), filepath.Join(dir, "nologin")
		os.WriteFile(witness, []byte("témoin"), 0o600)
		os.Remove(lock)
		if err := os.Symlink(witness, lock); err != nil {
			t.Fatal(err)
		}
		out, err := run("9.8.6", "--update", "--wait-timeout=1")
		unchanged("verrou en lien", out, err)
		if !strings.Contains(out, "sauvegarde ou restauration distante") {
			t.Errorf("verrou en lien : %s", out)
		}
		os.Remove(lock)
		if err := os.Symlink(absent, lock); err != nil {
			t.Fatal(err)
		}
		if out, err := run("9.8.6", "--update", "--wait-timeout=1"); err != nil {
			t.Errorf("verrou en lien vers un chemin absent : %v\n%s", err, out)
		}
		if _, err := os.Stat(absent); !os.IsNotExist(err) {
			t.Errorf("verrou en lien suivi : %s créé", absent)
		}
		os.Remove(lock)
	}
	// Tâches de l'API en cours, nombre inconnu (AF-36), installation de PHP en cours : attente
	// puis abandon ; tâches terminées pendant l'attente : mise à jour.
	for name, c := range map[string][2]string{"2 tâche(s) de l'API": {"echo 2", ""}, "nombre inconnu": {"exit 1", ""}, "installation en cours (w3panel-php)": {"echo 0", "w3panel-php"}} {
		jobsCmd, env = c[0], map[string]string{"STUB_BUSY_UNIT": c[1]}
		out, err := run("9.8.6", "--update", "--wait-timeout=1")
		unchanged(name, out, err)
		if !strings.Contains(out, name) {
			t.Errorf("%s : %s", name, out)
		}
	}
	env = map[string]string{}
	flag := filepath.Join(stubs, "jobs-done")
	os.Remove(flag)
	jobsCmd = "if [ -e " + flag + " ]; then echo 0; else touch " + flag + "; echo 1; fi"
	if out, err := run("9.8.6", "--update", "--wait-timeout=30"); err != nil || !strings.Contains(out, "Tâches terminées.") || installed() != "9.8.7" {
		t.Errorf("tâches terminées pendant l'attente : %v\n%s", err, out)
	}
	jobsCmd = "echo 0"
	if out, err := run("9.8.6", "--update", "--wait-timeout=abc"); err == nil || apt() != "" {
		t.Errorf("délai invalide accepté\n%s", out)
	}
	if out, err := run("", "--no-wait"); err == nil {
		t.Errorf("--no-wait sans --update accepté\n%s", out)
	}

	// Ancien paquet introuvable : refus sans rien installer, sauf --no-rollback.
	os.RemoveAll(filepath.Join(root, "9.8.6"))
	out, err = run("9.8.6", "--update")
	unchanged("sans ancien paquet", out, err)
	if !strings.Contains(out, "--no-rollback") {
		t.Errorf("sans ancien paquet : %s", out)
	}
	if out, err := run("9.8.6", "--update", "--no-rollback"); err != nil || installed() != "9.8.7" || !strings.Contains(out, "sans retour arrière") {
		t.Errorf("--no-rollback : %v\n%s", err, out)
	}
	if content(panelDB) != "base migrée" {
		t.Errorf("faux apt-get : %q", content(panelDB))
	}
	if out, err := run("", "--no-rollback"); err == nil {
		t.Errorf("--no-rollback sans --update accepté\n%s", out)
	}

	if out, err := run("9.8.7", "--update"); err != nil || !strings.Contains(out, "rien à mettre à jour") || apt() != "" {
		t.Errorf("même version : %v %s %q", err, out, apt())
	}
	for name, c := range map[string]struct {
		installed string
		args      []string
	}{
		"non installé":      {"", []string{"--update"}},
		"retour en arrière": {"10.0.0", []string{"--update"}},
		"version précise":   {"9.8.7", []string{"--update", "--version", "9.8.6"}},
		"options":           {"9.8.6", []string{"--update", "--with-postgresql"}},
	} {
		if out, err := run(c.installed, c.args...); err == nil || apt() != "" {
			t.Errorf("%s : accepté (%v)\n%s", name, err, out)
		}
	}
	os.WriteFile(filepath.Join(root, "9.8.7", "w3panel_9.8.7_"+arch+".deb"), []byte("modifié\n"), 0o644)
	if out, err := run("9.8.6", "--update", "--no-rollback"); err == nil || apt() != "" {
		t.Errorf("paquet altéré accepté\n%s", out)
	}

	// Paquet publié sous le nom w3panel_ (G-390) : installé ; l'ancien, publié sous
	// w3panel_, reste le paquet du retour arrière.
	os.RemoveAll(filepath.Join(root, "9.8.7"))
	publishAs(t, root, "9.8.7", "w3panel_9.8.7_"+arch+".deb")
	addRelease(t, root, "9.8.6", arch) // retiré plus haut (paquet de retour arrière absent)
	env = map[string]string{}
	if out, err := run("9.8.6", "--update"); err != nil {
		t.Fatalf("w3panel_ : %v\n%s", err, out)
	}
	if a := apt(); !strings.Contains(a, "/w3panel_9.8.7_"+arch+".deb DEBIAN_FRONTEND=noninteractive") {
		t.Errorf("w3panel_ : apt-get %q", a)
	}
	if _, err := os.Stat(filepath.Join(preUpdate, "w3panel_9.8.6_"+arch+".deb")); err != nil {
		t.Errorf("w3panel_ : paquet du retour arrière absent : %v", err)
	}
}

// publishAs crée release/<version>/ avec un seul paquet factice nommé name et son SHA256SUMS.
func publishAs(t *testing.T, root, version, name string) {
	t.Helper()
	dir := filepath.Join(root, version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := "paquet factice " + version + "\n"
	os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
	writeSums(t, dir, fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(body)), name))
}

// addRelease ajoute release/<version>/ (paquet factice et SHA256SUMS) sans changer LATEST.
func addRelease(t *testing.T, root, version, arch string) {
	t.Helper()
	dir := filepath.Join(root, version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	name, body := "w3panel_"+version+"_"+arch+".deb", "paquet factice "+version+"\n"
	os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
	writeSums(t, dir, fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(body)), name))
}

// Passage aux noms W3Panel (todo_renommage-w3panel.md, lot R3) : --update sur un serveur où
// l'ancien paquet est installé. Contrôles du nouveau programme (migrate-name --prepare) avant
// apt, rien de changé s'ils refusent ; après l'installation, état « rc » de l'ancien paquet
// purgé, le fichier de configuration commun aux deux paquets remis s'il a disparu ; échec : pas
// de retour arrière, message vers w3panel-setup et la copie de sécurité.
func TestBootstrapCrossOver(t *testing.T) {
	stubs := t.TempDir()
	logFile := filepath.Join(stubs, "log")
	state := filepath.Join(stubs, "w3panel")     // version du nouveau paquet installée
	legacy := filepath.Join(stubs, "lightpanel") // « installed <version> » ou « rc »
	shared := filepath.Join(stubs, "bashrc")     // fichier de configuration des deux paquets
	stub := func(name, body string) {
		os.WriteFile(filepath.Join(stubs, name), []byte("#!/bin/bash\n"+body), 0o755)
	}
	stub("dpkg-query", `pkg="${@: -1}"; f="$2"
case "$pkg" in
  w3panel) v=$(cat "$STUB_STATE" 2>/dev/null); [ -n "$v" ] || exit 1
    case "$f" in *Status*) printf 'install ok installed' ;; *Version*) printf '%s' "$v" ;; esac ;;
  lightpanel) read -r s v < "$STUB_LEGACY" 2>/dev/null || exit 1
    case "$f" in
      *Status*) [ "$s" = rc ] && printf 'deinstall ok config-files' || printf 'install ok installed' ;;
      *Version*) printf '%s' "$v" ;;
      *Conffiles*) printf ' %s 0123abcd\n /etc/lightpanel/config.toml 4567cdef\n' "$STUB_SHARED" ;;
    esac ;;
  *) exit 1 ;;
esac`)
	stub("apt-get", `echo "apt-get $*" >> "$STUB_LOG"
deb="${@: -1}"
[ "$deb" = composer ] && exit 0
v=$(basename "$deb"); v=${v#w3panel_}; v=${v%%_*}
echo rc > "$STUB_LEGACY"
[ -n "$STUB_APT_FAIL" ] && exit 100
printf '%s' "$v" > "$STUB_STATE"`)
	stub("dpkg", `if [ "$1" = --purge ]; then echo "dpkg $*" >> "$STUB_LOG"; rm -f "$STUB_SHARED" "$STUB_LEGACY"; exit 0; fi
exec /usr/bin/dpkg "$@"`)
	stub("systemctl", `echo "systemctl $*" >> "$STUB_LOG"
case "$1" in is-enabled) exit 1 ;; is-active) case "${@: -1}" in *-php|*-postgresql|*-clamav) exit 1 ;; esac ;; esac
exit 0`)
	stub("nginx", "exit 0")
	stub("apt-cache", "exit 0")

	root, _, arch := releaseTree(t, "9.8.7")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			return
		}
		http.FileServer(http.Dir(root)).ServeHTTP(w, r)
	}))
	defer srv.Close()
	conf := filepath.Join(stubs, "config.toml")
	os.WriteFile(conf, []byte("[server]\nlisten = \":8443\"\n[database]\npath = \""+filepath.Join(stubs, "db.sq3")+"\"\n"), 0o640)
	run := func(installed string, env []string, args ...string) (string, error) {
		os.Remove(logFile)
		os.Remove(state)
		os.WriteFile(legacy, []byte("installed "+installed+"\n"), 0o644)
		os.WriteFile(shared, []byte("bashrc livré\n"), 0o644)
		cmd := exec.Command("bash", append([]string{"-s", "--"}, args...)...)
		cmd.Stdin = strings.NewReader(read(t, "release-site/install"))
		cmd.Env = append(os.Environ(), "W3PANEL_RELEASE_URL="+srv.URL, "W3PANEL_TEST_ROOT=1", "W3PANEL_TEST_KEYS="+testKey.pub,
			"PATH="+stubs+":"+os.Getenv("PATH"), "STUB_LOG="+logFile, "STUB_STATE="+state, "STUB_LEGACY="+legacy,
			"STUB_SHARED="+shared, "W3PANEL_CONFIG="+conf, "W3PANEL_PANEL_URL="+srv.URL+"/healthz",
			"W3PANEL_HEALTH_TRIES=1", "W3PANEL_JOBS_CMD=echo 0", "W3PANEL_WAIT_POLL=1",
			"W3PANEL_UPDATE_LOG="+filepath.Join(stubs, "update.log"),
			`W3PANEL_PREPARE_CMD=echo prepare >> "$STUB_LOG"; [ -z "$STUB_PREPARE_FAIL" ]`)
		cmd.Env = append(cmd.Env, env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	log := func() string { b, _ := os.ReadFile(logFile); return string(b) }

	out, err := run("9.8.6", nil, "--update")
	if err != nil || !strings.Contains(out, "Passage aux noms W3Panel : 9.8.6 → 9.8.7") || !strings.Contains(out, "/var/backups/w3panel-avant-0.40.0") {
		t.Fatalf("passage : %v\n%s", err, out)
	}
	l := log()
	prepare, apt, purge := strings.Index(l, "prepare\n"), strings.Index(l, "/w3panel_9.8.7_"+arch+".deb"), strings.Index(l, "dpkg --purge lightpanel")
	if prepare < 0 || apt < 0 || purge < 0 || prepare > apt || apt > purge {
		t.Errorf("ordre contrôles, apt, purge (%d, %d, %d) :\n%s", prepare, apt, purge, l)
	}
	if b, _ := os.ReadFile(shared); string(b) != "bashrc livré\n" {
		t.Errorf("fichier commun aux deux paquets non remis : %q", b)
	}

	// Contrôles refusés (nom déjà pris…) : rien n'est installé.
	out, err = run("9.8.6", []string{"STUB_PREPARE_FAIL=1"}, "--update")
	if err == nil || !strings.Contains(out, "contrôles du passage refusés") || strings.Contains(log(), "apt-get") {
		t.Errorf("refus des contrôles : %v\n%s\n%s", err, out, log())
	}
	// Ancien paquet trop ancien, ou --no-rollback : refus avant tout téléchargement.
	for _, c := range []struct {
		installed string
		args      []string
		want      string
	}{
		{"0.38.0", []string{"--update"}, "mettre d'abord à jour en 0.39.0"},
		{"9.8.6", []string{"--update", "--no-rollback"}, "--no-rollback ne vaut pas"},
	} {
		out, err := run(c.installed, nil, c.args...)
		if err == nil || !strings.Contains(out, c.want) || strings.Contains(log(), "prepare") {
			t.Errorf("%v : %v\n%s", c.args, err, out)
		}
	}
	// Échec de l'installation : pas de retour arrière, ni purge ; reprise par w3panel-setup.
	out, err = run("9.8.6", []string{"STUB_APT_FAIL=1"}, "--update")
	if err == nil || !strings.Contains(out, "relancer /usr/lib/w3panel/w3panel-setup") || strings.Contains(log(), "--purge") || strings.Count(log(), "apt-get install") != 1 {
		t.Errorf("échec du passage : %v\n%s\n%s", err, out, log())
	}
}

// Retour arrière sur un vrai système (G-450) : la copie de la base est à root en 0600 et
// restore_db la donne à wpanel sur l'entrée standard. wpanel lit ce descripteur mais ne peut pas
// rouvrir le fichier : « install … /dev/stdin » échouait (« Permission denied ») et la base restait
// au schéma de la nouvelle version. Reproduit sans root : la copie perd ses droits une fois ouverte.
func TestRestoreDBReadsInheritedInput(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root rouvre tout fichier : le refus ne se produit pas")
	}
	script := readFile(t, "release-site/install")
	start := strings.Index(script, "\nrestore_db() {")
	if start < 0 {
		t.Fatal("restore_db absente du script")
	}
	fn := script[start : start+strings.Index(script[start:], "\n}\n")+3]

	// SEC2-04 : aucune commande de root dans le dossier de wpanel ; tout passe par as_wpanel.
	for _, l := range strings.Split(fn, "\n") {
		if w := strings.Fields(l); len(w) > 0 && (w[0] == "install" || w[0] == "chown" || w[0] == "chmod" || w[0] == "cp") || strings.Contains(l, ".owner") {
			t.Errorf("restore_db agit hors de wpanel : %s", l)
		}
	}
	if strings.Count(fn, "as_wpanel sh -c") != 1 || strings.Contains(script, "%U %G %a") {
		t.Error("restore_db : écriture sous wpanel absente, ou propriétaire de la base encore noté")
	}

	run := func(t *testing.T, asWpanel string) (dir string, err error) {
		t.Helper()
		dir = t.TempDir()
		state := filepath.Join(dir, "state")
		if err := os.Mkdir(state, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string]string{
			"state/db.sq3": "ancienne base",
			// Propriétaire et droits notés par une version d'avant G-507 : plus jamais suivis
			// (SEC2-04 : root posait la base avec des droits choisis par wpanel).
			"state/db.sq3.owner": "site site 666\n",
			"db.sq3":             "base de la nouvelle version", "db.sq3-journal": "journal", "db.sq3-wal": "wal", "db.sq3-shm": "shm",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		body := "set -euo pipefail\nstate=$1\n" + asWpanel + fn + "restore_db \"$2\"\n"
		out, err := exec.Command("bash", "-c", body, "bash", state, filepath.Join(dir, "db.sq3")).CombinedOutput()
		t.Logf("%s", out)
		return dir, err
	}

	t.Run("copie illisible par wpanel", func(t *testing.T) {
		dir, err := run(t, "as_wpanel() { chmod 000 \"$state/db.sq3\"; \"$@\"; }\n")
		if err != nil {
			t.Fatalf("restore_db : %v", err)
		}
		if got := readFile(t, filepath.Join(dir, "db.sq3")); got != "ancienne base" {
			t.Errorf("base remise : %q", got)
		}
		info, err := os.Stat(filepath.Join(dir, "db.sq3"))
		if err != nil || info.Mode().Perm() != 0o640 {
			t.Errorf("mode de la base remise : %v (%v), voulu 0640", info.Mode().Perm(), err)
		}
		for _, name := range []string{"db.sq3-journal", "db.sq3-wal", "db.sq3-shm", "db.sq3.restore"} {
			if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
				t.Errorf("%s devrait avoir disparu (%v)", name, err)
			}
		}
	})

	t.Run("copie coupée", func(t *testing.T) {
		dir, err := run(t, "cat() { command cat; return 1; }\nexport -f cat\nas_wpanel() { shift; bash \"$@\"; }\n")
		if err == nil {
			t.Fatal("échec attendu")
		}
		if got := readFile(t, filepath.Join(dir, "db.sq3")); got != "base de la nouvelle version" {
			t.Errorf("base changée par une copie incomplète : %q", got)
		}
		if _, err := os.Lstat(filepath.Join(dir, "db.sq3-wal")); err != nil {
			t.Errorf("journal retiré alors que la base n'est pas remise : %v", err)
		}
	})
}
