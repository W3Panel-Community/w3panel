package rootop

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/extmodule"
	systemdunits "w3panel/packaging/systemd"
)

// Lot O2 (todo_modules-officiels.md) : opérations root des modules externes, sur une fausse
// racine. Le faux lanceur tient /etc/passwd et /etc/group à jour (useradd, userdel) et simule
// tar ; les autres programmes sont seulement notés.

var extKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))

const extAccountLine = "w3panel-mod-demo:x:990:990:" + extModuleGECOS + ":/var/lib/w3panel-mod-demo:/usr/sbin/nologin\n"

// extManifest : manifeste d'essai (sans permission), en version v.
func extManifest(v string, extra map[string]any) map[string]any {
	m := map[string]any{
		"manifest_version": 1, "id": "demo", "name": "Demo", "description": map[string]any{"en": "Demo module."},
		"version": v, "min_w3panel_version": "0.51.0", "architecture": []any{"amd64"},
		"protocol": map[string]any{"min": 1, "max": 1}, "ui": map[string]any{"min": 1, "max": 1},
		"entrypoint": "bin/demo", "permissions": []any{}, "resources": map[string]any{"memory_mb": 256, "cpu_percent": 30, "tasks": 32},
	}
	for k, val := range extra {
		m[k] = val
	}
	return m
}

// extPackage : paquet tar.gz d'essai.
func extPackage(t *testing.T, manifest map[string]any, files ...string) []byte {
	t.Helper()
	mj, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	items := [][2]string{{"module.json", string(mj)}, {"bin/demo", "#!binaire\n"}, {"lang/en.json", `{"hello":"Hello"}`}}
	for i := 0; i+1 < len(files); i += 2 {
		items = append(items, [2]string{files[i], files[i+1]})
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, it := range items {
		if err := tw.WriteHeader(&tar.Header{Name: it[0], Typeflag: tar.TypeReg, Size: int64(len(it[1])), Mode: 0o777}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(it[1]))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// extIndex : catalogue signé annonçant ces paquets (version → paquet).
func extIndex(t *testing.T, generated string, pkgs map[string][]byte) (index, sig []byte) {
	t.Helper()
	var versions []any
	for v, p := range pkgs {
		sum := sha256.Sum256(p)
		versions = append(versions, map[string]any{"version": v, "date": "2026-12-24", "min_w3panel_version": "0.51.0",
			"permissions": []any{}, "packages": map[string]any{"amd64": map[string]any{"sha256": hex.EncodeToString(sum[:]), "size": len(p)}}})
	}
	ix := map[string]any{"index_version": 1, "generated_at": generated, "modules": []any{map[string]any{
		"id": "demo", "name": "Demo", "description": map[string]any{"en": "Demo module."}, "versions": versions}}}
	data, err := json.Marshal(ix)
	if err != nil {
		t.Fatal(err)
	}
	return data, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(extKey, data)) + "\n")
}

// frame : entrée de install et update.
func frame(index, sig, pkg []byte) *bytes.Reader {
	return bytes.NewReader(extmodule.EncodeFrame(index, sig, pkg))
}

type extEnv struct {
	x     *ExtModules
	calls *[]call
	// fail : code rendu par le programme dont la ligne commence ainsi.
	fail map[string]int
}

func newExtEnv(t *testing.T) *extEnv {
	t.Helper()
	h, _ := newHost(t, 0)
	h.FSRoot = t.TempDir()
	h.Chown = func(string, int, int) error { return nil }
	h.Owner = func(string) (int, error) { return 0, nil }
	h.Now = func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) }
	for _, d := range []string{SiteUnitDir, "/usr/lib/w3panel", "/etc/w3panel", "/var/lib", "/var/backups"} {
		os.MkdirAll(h.fs(d), 0o755)
	}
	e := &extEnv{fail: map[string]int{}}
	var calls []call
	e.calls = &calls
	h.Run = func(program string, args []string, stdin []byte) (int, error) {
		line := strings.Join(args, " ")
		calls = append(calls, call{program, line, string(stdin)})
		for prefix, code := range e.fail {
			if strings.HasPrefix(filepath.Base(program)+" "+line, prefix) {
				return code, nil
			}
		}
		switch program {
		case progUseradd:
			appendFile(t, h.PasswdFile, extAccountLine)
			appendFile(t, h.GroupFile, "w3panel-mod-demo:x:990:\n")
		case progUserdel:
			dropLine(t, h.PasswdFile, "w3panel-mod-demo:")
			dropLine(t, h.GroupFile, "w3panel-mod-demo:")
		case progTar:
			if args[0] == "--create" {
				os.WriteFile(h.fs(args[4]), []byte("archive"), 0o600)
			} else {
				dir := h.fs(args[7] + "/w3panel-mod-demo")
				os.MkdirAll(dir, 0o700)
				os.WriteFile(dir+"/restored", []byte("1"), 0o600)
			}
		}
		return 0, nil
	}
	e.x = &ExtModules{Host: h, Version: "0.51.0", Arch: "amd64", Keys: []ed25519.PublicKey{extKey.Public().(ed25519.PublicKey)},
		Builtin: []string{"git", "console"}, Out: &bytes.Buffer{}}
	return e
}

func appendFile(t *testing.T, path, line string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(line)
	f.Close()
}

func dropLine(t *testing.T, path, prefix string) {
	b, _ := os.ReadFile(path)
	var keep []string
	for _, l := range strings.SplitAfter(string(b), "\n") {
		if !strings.HasPrefix(l, prefix) {
			keep = append(keep, l)
		}
	}
	os.WriteFile(path, []byte(strings.Join(keep, "")), 0o644)
}

func (e *extEnv) allowUnsigned(t *testing.T) {
	os.WriteFile(e.x.fs(ExtAllowUnsignedFile), nil, 0o600)
}

func (e *extEnv) run(stdin *bytes.Reader, args ...string) (int, error) {
	*e.calls = nil
	if stdin == nil {
		stdin = bytes.NewReader(nil)
	}
	return e.x.Dispatch(args, stdin)
}

func (e *extEnv) lines() []string {
	var out []string
	for _, c := range *e.calls {
		out = append(out, filepath.Base(c.program)+" "+c.args)
	}
	return out
}

func (e *extEnv) link(t *testing.T, name string) string {
	t.Helper()
	dest, err := os.Readlink(e.x.fs(ExtModulesDir + "/demo/" + name))
	if err != nil {
		return ""
	}
	return dest
}

func (e *extEnv) exists(path string) bool {
	_, err := os.Lstat(e.x.fs(path))
	return err == nil
}

func (e *extEnv) install(t *testing.T, v string) {
	t.Helper()
	pkg := extPackage(t, extManifest(v, nil))
	if code, err := e.run(frame(nil, nil, pkg), "install", "demo", v); code != 0 || err != nil {
		t.Fatalf("install %s : code %d, %v", v, code, err)
	}
}

// Les unités ne diffèrent des modèles figés que par l'identifiant et les trois limites : aucun
// autre texte du manifeste n'y entre.
func TestExtModuleUnits(t *testing.T) {
	if _, err := extmodule.ParseManifest(mustJSON(t, extManifest("1.0.0", map[string]any{"name": "Demo\nExecStartPre=/bin/sh"}))); err == nil {
		t.Fatal("nom avec fin de ligne accepté par le manifeste")
	}
	m, err := extmodule.ParseManifest(mustJSON(t, extManifest("1.0.0", nil)))
	if err != nil {
		t.Fatal(err)
	}
	socket, service, err := ExtModuleUnits(m)
	if err != nil {
		t.Fatal(err)
	}
	header := "# Écrit par w3panel-root pour le module externe demo : ne pas modifier, retiré avec le module.\n"
	wantSocket := header + unitBody(strings.ReplaceAll(systemdunits.ExtModuleSocket, "@ID@", "demo"))
	if socket != wantSocket {
		t.Errorf("socket :\n%s", socket)
	}
	tmpl := unitBody(strings.ReplaceAll(systemdunits.ExtModuleService, "@ID@", "demo"))
	tmpl = strings.Replace(tmpl, "MemoryMax=@MEMORY_MB@M", "MemoryMax=256M", 1)
	tmpl = strings.Replace(tmpl, "CPUQuota=@CPU_PERCENT@%", "CPUQuota=30%", 1)
	tmpl = strings.Replace(tmpl, "TasksMax=@TASKS@", "TasksMax=32", 1)
	if service != header+tmpl {
		t.Errorf("service différent du modèle hors des trois limites :\n%s", service)
	}
	for _, want := range []string{
		"\nListenStream=/run/w3panel-mod-demo/api.sock\n", "\nSocketUser=wpanel\n", "\nSocketMode=0600\n", "\nWantedBy=sockets.target\n",
	} {
		if !strings.Contains(socket, want) {
			t.Errorf("socket : %q absent", want)
		}
	}
	for _, want := range []string{
		"\nUser=w3panel-mod-demo\n", "\nExecStart=/usr/lib/w3panel/modules/demo/current/bin/demo\n",
		"\nStateDirectory=w3panel-mod-demo\n", "\nPrivateNetwork=yes\n", "\nRestrictAddressFamilies=AF_UNIX\n",
		"\nIPAddressDeny=any\n", "\nNoNewPrivileges=yes\n", "\nCapabilityBoundingSet=\n", "\nProtectSystem=strict\n",
		"\nProtectHome=yes\n", "\nStartLimitBurst=5\n", "\nTimeoutStopSec=10\n", "\nInaccessiblePaths=-/opt/w3panel -/etc/w3panel -/var/lib/w3panel -/var/backups -/etc/ssl/private\n", "\nMemoryMax=256M\n", "\nCPUQuota=30%\n", "\nTasksMax=32\n",
	} {
		if !strings.Contains(service, want) {
			t.Errorf("service : %q absent", want)
		}
	}
	// Pas de [Install] au service : il ne démarre que par son socket (décision C).
	if strings.Contains(service, "[Install]") || unitMarkRe.MatchString(service) || unitMarkRe.MatchString(socket) {
		t.Error("service avec [Install], ou marque restée")
	}
	// Limites hors bornes (manifeste modifié après sa lecture) : refus, pas une unité fausse.
	m.Resources.MemoryMB = extmodule.MaxMemoryMB + 1
	if _, _, err := ExtModuleUnits(m); err == nil {
		t.Error("limite hors bornes acceptée")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Paquet sans catalogue : refusé sans le fichier de root (décision A), accepté avec. Le code est
// à root, en lecture seule ; le compte, les unités et le socket sont en place.
func TestExtModuleInstallUnsigned(t *testing.T) {
	e := newExtEnv(t)
	pkg := extPackage(t, extManifest("1.0.0", nil), "share/web/app.css", "body{}")
	code, err := e.run(frame(nil, nil, pkg), "install", "demo", "1.0.0")
	if code != CodeRefused || !errors.Is(err, ErrRefused) || len(*e.calls) != 0 {
		t.Fatalf("sans le fichier : code %d, %v, %v", code, err, e.lines())
	}
	// Fichier modifiable par d'autres, ou qui n'est pas à root : refusé aussi.
	os.WriteFile(e.x.fs(ExtAllowUnsignedFile), nil, 0o666)
	os.Chmod(e.x.fs(ExtAllowUnsignedFile), 0o666)
	if code, _ := e.run(frame(nil, nil, pkg), "install", "demo", "1.0.0"); code != CodeRefused {
		t.Errorf("fichier en 0666 : code %d", code)
	}
	os.Chmod(e.x.fs(ExtAllowUnsignedFile), 0o600)
	e.x.Owner = func(string) (int, error) { return 998, nil }
	if code, _ := e.run(frame(nil, nil, pkg), "install", "demo", "1.0.0"); code != CodeRefused {
		t.Errorf("fichier de wpanel : code %d", code)
	}
	e.x.Owner = func(string) (int, error) { return 0, nil }
	if code, err := e.run(frame(nil, nil, pkg), "install", "demo", "1.0.0"); code != 0 || err != nil {
		t.Fatalf("install : code %d, %v", code, err)
	}
	want := []string{
		"useradd --system --no-create-home --home-dir /var/lib/w3panel-mod-demo --shell /usr/sbin/nologin --comment " + extModuleGECOS + " --user-group -- w3panel-mod-demo",
		"systemctl daemon-reload",
		"systemctl enable --now -- w3panel-mod-demo.socket",
	}
	if got := e.lines(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("appels :\n%s", strings.Join(got, "\n"))
	}
	if e.link(t, "current") != "1.0.0" {
		t.Errorf("lien current : %q", e.link(t, "current"))
	}
	for path, mode := range map[string]os.FileMode{
		"/usr/lib/w3panel/modules/demo/1.0.0":                   0o755 | os.ModeDir,
		"/usr/lib/w3panel/modules/demo/1.0.0/bin/demo":          0o755,
		"/usr/lib/w3panel/modules/demo/1.0.0/module.json":       0o644,
		"/usr/lib/w3panel/modules/demo/1.0.0/share/web/app.css": 0o644,
		"/usr/lib/w3panel/modules/demo/1.0.0/share/web":         0o755 | os.ModeDir,
		"/etc/systemd/system/w3panel-mod-demo.socket":           0o644,
		"/etc/systemd/system/w3panel-mod-demo.service":          0o644,
		ExtModulesStateDir: 0o700 | os.ModeDir,
	} {
		st, err := os.Lstat(e.x.fs(path))
		if err != nil || st.Mode() != mode {
			t.Errorf("%s : %v, mode %v au lieu de %v", path, err, st, mode)
		}
	}
	if entries, _ := os.ReadDir(e.x.fs(ExtModulesDir + "/demo")); len(entries) != 2 {
		t.Errorf("dossier provisoire resté : %v", entries)
	}
	// Déjà installé : « update » attendu.
	if code, _ := e.run(frame(nil, nil, pkg), "install", "demo", "1.0.0"); code != CodeRefused || len(*e.calls) != 0 {
		t.Errorf("seconde installation : code %d, %v", code, e.lines())
	}
}

// Paquet signé : catalogue vérifié avec les clés de root, empreinte et taille comparées, date
// retenue ; un catalogue plus ancien n'est plus accepté.
func TestExtModuleInstallSigned(t *testing.T) {
	e := newExtEnv(t)
	pkg := extPackage(t, extManifest("1.0.0", nil))
	index, sig := extIndex(t, "2026-12-24T10:00:00Z", map[string][]byte{"1.0.0": pkg})
	other := extPackage(t, extManifest("1.0.0", nil), "share/x", "autre")
	bad := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	for name, in := range map[string]*bytes.Reader{
		"paquet différent":   frame(index, sig, other),
		"fausse signature":   frame(index, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(bad, index))), pkg),
		"signature tronquée": frame(index, sig[:10], pkg),
	} {
		if code, err := e.run(in, "install", "demo", "1.0.0"); code != CodeRefused || !errors.Is(err, ErrRefused) || len(*e.calls) != 0 {
			t.Errorf("%s : code %d, %v", name, code, err)
		}
	}
	if code, _ := e.run(frame(index, sig, pkg), "install", "demo", "1.1.0"); code != CodeRefused {
		t.Errorf("version absente du catalogue : code %d", code)
	}
	if code, err := e.run(frame(index, sig, pkg), "install", "demo", "1.0.0"); code != 0 || err != nil {
		t.Fatalf("install : code %d, %v", code, err)
	}
	if got := readFS(t, e.x.Host, extIndexDateFile); got != "2026-12-24T10:00:00Z\n" {
		t.Errorf("date retenue : %q", got)
	}
	// Mise à jour annoncée par un catalogue plus ancien que celui déjà accepté : refusée.
	pkg2 := extPackage(t, extManifest("1.1.0", nil))
	old, oldSig := extIndex(t, "2026-12-23T10:00:00Z", map[string][]byte{"1.1.0": pkg2})
	if code, _ := e.run(frame(old, oldSig, pkg2), "update", "demo", "1.1.0"); code != CodeRefused || len(*e.calls) != 0 {
		t.Errorf("catalogue plus ancien : code %d, %v", code, e.lines())
	}
}

// Refus avant toute action : identifiant, version, opération, cadre, paquet qui ne correspond pas.
func TestExtModuleRefusals(t *testing.T) {
	e := newExtEnv(t)
	e.allowUnsigned(t)
	pkg := extPackage(t, extManifest("1.0.0", nil))
	for name, c := range map[string]struct {
		in   *bytes.Reader
		args []string
	}{
		"sans argument":         {nil, []string{"install"}},
		"opération inconnue":    {nil, []string{"exec", "demo"}},
		"module compilé":        {frame(nil, nil, pkg), []string{"install", "git", "1.0.0"}},
		"nom réservé":           {frame(nil, nil, pkg), []string{"install", "wordpress", "1.0.0"}},
		"identifiant mal formé": {frame(nil, nil, pkg), []string{"install", "../etc", "1.0.0"}},
		"version mal formée":    {frame(nil, nil, pkg), []string{"install", "demo", "1.0"}},
		"version manquante":     {frame(nil, nil, pkg), []string{"install", "demo"}},
		"argument en trop":      {nil, []string{"rollback", "demo", "x"}},
		"remove avec option":    {nil, []string{"remove", "demo", "--force"}},
		"lignes du journal":     {nil, []string{"logs", "demo", "0"}},
		"lignes en trop":        {nil, []string{"logs", "demo", "99999"}},
		"fin de ligne":          {nil, []string{"start", "demo\n"}},
		"en-tête absent":        {bytes.NewReader(pkg), []string{"install", "demo", "1.0.0"}},
		"en-tête faux":          {bytes.NewReader([]byte("W3PMOD2 0 0\n")), []string{"install", "demo", "1.0.0"}},
		"taille avec zéro":      {bytes.NewReader([]byte("W3PMOD1 00 0\n")), []string{"install", "demo", "1.0.0"}},
		"catalogue sans sig.":   {bytes.NewReader([]byte("W3PMOD1 2 0\n{}")), []string{"install", "demo", "1.0.0"}},
		"paquet vide":           {frame(nil, nil, nil), []string{"install", "demo", "1.0.0"}},
		"paquet d'une autre v.": {frame(nil, nil, pkg), []string{"install", "demo", "1.0.1"}},
		"autre architecture":    {frame(nil, nil, extPackage(t, extManifest("1.0.0", map[string]any{"architecture": []any{"arm64"}}))), []string{"install", "demo", "1.0.0"}},
		"W3Panel trop ancien":   {frame(nil, nil, extPackage(t, extManifest("1.0.0", map[string]any{"min_w3panel_version": "0.52.0"}))), []string{"install", "demo", "1.0.0"}},
		"paquet piégé":          {frame(nil, nil, append(pkg[:len(pkg)-20:len(pkg)-20], make([]byte, 20)...)), []string{"install", "demo", "1.0.0"}},
		"update non installé":   {frame(nil, nil, pkg), []string{"update", "demo", "1.0.0"}},
		"rollback non installé": {nil, []string{"rollback", "demo"}},
		"start non installé":    {nil, []string{"start", "demo"}},
	} {
		code, err := e.run(c.in, c.args...)
		if code != CodeRefused || !errors.Is(err, ErrRefused) || len(*e.calls) != 0 {
			t.Errorf("%s : code %d, %v, %v", name, code, err, e.lines())
		}
	}
	// Compte du même nom sous une autre forme (compte ordinaire) : jamais repris ni retiré.
	appendFile(t, e.x.PasswdFile, "w3panel-mod-demo:x:1500:1500::/home/x:/bin/bash\n")
	for _, args := range [][]string{{"install", "demo", "1.0.0"}, {"remove", "demo"}} {
		if code, _ := e.run(frame(nil, nil, pkg), args...); code != CodeRefused || len(*e.calls) != 0 {
			t.Errorf("%v avec un compte étranger : code %d, %v", args, code, e.lines())
		}
	}
	// Un site ne peut pas prendre un nom de compte de module.
	if !PrivilegedName("w3panel-mod-x") {
		t.Error("préfixe w3panel-mod- permis à un site")
	}
}

// Installation ratée à la dernière étape : compte, code et unités retirés.
func TestExtModuleInstallFailureUndone(t *testing.T) {
	e := newExtEnv(t)
	e.allowUnsigned(t)
	e.fail["systemctl enable"] = 1
	pkg := extPackage(t, extManifest("1.0.0", nil))
	code, err := e.run(frame(nil, nil, pkg), "install", "demo", "1.0.0")
	if code != 1 || err == nil {
		t.Fatalf("code %d, %v", code, err)
	}
	got := strings.Join(e.lines(), "\n")
	for _, want := range []string{"systemctl disable --now -- w3panel-mod-demo.socket", "userdel -- w3panel-mod-demo"} {
		if !strings.Contains(got, want) {
			t.Errorf("retour arrière : %q absent de\n%s", want, got)
		}
	}
	for _, p := range []string{ExtModulesDir + "/demo", SiteUnitDir + "/w3panel-mod-demo.socket", SiteUnitDir + "/w3panel-mod-demo.service"} {
		if e.exists(p) {
			t.Errorf("%s resté après l'échec", p)
		}
	}
	if b, _ := os.ReadFile(e.x.PasswdFile); strings.Contains(string(b), "w3panel-mod-demo") {
		t.Error("compte resté après l'échec")
	}
	// Rien ne reste : la même installation passe ensuite.
	delete(e.fail, "systemctl enable")
	if code, err := e.run(frame(nil, nil, pkg), "install", "demo", "1.0.0"); code != 0 || err != nil {
		t.Errorf("seconde tentative : code %d, %v", code, err)
	}
}

// Mise à jour : données sauvegardées, nouvelle version à côté, ancienne gardée comme précédente
// (une seule, décision B) ; retour arrière vers elle avec les données d'avant.
func TestExtModuleUpdateRollback(t *testing.T) {
	e := newExtEnv(t)
	e.allowUnsigned(t)
	e.install(t, "1.0.0")
	os.MkdirAll(e.x.fs(extmodule.StateDir("demo")), 0o700)
	os.WriteFile(e.x.fs(extmodule.StateDir("demo")+"/data"), []byte("v2"), 0o600)
	// Même version ou plus ancienne : refusée.
	for _, v := range []string{"1.0.0", "0.9.0"} {
		if code, _ := e.run(frame(nil, nil, extPackage(t, extManifest(v, nil))), "update", "demo", v); code != CodeRefused {
			t.Errorf("update vers %s : code %d", v, code)
		}
	}
	pkg := extPackage(t, extManifest("1.1.0", map[string]any{"resources": map[string]any{"memory_mb": 512}}))
	if code, err := e.run(frame(nil, nil, pkg), "update", "demo", "1.1.0"); code != 0 || err != nil {
		t.Fatalf("update : code %d, %v", code, err)
	}
	want := []string{
		"systemctl stop -- w3panel-mod-demo.service",
		"tar --create --gzip --numeric-owner --file /var/backups/w3panel-mod-demo/data-1.0.0.tar.gz --directory /var/lib -- w3panel-mod-demo",
		"systemctl daemon-reload",
		"systemctl restart -- w3panel-mod-demo.socket",
	}
	if got := e.lines(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("appels :\n%s", strings.Join(got, "\n"))
	}
	if e.link(t, "current") != "1.1.0" || e.link(t, "previous") != "1.0.0" {
		t.Errorf("liens : %q, %q", e.link(t, "current"), e.link(t, "previous"))
	}
	if !strings.Contains(readFS(t, e.x.Host, SiteUnitDir+"/w3panel-mod-demo.service"), "\nMemoryMax=512M\n") {
		t.Error("unité pas réécrite avec les limites de la nouvelle version")
	}
	// Seconde mise à jour : 1.0.0 et sa sauvegarde retirées, 1.1.0 devient la précédente.
	e.run(frame(nil, nil, extPackage(t, extManifest("1.2.0", nil))), "update", "demo", "1.2.0")
	if e.exists(ExtModulesDir+"/demo/1.0.0") || e.exists(dataBackup("demo", "1.0.0")) || !e.exists(dataBackup("demo", "1.1.0")) ||
		e.link(t, "previous") != "1.1.0" {
		t.Errorf("versions gardées : 1.0.0 %v, sauvegarde 1.0.0 %v, précédente %q", e.exists(ExtModulesDir+"/demo/1.0.0"),
			e.exists(dataBackup("demo", "1.0.0")), e.link(t, "previous"))
	}
	// Retour arrière : 1.1.0 et ses données ; une seule fois.
	if code, err := e.run(nil, "rollback", "demo"); code != 0 || err != nil {
		t.Fatalf("rollback : code %d, %v", code, err)
	}
	got := strings.Join(e.lines(), "\n")
	if !strings.Contains(got, "tar --extract --gzip --numeric-owner --same-permissions --file /var/backups/w3panel-mod-demo/data-1.1.0.tar.gz --directory /var/lib/w3panel-mod-demo.restore -- w3panel-mod-demo") {
		t.Errorf("restauration des données absente :\n%s", got)
	}
	if e.link(t, "current") != "1.1.0" || e.link(t, "previous") != "" || e.exists(ExtModulesDir+"/demo/1.2.0") {
		t.Errorf("après le retour arrière : %q, %q, 1.2.0 %v", e.link(t, "current"), e.link(t, "previous"), e.exists(ExtModulesDir+"/demo/1.2.0"))
	}
	if !e.exists(extmodule.StateDir("demo")+"/restored") || e.exists(extmodule.StateDir("demo")+".restore") {
		t.Error("données d'avant la mise à jour pas remises")
	}
	if !strings.Contains(readFS(t, e.x.Host, SiteUnitDir+"/w3panel-mod-demo.service"), "\nMemoryMax=512M\n") {
		t.Error("unité pas réécrite pour la version précédente")
	}
	if code, _ := e.run(nil, "rollback", "demo"); code != CodeRefused {
		t.Errorf("second retour arrière : code %d", code)
	}
}

// Mise à jour ratée au redémarrage : lien, unités et code de l'ancienne version remis.
func TestExtModuleUpdateFailureUndone(t *testing.T) {
	e := newExtEnv(t)
	e.allowUnsigned(t)
	e.install(t, "1.0.0")
	before := readFS(t, e.x.Host, SiteUnitDir+"/w3panel-mod-demo.service")
	e.fail["systemctl restart -- w3panel-mod-demo.socket"] = 1
	pkg := extPackage(t, extManifest("1.1.0", map[string]any{"resources": map[string]any{"memory_mb": 512}}))
	if code, err := e.run(frame(nil, nil, pkg), "update", "demo", "1.1.0"); code != 1 || err == nil {
		t.Fatalf("code %d, %v", code, err)
	}
	if e.link(t, "current") != "1.0.0" || e.link(t, "previous") != "" || e.exists(ExtModulesDir+"/demo/1.1.0") {
		t.Errorf("après l'échec : %q, %q, 1.1.0 %v", e.link(t, "current"), e.link(t, "previous"), e.exists(ExtModulesDir+"/demo/1.1.0"))
	}
	if readFS(t, e.x.Host, SiteUnitDir+"/w3panel-mod-demo.service") != before {
		t.Error("unité de l'ancienne version pas remise")
	}
}

// Retrait : unités, code et compte retirés, données gardées à root (décision D) ; --purge les
// efface avec les sauvegardes. Rejouable.
func TestExtModuleRemove(t *testing.T) {
	e := newExtEnv(t)
	e.allowUnsigned(t)
	e.install(t, "1.0.0")
	state := extmodule.StateDir("demo")
	os.MkdirAll(e.x.fs(state+"/sub"), 0o750)
	os.MkdirAll(e.x.fs(extmodule.BackupDir("demo")), 0o700)
	var chowned []string
	e.x.Chown = func(path string, uid, gid int) error {
		if p := strings.TrimPrefix(path, e.x.FSRoot); uid == 0 && gid == 0 && strings.HasPrefix(p, state) {
			chowned = append(chowned, strings.TrimPrefix(path, e.x.FSRoot))
		}
		return nil
	}
	if code, err := e.run(nil, "remove", "demo"); code != 0 || err != nil {
		t.Fatalf("remove : code %d, %v", code, err)
	}
	want := []string{"systemctl disable --now -- w3panel-mod-demo.socket w3panel-mod-demo.service", "systemctl daemon-reload", "userdel -- w3panel-mod-demo"}
	if got := e.lines(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("appels :\n%s", strings.Join(got, "\n"))
	}
	if e.exists(ExtModulesDir+"/demo") || e.exists(SiteUnitDir+"/w3panel-mod-demo.service") || !e.exists(state+"/sub") {
		t.Error("code ou unités restés, ou données effacées sans --purge")
	}
	if strings.Join(chowned, " ") != state+" "+state+"/sub" {
		t.Errorf("données pas rendues à root : %v", chowned)
	}
	if st, _ := os.Stat(e.x.fs(state)); st.Mode().Perm() != 0o700 {
		t.Errorf("données en %v", st.Mode())
	}
	// Rejoué, puis --purge : données et sauvegardes effacées, rien d'autre lancé.
	if code, err := e.run(nil, "remove", "demo", "--purge"); code != 0 || err != nil || len(*e.calls) != 0 {
		t.Fatalf("remove --purge : code %d, %v, %v", code, err, e.lines())
	}
	if e.exists(state) || e.exists(extmodule.BackupDir("demo")) {
		t.Error("données ou sauvegardes restées après --purge")
	}
}

// Lot O3 (décision D) : la date du dernier catalogue accepté est gardée à part pour le catalogue
// d'essai, que seul un fichier de root fait lire : un essai récent ne fait pas refuser l'officiel.
func TestExtModuleIndexDatePerCatalog(t *testing.T) {
	e := newExtEnv(t)
	p1, p2 := extPackage(t, extManifest("1.0.0", nil)), extPackage(t, extManifest("1.1.0", nil))
	marker := e.x.fs(extmodule.TestCatalogFile)
	if err := os.WriteFile(marker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	ix, sig := extIndex(t, "2026-12-24T11:00:00Z", map[string][]byte{"1.0.0": p1})
	if code, err := e.run(frame(ix, sig, p1), "install", "demo", "1.0.0"); code != 0 || err != nil {
		t.Fatalf("essai : %d %v", code, err)
	}
	if e.exists(extIndexDateFile) || readFS(t, e.x.Host, extTestIndexDateFile) != "2026-12-24T11:00:00Z\n" {
		t.Fatal("date du catalogue d'essai mal rangée")
	}
	// Fichier modifiable par d'autres : pas pris en compte.
	os.Chmod(marker, 0o666)
	if got := e.x.indexDateFile(); got != extIndexDateFile {
		t.Errorf("fichier modifiable par tous : %s", got)
	}
	os.Remove(marker)
	ix, sig = extIndex(t, "2026-12-24T09:00:00Z", map[string][]byte{"1.1.0": p2})
	if code, err := e.run(frame(ix, sig, p2), "update", "demo", "1.1.0"); code != 0 || err != nil {
		t.Fatalf("catalogue officiel plus ancien que l'essai : %d %v", code, err)
	}
	if got := readFS(t, e.x.Host, extIndexDateFile); got != "2026-12-24T09:00:00Z\n" {
		t.Errorf("date de l'officiel : %q", got)
	}
}

// Démarrage par le socket, arrêt des deux unités, journal limité à l'unité du module.
func TestExtModuleStartStopLogs(t *testing.T) {
	e := newExtEnv(t)
	e.allowUnsigned(t)
	e.install(t, "1.0.0")
	e.run(nil, "start", "demo")
	if got := e.lines(); len(got) != 1 || got[0] != "systemctl enable --now -- w3panel-mod-demo.socket" {
		t.Errorf("start : %v", got)
	}
	e.run(nil, "stop", "demo")
	if got := e.lines(); len(got) != 1 || got[0] != "systemctl disable --now -- w3panel-mod-demo.socket w3panel-mod-demo.service" {
		t.Errorf("stop : %v", got)
	}
	var captured []string
	e.x.Capture = func(program string, args []string) ([]byte, int, error) {
		captured = append(captured, filepath.Base(program)+" "+strings.Join(args, " "))
		return []byte("ligne\n"), 0, nil
	}
	if code, err := e.run(nil, "logs", "demo", "50"); code != 0 || err != nil {
		t.Fatalf("logs : code %d, %v", code, err)
	}
	if got := strings.Join(captured, "\n"); got != "journalctl --unit w3panel-mod-demo.service --lines 50 --no-pager --output short-iso --quiet" {
		t.Errorf("journal : %s", got)
	}
	if e.x.Out.(*bytes.Buffer).String() != "ligne\n" {
		t.Errorf("sortie : %q", e.x.Out.(*bytes.Buffer).String())
	}
	e.run(nil, "logs", "demo")
	if !strings.Contains(captured[1], "--lines 200 ") {
		t.Errorf("lignes par défaut : %s", captured[1])
	}
}
