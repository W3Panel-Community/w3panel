package rootop

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/appupgrade"
	"w3panel/internal/system"
)

// fakeSystem : apt, dpkg et systemctl simulés pour « apps ».
type fakeSystem struct {
	t         *testing.T
	installed map[string]string
	sim       string            // sortie d'« apt-get -s »
	active    map[string]bool   // unités actives (sans .service)
	fail      []string          // débuts de ligne de commande en échec (code 1)
	afterInst map[string]string // versions posées par l'installation (nil : celles demandées)
	redis     []string          // instances w3panel-redis@ listées
	calls     []string
	older     bool // dpkg --compare-versions répond « pas plus récente »
}

func (f *fakeSystem) run(c Command) ([]byte, int, error) {
	line := c.Program + " " + strings.Join(c.Args, " ")
	f.calls = append(f.calls, line)
	for _, prefix := range f.fail {
		if strings.HasPrefix(line, prefix) {
			return nil, 1, nil
		}
	}
	switch {
	case c.Program == progDpkgQuery && len(c.Args) == 3 && strings.HasPrefix(c.Args[2], "${Package}"):
		var b strings.Builder
		for name, v := range f.installed {
			fmt.Fprintf(&b, "%s\t%s\tii \n", name, v)
		}
		return []byte(b.String()), 0, nil
	case c.Program == progDpkgQuery && c.Args[2] == "${Architecture}":
		return []byte("amd64"), 0, nil
	case c.Program == progAptGet && c.Args[0] == "-s":
		return []byte(f.sim), 0, nil
	case c.Program == progDpkg:
		if f.older {
			return nil, 1, nil
		}
		return nil, 0, nil
	case c.Program == progAptGet && c.Args[0] == "download":
		spec := c.Args[len(c.Args)-1]
		name, version, _ := strings.Cut(spec, "=")
		path := filepath.Join(c.Dir, name+"_"+strings.ReplaceAll(version, ":", "%3a")+"_amd64.deb")
		if err := os.WriteFile(path, []byte("deb"), 0o600); err != nil {
			f.t.Fatal(err)
		}
		return nil, 0, nil
	case c.Program == progDpkgDeb:
		base := strings.TrimSuffix(filepath.Base(c.Args[2]), ".deb")
		parts := strings.Split(base, "_")
		return []byte(fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\n", parts[0], strings.ReplaceAll(parts[1], "%3a", ":"), parts[2])), 0, nil
	case c.Program == progAptGet && c.Args[0] == "install" && strings.Contains(line, "--allow-downgrades"):
		for _, a := range c.Args {
			if strings.HasSuffix(a, ".deb") {
				parts := strings.Split(strings.TrimSuffix(filepath.Base(a), ".deb"), "_")
				f.installed[parts[0]] = strings.ReplaceAll(parts[1], "%3a", ":")
			}
		}
		return nil, 0, nil
	case c.Program == progAptGet && c.Args[0] == "install" && !strings.Contains(line, "--download-only"):
		for _, a := range c.Args {
			if name, version, ok := strings.Cut(a, "="); ok && !strings.HasPrefix(a, "-") && !strings.Contains(name, ":") {
				f.installed[name] = version
				if v, ok := f.afterInst[name]; ok {
					f.installed[name] = v
				}
			}
		}
		return nil, 0, nil
	case c.Program == progSystemctl && c.Args[0] == "is-active":
		if f.active[strings.TrimSuffix(c.Args[len(c.Args)-1], ".service")] {
			return nil, 0, nil
		}
		return nil, 3, nil
	case c.Program == progSystemctl && c.Args[0] == "list-units":
		var b strings.Builder
		for _, u := range f.redis {
			fmt.Fprintf(&b, "%s.service loaded active running Redis\n", u)
		}
		return []byte(b.String()), 0, nil
	}
	return nil, 0, nil
}

// called : une commande commence par prefix.
func (f *fakeSystem) called(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

const phpSim = `NOTE: This is only a simulation!
Inst php8.4-cli [8.4.1-1] (8.4.2-1 Debian:13/stable [amd64])
Inst php8.4-fpm [8.4.1-1] (8.4.2-1 Debian:13/stable [amd64])
Conf php8.4-cli (8.4.2-1 Debian:13/stable [amd64])
Conf php8.4-fpm (8.4.2-1 Debian:13/stable [amd64])
`

var phpPlan = []appupgrade.PackageChange{{Name: "php8.4-cli", Current: "8.4.1-1", New: "8.4.2-1"}, {Name: "php8.4-fpm", Current: "8.4.1-1", New: "8.4.2-1"}}

func newFakePHP(t *testing.T) (*Apps, *fakeSystem) {
	t.Helper()
	f := &fakeSystem{t: t, installed: map[string]string{"php8.4-fpm": "8.4.1-1", "php8.4-cli": "8.4.1-1", "nginx": "1.26.3-3", "redis-server": "5:8.0.2-1"},
		sim: phpSim, active: map[string]bool{"php8.4-fpm": true}}
	root := t.TempDir()
	a := &Apps{StateDir: filepath.Join(root, "var/lib/w3panel/apps"), Self: "/usr/lib/w3panel/libexec/w3panel-root", FSRoot: root, Run: f.run,
		Now: func() time.Time { return time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC) }, Sleep: func(time.Duration) {}, Wait: 2 * time.Second}
	return a, f
}

func phpFingerprint() string { return appupgrade.Fingerprint("php8.4-fpm", phpPlan, nil, nil) }

// start lance une opération et rend son identifiant.
func start(t *testing.T, a *Apps) string {
	t.Helper()
	var out bytes.Buffer
	if code, err := a.Main([]string{"start", "php8.4-fpm", phpFingerprint()}, &out); code != 0 || err != nil {
		t.Fatalf("start : code %d, %v", code, err)
	}
	return strings.TrimSpace(out.String())
}

func loadOp(t *testing.T, a *Apps, id string) appupgrade.Operation {
	t.Helper()
	op, err := a.load(id)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

// Rien de ce qui vient du panneau n'atteint apt sans contrôle : application hors de la liste
// fermée ou pas encore prise en charge, empreinte différente, paquet nouveau ou retiré, version
// plus ancienne, opération déjà en cours, arguments en trop.
func TestAppsRefusals(t *testing.T) {
	fp := phpFingerprint()
	for name, tc := range map[string]struct {
		args  []string
		setup func(*fakeSystem)
		code  int
		want  string
	}{
		"sans opération":       {[]string{}, nil, CodeRefused, "attendu"},
		"argument en trop":     {[]string{"start", "php8.4-fpm", fp, "-y"}, nil, CodeRefused, "attendu"},
		"opération inconnue":   {[]string{"install", "php8.4-fpm"}, nil, CodeRefused, "attendu"},
		"paquet forgé":         {[]string{"start", "-o=APT::x", fp}, nil, CodeRefused, "paquet de référence"},
		"empreinte forgée":     {[]string{"start", "php8.4-fpm", "abc"}, nil, CodeRefused, "empreinte"},
		"non suivie":           {[]string{"start", "libc6", fp}, func(f *fakeSystem) { f.installed["libc6"] = "2.41" }, CodeRefused, "inconnue"},
		"non installée":        {[]string{"start", "php8.3-fpm", fp}, nil, CodeRefused, "inconnue"},
		"nginx (lot M4)":       {[]string{"start", "nginx", fp}, nil, CodeRefused, "pas encore"},
		"empreinte différente": {[]string{"start", "php8.4-fpm", strings.Repeat("0", 64)}, nil, CodeRefused, "a changé"},
		"paquet nouveau": {[]string{"start", "php8.4-fpm", fp}, func(f *fakeSystem) {
			f.sim += "Inst libfoo1 (1.0 Debian:13/stable [amd64])\n"
		}, CodeRefused, "ajouterait ou retirerait"},
		"paquet retiré": {[]string{"start", "php8.4-fpm", fp}, func(f *fakeSystem) { f.sim += "Remv php8.4-json [8.4.1-1]\n" }, CodeRefused, "ajouterait ou retirerait"},
		"plus ancienne": {[]string{"start", "php8.4-fpm", fp}, func(f *fakeSystem) { f.older = true }, CodeRefused, "pas plus récente"},
		"à jour":        {[]string{"start", "php8.4-fpm", fp}, func(f *fakeSystem) { f.sim = "" }, CodeRefused, "rien à mettre à jour"},
		"version installée différente": {[]string{"start", "php8.4-fpm", fp}, func(f *fakeSystem) {
			f.sim = strings.Replace(f.sim, "Inst php8.4-cli [8.4.1-1]", "Inst php8.4-cli [8.4.0-1]", 1)
		}, CodeRefused, "a changé"},
		"déjà en cours":   {[]string{"start", "php8.4-fpm", fp}, func(f *fakeSystem) { f.active[AppsUnit] = true }, CodeBusy, "déjà en cours"},
		"PHP en cours":    {[]string{"start", "php8.4-fpm", fp}, func(f *fakeSystem) { f.active["w3panel-php"] = true }, CodeBusy, "déjà en cours"},
		"journal forgé":   {[]string{"log", "../../etc/shadow"}, nil, CodeRefused, "opération"},
		"lancement forgé": {[]string{"run", "20261121T100000Z-abcdef"}, nil, CodeRefused, "inconnue"},
	} {
		a, f := newFakePHP(t)
		if tc.setup != nil {
			tc.setup(f)
		}
		var out bytes.Buffer
		code, err := a.Main(tc.args, &out)
		if code != tc.code || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s : code %d, erreur %v", name, code, err)
		}
		if f.called(progSystemdRun) || f.called(progAptGet+" install") {
			t.Errorf("%s : opération lancée malgré le refus : %q", name, f.calls)
		}
	}
}

// start : opération enregistrée, lancée dans l'unité w3panel-apps, identifiant rendu ; aucun
// argument du panneau ne passe à systemd-run en dehors de l'identifiant calculé par root.
func TestAppsStart(t *testing.T) {
	a, f := newFakePHP(t)
	id := start(t, a)
	if !appupgrade.OperationIDRe.MatchString(id) || !strings.HasPrefix(id, "20261121T100000Z-") {
		t.Fatalf("identifiant %q", id)
	}
	want := progSystemdRun + " --unit=w3panel-apps --description=W3Panel : mise à jour de PHP 8.4 --collect --quiet -- /usr/lib/w3panel/libexec/w3panel-root apps run " + id
	if !f.called(want) {
		t.Fatalf("systemd-run attendu %q, appels %q", want, f.calls)
	}
	op := loadOp(t, a, id)
	if !op.Running() || op.Step != "queued" || op.Application != "PHP 8.4" || op.Reference != "php8.4-fpm" || len(op.Packages) != 2 {
		t.Fatalf("opération %+v", op)
	}
	for _, d := range []string{a.stateDir(), a.opsDir(), a.backupsDir()} {
		if st, err := os.Stat(d); err != nil || st.Mode().Perm() != 0o700 {
			t.Fatalf("%s : %v %v", d, st, err)
		}
	}
	// Échec de systemd-run : opération arrêtée, pas laissée « running ».
	a, f = newFakePHP(t)
	f.fail = []string{progSystemdRun}
	if _, code, err := a.Start("php8.4-fpm", phpFingerprint()); code != 1 || err == nil {
		t.Fatalf("code %d, %v", code, err)
	}
	ids := a.operations()
	if len(ids) != 1 || loadOp(t, a, ids[0]).Status != appupgrade.StatusAborted {
		t.Fatalf("opérations %q", ids)
	}
}

// Mise à jour réussie de PHP : configuration archivée, anciens paquets mis de côté (cache d'apt
// puis dépôt), téléchargement, simulation refaite, installation des versions exactes, contrôles
// (php-fpm -t, service, socket des pools, extensions interdites et pool « www » rejoués).
func TestAppsExecuteSuccess(t *testing.T) {
	a, f := newFakePHP(t)
	pool := filepath.Join(a.FSRoot, "etc/php/8.4/fpm/pool.d")
	if err := os.MkdirAll(pool, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(a.FSRoot, "run/php/site.sock")
	if err := os.WriteFile(filepath.Join(pool, "site.conf"), []byte("[site]\nlisten = /run/php/site.sock\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("socket unix impossible :", err)
	}
	defer l.Close()
	cache := filepath.Join(a.FSRoot, "var/cache/apt/archives")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "php8.4-fpm_8.4.1-1_amd64.deb"), []byte("deb"), 0o644); err != nil {
		t.Fatal(err)
	}
	id := start(t, a)
	if code, err := a.Main([]string{"run", id}, &bytes.Buffer{}); code != 0 || err != nil {
		t.Fatalf("run : code %d, %v", code, err)
	}
	op := loadOp(t, a, id)
	if op.Status != appupgrade.StatusSucceeded || !op.Rollback || op.Message != "" || op.Finished.IsZero() {
		t.Fatalf("opération %+v", op)
	}
	if f.installed["php8.4-fpm"] != "8.4.2-1" || f.installed["php8.4-cli"] != "8.4.2-1" {
		t.Fatalf("paquets %v", f.installed)
	}
	for _, want := range []string{
		progTar + " -C " + a.FSRoot + " -cpf " + filepath.Join(a.backupsDir(), id, "config.tar") + " -- etc/php/8.4",
		progAptGet + " download -q -- php8.4-cli=8.4.1-1",
		progAptGet + " install -y -q --download-only --only-upgrade --no-install-recommends --no-remove -o DPkg::Lock::Timeout=600 -- php8.4-cli=8.4.2-1 php8.4-fpm=8.4.2-1",
		progAptGet + " install -y -q --only-upgrade --no-install-recommends --no-remove -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -- php8.4-cli=8.4.2-1 php8.4-fpm=8.4.2-1",
		"/usr/sbin/php-fpm8.4 -t",
		progPHPHelper + " extensions",
		progPHPHelper + " default-pool",
	} {
		if !f.called(want) {
			t.Errorf("appel manquant %q", want)
		}
	}
	// Ancienne version trouvée dans le cache : pas retéléchargée.
	if f.called(progAptGet + " download -q -- php8.4-fpm=") {
		t.Error("php8.4-fpm retéléchargé alors qu'il était dans le cache d'apt")
	}
	for _, deb := range []string{"php8.4-cli_8.4.1-1_amd64.deb", "php8.4-fpm_8.4.1-1_amd64.deb"} {
		if _, err := os.Stat(filepath.Join(a.backupsDir(), id, "debs", deb)); err != nil {
			t.Errorf("ancien paquet %s non mis de côté : %v", deb, err)
		}
	}
	// Jamais apt-get update (G-150), jamais d'option qui contourne les signatures.
	for _, c := range f.calls {
		if strings.Contains(c, " update") || strings.Contains(c, "allow-unauthenticated") || strings.Contains(c, "AllowInsecure") {
			t.Errorf("appel interdit %q", c)
		}
	}
	// Deuxième lancement de la même opération : refusé.
	if code, err := a.Main([]string{"run", id}, &bytes.Buffer{}); code != CodeRefused || err == nil {
		t.Fatalf("relance : code %d, %v", code, err)
	}
	// Journal lisible par « apps log ».
	var log bytes.Buffer
	if code, err := a.Main([]string{"log", id}, &log); code != 0 || err != nil || !strings.Contains(log.String(), "Fin : succeeded") {
		t.Fatalf("journal : code %d, %v, %q", code, err, log.String())
	}
}

// Échecs : avant l'installation, rien n'est changé (aborted) ; après, retour arrière avec les
// anciens paquets mis de côté (rolled_back), impossible sans eux (failed), ou en échec lui aussi
// (rollback_failed).
func TestAppsExecuteFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		setup  func(*Apps, *fakeSystem)
		status string
		want   string
	}{
		"simulation changée": {func(_ *Apps, f *fakeSystem) {
			f.sim = strings.ReplaceAll(f.sim, "8.4.2-1", "8.4.3-1")
		}, appupgrade.StatusAborted, "a changé"},
		"téléchargement": {func(_ *Apps, f *fakeSystem) {
			f.fail = []string{progAptGet + " install -y -q --download-only"}
		}, appupgrade.StatusAborted, "rien n'a été installé"},
		"installation": {func(_ *Apps, f *fakeSystem) {
			f.fail = []string{progAptGet + " install -y -q --only-upgrade"}
		}, appupgrade.StatusRolledBack, "anciennes versions réinstallées"},
		"version inattendue": {func(_ *Apps, f *fakeSystem) {
			f.afterInst = map[string]string{"php8.4-fpm": "8.4.9-1"}
		}, appupgrade.StatusRolledBack, "8.4.9-1"},
		"configuration refusée": {func(_ *Apps, f *fakeSystem) {
			f.fail = []string{"/usr/sbin/php-fpm8.4 -t"}
		}, appupgrade.StatusRollbackFailed, "le retour arrière a échoué"},
		"sans ancien paquet": {func(_ *Apps, f *fakeSystem) {
			f.fail = []string{progAptGet + " download", progAptGet + " install -y -q --only-upgrade"}
		}, appupgrade.StatusFailed, "retour arrière impossible"},
		"retour arrière en échec": {func(_ *Apps, f *fakeSystem) {
			f.fail = []string{progAptGet + " install -y -q --only-upgrade", progAptGet + " install -y -q --allow-downgrades"}
		}, appupgrade.StatusRollbackFailed, "le retour arrière a échoué"},
	} {
		a, f := newFakePHP(t)
		id := start(t, a)
		tc.setup(a, f)
		if code, err := a.Execute(id); code != 0 || err != nil {
			t.Fatalf("%s : code %d, %v", name, code, err)
		}
		op := loadOp(t, a, id)
		if op.Status != tc.status || !strings.Contains(op.Message, tc.want) {
			t.Errorf("%s : état %q, message %q", name, op.Status, op.Message)
		}
		installed := f.called(progAptGet + " install -y -q --only-upgrade")
		if tc.status == appupgrade.StatusAborted && installed {
			t.Errorf("%s : installation lancée malgré l'arrêt", name)
		}
		if tc.status == appupgrade.StatusRolledBack && (f.installed["php8.4-fpm"] != "8.4.1-1" || f.installed["php8.4-cli"] != "8.4.1-1") {
			t.Errorf("%s : versions après retour arrière %v", name, f.installed)
		}
	}
}

// Service actif avant la mise à jour qui ne redémarre pas : relancé une fois, puis échec et
// retour arrière ; le service ne repart pas non plus après : rollback_failed.
func TestAppsServiceDown(t *testing.T) {
	a, f := newFakePHP(t)
	id := start(t, a)
	installed := false
	a.Run = func(c Command) ([]byte, int, error) {
		line := strings.Join(c.Args, " ")
		if c.Program == progAptGet && strings.HasPrefix(line, "install -y -q --only-upgrade") {
			installed = true
		}
		if installed && c.Program == progSystemctl && c.Args[0] == "is-active" && strings.Contains(line, "php8.4-fpm") {
			f.calls = append(f.calls, "is-active php8.4-fpm : arrêté")
			return nil, 3, nil
		}
		return f.run(c)
	}
	if code, err := a.Execute(id); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	op := loadOp(t, a, id)
	if op.Status != appupgrade.StatusRollbackFailed || !strings.Contains(op.Message, "php8.4-fpm ne démarre plus") {
		t.Fatalf("opération %+v", op)
	}
	if !f.called(progSystemctl+" restart -- php8.4-fpm.service") || !f.called(progAptGet+" install -y -q --allow-downgrades") {
		t.Fatalf("appels %q", f.calls)
	}
}

// Redis : les Redis des sites actifs sont redémarrés après la mise à jour (décision du §9).
func TestAppsRedisInstancesRestarted(t *testing.T) {
	a, f := newFakePHP(t)
	f.sim = "Inst redis-server [5:8.0.2-1] (5:8.0.3-1 Redis:noble/main [amd64])\nInst redis-tools [5:8.0.2-1] (5:8.0.3-1 Redis:noble/main [amd64])\n"
	f.installed["redis-tools"] = "5:8.0.2-1"
	f.active = map[string]bool{"redis-server": true, "w3panel-redis@site1": true}
	f.redis = []string{"w3panel-redis@site1", "w3panel-redis@root;x"}
	up, _, _ := appupgrade.ParseSimulation(f.sim)
	var out bytes.Buffer
	if code, err := a.Main([]string{"start", "redis-server", appupgrade.Fingerprint("redis-server", up, nil, nil)}, &out); code != 0 || err != nil {
		t.Fatalf("start : %d %v", code, err)
	}
	id := strings.TrimSpace(out.String())
	if code, err := a.Execute(id); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if op := loadOp(t, a, id); op.Status != appupgrade.StatusSucceeded {
		t.Fatalf("opération %+v", op)
	}
	if !f.called(progSystemctl+" restart -- w3panel-redis@site1.service") || f.called(progSystemctl+" restart -- w3panel-redis@root") {
		t.Fatalf("appels %q", f.calls)
	}
	// Époque : « 5:8.0.2-1 » écrit « 5%3a8.0.2-1 » dans le nom du fichier mis de côté.
	if _, err := os.Stat(filepath.Join(a.backupsDir(), id, "debs", "redis-server_5%3a8.0.2-1_amd64.deb")); err != nil {
		t.Fatal(err)
	}
}

// status : dix opérations au plus, de la plus récente à la plus ancienne ; une opération
// restée « running » sans unité active est marquée interrompue.
func TestAppsStatus(t *testing.T) {
	a, f := newFakePHP(t)
	if err := os.MkdirAll(a.opsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	for i := range 12 {
		op := appupgrade.Operation{ID: base.Add(time.Duration(i)*time.Hour).Format("20060102T150405Z") + "-00000" + fmt.Sprint(i%10),
			Status: appupgrade.StatusSucceeded, Step: "check", Started: base}
		if i == 11 {
			op.Status, op.Step = appupgrade.StatusRunning, "install"
		}
		if err := a.save(op); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if code, err := a.Main([]string{"status"}, &out); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	var got struct{ Operations []appupgrade.Operation }
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Operations) != 10 || got.Operations[0].ID < got.Operations[1].ID {
		t.Fatalf("opérations %+v", got.Operations)
	}
	if got.Operations[0].Status != appupgrade.StatusFailed || !strings.Contains(got.Operations[0].Message, "interrompue") {
		t.Fatalf("opération interrompue : %+v", got.Operations[0])
	}
	// Unité active : l'opération reste en cours.
	op := got.Operations[0]
	op.Status, op.Message = appupgrade.StatusRunning, ""
	if err := a.save(op); err != nil {
		t.Fatal(err)
	}
	f.active[AppsUnit] = true
	out.Reset()
	if _, err := a.Status(&out); err != nil || !strings.Contains(out.String(), `"status":"running"`) {
		t.Fatalf("%v %s", err, out.String())
	}
	// Rétention : 20 opérations, 2 sauvegardes plus celle qui commence.
	for i := range 25 {
		id := base.Add(time.Duration(i)*time.Minute).Format("20060102T150405Z") + "-aaaaa" + fmt.Sprint(i%10)
		if err := a.save(appupgrade.Operation{ID: id, Status: appupgrade.StatusSucceeded}); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(a.backupsDir(), id), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a.prune()
	backups, _ := os.ReadDir(a.backupsDir())
	if n := len(a.operations()); n != keepOperations || len(backups) != keepBackups-1 {
		t.Fatalf("%d opérations, %d sauvegardes", n, len(backups))
	}
}

// Le fichier d'état est root seul : le panneau le lit par « apps status ».
func TestAppsStateFilesPrivate(t *testing.T) {
	a, _ := newFakePHP(t)
	id := start(t, a)
	st, err := os.Stat(filepath.Join(a.opsDir(), id+".json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	if !regexp.MustCompile(`^[0-9]{8}T`).MatchString(id) {
		t.Fatal(id)
	}
	if _, err := a.load("20261121T100000Z-zzzzzz"); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	// Archive de la configuration en 0600 (tar l'écrivait en 0644 sur VM).
	if err := os.MkdirAll(a.fsPath("/etc/php/8.4"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code, err := a.Execute(id); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	st, err = os.Stat(filepath.Join(a.backupsDir(), id, "config.tar"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
}

// Les listes changent pendant le téléchargement (minuteur d'apt) : la simulation refaite juste
// avant l'installation ne donne plus la même empreinte, rien n'est installé.
func TestAppsListsChangedDuringDownload(t *testing.T) {
	a, f := newFakePHP(t)
	id := start(t, a)
	a.Run = func(c Command) ([]byte, int, error) {
		out, code, err := f.run(c)
		if c.Program == progAptGet && strings.Contains(strings.Join(c.Args, " "), "--download-only") {
			f.sim = strings.ReplaceAll(f.sim, "8.4.2-1", "8.4.3-1")
		}
		return out, code, err
	}
	if code, err := a.Execute(id); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if op := loadOp(t, a, id); op.Status != appupgrade.StatusAborted || !strings.Contains(op.Message, "a changé") {
		t.Fatalf("opération %+v", op)
	}
	if f.called(progAptGet + " install -y -q --only-upgrade") {
		t.Fatal("installation lancée")
	}
}

// La simulation annonce une version installée qui n'est pas celle de dpkg (empreinte calculée
// sur cette simulation) : refusé.
func TestAppsInstalledVersionMismatch(t *testing.T) {
	a, f := newFakePHP(t)
	f.sim = strings.Replace(f.sim, "Inst php8.4-cli [8.4.1-1]", "Inst php8.4-cli [8.4.0-1]", 1)
	up, _, _ := appupgrade.ParseSimulation(f.sim)
	_, code, err := a.Start("php8.4-fpm", appupgrade.Fingerprint("php8.4-fpm", up, nil, nil))
	if code != CodeRefused || err == nil || !strings.Contains(err.Error(), "version installée") {
		t.Fatalf("code %d, %v", code, err)
	}
}

// Contrat avec le panneau : les commandes construites par internal/system passent les contrôles
// de « apps » (forme des arguments, empreinte, identifiant).
func TestAppsContractWithPanel(t *testing.T) {
	a, _ := newFakePHP(t)
	c, err := system.AppsUpgradeStart("php8.4-fpm", phpFingerprint())
	if err != nil || c.Program != system.ProgRoot || c.As != system.AsRoot || c.Args[0] != "apps" {
		t.Fatalf("%+v %v", c, err)
	}
	var out bytes.Buffer
	if code, err := a.Main(c.Args[1:], &out); code != 0 || err != nil {
		t.Fatalf("start : %d %v", code, err)
	}
	id := strings.TrimSpace(out.String())
	logCmd, err := system.AppsUpgradeLog(id)
	if err != nil {
		t.Fatal(err)
	}
	if code, err := a.Main(system.AppsUpgradeStatus().Args[1:], &bytes.Buffer{}); code != 0 || err != nil {
		t.Fatalf("status : %d %v", code, err)
	}
	if code, err := a.Execute(id); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if code, err := a.Main(logCmd.Args[1:], &bytes.Buffer{}); code != 0 || err != nil {
		t.Fatalf("log : %d %v", code, err)
	}
	// Le panneau refuse tôt ce que root refuserait.
	for _, bad := range [][2]string{{"-o", phpFingerprint()}, {"php8.4-fpm", "ABC"}, {"php8.4-fpm", strings.ToUpper(phpFingerprint())}} {
		if _, err := system.AppsUpgradeStart(bad[0], bad[1]); err == nil {
			t.Errorf("%q accepté par le panneau", bad)
		}
	}
	if _, err := system.AppsUpgradeLog("../x"); err == nil {
		t.Error("identifiant forgé accepté par le panneau")
	}
}
