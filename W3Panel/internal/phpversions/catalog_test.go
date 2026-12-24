package phpversions

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/store"
	"w3panel/internal/system"
)

// catEnv : PHP 8.4 installée (et 8.3), modules de 8.4 dans mods-available, listes de fichiers
// de dpkg, réponses d'apt-cache, de dpkg-query et du PHP en ligne de commande.
func catEnv(t *testing.T) (*Service, *system.Fake, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	php := filepath.Join(dir, "php")
	for _, v := range []string{"8.3", "8.4"} {
		os.MkdirAll(filepath.Join(php, v, "fpm", "conf.d"), 0o755)
		os.MkdirAll(filepath.Join(php, v, "mods-available"), 0o755)
	}
	// Modules de 8.4 : ftp et sockets (common), dom et xml (xml), mysqli (mysql), redis (PECL),
	// manuel (aucun paquet) ; sockets désactivé à la main, manuel jamais activé.
	for _, m := range []string{"ftp", "sockets", "dom", "xml", "mysqli", "redis", "manuel"} {
		os.WriteFile(filepath.Join(php, "8.4", "mods-available", m+".ini"), nil, 0o644)
		if m != "sockets" && m != "manuel" {
			os.WriteFile(filepath.Join(php, "8.4", "fpm", "conf.d", "20-"+m+".ini"), nil, 0o644)
		}
	}
	info := filepath.Join(dir, "dpkg-info")
	os.MkdirAll(info, 0o755)
	for pkg, files := range map[string][]string{
		"php8.4-common.list":       {"/usr/share/php8.4-common/common/ftp.ini", "/usr/share/php8.4-common/common/sockets.ini", "/usr/lib/php/20240924/ftp.so"},
		"php8.4-xml.list":          {"/usr/share/php8.4-xml/xml/dom.ini", "/usr/share/php8.4-xml/xml/xml.ini"},
		"php8.4-mysql:amd64.list":  {"/usr/share/php8.4-mysql/mysql/mysqli.ini"},
		"php8.4-redis.list":        {"/etc/php/8.4/mods-available/redis.ini", "/usr/share/doc/php8.4-redis/changelog.gz"},
		"php8.4-fpm.list":          {"/etc/php/8.4/fpm/php.ini"},
		"php8.3-autre-version.lis": {"/etc/php/8.4/mods-available/manuel.ini"},
	} {
		os.WriteFile(filepath.Join(info, pkg), []byte(strings.Join(files, "\n")+"\n"), 0o644)
	}
	fake := &system.Fake{Responses: map[string]system.FakeResponse{
		"dpkg-query": {Result: system.Result{Stdout: []byte("php8.4-common\t8.4.1-1\tii \nphp8.4-xml\t8.4.1-1\tii \nphp8.4-mysql\t8.4.1-1\tii \nphp8.4-redis\t6.1-1\tii \n" +
			"php8.4-fpm\t8.4.1-1\tii \nphp8.4-xdebug-dbgsym\t3.4\tii \nphp8.4-gd\t8.4.1-1\trc \nphp8.3-gd\t8.3.1-1\tii \nnginx\t1.26\tii \n")}},
		"apt-cache pkgnames": {Result: system.Result{Stdout: []byte("php8.4-xdebug\nphp8.4-xdebug-dbgsym\nphp8.4-common\nphp8.4-fpm\nphp8.4-cli\nphp8.4-xml\nphp8.4-xsl\nphp8.4-mysql\nphp8.4-redis\nphp8.4-pgsql\nphp8.4-gd\nphp8.4-dev\n")}},
		"apt-cache policy": {Result: system.Result{Stdout: []byte(policyBlock("php8.4-xdebug", "(none)", "3.4.0-1") + policyBlock("php8.4-common", "8.4.1-1", "8.4.2-1") +
			policyBlock("php8.4-xml", "8.4.1-1", "8.4.2-1") + policyBlock("php8.4-xsl", "(none)", "(none)") + policyBlock("php8.4-mysql", "8.4.1-1", "8.4.2-1") +
			policyBlock("php8.4-redis", "6.1-1", "6.1-1") + policyBlock("php8.4-pgsql", "(none)", "8.4.2-1") + policyBlock("php8.4-gd", "(none)", "8.4.2-1"))}},
		"php modules": {Result: system.Result{Stdout: []byte("[PHP Modules]\nCore\ndate\npcre\nSPL\nzlib\n\n[Zend Modules]\nZend OPcache\n")}},
	}}
	s := &Service{Run: fake, DB: db, PHPDir: php, ForbiddenFile: filepath.Join(dir, "php-forbidden-extensions"), DpkgInfoDir: info, PsqlPath: filepath.Join(dir, "psql")}
	return s, fake, dir
}

func policyBlock(pkg, installed, candidate string) string {
	return pkg + ":\n  Installed: " + installed + "\n  Candidate: " + candidate + "\n  Version table:\n"
}

func findPackage(c ExtensionCatalog, name string) *ExtensionPackage {
	for i := range c.Packages {
		if c.Packages[i].Name == name {
			return &c.Packages[i]
		}
	}
	return nil
}

func moduleNames(p *ExtensionPackage) string {
	var out []string
	for _, m := range p.Modules {
		out = append(out, m.Name+"="+m.State)
	}
	return strings.Join(out, ",")
}

// G-292 : catalogue d'une version : paquets publiés ou installés (hors paquets qui ne sont pas
// des extensions, paquets virtuels), modules rattachés à leur paquet, états pour PHP-FPM,
// marques, extensions intégrées.
func TestExtensionCatalog(t *testing.T) {
	s, fake, dir := catEnv(t)
	ctx := context.Background()
	os.WriteFile(s.ForbiddenFile, []byte("ftp\n8.4 dom\n8.3 xml\n"), 0o644)
	cat, err := s.ExtensionCatalog(ctx, "8.4")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range cat.Packages {
		names = append(names, p.Name)
	}
	if got := strings.Join(names, ","); got != "common,gd,mysql,pgsql,redis,xdebug,xml," {
		t.Fatalf("paquets : %s", got)
	}
	for name, want := range map[string]string{"common": "ftp=forbidden,sockets=off", "xml": "dom=disabled,xml=enabled", "mysql": "mysqli=enabled", "redis": "redis=enabled", "": "manuel=off", "xdebug": "", "gd": ""} {
		if got := moduleNames(findPackage(cat, name)); got != want {
			t.Errorf("modules de %q : %s, attendu %s", name, got, want)
		}
	}
	x := findPackage(cat, "xdebug")
	if x.Package != "php8.4-xdebug" || x.Installed != "" || x.Candidate != "3.4.0-1" || !x.Dev || x.Locked || x.WordPress {
		t.Errorf("xdebug : %+v", x)
	}
	if g := findPackage(cat, "gd"); g.Installed != "" || !g.WordPress { // état « rc » : retiré
		t.Errorf("gd : %+v", g)
	}
	if c, m, p := findPackage(cat, "common"), findPackage(cat, "mysql"), findPackage(cat, "pgsql"); !c.Locked || !m.Locked || !m.WordPress || p.Locked {
		t.Errorf("verrous : common %v mysql %v pgsql %v", c.Locked, m.Locked, p.Locked)
	}
	if !findPackage(cat, "mysql").Modules[0].Protected || findPackage(cat, "redis").Modules[0].Protected {
		t.Error("module protégé mal marqué")
	}
	if got := strings.Join(cat.Builtin, ","); got != "Core,date,pcre,SPL,zlib" {
		t.Errorf("intégrées : %s", got)
	}
	if cat.Version != "8.4" || cat.Sites != 0 {
		t.Errorf("en-tête : %+v", cat)
	}
	// Commandes : toutes sous l'identité du panneau.
	for _, c := range fake.Snapshot() {
		if c.As != system.AsPanel {
			t.Errorf("%s lancée en %s", c.Name, c.As)
		}
	}

	// PostgreSQL servi : pgsql verrouillée.
	os.WriteFile(filepath.Join(dir, "psql"), nil, 0o755)
	if cat, _ := s.ExtensionCatalog(ctx, "8.4"); !findPackage(cat, "pgsql").Locked {
		t.Error("pgsql non verrouillée avec PostgreSQL")
	}
	// PHP en ligne de commande absent : pas d'intégrées, pas d'erreur.
	fake.Responses["php modules"] = system.FakeResponse{Err: errors.New("absent")}
	if cat, err := s.ExtensionCatalog(ctx, "8.4"); err != nil || len(cat.Builtin) != 0 {
		t.Errorf("sans PHP CLI : %v %v", cat.Builtin, err)
	}
	// Version non installée.
	if _, err := s.ExtensionCatalog(ctx, "8.2"); err != ErrNotInstalled {
		t.Errorf("version absente : %v", err)
	}
	// apt-cache en échec : erreur renvoyée.
	fake.Responses["apt-cache policy"] = system.FakeResponse{Err: errors.New("apt")}
	if _, err := s.ExtensionCatalog(ctx, "8.4"); err == nil {
		t.Error("échec d'apt-cache ignoré")
	}
}

// G-292 : lancement contrôlé sur le catalogue ; commande root avec le seul nom du paquet.
func TestStartExtension(t *testing.T) {
	s, fake, dir := catEnv(t)
	ctx := context.Background()
	for name, c := range map[string]struct {
		action, version, ext string
		want                 error
	}{
		"action":          {"ext-purge", "8.4", "xdebug", ErrUnsupported},
		"nom":             {"ext-install", "8.4", "X;id", ErrExtensionPackage},
		"fpm":             {"ext-install", "8.4", "fpm", ErrExtensionPackage},
		"dbgsym":          {"ext-install", "8.4", "xdebug-dbgsym", ErrExtensionPackage},
		"common":          {"ext-remove", "8.4", "common", ErrExtensionPackage},
		"version absente": {"ext-install", "8.2", "xdebug", ErrNotInstalled},
		"inconnue":        {"ext-install", "8.4", "inconnue", ErrExtensionUnavailable},
		"virtuelle":       {"ext-install", "8.4", "xsl", ErrExtensionUnavailable},
		"déjà là":         {"ext-install", "8.4", "redis", ErrExtensionInstalled},
		"pas installée":   {"ext-remove", "8.4", "xdebug", ErrExtensionNotInstalled},
		"mysql":           {"ext-remove", "8.4", "mysql", ErrExtensionLocked},
	} {
		if err := s.StartExtension(ctx, c.action, c.version, c.ext); !errors.Is(err, c.want) {
			t.Errorf("%s : %v, attendu %v", name, err, c.want)
		}
	}
	if slices.Contains(fake.Names(), "php ext-install") || slices.Contains(fake.Names(), "php ext-remove") {
		t.Fatalf("lancé malgré un refus : %v", fake.Names())
	}
	// Opération en cours : refus.
	fake.Responses["php status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("action=install\nversion=8.2\nstatus=running\n--\n")}}
	if err := s.StartExtension(ctx, "ext-install", "8.4", "xdebug"); err != ErrBusy {
		t.Errorf("opération en cours : %v", err)
	}
	delete(fake.Responses, "php status")
	if err := s.StartExtension(ctx, "ext-install", "8.4", "xdebug"); err != nil {
		t.Fatal(err)
	}
	calls := fake.Snapshot()
	last := calls[len(calls)-1]
	if last.Name != "php ext-install" || last.As != system.AsRoot || strings.Join(last.Args, " ") != "start ext-install 8.4 xdebug" {
		t.Errorf("commande : %+v", last)
	}
	if err := s.StartExtension(ctx, "ext-remove", "8.4", "redis"); err != nil {
		t.Fatal(err)
	}
	// Code 3 du script : une autre opération sur les paquets.
	fake.Responses["php ext-remove"] = system.FakeResponse{Result: system.Result{Code: 3}, Err: &system.Error{Name: "php ext-remove", Code: 3}}
	if err := s.StartExtension(ctx, "ext-remove", "8.4", "redis"); err != ErrBusy {
		t.Errorf("code 3 : %v", err)
	}
	_ = dir
}

// G-292 : désactivation par version : contrôles, ligne « X.Y nom » écrite et appliquée,
// réactivation ; une extension interdite partout se gère dans Sécurité PHP ; l'interdire
// partout remplace les lignes par version.
func TestSetModuleDisabled(t *testing.T) {
	s, fake, _ := catEnv(t)
	ctx := context.Background()
	for name, c := range map[string]struct {
		version, module string
		want            error
	}{
		"version absente": {"8.2", "ftp", ErrNotInstalled},
		"nom":             {"8.4", "../x", ErrExtensionName},
		"protégée":        {"8.4", "mysqli", ErrExtensionProtected},
		"absente":         {"8.4", "gd", ErrExtensionUnknown},
		"autre version":   {"8.3", "ftp", ErrExtensionUnknown},
	} {
		if err := s.SetModuleDisabled(ctx, c.version, c.module, true); !errors.Is(err, c.want) {
			t.Errorf("%s : %v", name, err)
		}
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("commandes lancées pour un refus : %v", fake.Names())
	}
	if err := s.SetModuleDisabled(ctx, "8.4", "ftp", true); err != nil {
		t.Fatal(err)
	}
	if got := writtenList(fake); !strings.HasSuffix(got, "\n8.4 ftp\n") || !slices.Contains(fake.Names(), "php extensions") {
		t.Fatalf("liste : %q %v", got, fake.Names())
	}
	os.WriteFile(s.ForbiddenFile, []byte(writtenList(fake)), 0o644)
	if err := s.SetModuleDisabled(ctx, "8.4", "ftp", true); err != ErrExtensionListed {
		t.Errorf("déjà désactivée : %v", err)
	}
	if err := s.SetModuleDisabled(ctx, "8.4", "dom", false); err != ErrExtensionNotListed {
		t.Errorf("réactivation d'un module actif : %v", err)
	}
	// Interdite partout : la ligne par version disparaît, et la fenêtre renvoie à Sécurité PHP.
	if _, err := s.ForbidExtension(ctx, "ftp"); err != nil {
		t.Fatal(err)
	}
	if got := writtenList(fake); !strings.HasSuffix(got, "\nftp\n") || strings.Contains(got, "8.4 ftp") {
		t.Fatalf("liste après interdiction : %q", got)
	}
	os.WriteFile(s.ForbiddenFile, []byte(writtenList(fake)), 0o644)
	if err := s.SetModuleDisabled(ctx, "8.4", "ftp", false); err != ErrExtensionGlobal {
		t.Errorf("réactivation d'une extension interdite partout : %v", err)
	}
	if got, _ := s.ForbiddenExtensions(); !slices.Equal(got, []string{"ftp"}) {
		t.Errorf("interdites : %v", got)
	}
	// Réactivation par version.
	os.WriteFile(s.ForbiddenFile, []byte("ftp\n8.4 sockets\n8.3 xml\n"), 0o644)
	if err := s.SetModuleDisabled(ctx, "8.4", "sockets", false); err != nil {
		t.Fatal(err)
	}
	if got := writtenList(fake); !strings.HasSuffix(got, "\nftp\n8.3 xml\n") {
		t.Errorf("liste après réactivation : %q", got)
	}
}

// Liste au format étendu : lignes lues comme w3panel-php (portée, nom ; mal formées
// ignorées).
func TestListEntries(t *testing.T) {
	s, _, _ := catEnv(t)
	os.WriteFile(s.ForbiddenFile, []byte("# c\ncurl\n* gd\n8.3 ftp # fin\n8.x ftp\nftp extra x\n8.4 BAD\ncurl\n"), 0o644)
	got, err := s.ListEntries()
	want := []ListEntry{{"*", "curl"}, {"*", "gd"}, {"8.3", "ftp"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v %v", got, err)
	}
}

// Listes identiques dans le Go et le script root.
func TestExtensionListsMatchScript(t *testing.T) {
	script := readScript(t)
	hidden := append(slices.Clone(hiddenPackages), "common")
	if !strings.Contains(script, `readonly EXT_HIDDEN=" `+strings.Join(hidden, " ")+` "`) {
		t.Errorf("EXT_HIDDEN différente de hiddenPackages + common")
	}
	locked := slices.DeleteFunc(slices.Clone(lockedPackages), func(p string) bool { return p == "common" })
	if !strings.Contains(script, `readonly EXT_LOCKED=" `+strings.Join(locked, " ")+` "`) {
		t.Errorf("EXT_LOCKED différente de lockedPackages (sans common)")
	}
	if !strings.Contains(script, `[[ $ext_name =~ `+strings.Trim(system.PHPExtensionNameRe.String(), "")+` ]]`) {
		t.Errorf("contrôle du nom différent de system.PHPExtensionNameRe")
	}
}

// G-436 : extensions chargées par PHP-FPM (actives, ni désactivées ni interdites) et
// extensions intégrées, en minuscules.
func TestEnabledModules(t *testing.T) {
	s, _, _ := catEnv(t)
	os.WriteFile(s.ForbiddenFile, []byte("ftp\n"), 0o644)
	got, err := s.EnabledModules(context.Background(), "8.4")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for n := range got {
		names = append(names, n)
	}
	slices.Sort(names)
	if j := strings.Join(names, ","); j != "core,date,dom,mysqli,pcre,redis,spl,xml,zlib" {
		t.Errorf("extensions : %s", j)
	}
}
