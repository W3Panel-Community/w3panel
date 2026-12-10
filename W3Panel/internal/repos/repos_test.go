package repos

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeTransport sert des réponses fixes par adresse, sans aucun accès réseau.
type fakeTransport map[string][]byte

// RoundTrip renvoie le contenu enregistré pour l'adresse, ou une réponse 404.
func (t fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, ok := t[req.URL.String()]
	status := http.StatusOK
	if !ok {
		status = http.StatusNotFound
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, Request: req}, nil
}

// inRelease fabrique l'en-tête d'un InRelease, avec des fins de ligne « \r\n » comme
// certains dépôts.
func inRelease(suite, codename, archs, components string) []byte {
	return []byte("-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA256\r\n\r\nOrigin: essai\r\nSuite: " + suite +
		"\r\nCodename: " + codename + "\r\nArchitectures: " + archs + "\r\nComponents: " + components +
		"\r\nSHA256:\r\n 0123 42 main/binary-amd64/Packages\r\nArchitectures: i386\r\n")
}

// mustCatalog charge le catalogue intégré ou arrête l'essai.
func mustCatalog(t *testing.T) *Catalog {
	t.Helper()
	c, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// readKey lit une clé de testdata/keys.
func readKey(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "keys", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// fixtureKeys associe chaque dépôt APT du catalogue à sa vraie clé publique (téléchargée
// le 14 nov. 2026).
var fixtureKeys = map[string]string{
	"php": "php.gpg", "mariadb": "mariadb.gpg", "redis": "redis.asc", "postgresql": "postgresql.asc",
}

// TestCatalogCoversAllPlatforms : chaque dépôt APT couvre chaque système et chaque
// architecture du catalogue, et n'utilise que HTTPS.
func TestCatalogCoversAllPlatforms(t *testing.T) {
	c := mustCatalog(t)
	// Deux systèmes, deux architectures (G-133) : Debian 13 et Ubuntu 26.04.
	if len(c.Platforms["debian"]) != 1 || len(c.Platforms["ubuntu"]) != 1 || len(c.AllPlatforms()) != 4 {
		t.Fatalf("plateformes : %v", c.Platforms)
	}
	for id, versions := range c.Platforms {
		for v, pv := range versions {
			for _, arch := range pv.Architectures {
				p := Platform{ID: id, VersionID: v, Codename: pv.Codename, Arch: arch}
				sources, err := c.Sources(p, true)
				if err != nil {
					t.Fatalf("%s %s %s : %v", id, v, arch, err)
				}
				if len(sources) != 4 { // PHP, MariaDB, Redis, PostgreSQL ; nginx vient de la distribution (G-134)
					t.Fatalf("%s %s : %d dépôts", id, v, len(sources))
				}
				for _, s := range sources {
					if !strings.HasPrefix(s.URI, "https://") || !strings.HasPrefix(s.KeyURL, "https://") {
						t.Errorf("%s : adresse non HTTPS (%s, %s)", s.Name, s.URI, s.KeyURL)
					}
				}
			}
		}
	}
}

// TestFixtureKeysMatchCatalog : les empreintes calculées sur les vraies clés sont celles du
// catalogue, et celles que donne « gpg --show-keys ».
func TestFixtureKeysMatchCatalog(t *testing.T) {
	c := mustCatalog(t)
	for name, file := range fixtureKeys {
		keyring, err := Dearmor(readKey(t, file))
		if err != nil {
			t.Fatalf("%s : %v", name, err)
		}
		got, err := PrimaryFingerprints(keyring)
		if err != nil {
			t.Fatalf("%s : %v", name, err)
		}
		want := slices.Clone(c.Packages[name].KeyFingerprints)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s : empreintes %v, attendues %v", name, got, want)
		}
	}
}

// TestPrimaryFingerprintsRejectsGarbage : un contenu qui n'est pas une clé est refusé.
func TestPrimaryFingerprintsRejectsGarbage(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("<html>404</html>"), {0x99, 0x01}} {
		if _, err := PrimaryFingerprints(data); err == nil {
			t.Errorf("%q accepté", data)
		}
	}
}

// TestResolve : systèmes pris en charge et refusés.
func TestResolve(t *testing.T) {
	c := mustCatalog(t)
	cases := []struct {
		osRelease, arch, codename string
	}{
		{"ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n", "amd64", "trixie"},
		{"ID=debian\nVERSION_ID=\"13\"\n", "arm64", "trixie"},
		{"ID=ubuntu\nVERSION_ID=\"26.04\"\n", "amd64", "resolute"},
		{"ID=ubuntu\nVERSION_ID=\"26.04\"\n", "arm64", "resolute"},
	}
	for _, tc := range cases {
		p, err := c.Resolve(tc.osRelease, tc.arch)
		if err != nil || p.Codename != tc.codename || p.Arch != tc.arch {
			t.Errorf("%q : %+v, %v", tc.osRelease, p, err)
		}
	}
	for _, bad := range []struct{ osRelease, arch string }{
		{"ID=debian\nVERSION_ID=\"11\"\n", "amd64"},
		// Systèmes qui ne sont plus pris en charge depuis G-133.
		{"ID=debian\nVERSION_ID=\"12\"\n", "amd64"},
		{"ID=ubuntu\nVERSION_ID=\"22.04\"\n", "amd64"},
		{"ID=ubuntu\nVERSION_ID=\"24.04\"\n", "amd64"},
		{"ID=ubuntu\nVERSION_ID=\"20.04\"\n", "amd64"},
		{"ID=fedora\nVERSION_ID=\"40\"\n", "amd64"},
		{"ID=debian\nVERSION_ID=\"13\"\n", "i386"},
		{"ID=debian\nVERSION_ID=\"13\"\n", "armhf"},
	} {
		if _, err := c.Resolve(bad.osRelease, bad.arch); err == nil {
			t.Errorf("%q %s accepté", bad.osRelease, bad.arch)
		}
	}
	// Le refus nomme les systèmes acceptés : l'installeur affiche ce message tel quel.
	_, err := c.Resolve("ID=debian\nVERSION_ID=\"12\"\n", "amd64")
	if err == nil || !strings.Contains(err.Error(), "debian 13, ubuntu 26.04") {
		t.Errorf("message de refus : %v", err)
	}
}

// TestSources : dépôts par défaut, PostgreSQL sur demande, adresses par système. nginx n'est
// plus un dépôt : il vient de la distribution (G-134).
func TestSources(t *testing.T) {
	c := mustCatalog(t)
	p := Platform{ID: "ubuntu", VersionID: "26.04", Codename: "resolute", Arch: "arm64"}
	sources, err := c.Sources(p, false)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	byName := map[string]Source{}
	for _, s := range sources {
		names = append(names, s.Name)
		byName[s.Name] = s
	}
	if !slices.Equal(names, []string{"mariadb", "php", "redis"}) {
		t.Fatalf("dépôts par défaut : %v", names)
	}
	for _, s := range sources {
		if s.PinOrigin != "" || len(s.PinVersions) != 0 {
			t.Errorf("%s : épinglage inattendu (%+v)", s.Name, s)
		}
	}
	if !slices.Contains(c.DistributionPackages["web"], "nginx") || !slices.Contains(c.DistributionPackages["waf"], "libnginx-mod-http-modsecurity") {
		t.Errorf("paquets de la distribution : %v", c.DistributionPackages)
	}
	// Cache de pages par nginx (todo_cache-nginx.md) : module de purge installé, plus Varnish.
	if got := c.DistributionPackages["cache"]; !slices.Equal(got, []string{"libnginx-mod-http-cache-purge"}) {
		t.Errorf("groupe cache : %v, module de purge seul attendu", got)
	}
	// Tous les groupes sont listés (l'installeur installe ce que « repos packages » affiche).
	if got := c.DistributionGroups(); !slices.Equal(got, []string{"cache", "ftp", "tools", "waf", "web"}) {
		t.Errorf("groupes de paquets de la distribution : %v", got)
	}
	if got := byName["mariadb"].URI; got != "https://dlm.mariadb.com/repo/mariadb-server/11.8/repo/ubuntu" {
		t.Errorf("mariadb : %s", got)
	}
	if got := byName["php"]; got.Suite != "resolute" || got.Arch != "arm64" {
		t.Errorf("php : %+v", got)
	}
	withPG, err := c.Sources(p, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(withPG) != 4 || withPG[2].Name != "postgresql" || withPG[2].Suite != "resolute-pgdg" {
		t.Fatalf("avec PostgreSQL : %+v", withPG)
	}
}

// TestReadReleaseFields : champs lus jusqu'à la première liste, « \r » retirés.
func TestReadReleaseFields(t *testing.T) {
	fields, err := ReadReleaseFields(bytes.NewReader(inRelease("stable", "bookworm", "amd64 arm64", "nginx")))
	if err != nil {
		t.Fatal(err)
	}
	if fields["Suite"] != "stable" || fields["Codename"] != "bookworm" || fields["Architectures"] != "amd64 arm64" || fields["Components"] != "nginx" {
		t.Fatalf("champs : %q", fields)
	}
	if _, err := ReadReleaseFields(strings.NewReader("<html></html>\n")); err == nil {
		t.Fatal("page HTML acceptée")
	}
}

// fakeSystem prépare un système Debian 13 amd64 sous un dossier temporaire et un
// transport qui sert tous les dépôts par défaut avec leurs vraies clés.
func fakeSystem(t *testing.T) (*Installer, fakeTransport) {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := mustCatalog(t)
	transport := fakeTransport{}
	p := Platform{ID: "debian", VersionID: "13", Codename: "trixie", Arch: "amd64"}
	sources, err := c.Sources(p, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sources {
		transport[strings.TrimSuffix(s.URI, "/")+"/dists/"+s.Suite+"/InRelease"] = inRelease(s.Suite, s.Suite, "amd64 arm64", strings.Join(s.Components, " ")+" extra")
		transport[s.KeyURL] = readKey(t, fixtureKeys[s.Name])
	}
	in := &Installer{Catalog: c, Root: root, Client: &http.Client{Transport: transport},
		Arch: func(context.Context) (string, error) { return "amd64", nil }}
	return in, transport
}

// TestSetupWritesSignedSources : parcours complet sur un faux système : sources deb822
// avec Signed-By, clés au format binaire, aucun épinglage (plus de dépôt nginx.org, G-134).
func TestSetupWritesSignedSources(t *testing.T) {
	in, _ := fakeSystem(t)
	ctx := context.Background()
	p, err := in.DetectPlatform(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sources, err := in.Catalog.Sources(p, false)
	if err != nil {
		t.Fatal(err)
	}
	reports := in.Check(ctx, sources)
	for _, r := range reports {
		if r.Err != nil {
			t.Fatalf("%s : %v", r.Source.Name, r.Err)
		}
	}
	written, err := in.Write(reports)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 6 { // 3 clés, 3 sources, aucune préférence
		t.Fatalf("fichiers écrits : %v", written)
	}
	sources822, err := os.ReadFile(filepath.Join(in.Root, "etc/apt/sources.list.d/w3panel-redis.sources"))
	if err != nil {
		t.Fatal(err)
	}
	want := "Types: deb\nURIs: https://packages.redis.io/deb/\nSuites: trixie\nComponents: main\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/w3panel-redis.gpg\n"
	if !strings.HasSuffix(string(sources822), want) {
		t.Errorf("sources redis :\n%s", sources822)
	}
	// Clé publiée en armure ASCII (redis.asc) : écrite au format binaire.
	if !IsArmored(readKey(t, fixtureKeys["redis"])) {
		t.Fatal("la clé d'essai de redis n'est plus en armure : choisir une autre clé pour cet essai")
	}
	keyring, err := os.ReadFile(filepath.Join(in.Root, "etc/apt/keyrings/w3panel-redis.gpg"))
	if err != nil {
		t.Fatal(err)
	}
	if IsArmored(keyring) || keyring[0]&0x80 == 0 {
		t.Error("la clé redis n'est pas écrite au format binaire")
	}
	if fprs, err := PrimaryFingerprints(keyring); err != nil || len(fprs) != len(in.Catalog.Packages["redis"].KeyFingerprints) {
		t.Errorf("clés redis écrites : %v %v", fprs, err)
	}
	info, err := os.Stat(filepath.Join(in.Root, "etc/apt/keyrings/w3panel-redis.gpg"))
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("droits de la clé : %v %v", info.Mode(), err)
	}
	if entries, _ := os.ReadDir(filepath.Join(in.Root, "etc/apt/preferences.d")); len(entries) != 0 {
		t.Errorf("épinglage inattendu : %v", entries)
	}
	if _, err := os.Stat(filepath.Join(in.Root, "etc/apt/sources.list.d/w3panel-nginx.sources")); !os.IsNotExist(err) {
		t.Error("dépôt nginx.org encore déclaré")
	}
	if _, err := os.Stat(filepath.Join(in.Root, "etc/apt/sources.list.d/w3panel-postgresql.sources")); !os.IsNotExist(err) {
		t.Error("PostgreSQL installé sans --with-postgresql")
	}
}

// exempleCatalog : catalogue d'essai d'un dépôt fictif, pour les capacités que plus aucun dépôt
// du catalogue livré n'utilise depuis le retrait de nginx.org (G-134) : adresse par système et
// par canal, épinglage de l'origine, versions imposées.
const exempleCatalog = `
platforms:
  debian:
    "13": {codename: trixie, architectures: [amd64]}
packages:
  exemple:
    type: apt
    install_by_default: true
    repositories:
      debian:
        stable: "https://depot.exemple.invalid/stable/debian/"
        mainline: "https://depot.exemple.invalid/mainline/debian/"
    channel: mainline
    signing_key: "https://depot.exemple.invalid/cle.asc"
    key_fingerprints: [54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C]
    pin_origin: depot.exemple.invalid
    pin_priority: 900
    pin_versions: {exemple: "1.2.3-1~*"}
    pin_version_priority: 950
    suites: [trixie]
    architectures: [amd64]
    components: [main]
implementation:
  apt_security:
    keyrings_dir: "/etc/apt/keyrings"
    sources_dir: "/etc/apt/sources.list.d"
    preferences_dir: "/etc/apt/preferences.d"
`

// TestChannelAndPinnedRepository : adresse du canal choisi, puis fichier de préférences écrit
// pour un dépôt épinglé (origine et version imposée).
func TestChannelAndPinnedRepository(t *testing.T) {
	c, err := ParseCatalog([]byte(exempleCatalog))
	if err != nil {
		t.Fatal(err)
	}
	sources, err := c.Sources(Platform{ID: "debian", VersionID: "13", Codename: "trixie", Arch: "amd64"}, false)
	if err != nil || len(sources) != 1 {
		t.Fatalf("dépôts : %+v, %v", sources, err)
	}
	src := sources[0]
	if src.URI != "https://depot.exemple.invalid/mainline/debian/" || src.PinOrigin != "depot.exemple.invalid" || src.PinPriority != 900 {
		t.Fatalf("dépôt : %+v", src)
	}
	if _, err := c.Sources(Platform{ID: "ubuntu", VersionID: "26.04", Codename: "trixie", Arch: "amd64"}, false); err == nil {
		t.Error("système sans adresse accepté")
	}
	in := &Installer{Catalog: c, Root: t.TempDir()}
	keyring, err := Dearmor(readKey(t, "redis.asc"))
	if err != nil {
		t.Fatal(err)
	}
	written, err := in.Write([]Report{{Source: src, Prepared: &Prepared{Source: src, Keyring: keyring}}})
	if err != nil || len(written) != 3 { // clé, source, préférence
		t.Fatalf("fichiers écrits : %v, %v", written, err)
	}
	pref, err := os.ReadFile(filepath.Join(in.Root, "etc/apt/preferences.d/w3panel-exemple.pref"))
	if err != nil || !strings.Contains(string(pref), "Pin: origin depot.exemple.invalid\nPin-Priority: 900\n") {
		t.Errorf("préférences : %q %v", pref, err)
	}
	if !strings.Contains(string(pref), "\nPackage: exemple\nPin: version 1.2.3-1~*\nPin-Priority: 950\n") {
		t.Errorf("version non épinglée : %q", pref)
	}
}

// checkOne vérifie le dépôt nommé sur le faux système.
func checkOne(t *testing.T, in *Installer, name string) Report {
	t.Helper()
	sources, err := in.Catalog.Sources(Platform{ID: "debian", VersionID: "13", Codename: "trixie", Arch: "amd64"}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sources {
		if s.Name == name {
			return in.Check(context.Background(), []Source{s})[0]
		}
	}
	t.Fatalf("dépôt %s absent", name)
	return Report{}
}

// TestCheckRefusesUnknownKey : une clé dont l'empreinte n'est pas attendue arrête tout.
func TestCheckRefusesUnknownKey(t *testing.T) {
	in, transport := fakeSystem(t)
	transport["https://packages.sury.org/php/apt.gpg"] = readKey(t, "redis.asc")
	r := checkOne(t, in, "php")
	if r.Err == nil || !strings.Contains(r.Err.Error(), "clé principale inattendue 54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C") {
		t.Fatalf("erreur : %v", r.Err)
	}
	if _, err := in.Write([]Report{r}); err == nil {
		t.Fatal("écriture d'un dépôt refusé")
	}
	if entries, _ := os.ReadDir(filepath.Join(in.Root, "etc/apt")); len(entries) != 0 {
		t.Fatalf("fichiers écrits malgré le refus : %v", entries)
	}
}

// TestCheckRefusesUnpublished : suite, architecture ou composant absents, ou dépôt
// injoignable.
func TestCheckRefusesUnpublished(t *testing.T) {
	const url = "https://packages.redis.io/deb/dists/trixie/InRelease"
	cases := map[string][]byte{
		"architecture amd64 non publiée": inRelease("trixie", "trixie", "arm64 i386", "main"),
		"suite \"trixie\" absente":       inRelease("forky", "forky", "amd64", "main"),
		"composant main non publié":      inRelease("trixie", "trixie", "amd64", "contrib"),
		"réponse HTTP 404":               nil,
	}
	for want, body := range cases {
		in, transport := fakeSystem(t)
		if body == nil {
			delete(transport, url)
		} else {
			transport[url] = body
		}
		if r := checkOne(t, in, "redis"); r.Err == nil || !strings.Contains(r.Err.Error(), want) {
			t.Errorf("%s : %v", want, r.Err)
		}
	}
}

// TestWriteRefusesConflictingSource : un dépôt déjà déclaré hors W3Panel (fichier .list)
// est signalé et rien n'est écrit (APT refuserait deux Signed-By pour la même adresse).
func TestWriteRefusesConflictingSource(t *testing.T) {
	in, _ := fakeSystem(t)
	dir := filepath.Join(in.Root, "etc/apt/sources.list.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "php.list"), []byte("deb https://packages.sury.org/php/ trixie main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := checkOne(t, in, "php")
	if r.Err != nil || !slices.Equal(r.Conflicts, []string{"/etc/apt/sources.list.d/php.list"}) {
		t.Fatalf("rapport : %+v", r)
	}
	if _, err := in.Write([]Report{r}); err == nil || !strings.Contains(err.Error(), "déjà déclaré") {
		t.Fatalf("écriture : %v", err)
	}
}

// TestOnlyHTTPS : une adresse en clair est refusée avant toute requête.
func TestOnlyHTTPS(t *testing.T) {
	in, _ := fakeSystem(t)
	src := Source{Name: "essai", URI: "http://exemple.invalid/", Suite: "bookworm", Components: []string{"main"}, Arch: "amd64"}
	if r := in.Check(context.Background(), []Source{src})[0]; r.Err == nil || !strings.Contains(r.Err.Error(), "HTTPS") {
		t.Fatalf("erreur : %v", r.Err)
	}
}

// redirectTransport répond par une redirection 302 pour les adresses de redirects, et
// note toutes les adresses demandées ; les autres passent par fakeTransport.
type redirectTransport struct {
	fakeTransport
	redirects map[string]string
	asked     *[]string
}

func (t redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	*t.asked = append(*t.asked, req.URL.String())
	if to, ok := t.redirects[req.URL.String()]; ok {
		return &http.Response{StatusCode: http.StatusFound, Body: io.NopCloser(strings.NewReader("")),
			Header: http.Header{"Location": {to}}, Request: req}, nil
	}
	return t.fakeTransport.RoundTrip(req)
}

// TestRedirectsStayHTTPS (Q14) : une redirection vers HTTP est refusée sans que l'adresse
// en clair soit demandée ; une redirection vers une autre adresse HTTPS est suivie ; une
// boucle de redirections s'arrête.
func TestRedirectsStayHTTPS(t *testing.T) {
	var asked []string
	tr := redirectTransport{
		fakeTransport: fakeTransport{"https://miroir.invalid/cle.asc": []byte("clé"), "http://clair.invalid/cle.asc": []byte("clé")},
		redirects: map[string]string{
			"https://depot.invalid/cle.asc":   "http://clair.invalid/cle.asc",
			"https://depot.invalid/autre.asc": "https://miroir.invalid/cle.asc",
			"https://depot.invalid/boucle":    "https://depot.invalid/boucle",
		},
		asked: &asked,
	}
	in := &Installer{Client: &http.Client{Transport: tr}}
	ctx := context.Background()

	if _, err := in.get(ctx, "https://depot.invalid/cle.asc"); err == nil || !strings.Contains(err.Error(), "seul HTTPS") {
		t.Fatalf("redirection vers HTTP : %v", err)
	}
	if slices.Contains(asked, "http://clair.invalid/cle.asc") {
		t.Fatal("adresse en clair demandée")
	}
	body, err := in.get(ctx, "https://depot.invalid/autre.asc")
	if err != nil {
		t.Fatalf("redirection HTTPS : %v", err)
	}
	b, _ := io.ReadAll(body)
	body.Close()
	if string(b) != "clé" {
		t.Fatalf("corps : %q", b)
	}
	if _, err := in.get(ctx, "https://depot.invalid/boucle"); err == nil || !strings.Contains(err.Error(), "redirections") {
		t.Fatalf("boucle : %v", err)
	}
	if in.Client.CheckRedirect != nil {
		t.Fatal("client de l'appelant modifié")
	}
}

// refusingTransport répond 403 pour les adresses de refused, comme le stockage du dépôt de
// MariaDB quand il refuse l'adresse IPv6 d'un serveur ; les autres passent par fakeTransport.
type refusingTransport struct {
	fakeTransport
	refused map[string]bool
	asked   *[]string
}

func (t refusingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	*t.asked = append(*t.asked, req.URL.String())
	if t.refused[req.URL.String()] {
		return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader("")),
			Header: http.Header{}, Request: req}, nil
	}
	return t.fakeTransport.RoundTrip(req)
}

// TestIPv4RetryAndAptSetting (G-433, constat L389) : un dépôt qui refuse la première demande
// (403) et répond au second essai, en IPv4, est accepté et signalé ; l'écriture règle alors
// APT sur IPv4, sans quoi « apt-get update » serait refusé à son tour ; le réglage est retiré
// dès que plus aucun dépôt n'a besoin du second essai.
func TestIPv4RetryAndAptSetting(t *testing.T) {
	in, transport := fakeSystem(t)
	ctx := context.Background()
	p, err := in.DetectPlatform(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sources, err := in.Catalog.Sources(p, false)
	if err != nil {
		t.Fatal(err)
	}
	var mariadb Source
	for _, s := range sources {
		if s.Name == "mariadb" {
			mariadb = s
		}
	}
	inReleaseURL := strings.TrimSuffix(mariadb.URI, "/") + "/dists/" + mariadb.Suite + "/InRelease"
	var asked, asked4 []string
	refusing := refusingTransport{fakeTransport: transport, refused: map[string]bool{inReleaseURL: true}, asked: &asked}
	in.Client = &http.Client{Transport: refusing}
	in.IPv4Client = &http.Client{Transport: refusingTransport{fakeTransport: transport, asked: &asked4}}

	reports := in.Check(ctx, sources)
	for _, r := range reports {
		if r.Err != nil {
			t.Fatalf("%s : %v", r.Source.Name, r.Err)
		}
		if r.IPv4Only != (r.Source.Name == "mariadb") {
			t.Errorf("%s : IPv4Only = %v", r.Source.Name, r.IPv4Only)
		}
	}
	if len(asked4) != 1 || asked4[0] != inReleaseURL {
		t.Errorf("second essai : %v, attendu la seule adresse refusée", asked4)
	}
	if in.IPv4Client.CheckRedirect != nil {
		t.Error("client IPv4 de l'appelant modifié")
	}
	written, err := in.Write(reports)
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(in.Catalog.Implementation.APTSecurity.ConfDir, IPv4ConfName)
	if conf != "/etc/apt/apt.conf.d/99w3panel-ipv4" || !slices.Contains(written, conf) {
		t.Fatalf("réglage %s absent des fichiers écrits : %v", conf, written)
	}
	content, err := os.ReadFile(filepath.Join(in.Root, conf))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "\nAcquire::ForceIPv4 \"true\";\n") {
		t.Errorf("réglage d'APT :\n%s", content)
	}
	// apt.conf : seuls « // » et « /* */ » commentent ; un « # » serait une directive.
	for _, line := range strings.Split(strings.TrimSpace(string(content)), "\n") {
		if !strings.HasPrefix(line, "//") && !strings.HasPrefix(line, "Acquire::") {
			t.Errorf("ligne inattendue dans le réglage d'APT : %q", line)
		}
	}

	// Le dépôt répond de nouveau à la première demande : plus de second essai, réglage retiré.
	asked4 = nil
	refusing.refused[inReleaseURL] = false
	reports = in.Check(ctx, sources)
	for _, r := range reports {
		if r.Err != nil || r.IPv4Only {
			t.Fatalf("%s : err=%v IPv4Only=%v", r.Source.Name, r.Err, r.IPv4Only)
		}
	}
	if len(asked4) != 0 {
		t.Errorf("second essai inutile : %v", asked4)
	}
	if written, err = in.Write(reports); err != nil || slices.Contains(written, conf) {
		t.Fatalf("écriture : %v, %v", written, err)
	}
	if _, err := os.Stat(filepath.Join(in.Root, conf)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("réglage d'APT encore présent : %v", err)
	}
}

// TestIPv4RetryFailure (G-433) : refusé aux deux essais, le dépôt est en échec et le message
// porte les deux réponses ; le serveur qui a refusé après une redirection est nommé, sans son
// chemin ni ses paramètres ; sans client IPv4 fourni à côté d'un client fourni, pas de second
// essai.
func TestIPv4RetryFailure(t *testing.T) {
	const url = "https://depot.invalid/dists/trixie/InRelease"
	const signed = "https://stockage.invalid/objet/InRelease?Signature=secret"
	var asked, asked4 []string
	redirecting := redirectTransport{fakeTransport: fakeTransport{}, redirects: map[string]string{url: signed}, asked: &asked}
	in := &Installer{
		Client:     &http.Client{Transport: redirecting},
		IPv4Client: &http.Client{Transport: redirectTransport{fakeTransport: fakeTransport{}, redirects: map[string]string{}, asked: &asked4}},
	}
	_, ipv4Only, err := in.fetch(context.Background(), url)
	if err == nil || ipv4Only {
		t.Fatalf("err=%v ipv4Only=%v", err, ipv4Only)
	}
	want := url + " : réponse HTTP 404 de stockage.invalid ; en IPv4 : réponse HTTP 404"
	if err.Error() != want {
		t.Errorf("message :\n%s\nattendu :\n%s", err, want)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Error("le message porte les paramètres de l'adresse de redirection")
	}
	if len(asked4) != 1 {
		t.Errorf("second essai : %v", asked4)
	}

	// Une adresse refusée avant toute demande (HTTP en clair) n'est pas réessayée.
	asked4 = nil
	if _, _, err := in.fetch(context.Background(), "http://depot.invalid/x"); err == nil || len(asked4) != 0 {
		t.Errorf("adresse en clair : err=%v, second essai %v", err, asked4)
	}

	// Client fourni seul (essais, appelants) : un seul essai, message d'origine.
	asked = nil
	alone := &Installer{Client: &http.Client{Transport: redirecting}}
	if _, err := alone.get(context.Background(), url); err == nil || err.Error() != url+" : réponse HTTP 404 de stockage.invalid" {
		t.Errorf("client seul : %v", err)
	}
	if len(asked) != 2 {
		t.Errorf("client seul : demandes %v", asked)
	}
}

// TestDialIPv4 (G-433) : le transport du second essai refuse une adresse IPv6, sans réseau.
func TestDialIPv4(t *testing.T) {
	if conn, err := dialIPv4(context.Background(), "tcp", "[::1]:443"); err == nil {
		conn.Close()
		t.Fatal("connexion IPv6 ouverte par le transport IPv4")
	}
	if ipv4Transport() != ipv4Transport() {
		t.Error("le transport IPv4 n'est pas unique")
	}
}

// Épinglage de versions (G-099) : un bloc par paquet, dans l'ordre alphabétique, après
// l'épinglage de l'origine ; sans version imposée, le fichier ne change pas.
func TestRenderPreferencesVersions(t *testing.T) {
	src := Source{PinOrigin: "nginx.org", PinPriority: 900, PinVersions: map[string]string{"nginx": "1.30.6-1~*", "a-pkg": "2.0-*"}, PinVersionPriority: 950}
	want := "# Écrit par « w3panel repos setup » : ne pas modifier, relancer la commande.\nPackage: *\nPin: origin nginx.org\nPin-Priority: 900\n" +
		"\nPackage: a-pkg\nPin: version 2.0-*\nPin-Priority: 950\n" +
		"\nPackage: nginx\nPin: version 1.30.6-1~*\nPin-Priority: 950\n"
	if got := RenderPreferences(src); got != want {
		t.Errorf("RenderPreferences :\n%s\nattendu :\n%s", got, want)
	}
	src.PinVersions = nil
	if got := RenderPreferences(src); got != "# Écrit par « w3panel repos setup » : ne pas modifier, relancer la commande.\nPackage: *\nPin: origin nginx.org\nPin-Priority: 900\n" {
		t.Errorf("sans version imposée : %q", got)
	}
}

// Épinglages de base du catalogue (section pins, docs/todo_epinglage-applications.md §2.2) :
// priorité sous 1000 et au-dessus de celle des dépôts ; une entrée par système pris en charge
// et aucune pour un système inconnu (une clé mal écrite, « 24.4 », serait ignorée sans rien
// dire) ; paquets connus du catalogue ; motifs bien formés, « {codename} » réservé à « all ».
// La section n'est pas encore écrite dans les préférences d'APT (lot E2).
func TestCatalogPins(t *testing.T) {
	c := mustCatalog(t)
	pins := c.Pins
	if pins.Priority >= 1000 {
		t.Errorf("priorité %d : sous 1000 attendu (pas de rétrogradation)", pins.Priority)
	}
	for name, p := range c.Packages {
		if p.PinPriority >= pins.Priority {
			t.Errorf("priorité %d : au-dessus de celle du dépôt %s (%d) attendu", pins.Priority, name, p.PinPriority)
		}
	}

	distribution := map[string]bool{}
	for _, group := range c.DistributionPackages {
		for _, name := range group {
			distribution[name] = true
		}
	}
	pattern := func(where, name, version string, codename bool) {
		t.Helper()
		allowed := "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.+~:*-"
		if codename {
			version = strings.ReplaceAll(version, "{codename}", "x")
		}
		if version == "" || strings.Trim(version, allowed) != "" {
			t.Errorf("%s, %s : motif de version invalide : %q", where, name, version)
		}
	}

	for name, version := range pins.All {
		if _, ok := c.Packages[name]; !ok && !distribution[name] {
			t.Errorf("pins.all : paquet inconnu du catalogue : %s", name)
		}
		pattern("pins.all", name, version, true)
	}

	if len(pins.Systems) != len(c.Platforms) {
		t.Errorf("distributions épinglées : %d, prises en charge : %d", len(pins.Systems), len(c.Platforms))
	}
	for id, versions := range pins.Systems {
		if _, ok := c.Platforms[id]; !ok {
			t.Errorf("pins : distribution inconnue : %s", id)
			continue
		}
		for version, packages := range versions {
			where := "pins." + id + "." + version
			if _, ok := c.Platforms[id][version]; !ok {
				t.Errorf("%s : version du système inconnue de platforms", where)
			}
			for name, v := range packages {
				if _, ok := c.Packages[name]; !ok && !distribution[name] {
					t.Errorf("%s : paquet inconnu du catalogue : %s", where, name)
				}
				pattern(where, name, v, false)
			}
		}
	}
	for id, versions := range c.Platforms {
		for version := range versions {
			if _, ok := pins.Systems[id][version]; !ok {
				t.Errorf("pins.%s.%s absent : une entrée par système pris en charge attendue", id, version)
			}
		}
	}

	// nginx et ProFTPD viennent de la distribution (G-134) : chacun est épinglé sur chaque
	// système, par un motif qui laisse passer les révisions de sécurité. Varnish n'est plus
	// installé (cache de pages par nginx, todo_cache-nginx.md) : ni paquet ni épinglage.
	for id, versions := range c.Platforms {
		for version := range versions {
			if _, ok := pins.Systems[id][version]["varnish"]; ok {
				t.Errorf("pins.%s.%s.varnish : Varnish n'est plus installé", id, version)
			}
			for _, name := range []string{"nginx", "proftpd-core"} {
				v := pins.Systems[id][version][name]
				if !strings.HasSuffix(v, "*") {
					t.Errorf("pins.%s.%s.%s %q : motif terminé par « * » attendu (révisions de sécurité)", id, version, name, v)
				}
			}
		}
	}
	if _, ok := c.Packages["nginx"]; ok {
		t.Error("dépôt nginx encore au catalogue : nginx vient de la distribution")
	}
}

// Clé publiée en plusieurs blocs d'armure (celle de nginx.org en a trois ; le dépôt n'est plus
// au catalogue depuis G-134, sa clé reste ici comme cas d'essai) : tous les blocs sont décodés,
// ne décoder que le premier perdait deux clés (P13).
func TestDearmorSeveralBlocks(t *testing.T) {
	armored := readKey(t, "nginx.asc")
	if n := bytes.Count(armored, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")); n != 3 {
		t.Fatalf("clé d'essai : %d blocs d'armure, 3 attendus", n)
	}
	keyring, err := Dearmor(armored)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PrimaryFingerprints(keyring)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"573BFD6B3D8FBC641079A6ABABF5BD827BD9BF62", "8540A6F18833A80E9C1653A42FD21310B49F6B46", "9E9BE90EACBCDE69FE9B204CBCDCD8A38D88A2B3"}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("empreintes %v, attendues %v", got, want)
	}
}
