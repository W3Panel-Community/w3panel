package repos

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// FilePrefix préfixe tous les fichiers écrits par W3Panel dans /etc/apt.
const FilePrefix = "w3panel-"

// IPv4ConfName nomme le réglage d'APT écrit quand un dépôt ne répond à ce serveur qu'en IPv4
// (G-433). Sans extension et en fin d'ordre de lecture, comme le veut apt.conf.d.
const IPv4ConfName = "99w3panel-ipv4"

// IPv4Conf est le contenu de ce réglage : APT ne se connecte plus qu'en IPv4.
const IPv4Conf = `// Écrit par « w3panel repos setup » : un dépôt refuse ce serveur en IPv6 et lui répond en IPv4.
// La même commande retire ce fichier quand tous les dépôts répondent sans ce détour.
Acquire::ForceIPv4 "true";
`

// Limites de taille des téléchargements : une clé publique fait quelques dizaines de Kio ;
// l'en-tête d'un InRelease est lu jusqu'à la première liste de sommes de contrôle.
const (
	maxKeyBytes           = 1 << 20
	maxInReleaseHeadBytes = 1 << 20
)

// Installer vérifie et installe les dépôts du catalogue.
type Installer struct {
	Catalog *Catalog
	// Client sert aux téléchargements (défaut : délai de 60 s, redirections suivies).
	Client *http.Client
	// IPv4Client sert au second essai, quand le premier n'a pas reçu de réponse 200 (défaut :
	// le client par défaut, connexions en IPv4 seulement ; aucun second essai si seul Client
	// est fourni).
	IPv4Client *http.Client
	// Root préfixe tous les chemins lus et écrits (défaut « / ») ; les essais utilisent un
	// dossier temporaire.
	Root string
	// Arch renvoie l'architecture Debian (défaut : « dpkg --print-architecture »).
	Arch func(ctx context.Context) (string, error)
}

// Prepared est un dépôt vérifié, prêt à être écrit : clé au format binaire (keyring),
// métadonnées InRelease contrôlées.
type Prepared struct {
	Source  Source
	Keyring []byte
}

// Report est le résultat de la vérification d'un dépôt.
type Report struct {
	Source   Source
	Prepared *Prepared
	Err      error
	// Conflicts liste les fichiers de sources hors W3Panel qui déclarent déjà ce dépôt (APT
	// refuse deux Signed-By différents pour une même adresse).
	Conflicts []string
	// IPv4Only : le dépôt a refusé la première demande et répondu au second essai, en IPv4
	// (G-433). Write règle alors APT sur IPv4.
	IPv4Only bool
}

// DetectPlatform lit /etc/os-release et l'architecture, puis les confronte au catalogue.
func (in *Installer) DetectPlatform(ctx context.Context) (Platform, error) {
	content, err := os.ReadFile(in.path("/etc/os-release"))
	if err != nil {
		return Platform{}, fmt.Errorf("détection du système : %w", err)
	}
	arch, err := in.arch(ctx)
	if err != nil {
		return Platform{}, fmt.Errorf("détection de l'architecture : %w", err)
	}
	return in.Catalog.Resolve(string(content), arch)
}

// Check vérifie chaque dépôt : métadonnées InRelease (suite, architecture, composants),
// puis clé de signature (empreintes des clés principales). Rien n'est écrit.
func (in *Installer) Check(ctx context.Context, sources []Source) []Report {
	reports := make([]Report, 0, len(sources))
	for _, src := range sources {
		r := Report{Source: src, Conflicts: in.conflicts(src)}
		ipv4Only, err := in.checkInRelease(ctx, src)
		r.IPv4Only = ipv4Only
		if err != nil {
			r.Err = err
		} else if keyring, err := in.fetchKeyring(ctx, src); err != nil {
			r.Err = err
		} else {
			r.Prepared = &Prepared{Source: src, Keyring: keyring}
		}
		reports = append(reports, r)
	}
	return reports
}

// Write écrit les clés, les sources deb822 et les préférences des dépôts vérifiés. Chaque
// fichier est remplacé de façon atomique ; rien n'est écrit si un dépôt a échoué ou est
// déjà déclaré hors W3Panel. Renvoie les chemins écrits (relatifs à Root).
//
// Réglage d'APT (G-433) : si un dépôt n'a répondu qu'en IPv4, IPv4ConfName est écrit, sinon
// « apt-get update » referait la demande en IPv6 et serait refusé à son tour ; quand plus
// aucun dépôt n'en a besoin, le fichier est retiré.
func (in *Installer) Write(reports []Report) ([]string, error) {
	for _, r := range reports {
		if r.Err != nil || r.Prepared == nil {
			return nil, fmt.Errorf("dépôt %s non vérifié : rien n'est écrit", r.Source.Name)
		}
		if len(r.Conflicts) > 0 {
			return nil, fmt.Errorf("dépôt %s déjà déclaré dans %s : rien n'est écrit", r.Source.Name, strings.Join(r.Conflicts, ", "))
		}
	}
	dirs := in.Catalog.Implementation.APTSecurity
	var written []string
	for _, r := range reports {
		src := r.Source
		keyPath := filepath.Join(dirs.KeyringsDir, FilePrefix+src.Name+".gpg")
		files := []fileToWrite{
			{keyPath, r.Prepared.Keyring},
			{filepath.Join(dirs.SourcesDir, FilePrefix+src.Name+".sources"), []byte(RenderSources(src, keyPath))},
		}
		if src.PinOrigin != "" {
			files = append(files, fileToWrite{filepath.Join(dirs.PreferencesDir, FilePrefix+src.Name+".pref"), []byte(RenderPreferences(src))})
		}
		for _, f := range files {
			if err := writeAtomic(in.path(f.path), f.content); err != nil {
				return written, err
			}
			written = append(written, f.path)
		}
	}
	conf := filepath.Join(dirs.ConfDir, IPv4ConfName)
	if slices.ContainsFunc(reports, func(r Report) bool { return r.IPv4Only }) {
		if err := writeAtomic(in.path(conf), []byte(IPv4Conf)); err != nil {
			return written, err
		}
		written = append(written, conf)
	} else if err := os.Remove(in.path(conf)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return written, err
	}
	return written, nil
}

// fileToWrite est un fichier à écrire sous /etc/apt.
type fileToWrite struct {
	path    string
	content []byte
}

// RenderSources renvoie le fichier de sources deb822 d'un dépôt, signé par la clé keyPath.
func RenderSources(src Source, keyPath string) string {
	return fmt.Sprintf(`# Écrit par « w3panel repos setup » : ne pas modifier, relancer la commande.
Types: deb
URIs: %s
Suites: %s
Components: %s
Architectures: %s
Signed-By: %s
`, src.URI, src.Suite, strings.Join(src.Components, " "), src.Arch, keyPath)
}

// RenderPreferences renvoie l'épinglage APT d'un dépôt (paquets préférés à ceux de la
// distribution), puis les versions imposées (G-099) : pour ces paquets, APT préfère la version
// épinglée (PinVersionPriority, au-dessus de PinPriority) aux versions plus récentes du dépôt,
// qui gardent PinPriority. Une priorité sous 1000 ne rétrograde jamais une version installée.
func RenderPreferences(src Source) string {
	var b strings.Builder
	fmt.Fprintf(&b, `# Écrit par « w3panel repos setup » : ne pas modifier, relancer la commande.
Package: *
Pin: origin %s
Pin-Priority: %d
`, src.PinOrigin, src.PinPriority)
	names := make([]string, 0, len(src.PinVersions))
	for name := range src.PinVersions {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&b, "\nPackage: %s\nPin: version %s\nPin-Priority: %d\n", name, src.PinVersions[name], src.PinVersionPriority)
	}
	return b.String()
}

// checkInRelease télécharge l'en-tête de dists/<suite>/InRelease et vérifie la suite,
// l'architecture et les composants. La signature du fichier est vérifiée plus tard par APT.
// Le booléen dit que le dépôt n'a répondu qu'au second essai, en IPv4 (voir fetch).
func (in *Installer) checkInRelease(ctx context.Context, src Source) (bool, error) {
	url := strings.TrimSuffix(src.URI, "/") + "/dists/" + src.Suite + "/InRelease"
	body, ipv4Only, err := in.fetch(ctx, url)
	if err != nil {
		return false, err
	}
	defer body.Close()
	fields, err := ReadReleaseFields(io.LimitReader(body, maxInReleaseHeadBytes))
	if err != nil {
		return ipv4Only, fmt.Errorf("%s : %w", url, err)
	}
	if fields["Suite"] != src.Suite && fields["Codename"] != src.Suite {
		return ipv4Only, fmt.Errorf("%s : suite %q absente (Suite %q, Codename %q)", url, src.Suite, fields["Suite"], fields["Codename"])
	}
	if !slices.Contains(strings.Fields(fields["Architectures"]), src.Arch) {
		return ipv4Only, fmt.Errorf("%s : architecture %s non publiée (%s)", url, src.Arch, fields["Architectures"])
	}
	published := strings.Fields(fields["Components"])
	for _, c := range src.Components {
		if !slices.Contains(published, c) {
			return ipv4Only, fmt.Errorf("%s : composant %s non publié (%s)", url, c, fields["Components"])
		}
	}
	return ipv4Only, nil
}

// ReadReleaseFields lit les champs simples d'un fichier Release ou InRelease, jusqu'à la
// première liste de sommes de contrôle (MD5Sum, SHA256…). Les fins de ligne « \r » sont
// retirées.
func ReadReleaseFields(r io.Reader) (map[string]string, error) {
	fields := map[string]string{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 64*1024)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "-----") {
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		if value == "" { // début d'une liste (MD5Sum:, SHA256:…) : fin des champs simples
			break
		}
		if _, seen := fields[key]; !seen {
			fields[key] = value
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(fields) == 0 {
		return nil, errors.New("métadonnées InRelease vides")
	}
	return fields, nil
}

// fetchKeyring télécharge la clé du dépôt, vérifie que chacune de ses clés principales a
// une empreinte attendue, et la renvoie au format binaire.
func (in *Installer) fetchKeyring(ctx context.Context, src Source) ([]byte, error) {
	body, err := in.get(ctx, src.KeyURL)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, maxKeyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s : %w", src.KeyURL, err)
	}
	if len(data) > maxKeyBytes {
		return nil, fmt.Errorf("%s : clé trop grande", src.KeyURL)
	}
	keyring, err := Dearmor(data)
	if err != nil {
		return nil, fmt.Errorf("%s : %w", src.KeyURL, err)
	}
	found, err := PrimaryFingerprints(keyring)
	if err != nil {
		return nil, fmt.Errorf("%s : %w", src.KeyURL, err)
	}
	for _, fpr := range found {
		if !slices.Contains(src.Fingerprints, fpr) {
			return nil, fmt.Errorf("%s : clé principale inattendue %s (attendues : %s)", src.KeyURL, fpr, strings.Join(src.Fingerprints, ", "))
		}
	}
	return keyring, nil
}

// Dearmor renvoie la clé au format binaire, qu'elle soit fournie en armure ASCII ou non.
func Dearmor(data []byte) ([]byte, error) {
	if !IsArmored(data) {
		return data, nil
	}
	return dearmor(data)
}

// maxRedirects : nombre de redirections suivies, comme la règle par défaut de net/http.
const maxRedirects = 10

// httpsOnlyRedirect suit une redirection seulement vers une adresse HTTPS (Q14 : une
// redirection vers HTTP aurait fait passer le téléchargement en clair).
func httpsOnlyRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("%s : redirection vers %s refusée, seul HTTPS est accepté", via[0].URL.Redacted(), req.URL.Redacted())
	}
	if len(via) >= maxRedirects {
		return fmt.Errorf("%s : plus de %d redirections", via[0].URL.Redacted(), maxRedirects)
	}
	return nil
}

// get lance une requête GET et renvoie le corps si le serveur répond 200. L'adresse et
// chaque redirection doivent être en HTTPS.
func (in *Installer) get(ctx context.Context, url string) (io.ReadCloser, error) {
	body, _, err := in.fetch(ctx, url)
	return body, err
}

// fetch est get, et dit en plus si la réponse n'est venue qu'au second essai, en IPv4.
//
// Second essai (G-433) : le dépôt de MariaDB redirige vers un stockage qui refuse certaines
// adresses IPv6 (« 403, not available in your location ») et répond à la même machine en
// IPv4. Une connexion IPv6 aboutie n'étant pas un échec de connexion, rien ne ramène la
// demande vers IPv4 : quand la réponse n'est pas 200, elle est donc refaite une fois en IPv4.
func (in *Installer) fetch(ctx context.Context, url string) (io.ReadCloser, bool, error) {
	if !strings.HasPrefix(url, "https://") {
		return nil, false, fmt.Errorf("%s : seul HTTPS est accepté", url)
	}
	client := http.Client{Timeout: 60 * time.Second}
	retry := in.IPv4Client
	if in.Client != nil {
		client = *in.Client
	} else if retry == nil {
		retry = &http.Client{Timeout: 60 * time.Second, Transport: ipv4Transport()}
	}
	body, err := do(ctx, client, url)
	var refused *statusError
	if err == nil || retry == nil || !errors.As(err, &refused) {
		return body, false, err
	}
	body, err4 := do(ctx, *retry, url)
	if err4 != nil {
		var refused4 *statusError
		if errors.As(err4, &refused4) {
			return nil, false, fmt.Errorf("%w ; en IPv4 : réponse HTTP %d", err, refused4.code)
		}
		return nil, false, fmt.Errorf("%w ; en IPv4 : %v", err, err4)
	}
	return body, true, nil
}

// do lance la requête avec une copie du client (celui de l'appelant n'est pas modifié).
func do(ctx context.Context, client http.Client, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "w3panel-repos")
	client.CheckRedirect = httpsOnlyRedirect
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		refused := &statusError{url: url, code: resp.StatusCode}
		// Après une redirection, c'est un autre serveur qui a refusé : il est nommé (sans son
		// chemin ni ses paramètres, qui peuvent porter une signature).
		if resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.Host != req.URL.Host {
			refused.host = resp.Request.URL.Host
		}
		return nil, refused
	}
	return resp.Body, nil
}

// statusError est une réponse autre que 200.
type statusError struct {
	url  string
	host string // serveur qui a répondu, s'il diffère de celui de url
	code int
}

func (e *statusError) Error() string {
	if e.host != "" {
		return fmt.Sprintf("%s : réponse HTTP %d de %s", e.url, e.code, e.host)
	}
	return fmt.Sprintf("%s : réponse HTTP %d", e.url, e.code)
}

// ipv4Transport est le transport du second essai : celui par défaut de net/http, avec des
// connexions en IPv4 seulement. Un seul pour le processus (ses connexions sont réutilisées).
var ipv4Transport = sync.OnceValue(func() *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialIPv4,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
})

// dialIPv4 ouvre la connexion en IPv4, quel que soit le réseau demandé.
func dialIPv4(ctx context.Context, _, addr string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return dialer.DialContext(ctx, "tcp4", addr)
}

// conflicts liste les fichiers de sources qui ne sont pas de W3Panel et citent déjà
// l'adresse du dépôt (en .list ou .sources).
func (in *Installer) conflicts(src Source) []string {
	dir := in.Catalog.Implementation.APTSecurity.SourcesDir
	entries, err := os.ReadDir(in.path(dir))
	if err != nil {
		return nil
	}
	needle := []byte(strings.TrimSuffix(src.URI, "/"))
	var out []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, FilePrefix) || !(strings.HasSuffix(name, ".list") || strings.HasSuffix(name, ".sources")) {
			continue
		}
		content, err := os.ReadFile(in.path(filepath.Join(dir, name)))
		if err == nil && bytes.Contains(content, needle) {
			out = append(out, filepath.Join(dir, name))
		}
	}
	return out
}

// arch renvoie l'architecture Debian du système.
func (in *Installer) arch(ctx context.Context) (string, error) {
	if in.Arch != nil {
		return in.Arch(ctx)
	}
	out, err := exec.CommandContext(ctx, "dpkg", "--print-architecture").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// path renvoie le chemin réel d'un chemin absolu du système, sous Root.
func (in *Installer) path(p string) string {
	if in.Root == "" {
		return p
	}
	return filepath.Join(in.Root, p)
}

// writeAtomic écrit un fichier 0644 par fichier temporaire puis renommage.
func writeAtomic(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".w3panel-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
