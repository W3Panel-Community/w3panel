package rootop

import (
	"bufio"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Cache de pages par nginx (todo_cache-nginx.md, lot C1 ; essai à la main G-324) :
//
//	cache zones                          (entrée : une ligne « <clé> <domaine> <taille Mio> <jeton> » par
//	                                      site au cache de pages, « <clé> - <taille Mio> - proxy » par
//	                                      reverse proxy qui a un cache)
//	cache purge <domaine>                (toute la zone du site)
//	cache purge <domaine> <hôte> <chemin> (une page : clé « https<hôte><chemin> »)
//
// « cache zones » réécrit en entier conf.d/w3panel-cache.conf : une zone par site
// (fastcgi_cache_path, interdit dans les vhosts depuis G-203) et le jeton de purge de chaque
// site (map $host $wpanel_purge_token). Le fichier est en 600 root : les vhosts sont lisibles par
// tous (644), le jeton ne peut pas y être écrit ; nginx le lit en root au chargement. Les jetons
// arrivent par l'entrée standard, jamais en argument (liste des processus).
//
// Zone et dossier portent le nom du domaine, comme le certificat du site : w3panel-root ne lit
// pas la base et ne connaît d'un vhost que son domaine (nom du fichier) ; le contrôle des vhosts
// limite ainsi fastcgi_cache à la zone du site (cacheZoneDirective).
//
// Zone d'un reverse proxy (todo_advanced-proxy.md, lot P3, G-483) : même nom, même dossier, même
// forme de clé, déclarée par proxy_cache_path au lieu de fastcgi_cache_path, sans jeton de purge
// (un reverse proxy n'a pas de contrôleur PHP qui purge). Un site a l'une ou l'autre, jamais les
// deux : nginx refuse qu'une zone déclarée pour un module serve à l'autre. La purge est la même.
//
// Dossiers : /var/cache/nginx et /var/cache/nginx/w3panel à root (755, jamais un lien), un
// dossier par site à www-data en 700 : aucun compte ne lit le cache d'un site, pas même le
// sien. Les dossiers des sites absents de la liste sont retirés. Fichier écrit par renommage,
// « nginx -t » ; refusé : fichier remis et dossiers créés retirés. Le rechargement de nginx
// revient à l'appelant (sous le verrou de nginx), comme pour « nginx limits ».
//
// Ordre attendu de l'appelant : zones avant le vhost qui s'en sert (activation, création), vhost
// avant les zones quand il ne s'en sert plus (désactivation, suppression) ; sinon « nginx -t »
// refuse, et rien n'est changé.
const (
	CacheZonesConf = "/etc/nginx/conf.d/w3panel-cache.conf"
	CacheParentDir = "/var/cache/nginx"
	CacheRoot      = CacheParentDir + "/w3panel"
	// CacheMinMiB, CacheMaxMiB : bornes de la taille d'une zone (max_size, limite souple : nginx
	// la dépasse jusqu'au passage de son gestionnaire de cache, G-324).
	CacheMinMiB = 16
	CacheMaxMiB = 102400
	// CacheKeyPrefix : schéma de la clé des modèles (« $scheme$host$request_uri », sites en
	// HTTPS) ; la purge d'une page calcule la même clé.
	CacheKeyPrefix = "https"
	cacheMaxZones  = 10000
	cacheMaxInput  = 2 << 20
	cacheWebUser   = "www-data"
	// cacheKeysZoneMiB : mémoire des clés d'une zone (environ 8 000 clés par Mio ; au-delà,
	// nginx retire les plus anciennes).
	cacheKeysZoneMiB = 2
	cacheMaxPath     = 8192
)

var (
	cacheDomainRe = regexp.MustCompile(`^` + domainPat + `$`)
	// cacheKeyRe : nom de la zone et du dossier d'un site : son compte, ou son domaine tant qu'il
	// n'est pas migré (G-358).
	cacheKeyRe   = regexp.MustCompile(`^(` + domainPat + `|` + accountPat + `)$`)
	cacheTokenRe = regexp.MustCompile(`^[0-9a-f]{32,128}$`)
)

// CacheZone : zone de cache d'un site. Key nomme la zone et son dossier (compte du site, ou
// domaine d'un site non migré, G-358) ; Domain est le domaine principal, clé du jeton de purge
// (requêtes de purge adressées à ce nom).
type CacheZone struct {
	Key     string
	Domain  string
	SizeMiB int
	Token   string
	// Proxy : zone d'un reverse proxy (proxy_cache_path), sans jeton de purge : Domain et Token
	// ne comptent pas.
	Proxy bool
}

// cacheProxyKind : dernier champ de la ligne d'une zone de reverse proxy.
const cacheProxyKind = "proxy"

// CacheZoneName : nom de la zone d'un site (même nom que vhost.CacheZoneName). Compte :
// « w3site_<compte> » ; domaine d'un site non migré : « w3cache_<domaine> », points remplacés
// (un domaine contrôlé n'a ni « _ » ni majuscule). Préfixes distincts : le compte « a_b » ne prend
// pas la zone du domaine « a.b ».
func CacheZoneName(key string) string {
	if !strings.Contains(key, ".") {
		return "w3site_" + key
	}
	return "w3cache_" + strings.ReplaceAll(key, ".", "_")
}

// CacheZoneLine : ligne de l'entrée de « cache zones ».
func CacheZoneLine(z CacheZone) string {
	if z.Proxy {
		return fmt.Sprintf("%s - %d - %s\n", z.Key, z.SizeMiB, cacheProxyKind)
	}
	return fmt.Sprintf("%s %s %d %s\n", z.Key, z.Domain, z.SizeMiB, z.Token)
}

// parseCacheZones lit l'entrée de « cache zones » (lignes vides ignorées).
func parseCacheZones(r io.Reader) ([]CacheZone, error) {
	data, err := io.ReadAll(io.LimitReader(r, cacheMaxInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > cacheMaxInput {
		return nil, refuse("cache zones : entrée trop longue")
	}
	var zones []CacheZone
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 4096), 4096)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		// Cinquième champ : zone d'un reverse proxy, sans domaine ni jeton.
		proxy := len(f) == 5 && f[4] == cacheProxyKind
		if len(f) != 4 && !proxy {
			return nil, refuse("cache zones, ligne %d : « <clé> <domaine> <taille Mio> <jeton> » ou « <clé> - <taille Mio> - proxy » attendu", n)
		}
		if proxy && (f[1] != "-" || f[3] != "-") {
			return nil, refuse("cache zones, ligne %d : une zone de reverse proxy n'a ni domaine ni jeton (« - »)", n)
		}
		if !cacheKeyRe.MatchString(f[0]) || len(f[0]) > 253 {
			return nil, refuse("cache zones, ligne %d : clé %q", n, f[0])
		}
		// « - » : zone déclarée sans jeton de purge (bascule des noms d'un site, G-359 : l'ancienne
		// et la nouvelle zone existent ensemble le temps de réécrire son vhost).
		if f[1] != "-" && (!cacheDomainRe.MatchString(f[1]) || len(f[1]) > 253) {
			return nil, refuse("cache zones, ligne %d : domaine %q", n, f[1])
		}
		if seen[f[0]] || (f[1] != "-" && seen["\x00"+f[1]]) {
			return nil, refuse("cache zones, ligne %d : clé %q ou domaine %q en double", n, f[0], f[1])
		}
		size, err := strconv.Atoi(f[2])
		if err != nil || f[2] != strconv.Itoa(size) || size < CacheMinMiB || size > CacheMaxMiB {
			return nil, refuse("cache zones, ligne %d : taille de %d à %d Mio attendue", n, CacheMinMiB, CacheMaxMiB)
		}
		if !proxy && !cacheTokenRe.MatchString(f[3]) {
			return nil, refuse("cache zones, ligne %d : jeton hexadécimal de 32 à 128 caractères attendu", n)
		}
		if len(zones) == cacheMaxZones {
			return nil, refuse("cache zones : plus de %d zones", cacheMaxZones)
		}
		seen[f[0]], seen["\x00"+f[1]] = true, true
		if proxy {
			zones = append(zones, CacheZone{Key: f[0], Domain: "-", SizeMiB: size, Proxy: true})
			continue
		}
		zones = append(zones, CacheZone{Key: f[0], Domain: f[1], SizeMiB: size, Token: f[3]})
	}
	if err := sc.Err(); err != nil {
		return nil, refuse("cache zones : %v", err)
	}
	return zones, nil
}

// CacheZonesContent : contenu de conf.d/w3panel-cache.conf. La map est toujours déclarée :
// les vhosts des sites sans cache n'y font pas appel, mais un vhost qui l'appelle reste valide.
func CacheZonesContent(zones []CacheZone) string {
	var b strings.Builder
	b.WriteString("# Écrit par w3panel-root (cache de pages, todo_cache-nginx.md) : ne pas modifier à la main.\n")
	b.WriteString("# En 600 root : porte le jeton de purge de chaque site (vhosts lisibles par tous).\n")
	for _, z := range zones {
		directive := "fastcgi_cache_path"
		if z.Proxy {
			directive = "proxy_cache_path"
		}
		fmt.Fprintf(&b, "%s %s/%s levels=1:2 keys_zone=%s:%dm max_size=%dm inactive=7d use_temp_path=off;\n",
			directive, CacheRoot, z.Key, CacheZoneName(z.Key), cacheKeysZoneMiB, z.SizeMiB)
	}
	b.WriteString("map $host $wpanel_purge_token {\n  default \"\";\n")
	for _, z := range zones {
		if z.Domain != "-" && !z.Proxy {
			fmt.Fprintf(&b, "  %s %q;\n", z.Domain, z.Token)
		}
	}
	b.WriteString("}\n")
	return b.String()
}

// Cache : « cache zones » ou « cache purge ».
func (h *Host) Cache(args []string, stdin io.Reader) (int, error) {
	if err := cleanArgs(args); err != nil {
		return CodeRefused, err
	}
	switch {
	case len(args) == 1 && args[0] == "zones":
		return h.cacheZones(stdin)
	case (len(args) == 2 || len(args) == 4) && args[0] == "purge":
		return h.cachePurge(args[1:])
	}
	return CodeRefused, refuse("usage : cache zones | cache purge <clé du site> [<hôte> <chemin>]")
}

// cacheRootDirs crée /var/cache/nginx et sa sous-dossier à root (755) s'ils manquent, et refuse
// s'ils sont un lien, autre chose qu'un dossier, n'appartiennent pas à root ou sont modifiables
// par d'autres : root y crée et retire des dossiers.
func (h *Host) cacheRootDirs() error {
	for _, d := range []string{CacheParentDir, CacheRoot} {
		p := h.fs(d)
		st, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			if err := os.Mkdir(p, 0o755); err != nil {
				return err
			}
			if err := h.chownTo(p, 0, 0); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return refuse("%s n'est pas un dossier (lien ou fichier)", d)
		}
		if st.Mode().Perm()&0o022 != 0 {
			return refuse("%s est modifiable par d'autres que root", d)
		}
		if uid, err := h.owner(p); err != nil {
			return err
		} else if uid != 0 {
			return refuse("%s n'appartient pas à root", d)
		}
	}
	return nil
}

// chownTo change le propriétaire d'un chemin sans suivre de lien (Chown remplaçable).
func (h *Host) chownTo(path string, uid, gid int) error {
	if h.Chown != nil {
		return h.Chown(path, uid, gid)
	}
	return os.Lchown(path, uid, gid)
}

// cacheZones réécrit le fichier des zones, crée les dossiers des sites et retire les autres.
func (h *Host) cacheZones(stdin io.Reader) (int, error) {
	zones, err := parseCacheZones(stdin)
	if err != nil {
		return CodeRefused, err
	}
	acc, err := h.load()
	if err != nil {
		return 1, err
	}
	web, ok := acc.users[cacheWebUser]
	if !ok {
		return 1, fmt.Errorf("compte %s absent", cacheWebUser)
	}
	if err := h.cacheRootDirs(); err != nil {
		return codeOf(err), err
	}
	var created []string
	undo := func() {
		for _, d := range created {
			os.RemoveAll(d)
		}
	}
	for _, z := range zones {
		dir := h.fs(CacheRoot + "/" + z.Key)
		st, err := os.Lstat(dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := os.Mkdir(dir, 0o700); err != nil {
				undo()
				return 1, err
			}
			created = append(created, dir)
		case err != nil:
			undo()
			return 1, err
		case !st.IsDir():
			undo()
			return CodeRefused, refuse("%s/%s n'est pas un dossier", CacheRoot, z.Key)
		}
		// Dossier parent à root : personne d'autre n'a pu y poser un lien depuis le Lstat.
		if err := os.Chmod(dir, 0o700); err != nil {
			undo()
			return 1, err
		}
		if err := h.chownTo(dir, web.UID, web.GID); err != nil {
			undo()
			return 1, err
		}
	}
	conf := h.fs(CacheZonesConf)
	old, rerr := os.ReadFile(conf)
	absent := errors.Is(rerr, fs.ErrNotExist)
	if rerr != nil && !absent {
		undo()
		return 1, rerr
	}
	if err := writeFileAtomicMode(conf, []byte(CacheZonesContent(zones)), 0o600); err != nil {
		undo()
		return 1, err
	}
	code, err := h.Run(progNginx, []string{"-t"}, nil)
	if err != nil || code != 0 {
		if absent {
			os.Remove(conf)
		} else {
			_ = writeFileAtomicMode(conf, old, 0o600)
		}
		undo()
		if err == nil {
			err = fmt.Errorf("configuration refusée par nginx -t (un vhost cite-t-il une zone retirée ?) : fichier remis")
		}
		return 1, err
	}
	// Dossiers des sites qui n'ont plus de zone.
	keep := map[string]bool{}
	for _, z := range zones {
		keep[z.Key] = true
	}
	entries, err := os.ReadDir(h.fs(CacheRoot))
	if err != nil {
		return 1, err
	}
	for _, e := range entries {
		if !keep[e.Name()] {
			if err := os.RemoveAll(filepath.Join(h.fs(CacheRoot), e.Name())); err != nil {
				return 1, err
			}
		}
	}
	return 0, nil
}

// codeOf : CodeRefused pour un refus, 1 sinon.
func codeOf(err error) int {
	if errors.Is(err, ErrRefused) {
		return CodeRefused
	}
	return 1
}

// CacheFile : fichier d'une clé dans la zone d'un domaine (levels=1:2 : dernier caractère du MD5,
// puis les deux précédents), relatif au dossier de la zone.
func CacheFile(key string) string {
	sum := md5.Sum([]byte(key))
	h := hex.EncodeToString(sum[:])
	return h[len(h)-1:] + "/" + h[len(h)-3:len(h)-1] + "/" + h
}

// cachePurge vide la zone d'un site, ou retire une page. Zone absente : rien à faire.
func (h *Host) cachePurge(args []string) (int, error) {
	domain := args[0] // clé du site : compte, ou domaine non migré (G-358)
	if !cacheKeyRe.MatchString(domain) {
		return CodeRefused, refuse("cache purge : clé %q", domain)
	}
	var file string
	if len(args) == 3 {
		host, path := args[1], args[2]
		if !cacheDomainRe.MatchString(host) {
			return CodeRefused, refuse("cache purge : hôte %q", host)
		}
		if !strings.HasPrefix(path, "/") || len(path) > cacheMaxPath || strings.ContainsAny(path, " \t") {
			return CodeRefused, refuse("cache purge : chemin commençant par « / », sans espace, attendu")
		}
		file = CacheFile(CacheKeyPrefix + host + path)
	}
	if err := h.cacheRootDirs(); err != nil {
		return codeOf(err), err
	}
	dir := h.fs(CacheRoot + "/" + domain)
	st, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 1, err
	}
	if !st.IsDir() {
		return CodeRefused, refuse("%s/%s n'est pas un dossier", CacheRoot, domain)
	}
	// Les sous-dossiers appartiennent à www-data : os.Root refuse tout chemin qui sortirait du
	// dossier de la zone par un lien posé à la place d'un dossier intermédiaire.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 1, err
	}
	defer root.Close()
	if file != "" {
		if err := root.RemoveAll(file); err != nil {
			return 1, err
		}
		return 0, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 1, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, n := range names {
		if err := root.RemoveAll(n); err != nil {
			return 1, err
		}
	}
	return 0, nil
}
