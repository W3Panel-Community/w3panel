package rootop

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	cacheTokenA = "0123456789abcdef0123456789abcdef"
	cacheTokenB = "fedcba9876543210fedcba9876543210fedcba98"
)

// cacheHost : machine d'essai (www-data 33:33), propriétaires notés, nginx -t selon nginxOK.
func cacheHost(t *testing.T, nginxOK *bool) (*Host, string, map[string][2]int, *int) {
	t.Helper()
	dir := t.TempDir()
	passwd, group := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"), 0o644)
	os.WriteFile(group, []byte("root:x:0:\nwww-data:x:33:\n"), 0o644)
	root := filepath.Join(dir, "racine")
	os.MkdirAll(filepath.Join(root, "etc/nginx/conf.d"), 0o755)
	os.MkdirAll(filepath.Join(root, "var/cache"), 0o755)
	owners := map[string][2]int{}
	tests := 0
	h := &Host{PasswdFile: passwd, GroupFile: group, FSRoot: root,
		Chown: func(p string, uid, gid int) error { owners[strings.TrimPrefix(p, root)] = [2]int{uid, gid}; return nil },
		Owner: func(p string) (int, error) { return owners[strings.TrimPrefix(p, root)][0], nil },
		Run: func(program string, args []string, _ []byte) (int, error) {
			if program != progNginx || strings.Join(args, " ") != "-t" {
				t.Errorf("programme inattendu : %s %v", program, args)
			}
			tests++
			if !*nginxOK {
				return 1, nil
			}
			return 0, nil
		}}
	return h, root, owners, &tests
}

func cacheZonesInput(zones ...CacheZone) *strings.Reader {
	var b strings.Builder
	for _, z := range zones {
		b.WriteString(CacheZoneLine(z))
	}
	return strings.NewReader(b.String())
}

// Cache de pages (todo_cache-nginx.md, lot C1) : fichier des zones en 600 avec les jetons,
// dossiers des sites à www-data en 700, dossiers retirés avec leur zone, nginx -t à chaque fois.
func TestCacheZones(t *testing.T) {
	ok := true
	h, root, owners, tests := cacheHost(t, &ok)
	a := CacheZone{Key: "www.example.com", Domain: "www.example.com", SizeMiB: 256, Token: cacheTokenA}
	b := CacheZone{Key: "shop.example.org", Domain: "shop.example.org", SizeMiB: 1024, Token: cacheTokenB}
	if code, err := h.Cache([]string{"zones"}, cacheZonesInput(a, b)); code != 0 || err != nil {
		t.Fatalf("cache zones : %d %v", code, err)
	}
	conf := filepath.Join(root, CacheZonesConf)
	got, _ := os.ReadFile(conf)
	for _, want := range []string{
		"fastcgi_cache_path /var/cache/nginx/w3panel/www.example.com levels=1:2 keys_zone=w3cache_www_example_com:2m max_size=256m inactive=7d use_temp_path=off;\n",
		"fastcgi_cache_path /var/cache/nginx/w3panel/shop.example.org levels=1:2 keys_zone=w3cache_shop_example_org:2m max_size=1024m inactive=7d use_temp_path=off;\n",
		"map $host $wpanel_purge_token {\n  default \"\";\n  www.example.com \"" + cacheTokenA + "\";\n  shop.example.org \"" + cacheTokenB + "\";\n}\n",
	} {
		if !strings.Contains(string(got), want) {
			t.Errorf("fichier des zones sans %q :\n%s", want, got)
		}
	}
	if st, _ := os.Stat(conf); st.Mode().Perm() != 0o600 {
		t.Errorf("fichier des zones en %v, 600 attendu (jetons)", st.Mode().Perm())
	}
	for _, d := range []string{"www.example.com", "shop.example.org"} {
		p := CacheRoot + "/" + d
		st, err := os.Lstat(filepath.Join(root, p))
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
			t.Errorf("%s : %v %v, dossier en 700 attendu", p, st, err)
		}
		if owners[p] != [2]int{33, 33} {
			t.Errorf("%s à %v, www-data attendu", p, owners[p])
		}
	}
	for _, d := range []string{CacheParentDir, CacheRoot} {
		if st, err := os.Lstat(filepath.Join(root, d)); err != nil || st.Mode().Perm() != 0o755 || owners[d] != [2]int{0, 0} {
			t.Errorf("%s : %v %v %v, dossier de root en 755 attendu", d, st, err, owners[d])
		}
	}
	// Page en cache d'un site, puis site retiré : son dossier part avec sa zone.
	os.MkdirAll(filepath.Join(root, CacheRoot, "shop.example.org/a/bc"), 0o700)
	os.WriteFile(filepath.Join(root, CacheRoot, "shop.example.org/a/bc/page"), []byte("x"), 0o600)
	if code, err := h.Cache([]string{"zones"}, cacheZonesInput(a)); code != 0 || err != nil {
		t.Fatalf("cache zones (un site) : %d %v", code, err)
	}
	if _, err := os.Lstat(filepath.Join(root, CacheRoot, "shop.example.org")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("dossier d'un site sans zone gardé : %v", err)
	}
	// Aucun site : map toujours déclarée, aucun dossier.
	if code, err := h.Cache([]string{"zones"}, strings.NewReader("")); code != 0 || err != nil {
		t.Fatalf("cache zones (aucun site) : %d %v", code, err)
	}
	got, _ = os.ReadFile(conf)
	if strings.Contains(string(got), "fastcgi_cache_path") || !strings.Contains(string(got), "map $host $wpanel_purge_token {\n  default \"\";\n}\n") {
		t.Errorf("fichier sans zone :\n%s", got)
	}
	if entries, _ := os.ReadDir(filepath.Join(root, CacheRoot)); len(entries) != 0 {
		t.Errorf("dossiers restants : %v", entries)
	}
	if *tests != 3 {
		t.Errorf("nginx -t lancé %d fois, 3 attendues", *tests)
	}
	// G-358 : zone au nom du compte (dossier et zone par la clé, jeton par le domaine), préfixe
	// distinct de celui d'un domaine : le compte « a_b » ne prend pas la zone du domaine « a.b ».
	c := CacheZone{Key: "a_b", Domain: "shop.example.net", SizeMiB: 256, Token: cacheTokenA}
	d := CacheZone{Key: "a.b", Domain: "a.b", SizeMiB: 256, Token: cacheTokenB}
	if code, err := h.Cache([]string{"zones"}, cacheZonesInput(c, d)); code != 0 || err != nil {
		t.Fatalf("cache zones (compte) : %d %v", code, err)
	}
	got, _ = os.ReadFile(conf)
	for _, want := range []string{
		"fastcgi_cache_path /var/cache/nginx/w3panel/a_b levels=1:2 keys_zone=w3site_a_b:2m",
		"fastcgi_cache_path /var/cache/nginx/w3panel/a.b levels=1:2 keys_zone=w3cache_a_b:2m",
		"  shop.example.net \"" + cacheTokenA + "\";\n",
	} {
		if !strings.Contains(string(got), want) {
			t.Errorf("fichier des zones sans %q :\n%s", want, got)
		}
	}
	if code, err := h.Cache([]string{"purge", "a_b"}, strings.NewReader("")); code != 0 || err != nil {
		t.Errorf("purge par le compte : %d %v", code, err)
	}
	// G-359 : zone de transition (domaine « - ») : déclarée, sans entrée dans la table des jetons.
	e := CacheZone{Key: "shop01", Domain: "-", SizeMiB: 256, Token: cacheTokenB}
	f := CacheZone{Key: "shop.example.net", Domain: "shop.example.net", SizeMiB: 256, Token: cacheTokenA}
	if code, err := h.Cache([]string{"zones"}, cacheZonesInput(e, f)); code != 0 || err != nil {
		t.Fatalf("zone de transition : %d %v", code, err)
	}
	got, _ = os.ReadFile(conf)
	if !strings.Contains(string(got), "keys_zone=w3site_shop01:2m") || strings.Contains(string(got), "  - \"") || !strings.Contains(string(got), "  shop.example.net \"") {
		t.Errorf("zone de transition :\n%s", got)
	}
}

// Zone d'un reverse proxy tenu par un module (todo_advanced-proxy.md, lot P3, G-483) : même nom
// et même dossier que le cache de pages, déclarée par proxy_cache_path, sans jeton de purge.
// Les lignes du cache de pages ne changent pas.
func TestCacheZonesProxy(t *testing.T) {
	ok := true
	h, root, owners, _ := cacheHost(t, &ok)
	page := CacheZone{Key: "shop01", Domain: "shop.example.org", SizeMiB: 256, Token: cacheTokenA}
	proxy := CacheZone{Key: "prox01", Domain: "proxy.example.org", SizeMiB: 64, Token: cacheTokenB, Proxy: true}
	if got, want := CacheZoneLine(page), "shop01 shop.example.org 256 "+cacheTokenA+"\n"; got != want {
		t.Errorf("ligne du cache de pages %q, %q attendue", got, want)
	}
	// Ni le domaine ni le jeton d'une zone de reverse proxy ne partent vers root.
	if got, want := CacheZoneLine(proxy), "prox01 - 64 - proxy\n"; got != want {
		t.Errorf("ligne d'un reverse proxy %q, %q attendue", got, want)
	}
	if code, err := h.Cache([]string{"zones"}, cacheZonesInput(page, proxy)); code != 0 || err != nil {
		t.Fatalf("cache zones : %d %v", code, err)
	}
	got, _ := os.ReadFile(filepath.Join(root, CacheZonesConf))
	want := "fastcgi_cache_path /var/cache/nginx/w3panel/shop01 levels=1:2 keys_zone=w3site_shop01:2m max_size=256m inactive=7d use_temp_path=off;\n" +
		"proxy_cache_path /var/cache/nginx/w3panel/prox01 levels=1:2 keys_zone=w3site_prox01:2m max_size=64m inactive=7d use_temp_path=off;\n" +
		"map $host $wpanel_purge_token {\n  default \"\";\n  shop.example.org \"" + cacheTokenA + "\";\n}\n"
	if !strings.HasSuffix(string(got), want) {
		t.Errorf("fichier des zones :\n%s\nfin attendue :\n%s", got, want)
	}
	if strings.Contains(string(got), cacheTokenB) || strings.Contains(string(got), "proxy.example.org") {
		t.Errorf("jeton ou domaine d'un reverse proxy écrit :\n%s", got)
	}
	p := CacheRoot + "/prox01"
	if st, err := os.Lstat(filepath.Join(root, p)); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 || owners[p] != [2]int{33, 33} {
		t.Errorf("%s : %v %v %v, dossier de www-data en 700 attendu", p, st, err, owners[p])
	}
	// La purge est celle du cache de pages : même dossier, même forme de clé.
	file := filepath.Join(root, p, CacheFile(CacheKeyPrefix+"proxy.example.org/static/a.css"))
	other := filepath.Join(root, p, CacheFile(CacheKeyPrefix+"proxy.example.org/static/b.css"))
	for _, f := range []string{file, other} {
		os.MkdirAll(filepath.Dir(f), 0o700)
		os.WriteFile(f, []byte("x"), 0o600)
	}
	if code, err := h.Cache([]string{"purge", "prox01", "proxy.example.org", "/static/a.css"}, strings.NewReader("")); code != 0 || err != nil {
		t.Fatalf("purge d'une adresse : %d %v", code, err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("adresse purgée gardée : %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("autre adresse retirée : %v", err)
	}
	if code, err := h.Cache([]string{"purge", "prox01"}, strings.NewReader("")); code != 0 || err != nil {
		t.Fatalf("purge du site : %d %v", code, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(root, p)); len(entries) != 0 {
		t.Errorf("zone non vidée : %v", entries)
	}
	// Le site n'a plus de cache : sa zone et son dossier partent, ceux des autres restent.
	if code, err := h.Cache([]string{"zones"}, cacheZonesInput(page)); code != 0 || err != nil {
		t.Fatalf("cache zones (sans le proxy) : %d %v", code, err)
	}
	got, _ = os.ReadFile(filepath.Join(root, CacheZonesConf))
	if strings.Contains(string(got), "proxy_cache_path") || !strings.Contains(string(got), "keys_zone=w3site_shop01:2m") {
		t.Errorf("fichier des zones après le retrait :\n%s", got)
	}
	if _, err := os.Lstat(filepath.Join(root, p)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("dossier d'un reverse proxy sans zone gardé : %v", err)
	}
}

// Entrée refusée : rien n'est écrit ni lancé.
func TestCacheZonesRefused(t *testing.T) {
	ok := true
	h, root, _, tests := cacheHost(t, &ok)
	for name, in := range map[string]string{
		"clé invalide":             "Www.Example.com a.fr 256 " + cacheTokenA,
		"domaine invalide":         "a.fr Www.Example.com 256 " + cacheTokenA,
		"domaine sans point":       "shop01 localhost 256 " + cacheTokenA,
		"chemin dans la clé":       "../etc a.fr 256 " + cacheTokenA,
		"clé en double":            "a.fr a.fr 256 " + cacheTokenA + "\na.fr b.fr 256 " + cacheTokenB,
		"domaine en double":        "shop01 a.fr 256 " + cacheTokenA + "\nshop02 a.fr 256 " + cacheTokenB,
		"taille trop petite":       "a.fr a.fr 8 " + cacheTokenA,
		"taille trop grande":       "a.fr a.fr 102401 " + cacheTokenA,
		"taille non numérique":     "a.fr a.fr 256m " + cacheTokenA,
		"jeton trop court":         "a.fr a.fr 256 abcd",
		"jeton non hexadécimal":    "a.fr a.fr 256 " + strings.Repeat("z", 32),
		"jeton avec guillemet":     "a.fr a.fr 256 " + cacheTokenA + `"`,
		"champ en trop":            "a.fr a.fr 256 " + cacheTokenA + " x",
		"champ manquant":           "a.fr a.fr 256",
		"ancien format à 3 champs": "a.fr 256 " + cacheTokenA,
		// Zone d'un reverse proxy (G-483) : « <clé> - <taille> - proxy », rien d'autre.
		"proxy avec un domaine":     "shop01 a.fr 256 - proxy",
		"proxy avec un jeton":       "shop01 - 256 " + cacheTokenA + " proxy",
		"genre inconnu":             "shop01 - 256 - scgi",
		"proxy, champ en trop":      "shop01 - 256 - proxy x",
		"proxy, taille trop petite": "shop01 - 8 - proxy",
		"proxy, clé invalide":       "../etc - 256 - proxy",
		"proxy et pages, même clé":  "shop01 a.fr 256 " + cacheTokenA + "\nshop01 - 256 - proxy",
	} {
		code, err := h.Cache([]string{"zones"}, strings.NewReader(in))
		if code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%s : %d %v, refus attendu", name, code, err)
		}
	}
	for _, args := range [][]string{{"zones", "x"}, {"zone"}, {}, {"purge"}, {"purge", "a.fr", "a.fr"}} {
		if code, err := h.Cache(args, strings.NewReader("")); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%v : %d %v, refus attendu", args, code, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, CacheZonesConf)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("fichier écrit malgré le refus : %v", err)
	}
	if *tests != 0 {
		t.Errorf("nginx -t lancé %d fois malgré le refus", *tests)
	}
}

// Refusé par nginx -t (un vhost cite une zone retirée) : fichier remis, dossiers créés retirés,
// dossiers des autres sites gardés.
func TestCacheZonesRestoredOnRefusal(t *testing.T) {
	ok := true
	h, root, _, _ := cacheHost(t, &ok)
	a := CacheZone{Key: "www.example.com", Domain: "www.example.com", SizeMiB: 256, Token: cacheTokenA}
	if code, err := h.Cache([]string{"zones"}, cacheZonesInput(a)); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	conf := filepath.Join(root, CacheZonesConf)
	before, _ := os.ReadFile(conf)
	ok = false
	b := CacheZone{Key: "neuf.example.org", Domain: "neuf.example.org", SizeMiB: 256, Token: cacheTokenB}
	if code, err := h.Cache([]string{"zones"}, cacheZonesInput(b)); code == 0 || err == nil {
		t.Fatal("refus de nginx -t non rendu")
	}
	if after, _ := os.ReadFile(conf); string(after) != string(before) {
		t.Errorf("fichier non remis :\n%s", after)
	}
	if st, _ := os.Stat(conf); st.Mode().Perm() != 0o600 {
		t.Errorf("fichier remis en %v", st.Mode().Perm())
	}
	if _, err := os.Lstat(filepath.Join(root, CacheRoot, "neuf.example.org")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("dossier créé gardé : %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, CacheRoot, "www.example.com")); err != nil {
		t.Errorf("dossier d'un site resté dans le fichier remis retiré : %v", err)
	}
}

// Dossiers communs : jamais un lien, toujours à root, jamais modifiables par d'autres.
func TestCacheRootDirsRefused(t *testing.T) {
	zone := CacheZoneLine(CacheZone{Key: "a.fr", Domain: "a.fr", SizeMiB: 256, Token: cacheTokenA})
	for name, prepare := range map[string]func(root string, owners map[string][2]int){
		"lien": func(root string, _ map[string][2]int) {
			os.MkdirAll(filepath.Join(root, "ailleurs"), 0o755)
			os.MkdirAll(filepath.Join(root, CacheParentDir), 0o755)
			os.Symlink(filepath.Join(root, "ailleurs"), filepath.Join(root, CacheRoot))
		},
		"modifiable par d'autres": func(root string, _ map[string][2]int) {
			os.MkdirAll(filepath.Join(root, CacheParentDir), 0o755)
			os.Chmod(filepath.Join(root, CacheParentDir), 0o777)
		},
		"autre propriétaire": func(root string, owners map[string][2]int) {
			os.MkdirAll(filepath.Join(root, CacheParentDir), 0o755)
			owners[CacheParentDir] = [2]int{33, 33}
		},
	} {
		ok := true
		h, root, owners, tests := cacheHost(t, &ok)
		prepare(root, owners)
		if code, err := h.Cache([]string{"zones"}, strings.NewReader(zone)); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%s : zones %d %v, refus attendu", name, code, err)
		}
		if code, err := h.Cache([]string{"purge", "a.fr"}, nil); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%s : purge %d %v, refus attendu", name, code, err)
		}
		if *tests != 0 {
			t.Errorf("%s : nginx -t lancé", name)
		}
	}
}

// Fichier d'une clé : disposition levels=1:2 de nginx (dernier caractère du MD5, puis les deux
// précédents).
func TestCacheFile(t *testing.T) {
	key := "httpswww.example.com/a?b=1"
	sum := md5.Sum([]byte(key))
	h := hex.EncodeToString(sum[:])
	if got, want := CacheFile(key), h[31:]+"/"+h[29:31]+"/"+h; got != want {
		t.Errorf("CacheFile = %q, %q attendu", got, want)
	}
}

// Purge : une page (clé « https<hôte><chemin> »), ou toute la zone (dossier gardé) ; zone absente :
// rien à faire ; un lien posé dans la zone ne fait rien retirer ailleurs.
func TestCachePurge(t *testing.T) {
	ok := true
	h, root, _, tests := cacheHost(t, &ok)
	zone := filepath.Join(root, CacheRoot, "www.example.com")
	put := func(rel string) string {
		p := filepath.Join(zone, rel)
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte("page"), 0o600)
		return p
	}
	if code, err := h.Cache([]string{"purge", "www.example.com"}, nil); code != 0 || err != nil {
		t.Fatalf("zone absente : %d %v", code, err)
	}
	page := put(CacheFile("httpswww.example.com/blog/"))
	other := put(CacheFile("httpswww.example.com/"))
	if code, err := h.Cache([]string{"purge", "www.example.com", "www.example.com", "/blog/"}, nil); code != 0 || err != nil {
		t.Fatalf("purge d'une page : %d %v", code, err)
	}
	if _, err := os.Stat(page); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("page gardée : %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("autre page retirée : %v", err)
	}
	if code, err := h.Cache([]string{"purge", "www.example.com", "www.example.com", "/absente"}, nil); code != 0 || err != nil {
		t.Errorf("page absente : %d %v", code, err)
	}
	// Lien posé par www-data à la place d'un dossier intermédiaire, vers un fichier de root.
	outside := filepath.Join(root, "etc/important")
	os.MkdirAll(filepath.Join(outside, "bc"), 0o755)
	key := "httpswww.example.com/piege"
	f := CacheFile(key)
	target := filepath.Join(outside, f[2:])
	os.MkdirAll(filepath.Dir(target), 0o755)
	os.WriteFile(target, []byte("root"), 0o644)
	os.RemoveAll(filepath.Join(zone, f[:1]))
	os.Symlink(outside, filepath.Join(zone, f[:1]))
	h.Cache([]string{"purge", "www.example.com", "www.example.com", "/piege"}, nil)
	if _, err := os.Stat(target); err != nil {
		t.Errorf("fichier hors de la zone retiré par un lien : %v", err)
	}
	if code, err := h.Cache([]string{"purge", "www.example.com"}, nil); code != 0 || err != nil {
		t.Fatalf("purge de la zone : %d %v", code, err)
	}
	if entries, err := os.ReadDir(zone); err != nil || len(entries) != 0 {
		t.Errorf("zone après purge : %v %v (dossier vide attendu)", entries, err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("purge de la zone : fichier hors de la zone retiré : %v", err)
	}
	for _, args := range [][]string{
		{"purge", "../etc"},
		{"purge", "www.example.com", "www.example.com", "blog"},
		{"purge", "www.example.com", "www.example.com", "/a b"},
		{"purge", "www.example.com", "-x", "/a"},
	} {
		if code, err := h.Cache(args, nil); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%v : %d %v, refus attendu", args, code, err)
		}
	}
	if *tests != 0 {
		t.Errorf("nginx -t lancé par une purge")
	}
}

// Contrôle des vhosts : fastcgi_cache et la purge limités à la zone du site, en toutes lettres.
func TestVhostCacheZone(t *testing.T) {
	r := testRules() // www.example.com
	own := CacheZoneName("www.example.com")
	for _, d := range []string{
		"fastcgi_cache " + own + ";",
		"fastcgi_cache off;",
		"location / { fastcgi_cache " + own + "; fastcgi_cache_key \"$scheme$host$request_uri\"; fastcgi_cache_valid 200 1m; }",
		"location ~ ^/x(/.*)$ { fastcgi_cache_purge " + own + " \"https$host$1\"; }",
		"location /p { fastcgi_cache_purge on from 127.0.0.1; }",
		"proxy_cache off;",
		// Cache d'un reverse proxy tenu par un module (G-483) : la zone du site, et elle seule.
		"proxy_cache " + own + ";",
		"location ~ ^/static(/|$) { proxy_cache " + own + "; proxy_cache_key \"$scheme$host$request_uri\"; proxy_cache_valid 200 301 308 1h; proxy_cache_bypass $http_upgrade; }",
	} {
		if err := checkVhost([]byte(in(d)), r); err != nil {
			t.Errorf("%q refusé : %v", d, err)
		}
	}
	for _, d := range []string{
		"fastcgi_cache " + CacheZoneName("shop.example.org") + ";",
		"fastcgi_cache $zone;",
		"fastcgi_cache w3cache_www_example_com_x;",
		"fastcgi_cache " + own + " extra;",
		"fastcgi_cache;",
		"fastcgi_cache_purge " + CacheZoneName("shop.example.org") + " \"https$host$1\";",
		"proxy_cache " + CacheZoneName("shop.example.org") + ";",
		"proxy_cache $zone;",
		"proxy_cache " + own + "_x;",
		"proxy_cache " + own + " extra;",
		"proxy_cache;",
		"proxy_cache_purge " + own + " k;",
		"proxy_cache_path /var/cache/nginx/w3panel/x keys_zone=" + own + ":2m;",
		"scgi_cache " + own + ";",
		"uwsgi_cache_purge " + own + " k;",
	} {
		if err := checkVhost([]byte(in(d)), r); !errors.Is(err, ErrRefused) {
			t.Errorf("%q accepté (%v)", d, err)
		}
	}
	panel := vhostRules{panelCert: true}
	if err := checkVhost([]byte(in("fastcgi_cache "+own+";")), panel); !errors.Is(err, ErrRefused) {
		t.Errorf("zone d'un site acceptée dans le vhost du panneau : %v", err)
	}
	if err := checkVhost([]byte(in("proxy_cache "+own+";")), panel); !errors.Is(err, ErrRefused) {
		t.Errorf("zone d'un site acceptée par proxy_cache dans le vhost du panneau : %v", err)
	}
	if err := checkVhost([]byte(in("fastcgi_cache off;")), panel); err != nil {
		t.Errorf("fastcgi_cache off refusé dans le vhost du panneau : %v", err)
	}
}
