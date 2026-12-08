package sitesecurity

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"w3panel/internal/system"
)

// Sources des plages de Cloudflare et fichiers de nginx écrits à partir d'elles
// (cloudflare:update:ips).
const (
	CloudflareIPv4URL = "https://www.cloudflare.com/ips-v4"
	CloudflareIPv6URL = "https://www.cloudflare.com/ips-v6"
	// CloudflareFile : liste « allow <plage>; » puis « deny all; ». Source des plages pour le
	// panneau (Ranges, Ready) ; incluse par les vhosts « Cloudflare seulement » écrits avant la
	// 0.4.16, que w3panel-setup convertit.
	CloudflareFile = "/etc/nginx/cloudflare/ips"
	// RealIPFileName : « set_real_ip_from <plage>; » puis « real_ip_header CF-Connecting-IP; »,
	// inclus dans le contexte http (/etc/nginx/conf.d/w3panel.conf) : derrière le proxy de
	// Cloudflare, l'adresse du visiteur devient $remote_addr pour tous les sites (L237).
	RealIPFileName = "realip.conf"
	// GeoFileName : « <plage> 1; », inclus dans le bloc geo de $wpanel_cloudflare (connexion
	// venue de Cloudflare, sur $realip_remote_addr) des sites « Cloudflare seulement ».
	GeoFileName = "geo-ranges"
)

// Cloudflare met à jour les plages de Cloudflare connues de nginx.
type Cloudflare struct {
	Run  system.Runner
	HTTP *http.Client // nil : délai de 10 s, TLS vérifié (le PHP ne vérifiait pas le certificat)
	URLs []string     // nil : IPv4 puis IPv6
	File string       // vide : CloudflareFile ; les deux autres fichiers sont dans le même dossier
	// AfterUpdate, s'il est défini, est appelé quand les plages ont changé, après le
	// rechargement de nginx, avec les plages d'avant (filtrage du pare-feu réseau, G-107).
	AfterUpdate func(ctx context.Context, previous []netip.Prefix) error
}

// RealIPContent : contenu du fichier realip.conf pour ces plages (sans fin de ligne finale,
// ajoutée par system.EchoContent).
func RealIPContent(ranges []string) string {
	var b strings.Builder
	for _, r := range ranges {
		b.WriteString("set_real_ip_from " + r + ";\n")
	}
	b.WriteString("real_ip_header CF-Connecting-IP;")
	return b.String()
}

// GeoContent : contenu du fichier geo-ranges pour ces plages.
func GeoContent(ranges []string) string {
	var b strings.Builder
	for _, r := range ranges {
		b.WriteString(r + " 1;\n")
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// Plages les plus larges acceptées (AM-18) : celles de Cloudflare vont jusqu'à /12 en IPv4 et
// /29 en IPv6 ; une plage plus large (0.0.0.0/0…) ouvrirait « Cloudflare seulement » à tous.
const (
	minCloudflareBitsV4 = 8
	minCloudflareBitsV6 = 16
)

// fetch lit une liste : chaque ligne doit être une plage CIDR ou une adresse valide, et la
// réponse doit être un 200 avec au moins une plage, sinon la mise à jour entière échoue (AM-18 :
// le PHP ignorait une réponse non 200 ou vide, et la liste d'une seule famille d'adresses était
// alors écrite comme complète).
func (c *Cloudflare) fetch(ctx context.Context, url string) ([]string, error) {
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Cloudflare IP list %s: HTTP %d", url, resp.StatusCode)
	}
	var out []string
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 1<<20))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			if a, aerr := netip.ParseAddr(line); aerr == nil && a.Zone() == "" {
				out = append(out, a.String())
				continue
			}
			return nil, fmt.Errorf("IP \"%s\" is not valid.", line)
		}
		if (p.Addr().Is4() && p.Bits() < minCloudflareBitsV4) || (!p.Addr().Is4() && p.Bits() < minCloudflareBitsV6) {
			return nil, fmt.Errorf("IP range \"%s\" is too wide.", line)
		}
		out = append(out, p.String())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("Cloudflare IP list %s is empty.", url)
	}
	return out, nil
}

// file renvoie le fichier des adresses (CloudflareFile par défaut).
func (c *Cloudflare) file() string {
	if c.File == "" {
		return CloudflareFile
	}
	return c.File
}

// Ready indique si le fichier des adresses restreint vraiment le trafic : au moins une règle
// « allow » et une règle « deny all; ». Un fichier vide ou absent ne restreint rien
// (G-063).
func (c *Cloudflare) Ready() bool {
	b, err := os.ReadFile(c.file())
	if err != nil {
		return false
	}
	var allow, deny bool
	for _, line := range strings.Split(string(b), "\n") {
		switch line = strings.TrimSpace(line); {
		case strings.HasPrefix(line, "allow ") && strings.HasSuffix(line, ";"):
			allow = true
		case line == "deny all;":
			deny = true
		}
	}
	return allow && deny
}

// Ranges : plages de Cloudflare du fichier (lignes « allow <plage>; ») ; fichier absent ou
// illisible : aucune.
func (c *Cloudflare) Ranges() []netip.Prefix {
	b, err := os.ReadFile(c.file())
	if err != nil {
		return nil
	}
	var values []string
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "allow "); ok {
			values = append(values, strings.TrimSuffix(v, ";"))
		}
	}
	return parseRanges(values)
}

// RangesCache garde les plages lues par Source pendant TTL (C3 : le panneau les consulte à
// chaque requête pour l'adresse du visiteur ; le fichier change au plus une fois par jour).
// Sûr entre goroutines.
type RangesCache struct {
	Source func() []netip.Prefix
	TTL    time.Duration
	Now    func() time.Time // nil : time.Now

	mu     sync.Mutex
	at     time.Time
	ranges []netip.Prefix
}

// Ranges : plages gardées, relues par Source après TTL.
func (c *RangesCache) Ranges() []netip.Prefix {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if t := now(); c.at.IsZero() || t.Sub(c.at) >= c.TTL || t.Before(c.at) {
		c.ranges, c.at = c.Source(), t
	}
	return c.ranges
}

// parseRanges : plages ou adresses lisibles parmi values (les autres ignorées).
func parseRanges(values []string) []netip.Prefix {
	var out []netip.Prefix
	for _, v := range values {
		if p, err := netip.ParsePrefix(v); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(v); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// Update : télécharge les plages, écrit la liste (« allow <plage>; » par ligne puis
// « deny all; »), realip.conf et geo-ranges, contrôle nginx (anciens fichiers remis si le
// contrôle échoue) et recharge nginx ; puis AfterUpdate si les plages ont changé. Tout ou rien
// (AM-18) : si une des listes ne répond pas 200 ou est vide, rien n'est écrit et l'erreur est
// renvoyée (les plages en place restent).
func (c *Cloudflare) Update(ctx context.Context) (bool, error) {
	urls := c.URLs
	if urls == nil {
		urls = []string{CloudflareIPv4URL, CloudflareIPv6URL}
	}
	var ips []string
	for _, u := range urls {
		got, err := c.fetch(ctx, u)
		if err != nil {
			return false, err
		}
		ips = append(ips, got...)
	}
	if len(ips) == 0 {
		return false, nil
	}
	previous := c.Ranges()
	var list strings.Builder
	for _, ip := range ips {
		list.WriteString("allow " + ip + ";\n")
	}
	list.WriteString("deny all;")
	dir := path.Dir(c.file())
	files := []struct {
		path, content string
	}{
		{c.file(), list.String()},
		{path.Join(dir, RealIPFileName), RealIPContent(ips)},
		{path.Join(dir, GeoFileName), GeoContent(ips)},
	}
	type saved struct {
		content []byte
		existed bool
	}
	olds := make([]saved, len(files))
	for i, f := range files {
		b, err := os.ReadFile(f.path)
		olds[i] = saved{b, err == nil}
	}
	write := func(ctx context.Context, file string, content []byte) error {
		return system.WriteFile(ctx, c.Run, system.File{Path: file, Content: content, Mode: "644", Owner: "root", Group: "root", As: system.AsRoot})
	}
	// Retour arrière avec un contexte non annulable : un fichier sur trois remis laisserait
	// nginx sur une configuration mêlée.
	restore := func(cause error, upTo int) error {
		undo, cancel := system.UndoContext(ctx)
		defer cancel()
		for i := 0; i <= upTo && i < len(files); i++ {
			var err error
			if olds[i].existed {
				err = write(undo, files[i].path, olds[i].content)
			} else if rm, rerr := system.Remove(files[i].path, false, system.AsRoot); rerr == nil {
				_, err = c.Run.Run(undo, rm)
			}
			if err != nil {
				cause = errors.Join(cause, err)
			}
		}
		return cause
	}
	// AM-22 : une seule séquence « écrire, nginx -t, recharger » à la fois, tous processus
	// confondus ; le verrou est rendu avant de prévenir le pare-feu réseau.
	apply := func() (bool, error) {
		ctx, unlock, err := system.LockNginx(ctx)
		if err != nil {
			return false, err
		}
		defer unlock()
		for i, f := range files {
			b, err := os.ReadFile(f.path) // relu sous le verrou : état que le retour arrière remet
			olds[i] = saved{b, err == nil}
		}
		for i, f := range files {
			if err := write(ctx, f.path, system.EchoContent(f.content)); err != nil {
				return false, restore(err, i)
			}
		}
		if _, err := c.Run.Run(ctx, system.NginxTest()); err != nil {
			return false, restore(err, len(files))
		}
		reload, _ := system.ServiceReload("nginx")
		if _, err := c.Run.Run(ctx, reload); err != nil {
			return true, err
		}
		return true, nil
	}
	if written, err := apply(); err != nil {
		return written, err
	}
	if c.AfterUpdate != nil && !samePrefixes(previous, parseRanges(ips)) {
		if err := c.AfterUpdate(ctx, previous); err != nil {
			return true, fmt.Errorf("pare-feu réseau : %w", err)
		}
	}
	return true, nil
}

// samePrefixes : mêmes plages, dans le même ordre.
func samePrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// UpdatedAt : date d'écriture du fichier des plages (dernière mise à jour qui les a changées) ;
// heure zéro si le fichier est absent.
func (c *Cloudflare) UpdatedAt() time.Time {
	st, err := os.Stat(c.file())
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}
