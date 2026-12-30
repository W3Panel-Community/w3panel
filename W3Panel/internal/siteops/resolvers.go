package siteops

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/vhost"
)

// ResolvConf : fichier des serveurs DNS de la machine.
const ResolvConf = "/etc/resolv.conf"

// maxResolvers : nombre de serveurs gardés (resolv.conf n'en lit pas plus de trois).
const maxResolvers = 3

// ParseResolvers lit les lignes « nameserver » d'un resolv.conf et les rend sous la forme de
// la directive resolver de nginx (IPv6 entre crochets). Adresses illisibles et adresses avec
// zone (« fe80::1%eth0 », que nginx ne lit pas) ignorées.
func ParseResolvers(content string) []string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil || a.Zone() != "" {
			continue
		}
		v := a.String()
		if a.Is6() {
			v = "[" + v + "]"
		}
		if out = append(out, v); len(out) == maxResolvers {
			break
		}
	}
	return out
}

// resolvers : serveurs DNS donnés au rendu des vhosts (proxy inverse vers un nom d'hôte, G-218).
// o.Resolvers les remplace dans les tests ; fichier illisible : aucun (forme statique gardée).
func (o *Ops) resolvers() []string {
	if o.Resolvers != nil {
		return o.Resolvers()
	}
	b, err := os.ReadFile(ResolvConf)
	if err != nil {
		return nil
	}
	return ParseResolvers(string(b))
}

// NameServers : voir resolvers (création d'un site, qui assemble son rendu elle-même).
func (o *Ops) NameServers() []string { return o.resolvers() }

// SyncReverseProxies réapplique le vhost des sites en proxy inverse dont le rendu a changé :
// à la mise à jour vers G-218, ceux qui visent un nom d'hôte passent à la forme résolue à
// chaque requête (wpanelctl site:reverse-proxy:sync, lancée par w3panel-setup). Un vhost à
// jour n'est pas touché. Un échec (vhost refusé par nginx) laisse ce site tel quel et n'arrête
// pas les autres. Rend les domaines réappliqués.
func (o *Ops) SyncReverseProxies(ctx context.Context) ([]string, error) {
	domains, err := queryColumn(ctx, o.DB, `SELECT domain_name FROM site WHERE type = ? ORDER BY domain_name`, site.TypeReverseProxy)
	if err != nil {
		return nil, err
	}
	var done []string
	var errs []error
	repo := site.Repo{DB: o.DB}
	for _, d := range domains {
		s, err := repo.ByDomain(ctx, d)
		if err != nil || s == nil {
			if err != nil {
				errs = append(errs, err)
			}
			continue
		}
		changed, err := o.syncReverseProxy(ctx, s)
		switch {
		case errors.Is(err, sitelock.ErrGone): // supprimé entre-temps
		case err != nil:
			errs = append(errs, fmt.Errorf("%s : %w", d, err))
		case changed:
			done = append(done, d)
		}
	}
	return done, errors.Join(errs...)
}

// syncReverseProxy : un site de SyncReverseProxies, sous son verrou (ARC2-043) ; changed : son
// vhost a été réappliqué.
func (o *Ops) syncReverseProxy(ctx context.Context, s *site.Site) (changed bool, err error) {
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s)
	if err != nil {
		return false, err
	}
	defer unlock()
	vs, err := o.VhostSite(ctx, s)
	if err != nil {
		return false, err
	}
	current, _ := os.ReadFile(o.VhostFile(s.FileKey()))
	if strings.TrimRight(string(current), "\n") == strings.TrimRight(vhost.Render(s.VhostTemplate, vs), "\n") {
		return false, nil
	}
	return true, o.ApplyVhost(ctx, s, vs)
}
