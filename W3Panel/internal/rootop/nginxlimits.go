package rootop

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
)

// Connexions de nginx (LP-AUDIT-185 ; onglet Paramètres > Nginx demandé par l'utilisateur le
// 29 nov. 2026) : « nginx limits <connexions> <par visiteur> <par site> ».
//
//   - connexions : worker_connections du nginx.conf de la distribution (seule la valeur de la
//     ligne existante change), et fichiers ouverts à la mesure (worker_rlimit_nofile, contexte
//     principal, par modules-enabled que nginx.conf inclut en tête) ;
//   - par visiteur et par site : limit_conn dans le contexte http (conf.d/w3panel-limits.conf),
//     0 : sans limite.
//
// Valeurs bornées côté root, fichiers écrits par renommage, « nginx -t » ; refusé : tout est
// remis. Le rechargement de nginx revient à l'appelant (sous le verrou de nginx).
const (
	NginxMainConf    = "/etc/nginx/nginx.conf"
	NginxLimitsConf  = "/etc/nginx/conf.d/w3panel-limits.conf"
	NginxRlimitConf  = "/etc/nginx/modules-enabled/99-w3panel-limits.conf"
	NginxMinWorkers  = 256
	NginxMaxWorkers  = 65536
	NginxMinVisitor  = 10
	NginxMaxVisitor  = 100000
	NginxMinSite     = 50
	NginxMaxSite     = 1000000
	nginxRlimitFloor = 16384
)

var (
	nginxWorkersRe = regexp.MustCompile(`(?m)^([ \t]*worker_connections[ \t]+)([0-9]+);`)
	nginxIncludeRe = regexp.MustCompile(`(?m)^[ \t]*include[ \t]+/etc/nginx/modules-enabled/\*\.conf;`)
)

// NginxLimitsContent : contenu de conf.d/w3panel-limits.conf (zones toujours déclarées).
func NginxLimitsContent(visitor, site int) string {
	s := "# Écrit par W3Panel (Paramètres > Nginx, LP-AUDIT-185) : ne pas modifier à la main.\n" +
		"# Connexions simultanées par visiteur (adresse réelle, Cloudflare compris) et par site ;\n" +
		"# au-delà : 429. Un site créé avant la 0.10 (relais interne 8080) compte deux fois.\n" +
		"limit_conn_zone $binary_remote_addr zone=wpanel_visitor:10m;\n" +
		"limit_conn_zone $server_name zone=wpanel_site:10m;\n"
	if visitor > 0 {
		s += fmt.Sprintf("limit_conn wpanel_visitor %d;\n", visitor)
	}
	if site > 0 {
		s += fmt.Sprintf("limit_conn wpanel_site %d;\n", site)
	}
	return s + "limit_conn_status 429;\nlimit_conn_log_level warn;\n"
}

// nginxRlimitContent : fichiers ouverts des processus de nginx pour workers connexions.
func nginxRlimitContent(workers int) string {
	return fmt.Sprintf("# Écrit par W3Panel (Paramètres > Nginx, LP-AUDIT-185) : fichiers ouverts des processus\n"+
		"# de nginx, à la mesure de worker_connections (connexions des visiteurs et des relais).\n"+
		"worker_rlimit_nofile %d;\n", max(nginxRlimitFloor, 4*workers))
}

// nginxLimitValue lit un nombre borné ; 0 accepté si zero.
func nginxLimitValue(name, s string, lo, hi int, zero bool) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || s != strconv.Itoa(n) || ((n < lo || n > hi) && !(zero && n == 0)) {
		if zero {
			return 0, refuse("%s : 0 ou de %d à %d attendu", name, lo, hi)
		}
		return 0, refuse("%s : de %d à %d attendu", name, lo, hi)
	}
	return n, nil
}

// nginxLimits applique les trois valeurs.
func (h *Host) nginxLimits(args []string) (int, error) {
	if len(args) != 3 {
		return CodeRefused, refuse("usage : nginx limits <connexions> <par visiteur> <par site>")
	}
	workers, err := nginxLimitValue("connexions", args[0], NginxMinWorkers, NginxMaxWorkers, false)
	if err != nil {
		return CodeRefused, err
	}
	visitor, err := nginxLimitValue("par visiteur", args[1], NginxMinVisitor, NginxMaxVisitor, true)
	if err != nil {
		return CodeRefused, err
	}
	site, err := nginxLimitValue("par site", args[2], NginxMinSite, NginxMaxSite, true)
	if err != nil {
		return CodeRefused, err
	}
	mainPath := h.fs(NginxMainConf)
	main, err := os.ReadFile(mainPath)
	if err != nil {
		return 1, err
	}
	if len(nginxWorkersRe.FindAllIndex(main, -1)) != 1 {
		return CodeRefused, refuse("%s : une seule ligne worker_connections attendue", NginxMainConf)
	}
	if !nginxIncludeRe.Match(main) {
		return CodeRefused, refuse("%s n'inclut pas /etc/nginx/modules-enabled/*.conf", NginxMainConf)
	}
	next := nginxWorkersRe.ReplaceAll(main, []byte("${1}"+strconv.Itoa(workers)+";"))
	files := []struct {
		path    string
		content []byte
	}{
		{mainPath, next},
		{h.fs(NginxLimitsConf), []byte(NginxLimitsContent(visitor, site))},
		{h.fs(NginxRlimitConf), []byte(nginxRlimitContent(workers))},
	}
	type saved struct {
		path   string
		old    []byte
		absent bool
	}
	var done []saved
	restore := func() {
		for i := len(done) - 1; i >= 0; i-- {
			if done[i].absent {
				os.Remove(done[i].path)
			} else {
				_ = writeFileAtomic(done[i].path, done[i].old)
			}
		}
	}
	for _, f := range files {
		old, rerr := os.ReadFile(f.path)
		s := saved{path: f.path, old: old, absent: errors.Is(rerr, os.ErrNotExist)}
		if rerr != nil && !s.absent {
			restore()
			return 1, rerr
		}
		if err := writeFileAtomic(f.path, f.content); err != nil {
			restore()
			return 1, err
		}
		done = append(done, s)
	}
	code, err := h.Run(progNginx, []string{"-t"}, nil)
	if err != nil || code != 0 {
		restore()
		if err == nil {
			err = fmt.Errorf("configuration refusée par nginx -t : fichiers remis")
		}
		return 1, err
	}
	return 0, nil
}
