package panel

// Informations du site, Node.js et Redis prêtés au point d'entrée d'un module (module MCP,
// G-426) : mêmes services que l'onglet Paramètres du site, ouvert dans le panneau à tous ceux
// qui ont accès au site ; rien de plus. Les versions de PHP et de Python sont lues seulement
// (décisions D2 et D3 du 7 déc. 2026) ; la limite de Redis reste à l'administrateur.

import (
	"context"
	"errors"
	"slices"
	"strings"

	"w3panel/internal/module"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/siteredis"
	"w3panel/internal/web"
)

type siteSettings struct {
	h *endpointHost
	s module.SiteRef
}

func (h *endpointHost) Settings(s module.SiteRef, _ module.UserRef) (module.SiteSettings, error) {
	// Onglet Paramètres : toute personne qui a accès au site (Access l'a vérifié).
	return &siteSettings{h: h, s: s}, nil
}

// nodejsVersions : versions de Node.js proposées par le panneau (12 à 26).
func nodejsVersions() []string {
	out := make([]string, 0, len(site.NodejsVersions))
	for _, v := range site.NodejsVersions {
		out = append(out, v[0])
	}
	return out
}

func (st *siteSettings) Info(ctx context.Context) (module.SiteInfo, error) {
	s, err := st.h.moduleSite(ctx, st.s)
	if err != nil {
		return module.SiteInfo{}, err
	}
	p := st.h.p
	info := module.SiteInfo{Type: s.Type, Domain: s.DomainName, Aliases: []string{}, RootDirectory: s.RootDirectory, Suspended: s.Suspended}
	aliases, err := p.siteOperations().Aliases(ctx, s)
	if err != nil {
		return module.SiteInfo{}, err
	}
	for _, a := range aliases {
		info.Aliases = append(info.Aliases, a.Name)
	}
	repo := site.Repo{DB: p.DB}
	switch s.Type {
	case site.TypePHP:
		ph, err := repo.PHPSettingsOf(ctx, s.ID)
		if err != nil {
			return module.SiteInfo{}, err
		}
		if ph != nil {
			info.PHPVersion, info.NodejsVersion = ph.PHPVersion, ph.NodejsVersion
		}
		info.PHPVersions = site.PHPVersions(p.PHPDir)
		info.NodejsVersions = nodejsVersions()
	case site.TypeNodejs:
		n, err := repo.NodejsSettingsOf(ctx, s.ID)
		if err != nil {
			return module.SiteInfo{}, err
		}
		if n != nil {
			info.NodejsVersion = n.Version
		}
		info.NodejsVersions = nodejsVersions()
	case site.TypePython:
		py, err := repo.PythonSettingsOf(ctx, s.ID)
		if err != nil {
			return module.SiteInfo{}, err
		}
		if py != nil {
			info.PythonVersion = py.Version
		}
		info.PythonVersions = site.PythonVersions(p.BinDir)
	}
	svc := p.siteRedis()
	r, err := svc.Get(ctx, s.ID)
	if err != nil {
		return module.SiteInfo{}, err
	}
	limit, _, err := svc.Limit(ctx, s.ID)
	if err != nil {
		return module.SiteInfo{}, err
	}
	info.Redis = module.RedisInfo{Enabled: r.Enabled, Running: r.Enabled && svc.Running(ctx, siteredis.Unit(s.User)),
		MaxMemoryMB: limit, Socket: siteredis.Socket(s.User)}
	return info, nil
}

// SetNodejsVersion : comme les cartes Node.js de l'onglet Paramètres (savePHPNodejs,
// saveNodejs) : seulement une version de la liste ; « aucun Node.js » (retrait de ~/.nvm) n'est
// pas proposé par ce chemin. Site Node.js : mode d'écoute et port inchangés.
func (st *siteSettings) SetNodejsVersion(ctx context.Context, version string) (string, error) {
	if !slices.Contains(nodejsVersions(), version) {
		return "", actionErr(module.ActionInvalid, "version: one of "+strings.Join(nodejsVersions(), ", ")+".")
	}
	s, err := st.h.moduleSite(ctx, st.s)
	if err != nil {
		return "", err
	}
	p := st.h.p
	repo := site.Repo{DB: p.DB}
	fail := func(err error) error {
		web.LoggerFrom(ctx).Error("module : version de Node.js non changée", "site", s.DomainName, "version", version, "erreur", err)
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return actionErr(module.ActionFailed, "The installation of Node.js was stopped before its end: the version was not changed.")
		}
		return actionErr(module.ActionFailed, "The installation of Node.js failed: the version was not changed.")
	}
	switch s.Type {
	case site.TypePHP:
		cur, err := repo.PHPSettingsOf(ctx, s.ID)
		if err != nil {
			return "", err
		}
		if cur == nil {
			return "", actionErr(module.ActionFailed, "The PHP settings of the site are missing.")
		}
		if err := p.siteOperations().UpdatePHPNodejs(ctx, s, p.ResourcesDir, cur.NodejsVersion, version); err != nil {
			if errors.Is(err, siteops.ErrNodejsVersion) {
				return "", actionErr(module.ActionInvalid, "This Node.js version is not offered.")
			}
			return "", fail(err)
		}
		return cur.NodejsVersion, nil
	case site.TypeNodejs:
		cur, err := repo.NodejsSettingsOf(ctx, s.ID)
		if err != nil {
			return "", err
		}
		if cur == nil {
			return "", actionErr(module.ActionFailed, "The Node.js settings of the site are missing.")
		}
		next := *cur
		next.Version = version
		if err := p.siteOperations().UpdateNodejs(ctx, s, *cur, next); err != nil {
			return "", fail(err)
		}
		return cur.Version, nil
	}
	return "", actionErr(module.ActionInvalid, "Node.js can only be set on a PHP or Node.js site.")
}

// SetRedis : comme la carte Redis de l'onglet Paramètres (saveRedis), limite comprise.
func (st *siteSettings) SetRedis(ctx context.Context, enabled bool) (int, error) {
	s, err := st.h.moduleSite(ctx, st.s)
	if err != nil {
		return 0, err
	}
	svc := st.h.p.siteRedis()
	cur, err := svc.Get(ctx, s.ID)
	if err != nil {
		return 0, err
	}
	switch {
	case enabled:
		err = svc.Enable(ctx, s)
	case cur.Enabled:
		err = svc.Disable(ctx, s)
	}
	if err != nil {
		web.LoggerFrom(ctx).Error("module : Redis du site non changé", "site", s.DomainName, "actif", enabled, "erreur", err)
		return 0, actionErr(module.ActionFailed, "The Redis of the site could not be changed.")
	}
	limit, _, err := svc.Limit(ctx, s.ID)
	if err != nil {
		return 0, err
	}
	return limit, nil
}
