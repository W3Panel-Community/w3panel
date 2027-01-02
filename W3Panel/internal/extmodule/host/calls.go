package host

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"w3panel/internal/account"
	"w3panel/internal/alerts"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/siteusers"
	"w3panel/internal/sqlserver"
	"w3panel/internal/store"
)

func (c *call) server() (any, error) { return c.h.Server(c.r.Context()), nil }

func (c *call) php() (any, error) {
	list, err := c.h.PHP(c.r.Context())
	if list == nil {
		list = []PHPVersion{}
	}
	return list, err
}

// sqlServers : serveurs SQL actifs, un par famille ; ni hôte, ni compte.
func (c *call) sqlServers() (any, error) {
	list, err := c.h.SQLServers(c.r.Context())
	if err != nil {
		return nil, err
	}
	out := []map[string]string{}
	for _, s := range list {
		if s.Active {
			engine := "mysql"
			if sqlserver.Family(s.Engine) == sqlserver.FamilyPostgreSQL {
				engine = "postgresql"
			}
			out = append(out, map[string]string{"engine": engine, "version": s.Version})
		}
	}
	return out, nil
}

// clients : pendant la requête, ou dans la tâche, d'un administrateur.
func (c *call) clients() (any, error) {
	if c.job != nil {
		if c.role != account.RoleAdmin {
			return nil, refuse(http.StatusForbidden, codeDenied, "administrators only")
		}
	} else if r, err := c.request(); err != nil {
		return nil, err
	} else if !r.User.IsAdmin() {
		return nil, refuse(http.StatusForbidden, codeDenied, "administrators only")
	}
	list, err := account.Clients(c.r.Context(), c.h.DB)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, cl := range list {
		out = append(out, map[string]any{"id": cl.ID, "name": cl.UserName, "email": cl.Email})
	}
	return out, nil
}

const (
	fetchTimeout = 10 * time.Second
	maxFetch     = 1 << 20
)

// fetch : GET HTTPS vers un hôte approuvé, sans en-tête du module ni redirection suivie.
func (c *call) fetch() (any, error) {
	var in struct{ URL string }
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	u, err := url.Parse(in.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || (u.Port() != "" && u.Port() != "443") {
		return nil, refuse(http.StatusBadRequest, codeInvalid, "https address expected")
	}
	if !slices.Contains(c.module.FetchHosts, strings.ToLower(u.Hostname())) {
		return nil, refuse(http.StatusForbidden, codeHost, "host %q not approved", u.Hostname())
	}
	ctx, cancel := context.WithTimeout(c.r.Context(), fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "W3Panel")
	client := *c.h.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		c.h.Log.Warn("module externe : téléchargement", "module", c.peer.Module, "hôte", u.Hostname(), "erreur", err)
		return nil, refuse(http.StatusBadGateway, codeUnavailable, "%s does not answer", u.Hostname())
	}
	defer resp.Body.Close()
	kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode == http.StatusOK && !strings.HasPrefix(kind, "text/") && kind != "application/json" && !strings.HasSuffix(kind, "+json") {
		return nil, refuse(http.StatusBadGateway, codeUnavailable, "JSON or text expected, %q received", kind)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxFetch+1))
	if err != nil {
		return nil, refuse(http.StatusBadGateway, codeUnavailable, "%s: incomplete answer", u.Hostname())
	}
	if len(b) > maxFetch {
		return nil, refuse(http.StatusBadGateway, codeTooLarge, "answer larger than %d bytes", maxFetch)
	}
	if !utf8.Valid(b) {
		return nil, refuse(http.StatusBadGateway, codeUnavailable, "the answer is not UTF-8 text")
	}
	return map[string]any{"status": resp.StatusCode, "contentType": kind, "body": string(b)}, nil
}

var auditNameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,39}$`)

// audit : événement EXT_<ID>_<NOM> au nom de l'utilisateur de la requête ou de la tâche.
func (c *call) audit() (any, error) {
	var in struct {
		Name string
		Data json.RawMessage
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	data := map[string]any{}
	if !auditNameRe.MatchString(in.Name) || len(in.Data) > 4<<10 || (len(in.Data) > 0 && json.Unmarshal(in.Data, &data) != nil) {
		return nil, refuse(http.StatusBadRequest, codeInvalid, "invalid name, or data that is not an object of 4 KiB at most")
	}
	j := c.job
	if j == nil {
		r, err := c.request()
		if err != nil {
			return nil, err
		}
		j = &liveJob{userName: r.User.UserName, userRole: r.User.Role, ip: r.IP, agent: r.UserAgent}
	}
	c.h.record(j, "EXT_"+strings.ToUpper(c.peer.Module)+"_"+in.Name, data)
	return struct{}{}, nil
}

// siteRequest lit le site demandé : site PHP depuis un modèle nommé dans le manifeste.
func (c *call) siteRequest() (*sitecreate.Request, error) {
	var in struct {
		DomainName, SiteUser, PHPVersion, VhostTemplate string
		Login                                           struct{ SSHKeys, Password, FTPPassword string }
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	mf, err := c.h.Modules.Manifest(c.peer.Module)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(mf.VhostTemplates, in.VhostTemplate) {
		return nil, refuse(http.StatusForbidden, codeDenied, "vhost template %q not in the manifest", in.VhostTemplate)
	}
	return &sitecreate.Request{Type: site.TypePHP, DomainName: in.DomainName, SiteUser: in.SiteUser, Application: in.VhostTemplate, AnyTemplate: true,
		PHPVersion: in.PHPVersion, Login: siteusers.LoginInput{SSHKeys: in.Login.SSHKeys, Password: in.Login.Password, FTPPassword: in.Login.FTPPassword}}, nil
}

// siteFields : refus par champ, traduits.
func (h *Host) siteFields(locale string, v sitecreate.Violations) map[string][]string {
	out := map[string][]string{}
	for field, msgs := range v {
		for _, m := range msgs {
			out[field] = append(out[field], h.Translate(locale, m))
		}
	}
	return out
}

// checkSite : POST /v1/sites/check. Contrôles de la création sans rien créer, pendant l'action de
// l'utilisateur : ses erreurs reviennent sous les champs, avant toute tâche. La création les refait.
func (c *call) checkSite() (any, error) {
	r, err := c.action()
	if err != nil {
		return nil, err
	}
	req, err := c.siteRequest()
	if err != nil {
		return nil, err
	}
	v, err := c.h.Creator().Validate(c.r.Context(), req)
	if err != nil {
		return nil, err
	}
	return map[string]any{"fields": c.h.siteFields(r.Locale, v)}, nil
}

// createSite : POST /v1/sites, par la création ordinaire et ses contrôles.
func (c *call) createSite() (any, error) {
	h, j := c.h, c.job
	req, err := c.siteRequest()
	if err != nil {
		return nil, err
	}
	if !j.op.TryLock() {
		return nil, refuse(http.StatusConflict, codeInvalid, "another call of this job is in progress")
	}
	defer j.op.Unlock()
	// Le contexte est celui de la tâche : un module qui coupe la connexion n'arrête pas la
	// création à mi-chemin ; la fin de la tâche, si.
	ctx, cr := j.ctx, h.Creator()
	if ctx.Err() != nil {
		return nil, refuse(http.StatusConflict, codeJobRequired, "the job is no longer running")
	}
	v, err := cr.Validate(ctx, req)
	if err != nil {
		return nil, err
	}
	refused := func(v sitecreate.Violations) error {
		e := refuse(http.StatusUnprocessableEntity, codeInvalid, "the site cannot be created")
		e.fields = h.siteFields(j.locale, v)
		return e
	}
	if len(v) > 0 {
		return nil, refused(v)
	}
	// Ligne écrite avant : un arrêt brutal du panneau pendant la création ne laisse pas un site
	// que rien ne rattache à la tâche.
	keep := context.WithoutCancel(ctx)
	res, err := h.DB.ExecContext(keep, `INSERT INTO w3panel_extmodule_site (module, job_id, domain_name, site_user, created_at) VALUES (?, ?, ?, ?, ?)`,
		j.module, j.id, req.DomainName, req.SiteUser, store.FormatTime(h.Now()))
	if err != nil {
		return nil, err
	}
	row, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	id, err := cr.Create(ctx, req)
	if err != nil {
		// Create ne rend jamais d'erreur une fois le site enregistré : un site de ce nom est celui
		// d'une autre création, passée pendant l'attente du verrou. La ligne est effacée sans
		// condition : gardée, la fin de la tâche supprimerait ce site (ARC2-136).
		if _, derr := h.DB.ExecContext(keep, `DELETE FROM w3panel_extmodule_site WHERE id = ?`, row); derr != nil {
			h.Log.Error("module externe : site non créé", "tâche", j.id, "erreur", derr)
		}
		if errors.Is(err, sitecreate.ErrTaken) {
			v, verr := cr.Validate(keep, req) // champs pris, pour le formulaire du module
			if verr != nil {
				v = nil
			}
			return nil, refused(v)
		}
		return nil, err
	}
	if _, err := h.DB.ExecContext(keep, `UPDATE w3panel_extmodule_site SET site_id = ? WHERE id = ?`, id, row); err != nil {
		return nil, err
	}
	h.record(j, "EXTMODULE_SITE_CREATE", map[string]any{"module": j.module, "job": j.id, "site": req.DomainName, "siteUser": req.SiteUser,
		"vhostTemplateName": req.Application, "phpVersion": req.PHPVersion})
	s, err := site.Repo{DB: h.DB}.ByID(keep, id)
	if err != nil {
		return nil, err
	}
	if s == nil { // supprimé à l'instant par quelqu'un d'autre
		return nil, refuse(http.StatusNotFound, codeNotFound, "site removed")
	}
	if err := h.adopt(j, s, req.PHPVersion); err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "domainName": s.DomainName, "siteUser": s.User, "phpVersion": req.PHPVersion,
		"home": "/home/" + s.User, "directory": j.sites[id].dir(), "rootDirectory": "htdocs/" + s.RootDirectory}, nil
}

// FetchClient : client de net.fetch. Un hôte approuvé qui mènerait à une adresse privée ou locale
// est refusé à la connexion, après la résolution DNS.
func FetchClient() *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !alerts.PublicAddr(ap.Addr()) {
			return alerts.ErrForbiddenAddress
		}
		return nil
	}}
	return &http.Client{Transport: &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second, IdleConnTimeout: 30 * time.Second}}
}
