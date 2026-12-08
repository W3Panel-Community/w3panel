package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/siteusers"
	"w3panel/internal/store"
	"w3panel/internal/webaccess"
)

// Passage d'un site existant aux droits 640 et 750 depuis l'explorateur de fichiers (G-250,
// demande de l'utilisateur du 25 nov. 2026 : « un bouton dans l'explorateur de fichiers »). Les
// sites créés avant G-239 restent en 770 et 660 après une mise à jour : la conversion se fait à
// la demande, site par site. Le bouton enchaîne ce que font
// « wpanelctl site:single-account:convert » (comptes SSH, SFTP et FTP d'avant retirés, clés
// reprises, masque 027) puis « wpanelctl site:web-access:acl » (nginx par ACL, fichiers en 640
// et dossiers en 750, .ssh et .gnupg en 700). Réservé aux administrateurs, comme les commandes
// (réservées à root). Simulation montrée avant confirmation ; la conversion tourne en
// arrière-plan (jusqu'à une ou deux minutes : copies, attente des processus de nginx, contrôle
// des réponses du site), son résultat est montré une fois dans l'explorateur.

// siteConversionToken : jeton CSRF de la confirmation.
const siteConversionToken = "site-permissions"

// SiteConversionTimeout : durée maximale d'une conversion lancée par le panneau (une copie de
// dossier personnel a jusqu'à siteusers.ConvertTimeout, plus les ACL et le contrôle du site).
const SiteConversionTimeout = siteusers.ConvertTimeout + 15*time.Minute

// siteConversionKind : sorte de l'opération dans w3panel_site_operation (G-261).
const siteConversionKind = "permissions-convert"

// Statuts d'une opération de site.
const (
	siteOpRunning     = "running"
	siteOpSucceeded   = "succeeded"
	siteOpFailed      = "failed"
	siteOpInterrupted = "interrupted"
)

// siteConversionInterrupted : erreur d'une conversion restée « en cours » après un redémarrage
// du panneau (elle se refait sans dommage).
const siteConversionInterrupted = "the panel restarted during the conversion: run it again"

// siteConversions : conversions qui tournent dans ce processus du panneau. Le résultat est gardé
// en base (w3panel_site_operation, G-261) ; une ligne « running » sans conversion ici est
// une conversion interrompue par un redémarrage.
type siteConversions struct {
	mu      sync.Mutex
	running map[string]bool
}

// begin marque la conversion d'un site en cours ; faux si elle l'est déjà.
func (c *siteConversions) begin(domain string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running == nil {
		c.running = map[string]bool{}
	}
	if c.running[domain] {
		return false
	}
	c.running[domain] = true
	return true
}

// end retire la conversion d'un site des conversions en cours.
func (c *siteConversions) end(domain string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.running, domain)
}

// isRunning : la conversion du site tourne dans ce processus.
func (c *siteConversions) isRunning(domain string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running[domain]
}

// conversionStarted enregistre le début d'une conversion (la ligne du site est remise à zéro).
func (p *Panel) conversionStarted(ctx context.Context, s *site.Site, user string) error {
	_, err := p.DB.ExecContext(ctx, `INSERT INTO w3panel_site_operation (site_id, kind, status, lines, error, user_name, created_at, finished_at, dismissed_at)
		VALUES (?, ?, ?, '', '', ?, ?, NULL, NULL)
		ON CONFLICT (site_id, kind) DO UPDATE SET status = excluded.status, lines = '', error = '', user_name = excluded.user_name,
		created_at = excluded.created_at, finished_at = NULL, dismissed_at = NULL`,
		s.ID, siteConversionKind, siteOpRunning, user, store.FormatTime(p.now()))
	return err
}

// conversionFinished enregistre le résultat d'une conversion.
func (p *Panel) conversionFinished(ctx context.Context, s *site.Site, lines []phrase, cause error) error {
	status, msg := siteOpSucceeded, ""
	if cause != nil {
		status, msg = siteOpFailed, cause.Error()
	}
	_, err := p.DB.ExecContext(ctx, `UPDATE w3panel_site_operation SET status = ?, lines = ?, error = ?, finished_at = ? WHERE site_id = ? AND kind = ?`,
		status, encodePhrases(lines), msg, store.FormatTime(p.now()), s.ID, siteConversionKind)
	return err
}

// conversionView : état de la conversion du site pour le bandeau de l'explorateur. En cours :
// montré à tous. Fini : montré aux administrateurs seulement (texte de l'erreur compris), une
// fois, puis marqué vu ; un autre rôle ne le voit ni ne le consomme (LP-AUDIT-161).
func (p *Panel) conversionView(ctx context.Context, s *site.Site, admin bool, view map[string]any) {
	var status, lines, msg string
	err := p.DB.QueryRowContext(ctx, `SELECT status, lines, error FROM w3panel_site_operation WHERE site_id = ? AND kind = ? AND dismissed_at IS NULL`,
		s.ID, siteConversionKind).Scan(&status, &lines, &msg)
	if err != nil {
		return // aucune, déjà vue, ou base illisible : pas de bandeau de résultat
	}
	if status == siteOpRunning {
		if p.conversions.isRunning(s.DomainName) {
			view["running"] = true
			return
		}
		status, msg = siteOpInterrupted, siteConversionInterrupted
		p.DB.ExecContext(ctx, `UPDATE w3panel_site_operation SET status = ?, error = ?, finished_at = ? WHERE site_id = ? AND kind = ? AND status = ?`,
			status, msg, store.FormatTime(p.now()), s.ID, siteConversionKind, siteOpRunning)
	}
	if !admin {
		return
	}
	view["finished"] = true
	view["error"] = msg
	if lines != "" {
		view["lines"] = phrasesView(decodePhrases(lines))
	}
	p.DB.ExecContext(ctx, `UPDATE w3panel_site_operation SET dismissed_at = ? WHERE site_id = ? AND kind = ?`, store.FormatTime(p.now()), s.ID, siteConversionKind)
}

// webAccessService : accès de nginx aux sites, avec le contrôle des réponses du site (comme
// wpanelctl).
func (p *Panel) webAccessService() *webaccess.Service {
	status := p.siteHTTPStatus
	if status == nil {
		status = webaccess.LocalStatus
	}
	return &webaccess.Service{DB: p.DB, Run: p.System, HTTP: status, GroupFile: p.webAccessGroupFile}
}

// siteModel : modèle de droits d'un site, lu sans rien lancer (base, /etc/group, /etc/passwd) :
// legacy (comptes d'avant G-240), byACL (nginx hors du groupe du site), umask (masque 027 du
// compte). needs : le site n'est pas encore en 640 et 750. known : faux si le groupe du site
// est introuvable (pas de bandeau).
type siteModel struct {
	Known, Needs, ByACL, Umask bool
	Legacy                     int
}

func (p *Panel) siteModel(ctx context.Context, s *site.Site) siteModel {
	var m siteModel
	byACL, err := p.webAccessService().ByACL(s)
	if err != nil {
		return m
	}
	m.Known, m.ByACL = true, byACL
	p.DB.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM ssh_user WHERE site_id = ?1) + (SELECT COUNT(*) FROM ftp_user WHERE site_id = ?1)
		+ (SELECT COUNT(*) FROM w3panel_sftp_user WHERE site_id = ?1)`, s.ID).Scan(&m.Legacy)
	if list, err := p.siteUsersService().LegacyStatuses(ctx); err == nil {
		for _, l := range list {
			if l.Domain == s.DomainName {
				m.Umask = l.UmaskSet
			}
		}
	}
	m.Needs = m.Legacy > 0 || !m.ByACL || !m.Umask
	return m
}

// siteModelView : données du bandeau de l'explorateur.
func (p *Panel) siteModelView(r *http.Request, s *site.Site) map[string]any {
	m := p.siteModel(r.Context(), s)
	admin := isAdmin(r.Context())
	view := map[string]any{"known": m.Known, "needs": m.Needs, "legacy": m.Legacy, "byACL": m.ByACL, "umask": m.Umask,
		"admin": admin, "url": siteConversionURL(s)}
	p.conversionView(r.Context(), s, admin, view)
	return view
}

// siteConversionURL : page de confirmation.
func siteConversionURL(s *site.Site) string {
	return "/site/" + s.DomainName + "/file-manager/permissions"
}

// fileManagerURL : explorateur du site.
func fileManagerURL(s *site.Site) string { return "/site/" + s.DomainName + "/file-manager" }

// phrase : message à traduire et ses paramètres (G-274, LP-AUDIT-165) : les noms et nombres ne
// sont plus mis dans le texte avant la traduction, qui restait alors en anglais. Gardée en base
// une par ligne, en JSON.
type phrase struct {
	Msg    string            `json:"m"`
	Params map[string]string `json:"p,omitempty"`
}

// say : phrase avec ses paramètres, donnés par paires (« %user% », valeur…).
func say(msg string, kv ...string) phrase {
	ph := phrase{Msg: msg}
	if len(kv) > 1 {
		ph.Params = map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			ph.Params[kv[i]] = kv[i+1]
		}
	}
	return ph
}

// view : données du gabarit ({{ t(l.msg, l.params) }}).
func (ph phrase) view() map[string]any {
	params := map[string]any{}
	for k, v := range ph.Params {
		params[k] = v
	}
	return map[string]any{"msg": ph.Msg, "params": params}
}

// phrasesView : phrases pour le gabarit.
func phrasesView(list []phrase) []map[string]any {
	out := make([]map[string]any, 0, len(list))
	for _, ph := range list {
		out = append(out, ph.view())
	}
	return out
}

// encodePhrases, decodePhrases : phrases gardées dans w3panel_site_operation.lines. Une ligne
// qui n'est pas du JSON (résultat enregistré avant G-274) est montrée telle quelle.
func encodePhrases(list []phrase) string {
	lines := make([]string, 0, len(list))
	for _, ph := range list {
		b, _ := json.Marshal(ph)
		lines = append(lines, string(b))
	}
	return strings.Join(lines, "\n")
}

func decodePhrases(raw string) []phrase {
	var out []phrase
	for _, l := range strings.Split(raw, "\n") {
		var ph phrase
		if !strings.HasPrefix(l, "{") || json.Unmarshal([]byte(l), &ph) != nil || ph.Msg == "" {
			ph = phrase{Msg: l}
		}
		out = append(out, ph)
	}
	return out
}

// planLines : ce que la conversion des comptes fait (done) ou ferait, en phrases courtes ; une
// phrase par fait, chacune nomme le compte.
func planLines(p siteusers.LegacyPlan, done bool) []phrase {
	pick := func(d, would string) string {
		if done {
			return d
		}
		return would
	}
	var out []phrase
	if !p.HasLegacy() {
		out = append(out, say("No SSH, SFTP or FTP account of its own."))
	}
	for _, a := range p.Accounts {
		user, kind := a.UserName, strings.ToUpper(a.Kind)
		out = append(out, say(pick("%kind% account %user%: removed.", "%kind% account %user%: will be removed."), "%kind%", kind, "%user%", user))
		keys := strconv.Itoa(a.Keys)
		switch {
		case a.Keys > 0 && a.Kind != siteusers.SSH && !p.SFTPKeysKept:
			// Clés d'un compte SFTP enfermé : pas reprises sans la case de confirmation (G-263).
			out = append(out, say(pick("%user%: %count% SSH key(s) NOT moved: they would open the whole site account, with a shell if the site has one.",
				"%user%: %count% SSH key(s) will NOT be moved unless you tick the box below: they would open the whole site account, with a shell if the site has one."), "%user%", user, "%count%", keys))
		case a.Keys > 0:
			out = append(out, say(pick("%user%: %count% SSH key(s) moved to the site account.", "%user%: %count% SSH key(s) will move to the site account."), "%user%", user, "%count%", keys))
		default:
			out = append(out, say("%user%: no SSH key: this person will need a key (or an FTPS account) to connect.", "%user%", user))
		}
		if a.Kind == siteusers.SSH {
			dir := fmt.Sprintf("/home/%s/%s/%s/", p.User, siteusers.LegacyDir, a.UserName)
			out = append(out, say(pick("%user%: its home directory was kept in %directory%.", "%user%: its home directory will be kept in %directory%."), "%user%", user, "%directory%", dir))
			if a.CrontabLines > 0 {
				out = append(out, say("%user%: its crontab (%count% line(s)) is saved there but NOT installed.", "%user%", user, "%count%", strconv.Itoa(a.CrontabLines)))
			}
		}
	}
	if p.ForeignFiles > 0 {
		out = append(out, say(pick("%count% file(s) of other accounts given back to %user%.", "%count% file(s) of other accounts will be given back to %user%."), "%count%", strconv.Itoa(p.ForeignFiles), "%user%", p.User))
	}
	if !p.UmaskSet {
		out = append(out, say(pick("The site account now creates files in 640 and folders in 750.", "The site account will create files in 640 and folders in 750.")))
	}
	return out
}

// siteConversionPage : simulation (GET) et lancement (POST) de la conversion d'un site.
func (p *Panel) siteConversionPage(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	tr := p.translator(r)
	sess := session.From(ctx)
	if !isAdmin(ctx) {
		sess.AddFlash("danger", tr("Only an administrator can change the permission model of a site."))
		http.Redirect(w, r, fileManagerURL(s), http.StatusFound)
		return
	}
	m := p.siteModel(ctx, s)
	if r.Method == http.MethodPost {
		if !p.tokenOK(w, r, siteConversionToken) {
			return
		}
		if !m.Known || !m.Needs {
			http.Redirect(w, r, fileManagerURL(s), http.StatusFound)
			return
		}
		if !p.conversions.begin(s.DomainName) {
			sess.AddFlash("danger", tr("The conversion of this site is already running."))
			http.Redirect(w, r, fileManagerURL(s), http.StatusFound)
			return
		}
		if err := p.conversionStarted(ctx, s, CurrentUser(ctx).UserName); err != nil {
			p.conversions.end(s.DomainName)
			p.renderInternalError(w, r, err)
			return
		}
		p.audit(r, "SITE_PERMISSIONS_CONVERT", map[string]any{"site": s.DomainName, "legacyAccounts": m.Legacy, "byACL": m.ByACL})
		rc := r.Clone(context.WithoutCancel(ctx))
		st := *s
		// Clés des anciens comptes SFTP enfermés : reprises seulement si la case est cochée (G-263).
		opts := siteusers.ConvertOptions{KeepSFTPKeys: r.PostFormValue("keepSftpKeys") == "1"}
		p.goBackground(rc.Context(), func(ctx context.Context) { p.runSiteConversion(rc.WithContext(ctx), &st, opts) })
		sess.AddFlash("success", tr("The conversion has started in the background: reload this page in a minute to see the result."))
		http.Redirect(w, r, fileManagerURL(s), http.StatusFound)
		return
	}
	// Simulation : rien n'est changé (lectures sous le compte du site).
	data := map[string]any{"site": siteMap(s, nil), "formErrors": []string{}, "model": map[string]any{"needs": m.Needs, "legacy": m.Legacy, "byACL": m.ByACL, "umask": m.Umask},
		"token": sess.CSRFToken(siteConversionToken), "back": fileManagerURL(s), "action": siteConversionURL(s)}
	plan, err := p.siteUsersService().LegacyInventory(ctx, s)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	lines := planLines(plan, false)
	if !m.ByACL {
		rep, err := p.webAccessService().Enable(ctx, s, true)
		if err != nil && !errors.Is(err, webaccess.ErrByACL) {
			data["webAccessError"] = err.Error()
		} else {
			lines = append(lines, say("nginx will read the site through ACLs (%paths%) instead of the group of the site, checked by a request to the home page; on a different answer, everything is put back.", "%paths%", strings.Join(rep.Paths, ", ")))
		}
	}
	lines = append(lines, say("Files will be in 640 and folders in 750; .ssh and .gnupg folders in 700, their files in 600. The nightly pass keeps it so."))
	data["lines"] = phrasesView(lines)
	data["openClose"] = plan.HasLegacy()
	data["sftpKeys"] = len(plan.SFTPKeys)
	p.render(w, r, "Frontend/Site/file-manager-permissions.html.twig", data)
}

// runSiteConversion fait la conversion (en arrière-plan) : comptes d'avant retirés, puis accès
// de nginx par ACL et modes 640 et 750. Résultat gardé pour l'explorateur et inscrit au journal.
func (p *Panel) runSiteConversion(r *http.Request, s *site.Site, opts siteusers.ConvertOptions) {
	// Durée bornée (G-258) : les copies de dossiers ont chacune leur délai (ConvertTimeout) ;
	// au-delà, la conversion s'arrête et se refait.
	ctx, cancel := context.WithTimeout(r.Context(), SiteConversionTimeout)
	defer cancel()
	var lines []phrase
	err := func() (err error) {
		// Un panic de la conversion donne un échec, sans arrêter le panneau (LP-AUDIT-152).
		defer func() {
			if v := recover(); v != nil {
				err = fmt.Errorf("conversion stopped by an internal error: %v", v)
			}
		}()
		// Verrou du site sur toute la conversion (G-258) : ni suppression, ni restauration, ni
		// recréation sous le même compte pendant qu'elle tourne.
		ctx, unlock, err := sitelock.LockCtx(ctx, s.User, sitelock.Wait)
		if err != nil {
			return err
		}
		defer unlock()
		plan, err := p.siteUsersService().ConvertSingleAccount(ctx, s, opts)
		lines = append(lines, planLines(plan, true)...)
		if err != nil {
			return fmt.Errorf("accounts not converted (nothing is lost: run it again once the cause is fixed): %w", err)
		}
		wa := p.webAccessService()
		byACL, err := wa.ByACL(s)
		if err != nil {
			return err
		}
		if byACL {
			if err := wa.Apply(ctx, s); err != nil {
				return fmt.Errorf("permissions not applied: %w", err)
			}
		} else if _, err := wa.Enable(ctx, s, false); err != nil {
			return err
		}
		lines = append(lines, say("nginx reads the site through ACLs; files are in 640 and folders in 750 (.ssh and .gnupg in 700)."))
		return nil
	}()
	if ferr := p.conversionFinished(context.WithoutCancel(ctx), s, lines, err); ferr != nil && p.Log != nil {
		p.Log.Error("résultat de la conversion des droits non enregistré", "site", s.DomainName, "erreur", ferr)
	}
	p.conversions.end(s.DomainName)
	data := map[string]any{"site": s.DomainName, "ok": err == nil}
	if err != nil {
		data["error"] = err.Error()
		if p.Log != nil {
			p.Log.Warn("conversion des droits d'un site en échec", "site", s.DomainName, "erreur", err)
		}
	}
	p.audit(r, "SITE_PERMISSIONS_CONVERT_DONE", data)
}
