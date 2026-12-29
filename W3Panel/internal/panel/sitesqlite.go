package panel

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/account"
	"w3panel/internal/adminer"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sitesqlite"
	"w3panel/internal/web"
)

// Bases SQLite3 liées (onglet Databases) : lier un fichier SQLite du site, le délier, l'ouvrir
// dans l'Adminer SQLite du site. Lier et délier : tous ceux qui ont accès au site (client
// compris), dans le panneau seulement. Ouvrir : le client du site seulement (ARC2-037, voir
// canOpenSiteSQLite). Le fichier n'est jamais touché.

// siteSQLiteCSRF : jeton des formulaires de liaison et de déliaison.
const siteSQLiteCSRF = "site_sqlite"

// valAdminerSQLite : base SQLite ouverte dans Adminer (« <site>:<base> ») ; exclusive de
// valAdminerUser.
const valAdminerSQLite = "adminer_sqlite"

// Événements du journal d'audit.
const (
	EventSiteSQLiteLink   = "SITE_SQLITE_LINK"
	EventSiteSQLiteUnlink = "SITE_SQLITE_UNLINK"
)

func (p *Panel) registerSiteSQLite(mux *http.ServeMux) {
	mux.HandleFunc("POST /site/{domainName}/databases/sqlite", p.siteSQLite)
	mux.HandleFunc("GET /site/{domainName}/databases/sqlite/{id}/adminer", p.siteSQLiteAdminer)
}

func (p *Panel) siteSQLiteStore() sitesqlite.Store { return sitesqlite.Store{DB: p.DB} }

// MsgSQLiteClientOnly : refus d'ouvrir l'Adminer SQLite d'un site à un compte qui voit tous les
// sites.
const MsgSQLiteClientOnly = "Only the client of the site can open a linked SQLite database in Adminer."

// canOpenSiteSQLite : qui peut ouvrir l'Adminer SQLite d'un site (ARC2-037). Ce répondeur
// tourne sous le compte Linux du site, dans un dossier que ce compte possède, et sa réponse est
// servie sur l'origine du panneau, dans la session de celui qui l'ouvre : elle vaut ce que vaut
// le site. Elle n'est donc jamais servie à un compte qui voit tous les sites (administrateur,
// gestionnaire), dont la session a plus de droits que le site ; le client du site, lui, est
// déjà le propriétaire du compte.
func canOpenSiteSQLite(u *account.User) bool { return u != nil && !u.SeesAllSites() }

// siteSQLiteBases : lignes de l'onglet Databases (état recalculé à chaque affichage, une seule
// commande sous le compte du site).
func (p *Panel) siteSQLiteBases(r *http.Request, s *site.Site) ([]any, error) {
	bases, err := p.siteSQLiteStore().List(r.Context(), s.ID)
	if err != nil || len(bases) == 0 {
		return []any{}, err
	}
	rels := make([]string, len(bases))
	for i, b := range bases {
		rels[i] = b.Path
	}
	var states []sitesqlite.Status
	if p.System != nil {
		if states, err = sitesqlite.Inspect(r.Context(), p.System, s.User, rels); err != nil {
			web.LoggerFrom(r.Context()).Warn("bases SQLite liées : contrôle impossible", "site", s.DomainName, "erreur", err)
			states = nil
		}
	}
	tr := p.translator(r)
	out := make([]any, 0, len(bases))
	for i, b := range bases {
		st := sitesqlite.Status{State: ""}
		if states != nil {
			st = states[i]
		}
		label, badge := sqliteStateLabel(st.State)
		out = append(out, map[string]any{"id": b.ID, "name": b.Name(), "path": b.Path, "size": humanBytes(st.Size),
			"state": st.State, "stateLabel": tr(label), "badge": badge, "usable": st.Usable(),
			"message": tr(st.Message())})
	}
	return out, nil
}

// sqliteStateLabel : libellé (anglais) et classe du badge d'un état.
func sqliteStateLabel(state string) (string, string) {
	switch state {
	case sitesqlite.StateOK:
		return "OK", "badge-green"
	case sitesqlite.StateReadOnly:
		return "Read Only", "badge-amber"
	case sitesqlite.StateMissing:
		return "Not found", "badge-red"
	case sitesqlite.StateOutside:
		return "Outside the site", "badge-red"
	case sitesqlite.StateNotFile:
		return "Not a file", "badge-red"
	case sitesqlite.StateUnreadable:
		return "Unreadable", "badge-red"
	case sitesqlite.StateNotSQLite:
		return "Not a SQLite database", "badge-red"
	}
	return "Unknown", "badge-gray"
}

// siteSQLite : POST /site/{domainName}/databases/sqlite : « link » (fichier choisi dans
// l'explorateur, identifiant du gestionnaire de fichiers) ou « unlink » (base liée).
func (p *Panel) siteSQLite(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if !session.From(ctx).ValidCSRF(siteSQLiteCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	back := "/site/" + s.DomainName + "/databases"
	st := p.siteSQLiteStore()
	tr := p.translator(r)
	sess := session.From(ctx)
	u := CurrentUser(ctx)
	switch r.PostFormValue("action") {
	case "link":
		rel, ok := sitesqlite.RelFromID(r.PostFormValue("file"))
		if !ok {
			sess.AddFlash("danger", tr(sitesqlite.MsgChoose))
			break
		}
		if p.System == nil {
			sess.AddFlash("danger", tr(sitesqlite.MsgCheck))
			break
		}
		states, err := sitesqlite.Inspect(ctx, p.System, s.User, []string{rel})
		if err != nil {
			web.LoggerFrom(ctx).Error("bases SQLite liées : contrôle impossible", "site", s.DomainName, "erreur", err)
			sess.AddFlash("danger", tr(sitesqlite.MsgCheck))
			break
		}
		if msg := states[0].Message(); msg != "" {
			sess.AddFlash("danger", tr(msg))
			break
		}
		// Chemin réel : un lien vers une base du site lie la base elle-même.
		id, err := st.Create(ctx, s.ID, states[0].Rel, u.UserName, p.Now())
		switch {
		case errors.Is(err, sitesqlite.ErrDuplicate):
			sess.AddFlash("danger", tr(sitesqlite.MsgDuplicate))
		case errors.Is(err, sitesqlite.ErrTooMany):
			sess.AddFlash("danger", tr(sitesqlite.MsgTooMany))
		case err != nil:
			p.actionFailed(r, err)
		default:
			name := pathBase(states[0].Rel)
			p.audit(r, EventSiteSQLiteLink, map[string]any{"site": s.DomainName, "id": id, "path": states[0].Rel})
			p.flashParams(r, "success", "The SQLite database %name% has been linked.", map[string]string{"%name%": name})
			// Sans l'extension SQLite3, le service ne servirait à rien et devrait être relancé
			// après son installation : il le sera à la première ouverture.
			if sitesqlite.MissingExtension() == "" {
				if err := sitesqlite.Start(ctx, p.System, s.User); err != nil {
					web.LoggerFrom(ctx).Error("Adminer SQLite : démarrage impossible", "site", s.DomainName, "erreur", err)
					sess.AddFlash("warning", tr("Adminer for SQLite could not be started for this site."))
				}
			}
		}
	case "unlink":
		id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
		if err != nil || id <= 0 {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		b, err := st.Get(ctx, s.ID, id)
		if err == nil {
			err = st.Delete(ctx, s.ID, id)
		}
		switch {
		case errors.Is(err, sitesqlite.ErrNotFound):
		case err != nil:
			p.actionFailed(r, err)
		default:
			p.audit(r, EventSiteSQLiteUnlink, map[string]any{"site": s.DomainName, "id": id, "path": b.Path})
			p.flashParams(r, "success", "The SQLite database %name% has been unlinked. The file was not changed.", map[string]string{"%name%": b.Name()})
			// Dernière base déliée : l'Adminer SQLite du site s'arrête.
			if n, err := st.Count(ctx, s.ID); err == nil && n == 0 && p.System != nil {
				if err := sitesqlite.Stop(ctx, p.System, s.User); err != nil {
					web.LoggerFrom(ctx).Error("Adminer SQLite : arrêt impossible", "site", s.DomainName, "erreur", err)
				}
			}
		}
	default:
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, back, http.StatusFound)
}

// pathBase : dernier composant d'un chemin relatif.
func pathBase(rel string) string { return rel[strings.LastIndexByte(rel, '/')+1:] }

// siteSQLiteAdminer : GET /site/{domainName}/databases/sqlite/{id}/adminer : la base liée
// s'ouvre dans l'Adminer SQLite du site (lancé s'il ne tourne pas), sans mot de passe.
func (p *Panel) siteSQLiteAdminer(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	back := "/site/" + s.DomainName + "/databases"
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	b, err := p.siteSQLiteStore().Get(ctx, s.ID, id)
	if errors.Is(err, sitesqlite.ErrNotFound) {
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	tr := p.translator(r)
	sess := session.From(ctx)
	if !canOpenSiteSQLite(CurrentUser(ctx)) {
		sess.AddFlash("warning", tr(MsgSQLiteClientOnly))
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	if p.Adminer == nil || p.System == nil {
		sess.AddFlash("danger", tr("Adminer for SQLite could not be started for this site."))
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	if pkg := sitesqlite.MissingExtension(); pkg != "" {
		p.flashParams(r, "danger", "The SQLite3 extension of PHP is missing on the server (package %package%).", map[string]string{"%package%": pkg})
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	states, err := sitesqlite.Inspect(ctx, p.System, s.User, []string{b.Path})
	if err != nil {
		web.LoggerFrom(ctx).Error("bases SQLite liées : contrôle impossible", "site", s.DomainName, "erreur", err)
		sess.AddFlash("danger", tr(sitesqlite.MsgCheck))
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	if !states[0].Usable() {
		sess.AddFlash("danger", tr(states[0].Message()))
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	if err := sitesqlite.Start(ctx, p.System, s.User); err != nil {
		web.LoggerFrom(ctx).Error("Adminer SQLite : démarrage impossible", "site", s.DomainName, "erreur", err)
		sess.AddFlash("danger", tr("Adminer for SQLite could not be started for this site."))
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	p.setAdminerSQLite(r, strconv.FormatInt(s.ID, 10)+":"+strconv.FormatInt(b.ID, 10))
	// Session d'Adminer neuve : celle d'un autre Adminer n'a pas cours ici.
	clearAdminerCookies(w, p.Secure)
	http.Redirect(w, r, adminer.AutoLoginURL(adminer.DriverSQLite, "", adminer.Target{User: s.User, Database: b.Abs(s.User)}), http.StatusFound)
}

// setAdminerSQLite mémorise la base SQLite ouverte dans Adminer (et oublie l'utilisateur SQL) ;
// vide : l'oublie.
func (p *Panel) setAdminerSQLite(r *http.Request, v string) {
	s := session.From(r.Context())
	if v == "" {
		if _, ok := s.Values[valAdminerSQLite]; !ok {
			return
		}
		delete(s.Values, valAdminerSQLite)
	} else {
		delete(s.Values, valAdminerUser)
		s.Values = setValue(s.Values, valAdminerSQLite, v)
	}
	s.MarkDirty()
}

// adminerSQLiteRequest : requête vers l'Adminer SQLite de la base mémorisée en session, si le
// site est toujours accessible, la base toujours liée et le compte toujours celui d'un client
// (revérifié à chaque requête : un client devenu gestionnaire ne garde pas la base ouverte,
// ARC2-037) ; nil sinon (la session l'oublie).
func (p *Panel) adminerSQLiteRequest(r *http.Request, raw string) (*adminer.Request, error) {
	ctx := r.Context()
	siteID, baseID, ok := strings.Cut(raw, ":")
	sid, err1 := strconv.ParseInt(siteID, 10, 64)
	bid, err2 := strconv.ParseInt(baseID, 10, 64)
	if !ok || err1 != nil || err2 != nil {
		p.setAdminerSQLite(r, "")
		return nil, nil
	}
	repo := site.Repo{DB: p.DB}
	s, err := repo.ByID(ctx, sid)
	if err != nil {
		return nil, err
	}
	allowed := false
	if s != nil && canOpenSiteSQLite(CurrentUser(ctx)) {
		if allowed, err = repo.CanAccess(ctx, CurrentUser(ctx), s); err != nil {
			return nil, err
		}
	}
	var b sitesqlite.Base
	if allowed {
		b, err = p.siteSQLiteStore().Get(ctx, s.ID, bid)
		if errors.Is(err, sitesqlite.ErrNotFound) {
			allowed = false
		} else if err != nil {
			return nil, err
		}
	}
	if !allowed {
		p.setAdminerSQLite(r, "")
		return nil, nil
	}
	return &adminer.Request{Driver: adminer.DriverSQLite, Target: &adminer.Target{User: s.User, Database: b.Abs(s.User)},
		Socket: adminer.SQLiteSocket(s.User), ClientIP: web.ClientIP(ctx), HTTPS: p.Secure}, nil
}
