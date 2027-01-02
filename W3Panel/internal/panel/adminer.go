package panel

import (
	"errors"
	"net"
	"net/http"
	"strconv"

	"w3panel/internal/adminer"
	"w3panel/internal/databases"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sqlserver"
	"w3panel/internal/web"
)

// valAdminerUser : identifiant de l'utilisateur SQL choisi par « Manage » (connexion
// automatique d'Adminer) ; absent : formulaire de connexion. Équivalent de la clé de
// session « wpanel-pma » du PHP, sans le mot de passe.
const valAdminerUser = "adminer_user"

// registerAdminer : routes phpMyAdmin du PHP (wpanel_phpmyadmin, wpanel_database_phpmyadmin,
// wpanel_phpmyadmin_logout), désormais vers Adminer, et le relais /adminer/ (G-036).
func (p *Panel) registerAdminer(mux *http.ServeMux) {
	mux.HandleFunc("GET /pma", p.adminerLogin)
	mux.HandleFunc("GET /pma/logout", p.adminerLogout)
	mux.HandleFunc("GET /pma/{domainName}/{databaseUserName}", p.adminerSiteUser)
	mux.HandleFunc("GET /adminer", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, adminer.Prefix, http.StatusMovedPermanently)
	})
	mux.HandleFunc(adminer.Prefix, p.adminerProxy)
}

// serverAddr renvoie l'adresse « hôte:port » du serveur SQL, pour Adminer.
func serverAddr(sv *databases.Server) string {
	return net.JoinHostPort(sv.Host, strconv.Itoa(sv.Port))
}

// serverConnect renvoie l'adresse à joindre à la place de serverAddr pour le serveur de la machine :
// son socket Unix, sous la forme qu'attend Adminer (G-508) ; vide pour les autres serveurs.
func serverConnect(sv *databases.Server) string {
	switch {
	case !sv.Local():
		return ""
	case sv.Family() == sqlserver.FamilyPostgreSQL:
		return sqlserver.PostgreSQLSocketDir() + ":" + strconv.Itoa(sv.Port)
	}
	return ":" + sqlserver.MySQLSocket()
}

// clearAdminerCookies efface les cookies de session d'Adminer (déconnexion, accès retiré).
func clearAdminerCookies(w http.ResponseWriter, secure bool) {
	for _, name := range adminer.Cookies {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: adminer.Prefix, MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	}
}

// setAdminerUser mémorise en session l'utilisateur SQL ouvert dans Adminer ; vide : l'oublie.
// La base SQLite liée ouverte avant est oubliée dans les deux cas.
func (p *Panel) setAdminerUser(r *http.Request, id string) {
	s := session.From(r.Context())
	if _, ok := s.Values[valAdminerSQLite]; ok {
		delete(s.Values, valAdminerSQLite)
		s.MarkDirty()
	}
	if id == "" {
		if _, ok := s.Values[valAdminerUser]; !ok {
			return
		}
		delete(s.Values, valAdminerUser)
	} else {
		s.Values = setValue(s.Values, valAdminerUser, id)
	}
	s.MarkDirty()
}

// adminerLogin : wpanel_phpmyadmin. Formulaire de connexion d'Adminer sur le serveur SQL actif ;
// sans serveur actif ou sans Adminer, retour à la liste des sites (comme le PHP). Réservé aux
// administrateurs (AM-9) : les autres rôles passent par « Manage » (connexion automatique
// limitée à leur base).
func (p *Panel) adminerLogin(w http.ResponseWriter, r *http.Request) {
	if u := CurrentUser(r.Context()); u == nil || !u.IsAdmin() {
		p.denied(w, r)
		return
	}
	sv, err := p.Databases.ActiveServer(r.Context())
	if p.Adminer == nil || errors.Is(err, databases.ErrNoServer) {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	p.setAdminerUser(r, "")
	clearAdminerCookies(w, p.Secure)
	http.Redirect(w, r, adminer.LoginURL(adminer.DriverFor(sv.Engine), serverAddr(sv)), http.StatusFound)
}

// adminerSiteUser : wpanel_database_phpmyadmin. Utilisateur SQL d'un site accessible à
// l'utilisateur du panneau : connexion automatique ; sinon retour à la liste des sites.
func (p *Panel) adminerSiteUser(w http.ResponseWriter, r *http.Request) {
	if p.Adminer == nil {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	st, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	u, err := p.Databases.SiteUser(r.Context(), st.ID, r.PathValue("databaseUserName"))
	if errors.Is(err, databases.ErrNotFound) {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	creds, err := p.Databases.UserCredentials(r.Context(), u.ID)
	if errors.Is(err, databases.ErrNotFound) || errors.Is(err, databases.ErrNoServer) {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	p.setAdminerUser(r, strconv.FormatInt(u.ID, 10))
	http.Redirect(w, r, adminer.AutoLoginURL(adminer.DriverFor(creds.Server.Engine), serverAddr(creds.Server), adminer.Target{User: creds.User, Database: creds.Database}), http.StatusFound)
}

// adminerLogout : wpanel_phpmyadmin_logout. Cookies d'Adminer effacés, connexion automatique
// oubliée (le PHP gardait la clé « wpanel-pma » en session).
func (p *Panel) adminerLogout(w http.ResponseWriter, r *http.Request) {
	if session.From(r.Context()).Authenticated() {
		p.setAdminerUser(r, "")
	}
	clearAdminerCookies(w, p.Secure)
	http.Redirect(w, r, "/", http.StatusFound)
}

// adminerProxy : relais vers Adminer. La connexion automatique est revérifiée à chaque
// requête : utilisateur SQL toujours existant, site toujours accessible.
func (p *Panel) adminerProxy(w http.ResponseWriter, r *http.Request) {
	if p.Adminer == nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	// Base SQLite liée (Adminer SQLite du site) : rien d'autre n'est servi pendant ce temps.
	if raw := session.From(ctx).Values[valAdminerSQLite]; raw != "" {
		req, err := p.adminerSQLiteRequest(r, raw)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		if req == nil {
			clearAdminerCookies(w, p.Secure)
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		p.Adminer.Serve(w, r, *req)
		return
	}
	req := adminer.Request{ClientIP: web.ClientIP(ctx), HTTPS: p.Secure}
	if raw := session.From(ctx).Values[valAdminerUser]; raw != "" {
		id, _ := strconv.ParseInt(raw, 10, 64)
		creds, err := p.Databases.UserCredentials(ctx, id)
		if err != nil && !errors.Is(err, databases.ErrNotFound) && !errors.Is(err, databases.ErrNoServer) {
			p.renderInternalError(w, r, err)
			return
		}
		if err == nil {
			repo := site.Repo{DB: p.DB}
			st, serr := repo.ByDomain(ctx, creds.SiteDomain)
			allowed := false
			if serr == nil && st != nil {
				allowed, serr = repo.CanAccess(ctx, CurrentUser(ctx), st)
			}
			if serr != nil {
				p.renderInternalError(w, r, serr)
				return
			}
			if allowed {
				req.Server, req.Connect, req.Driver = serverAddr(creds.Server), serverConnect(creds.Server), adminer.DriverFor(creds.Server.Engine)
				req.Target = &adminer.Target{User: creds.User, Password: creds.Password, Database: creds.Database}
			}
		}
		if req.Target == nil {
			p.setAdminerUser(r, "") // utilisateur supprimé ou site devenu inaccessible
		}
	}
	if req.Server == "" {
		// Formulaire libre vers le serveur actif : administrateurs seulement (AM-9).
		if u := CurrentUser(ctx); u == nil || !u.IsAdmin() {
			clearAdminerCookies(w, p.Secure)
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		sv, err := p.Databases.ActiveServer(ctx)
		if errors.Is(err, databases.ErrNoServer) {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		req.Server, req.Connect, req.Driver = serverAddr(sv), serverConnect(sv), adminer.DriverFor(sv.Engine)
	}
	p.Adminer.Serve(w, r, req)
}
