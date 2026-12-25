package panel

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/routes"
	"w3panel/internal/session"
	"w3panel/internal/web"
)

// apiKeysCSRF : identifiant du jeton CSRF des formulaires de la page des clés d'API.
const apiKeysCSRF = "api-key"

// registerAdminAPIKeyPages : page « Clés d'API » de l'administration (demande de
// l'utilisateur du 14 nov. 2026) : création, liste et révocation des clés de w3panel-api,
// réservées au rôle Administrateur. La CLI « w3panel-api keys » reste disponible pour root.
func (p *Panel) registerAdminAPIKeyPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/api-keys", p.adminAPIKeys)
	mux.HandleFunc("POST /admin/api-keys", p.adminAPIKeyCreate)
	mux.HandleFunc("POST /admin/api-keys/revoke", p.adminAPIKeyRevoke)
	mux.HandleFunc("POST /admin/api-keys/renew", p.adminAPIKeyRenew)
	mux.HandleFunc("POST /admin/api-keys/ips", p.adminAPIKeyIPs)
	mux.HandleFunc("POST /admin/api-keys/resolve", p.adminAPIKeyResolve)
}

// apiKeysAllowed : administrateur connecté et base de l'API ouverte. La zone /admin est déjà
// réservée aux administrateurs ; le contrôle est refait ici, la page donnant des jetons.
func (p *Panel) apiKeysAllowed(w http.ResponseWriter, r *http.Request) bool {
	if u := CurrentUser(r.Context()); u == nil || !u.IsAdmin() {
		p.denied(w, r)
		return false
	}
	if p.APIKeys == nil {
		p.renderInternalError(w, r, errors.New("base de l'API indisponible"))
		return false
	}
	return true
}

// adminAPIKeys affiche les clés et le formulaire de création.
func (p *Panel) adminAPIKeys(w http.ResponseWriter, r *http.Request) {
	if !p.apiKeysAllowed(w, r) {
		return
	}
	p.renderAPIKeys(w, r, map[string]any{}, http.StatusOK)
}

// renderAPIKeys affiche la page avec les données en plus (jeton créé, erreurs, saisie).
func (p *Panel) renderAPIKeys(w http.ResponseWriter, r *http.Request, extra map[string]any, status int) {
	keys, err := p.APIKeys.List(r.Context())
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	var rows []map[string]any
	for _, k := range keys {
		row := map[string]any{"name": k.Name, "id": k.ID, "description": k.Description, "masked": k.Masked(), "scopes": strings.Join(k.Scopes, ", "), "scopeList": k.Scopes, "createdAt": k.CreatedAt,
			"allowedIPs": apikey.FormatAllowedIPs(k.AllowedIPs), "allowedInput": k.AllowedInput(), "allowedHosts": hostsView(k.AllowedHosts),
			"lastUsed": optionalTime(k.LastUsed), "revokedAt": optionalTime(k.RevokedAt), "revoked": k.RevokedAt != nil,
			// Fin de validité (audit de l'API, API-2) : posée par « w3panel-api keys create|renew --expires-in ».
			"expiresAt": optionalTime(k.ExpiresAt), "expired": k.Expired(p.Now()), "user": k.UserName}
		rows = append(rows, row)
	}
	// Utilisateurs proposés pour rattacher une clé : comptes actifs du panneau.
	var users []map[string]any
	if urows, err := p.DB.QueryContext(r.Context(), `SELECT user_name, role FROM user WHERE status = 1 ORDER BY user_name`); err == nil {
		for urows.Next() {
			var n, role string
			if urows.Scan(&n, &role) == nil {
				users = append(users, map[string]any{"userName": n, "role": roleNames[role]})
			}
		}
		urows.Close()
	}
	mfs := p.extManifests(r.Context())
	data := map[string]any{"user": CurrentUser(r.Context()), "apiKeys": rows, "keyUsers": users, "keyUser": CurrentUser(r.Context()).UserName, "validity": "365", "scopes": apikey.AllScopes(routes.ExtScopes(mfs)...), "selectedScopes": []string{}, "name": "",
		"allowedIPs": "", "errors": []string{}, "maxAllowedIPs": apikey.MaxAllowedIPs,
		"description": "", "maxDescription": apikey.MaxDescription, "apiScopes": apiScopeViews(mfs), "apiOpenEndpoints": apiOpenEndpoints(),
		"apiPrefix": api.Prefix, "myNetwork": p.visitorNetwork(r)}
	data["apiBaseURL"], data["apiDocsURL"], data["apiSpecURL"] = p.apiAccess(r)
	for k, v := range extra {
		data[k] = v
	}
	p.renderWithStatus(w, r, "Admin/ApiKey/index.html.twig", data, status)
}

// optionalTime renvoie la date, ou nil si elle est absente (affichée « — »).
func optionalTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return *t
}

// apiKeyValidities : durées de validité proposées à la création (jours ; 0 : sans fin). Une
// valeur absente du formulaire vaut un an.
var apiKeyValidities = map[string]int{"": 365, "90": 90, "365": 365, "730": 730, "never": 0}

// adminAPIKeyCreate crée une clé. Le jeton n'est affiché qu'une fois, dans la réponse : il
// n'est ni gardé en session, ni journalisé (seule l'empreinte du secret est en base).
func (p *Panel) adminAPIKeyCreate(w http.ResponseWriter, r *http.Request) {
	if !p.apiKeysAllowed(w, r) {
		return
	}
	_ = r.ParseForm()
	if !session.From(r.Context()).ValidCSRF(apiKeysCSRF, r.PostForm.Get("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	description := strings.TrimSpace(r.PostForm.Get("description"))
	scopes := r.PostForm["scopes"]
	rawIPs := r.PostForm.Get("allowed_ips")
	// Utilisateur de la clé (audit de l'API, API-1) : la clé a ses droits dans le panneau ; vide :
	// aucun, droits d'administrateur. Durée de validité (API-2) : un an par défaut.
	keyUser, validity := strings.TrimSpace(r.PostForm.Get("user")), r.PostForm.Get("validity")
	if _, ok := r.PostForm["user"]; !ok {
		keyUser = CurrentUser(r.Context()).UserName
	}
	allowed, err := p.resolveAllowed(r, rawIPs)
	ips, hosts := allowed.Prefixes, allowed.Hosts
	var expires *time.Time
	if days, known := apiKeyValidities[validity]; !known {
		err = errors.Join(err, errors.New("Validity: unknown value."))
	} else if days > 0 {
		t := p.Now().AddDate(0, 0, days)
		expires = &t
	}
	var keyUserID int64
	if err == nil && keyUser != "" {
		if u, uerr := (account.Repo{DB: p.DB}).ByUserName(r.Context(), keyUser); uerr != nil {
			err = uerr
		} else if u == nil || !u.Active {
			err = errors.New("User: unknown or disabled user.")
		} else {
			keyUserID = u.ID // la clé suit ce compte, pas son nom (AX-3)
		}
	}
	var token string
	var key *apikey.Key
	if err == nil {
		token, key, err = p.APIKeys.CreateForUserID(r.Context(), name, description, keyUserID, keyUser, scopes, ips, expires) // au moins une adresse
	}
	if err == nil && len(hosts) > 0 {
		err = p.APIKeys.SetAllowedInput(r.Context(), key.Name, allowed)
	}
	if err != nil {
		p.renderAPIKeys(w, r, map[string]any{"errors": []string{err.Error()}, "name": name, "description": description, "selectedScopes": scopes, "allowedIPs": rawIPs,
			"keyUser": keyUser, "validity": validity}, http.StatusUnprocessableEntity)
		return
	}
	p.audit(r, "API_KEY_CREATE", map[string]any{"name": key.Name, "id": key.ID, "description": key.Description, "scopes": strings.Join(key.Scopes, " "), "allowedIPs": apikey.FormatAllowedIPs(key.AllowedIPs),
		"user": key.UserName, "expiresAt": optionalTime(key.ExpiresAt)})
	w.Header().Set("Cache-Control", "no-store")
	p.renderAPIKeys(w, r, map[string]any{"createdToken": token, "createdName": key.Name, "loopbackOnly": apikey.LoopbackOnly(key.AllowedIPs) && len(hosts) == 0}, http.StatusOK)
}

// msgLoopbackOnly : avertissement d'une clé limitée au serveur lui-même (G-277, constats API N-05 à N-12 du lot 6).
const msgLoopbackOnly = "This key only accepts requests from this server (127.0.0.1): every site account and program of the server can reach the API from there, so the secret of the key is its only protection."

// adminAPIKeyRenew régénère le jeton d'une clé non révoquée (G-178) : nouveau secret, l'ancien
// jeton cesse aussitôt de fonctionner ; nom, portées, adresses, utilisateur et description sont
// gardés, la fin de validité repart de la durée choisie (un an par défaut). Une clé expirée se
// régénère. Comme à la création, le jeton n'est affiché qu'une fois, dans la réponse.
func (p *Panel) adminAPIKeyRenew(w http.ResponseWriter, r *http.Request) {
	if !p.apiKeysAllowed(w, r) {
		return
	}
	_ = r.ParseForm()
	sess := session.From(r.Context())
	if !sess.ValidCSRF(apiKeysCSRF, r.PostForm.Get("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	name := r.PostForm.Get("name")
	days, known := apiKeyValidities[r.PostForm.Get("validity")]
	if !known {
		sess.AddFlash("danger", "Validity: unknown value.")
		http.Redirect(w, r, "/admin/api-keys", http.StatusFound)
		return
	}
	var expires *time.Time
	if days > 0 {
		t := p.Now().AddDate(0, 0, days)
		expires = &t
	}
	token, key, err := p.APIKeys.Renew(r.Context(), name, expires)
	switch {
	case errors.Is(err, apikey.ErrNotFound):
		sess.AddFlash("danger", p.translator(r)("API key not found or already revoked."))
	case err != nil:
		p.actionFailed(r, err)
	}
	if err != nil {
		http.Redirect(w, r, "/admin/api-keys", http.StatusFound)
		return
	}
	p.audit(r, "API_KEY_RENEW", map[string]any{"name": key.Name, "id": key.ID, "expiresAt": optionalTime(key.ExpiresAt)})
	w.Header().Set("Cache-Control", "no-store")
	p.renderAPIKeys(w, r, map[string]any{"createdToken": token, "createdName": key.Name, "renewed": true}, http.StatusOK)
}

// adminAPIKeyRevoke révoque une clé (définitif), puis revient à la liste.
func (p *Panel) adminAPIKeyRevoke(w http.ResponseWriter, r *http.Request) {
	if !p.apiKeysAllowed(w, r) {
		return
	}
	_ = r.ParseForm()
	sess := session.From(r.Context())
	if !sess.ValidCSRF(apiKeysCSRF, r.PostForm.Get("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	name := r.PostForm.Get("name")
	switch err := p.APIKeys.Revoke(r.Context(), name); {
	case errors.Is(err, apikey.ErrNotFound):
		sess.AddFlash("danger", p.translator(r)("API key not found or already revoked."))
	case err != nil:
		p.actionFailed(r, err)
	default:
		p.audit(r, "API_KEY_REVOKE", map[string]any{"name": name})
		sess.AddFlash("success", p.translator(r)("API key has been revoked."))
	}
	http.Redirect(w, r, "/admin/api-keys", http.StatusFound)
}

// adminAPIKeyIPs remplace les adresses autorisées d'une clé (au moins une), puis revient à
// la liste.
func (p *Panel) adminAPIKeyIPs(w http.ResponseWriter, r *http.Request) {
	if !p.apiKeysAllowed(w, r) {
		return
	}
	_ = r.ParseForm()
	sess := session.From(r.Context())
	if !sess.ValidCSRF(apiKeysCSRF, r.PostForm.Get("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	name := r.PostForm.Get("name")
	allowed, err := p.resolveAllowed(r, r.PostForm.Get("allowed_ips"))
	ips, hosts := allowed.Prefixes, allowed.Hosts
	if err == nil {
		err = p.APIKeys.SetAllowedInput(r.Context(), name, allowed)
	}
	switch {
	case errors.Is(err, apikey.ErrNotFound):
		sess.AddFlash("danger", p.translator(r)("API key not found or already revoked."))
	case err != nil:
		sess.AddFlash("danger", err.Error())
	default:
		p.audit(r, "API_KEY_UPDATE", map[string]any{"name": name, "allowedIPs": apikey.FormatAllowedIPs(ips), "hosts": hostNames(hosts)})
		sess.AddFlash("success", p.translator(r)("Allowed IP addresses have been saved."))
		if apikey.LoopbackOnly(ips) && len(hosts) == 0 {
			sess.AddFlash("warning", p.translator(r)(msgLoopbackOnly))
		}
	}
	http.Redirect(w, r, "/admin/api-keys", http.StatusFound)
}

// resolveAllowed : saisie des adresses autorisées (adresses, réseaux, noms de domaine résolus
// en A et AAAA ; un nom relayé par Cloudflare est refusé), 0.6.1. Plages de Cloudflare inconnues
// (liste vide) : un nom ne peut pas être contrôlé, il est refusé (G-207, AG-19 ; le contrôle
// laissait tout passer).
func (p *Panel) resolveAllowed(r *http.Request, raw string) (apikey.Allowed, error) {
	var res apikey.Resolver = net.DefaultResolver
	if p.Resolver != nil {
		res = p.Resolver
	}
	cf := p.inCloudflare
	if p.Cloudflare == nil || len(p.Cloudflare.Ranges()) == 0 {
		cf = func(netip.Addr) bool { return true }
	}
	a, err := apikey.ResolveAllowedInput(r.Context(), raw, res, cf)
	if errors.Is(err, apikey.ErrCloudflareHost) && (p.Cloudflare == nil || len(p.Cloudflare.Ranges()) == 0) {
		err = errors.New("the Cloudflare address ranges are unknown on this server (wpanelctl cloudflare:update:ips): domain names cannot be checked, enter IP addresses")
	}
	return a, err
}

// inCloudflare : l'adresse appartient aux plages de Cloudflare connues du panneau.
func (p *Panel) inCloudflare(a netip.Addr) bool {
	if p.Cloudflare == nil {
		return false
	}
	for _, pr := range p.Cloudflare.Ranges() {
		if pr.Contains(a) {
			return true
		}
	}
	return false
}

// visitorNetwork : réseau du navigateur, pour le bouton « Ajouter mon adresse » : l'adresse
// réelle (CF-Connecting-IP quand la connexion vient de Cloudflare), son /64 en IPv6.
func (p *Panel) visitorNetwork(r *http.Request) string {
	ip := web.ClientIP(r.Context())
	if a, err := netip.ParseAddr(ip); err == nil && p.inCloudflare(a.Unmap()) {
		if cf, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("CF-Connecting-IP"))); err == nil {
			ip = cf.String()
		}
	}
	if ip == "" {
		return ""
	}
	return api.SuggestedNetwork(ip)
}

// hostsView : noms d'une clé et leurs adresses, pour la page.
func hostsView(hosts []apikey.HostEntry) []map[string]any {
	out := []map[string]any{}
	for _, h := range hosts {
		out = append(out, map[string]any{"name": h.Name, "addrs": apikey.FormatAllowedIPs(h.Addrs)})
	}
	return out
}

// hostNames : noms seuls (audit).
func hostNames(hosts []apikey.HostEntry) []string {
	out := []string{}
	for _, h := range hosts {
		out = append(out, h.Name)
	}
	return out
}

// adminAPIKeyResolve résout de nouveau les noms de domaine d'une clé (adresse du serveur
// changée) : adresses saisies à la main gardées, celles des noms remplacées.
func (p *Panel) adminAPIKeyResolve(w http.ResponseWriter, r *http.Request) {
	if !p.apiKeysAllowed(w, r) {
		return
	}
	_ = r.ParseForm()
	sess := session.From(r.Context())
	if !sess.ValidCSRF(apiKeysCSRF, r.PostForm.Get("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	name := r.PostForm.Get("name")
	var key *apikey.Key
	if list, err := p.APIKeys.List(r.Context()); err == nil {
		for _, k := range list {
			if k.Name == name && k.RevokedAt == nil {
				key = k
			}
		}
	}
	if key == nil {
		sess.AddFlash("danger", p.translator(r)("API key not found or already revoked."))
		http.Redirect(w, r, "/admin/api-keys", http.StatusFound)
		return
	}
	allowed, err := p.resolveAllowed(r, key.AllowedInput())
	ips, hosts := allowed.Prefixes, allowed.Hosts
	if err == nil {
		err = p.APIKeys.SetAllowedInput(r.Context(), name, allowed)
	}
	if err != nil {
		sess.AddFlash("danger", err.Error())
	} else {
		p.audit(r, "API_KEY_UPDATE", map[string]any{"name": name, "allowedIPs": apikey.FormatAllowedIPs(ips), "hosts": hostNames(hosts)})
		sess.AddFlash("success", p.translator(r)("Allowed IP addresses have been saved."))
	}
	http.Redirect(w, r, "/admin/api-keys", http.StatusFound)
}
