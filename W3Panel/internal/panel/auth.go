package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"database/sql"
	"w3panel/internal/account"
	"w3panel/internal/form"
	"w3panel/internal/i18n"
	"w3panel/internal/session"
	"w3panel/internal/store"
	"w3panel/internal/uptime"
	"w3panel/internal/web"
)

// Register ajoute au mux toutes les routes du panneau web. Méthodes restreintes : une
// méthode non prévue renvoie 405 (le PHP acceptait toutes les méthodes).
func (p *Panel) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /login", p.loginPage)
	mux.HandleFunc("POST /login", p.loginSubmit)
	mux.HandleFunc("GET /login/mfa", p.loginMFA)
	mux.HandleFunc("POST /login/mfa", p.loginMFA)
	mux.HandleFunc("GET /logout", p.logout)
	mux.HandleFunc("GET /autologin", p.autologin)
	mux.HandleFunc("POST /locale/change", p.changeLocale)
	mux.HandleFunc("GET /{$}", p.sites)
	mux.HandleFunc("GET /admin/user/creation", p.adminUserCreation)
	mux.HandleFunc("POST /admin/user/creation", p.adminUserCreation)
	p.registerSitePages(mux)
	p.registerSiteSQLite(mux)
	p.registerDatabasePages(mux)
	p.registerNewSitePages(mux)
	p.registerCertificatePages(mux)
	p.registerSecurityPages(mux)
	p.registerWAFPages(mux)
	p.registerProtectionPages(mux)
	p.registerWAFAdminPages(mux)
	p.registerAccountPages(mux)
	p.registerPageCachePages(mux)
	p.registerLogPages(mux)
	p.registerFileManagerPages(mux)
	p.registerUserPages(mux)
	p.registerAdminUserPages(mux)
	p.registerAdminEventPages(mux)
	p.registerAdminLogPages(mux)
	p.registerLoginProtectionPages(mux)
	p.registerAdminAPIKeyPages(mux)
	p.registerAdminSecurityPages(mux)
	p.registerAdminInstancePages(mux)
	p.registerAdminSettingsPages(mux)
	p.registerCloudSnapshotsPages(mux)
	p.registerAdminPHPVersionPages(mux)
	p.registerAdminAlertPages(mux)
	p.registerSiteMetricsPages(mux)
	p.registerAdminPostgreSQLPages(mux)
	p.registerAdminAntivirusPages(mux)
	p.registerSiteAntivirusPages(mux)
	p.registerWordPressPages(mux)
	p.registerRemoteBackupPages(mux)
	p.registerCloudPages(mux)
	p.registerAdminer(mux)
	mux.HandleFunc("GET /admin/app/version/check", p.appVersionCheck)
	// Modules en dernier (lot M0, G-332) : leurs motifs sont confinés à leurs préfixes.
	p.registerSiteProxyPages(mux)
	p.registerModulePages(mux)
}

// authError : erreur de connexion gardée en session (JSON) jusqu'au prochain affichage de
// /login.
type authError struct {
	Key  string            `json:"messageKey"`
	Data map[string]string `json:"messageData"`
}

const (
	valAuthError    = "auth_error"
	valLastUserName = "last_username"
	valTargetPath   = "target_path"
)

// loginPage affiche la page de connexion et l'erreur mémorisée, effacée ensuite. Base sans
// utilisateur : le middleware firewall renvoie d'abord vers la création du premier administrateur.
func (p *Panel) loginPage(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	var errData any
	if raw := s.Values[valAuthError]; raw != "" {
		var ae authError
		if json.Unmarshal([]byte(raw), &ae) == nil {
			data := map[string]any{}
			for k, v := range ae.Data {
				data[k] = v
			}
			errData = map[string]any{"messageKey": ae.Key, "messageData": data}
		}
		delete(s.Values, valAuthError)
		s.MarkDirty()
	}
	p.render(w, r, "Frontend/Login/login.html.twig", map[string]any{
		"authenticationError": errData,
		"last_username":       s.Values[valLastUserName],
	})
}

// loginFailed mémorise l'erreur de connexion en session puis renvoie vers la page de connexion.
func (p *Panel) loginFailed(w http.ResponseWriter, r *http.Request, key string, data map[string]string) {
	s := session.From(r.Context())
	raw, _ := json.Marshal(authError{Key: key, Data: data})
	s.Values = setValue(s.Values, valAuthError, string(raw))
	s.MarkDirty()
	http.Redirect(w, r, "/login", http.StatusFound)
}

// throttleMessage : message du blocage des connexions (domaine security) et ses paramètres ;
// la durée suit le réglage de Sécurité > Login Protection (G-397), arrondie à la minute.
func (p *Panel) throttleMessage() (string, map[string]string) {
	m := p.Accounts.ThrottleMinutes()
	key := "Too many failed login attempts, please try again in %minutes% minutes."
	if m == 1 {
		key = "Too many failed login attempts, please try again in %minutes% minute."
	}
	n := strconv.Itoa(m)
	return key, map[string]string{"%minutes%": n, "%count%": n}
}

// throttleText : message du blocage, traduit dans la langue de la requête.
func (p *Panel) throttleText(r *http.Request) string {
	cat, _ := i18n.Default()
	key, data := p.throttleMessage()
	return cat.Trans(key, "security", Locale(r.Context()), data)
}

// requestClient renvoie l'adresse IP et l'agent utilisateur de la requête (journal d'audit).
func requestClient(r *http.Request) account.Client {
	return account.Client{IP: web.ClientIP(r.Context()), UserAgent: r.UserAgent()}
}

// loginSubmit vérifie le formulaire de connexion (userName, password, _csrf_token
// « authenticate ») ; échec : erreur mémorisée et retour à /login ; succès : openSession.
func (p *Panel) loginSubmit(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	// Formulaire urlencodé seulement, borné (audit AE-3) : PostFormValue analysait aussi un
	// corps multipart avant toute authentification, fichiers temporaires compris.
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginForm)
	_ = r.ParseForm()
	userName := truncateRunes(r.PostForm.Get("userName"), maxUserNameKept)
	if !s.ValidCSRF("authenticate", r.PostForm.Get("_csrf_token")) {
		p.loginFailed(w, r, "Invalid CSRF token.", nil)
		return
	}
	// Nom gardé en session seulement après le contrôle CSRF, et tronqué (audit AE-4).
	s.Values = setValue(s.Values, valLastUserName, userName)
	s.MarkDirty()
	u, err := p.Accounts.Login(r.Context(), userName, r.PostForm.Get("password"), requestClient(r))
	switch {
	case errors.Is(err, account.ErrThrottled):
		key, data := p.throttleMessage()
		p.loginFailed(w, r, key, data)
		return
	case errors.Is(err, account.ErrBadCredentials):
		p.loginFailed(w, r, "Invalid credentials.", nil)
		return
	case err != nil:
		p.renderInternalError(w, r, err)
		return
	}
	p.openSession(w, r, u)
}

// openSession : nouvel identifiant de session (fixation), utilisateur, étape MFA si
// activée, puis page demandée avant la connexion ou liste des sites.
func (p *Panel) openSession(w http.ResponseWriter, r *http.Request, u *account.User) {
	ctx := r.Context()
	s := session.From(ctx)
	target := s.Values[valTargetPath]
	if err := session.Rotate(ctx); err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	s.UserID = u.ID
	s.MFAPending = u.MFA
	delete(s.Values, valTargetPath)
	delete(s.Values, valAuthError)
	s.MarkDirty()
	if u.MFA {
		http.Redirect(w, r, "/login/mfa", http.StatusFound)
		return
	}
	http.Redirect(w, r, safeTarget(target), http.StatusFound)
}

// safeTarget n'accepte qu'un chemin local (pas de redirection ouverte).
func safeTarget(t string) string {
	u, err := url.Parse(t)
	if t == "" || err != nil || u.IsAbs() || u.Host != "" || len(u.Path) == 0 || u.Path[0] != '/' || (len(u.Path) > 1 && u.Path[1] == '/') {
		return "/"
	}
	return t
}

// mfaForm construit le formulaire du code de double authentification.
func (p *Panel) mfaForm(r *http.Request) *form.Form {
	f := form.New("login_mfa", "/login/mfa")
	f.Add(&form.Field{Name: "mfaCode", Kind: form.Text, Required: true, Label: "Authentication Code",
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg mfa-code"}, {Key: "placeholder", Value: "Enter authentication code"}, {Key: "autocomplete", Value: "off"}}})
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Submit", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-login"}}})
	return f
}

// loginMFA : étape du code de double authentification, après le mot de passe. Code bon :
// nouvel identifiant de session puis page demandée avant la connexion ; sans étape MFA en
// attente : retour à /login.
func (p *Panel) loginMFA(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := session.From(ctx)
	u := CurrentUser(ctx)
	if u == nil || !s.MFAPending {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	f := p.mfaForm(r)
	if r.Method == http.MethodPost && f.Submitted(r) {
		if f.Bind(r, s.ValidCSRF) {
			code := f.Field("mfaCode")
			switch err := p.Accounts.VerifyMFA(ctx, u.ID, code.Value, requestClient(r)); {
			case err == nil:
				if err := session.Rotate(ctx); err != nil {
					p.renderInternalError(w, r, err)
					return
				}
				s.MFAPending = false
				target := s.Values[valTargetPath]
				delete(s.Values, valTargetPath)
				s.MarkDirty()
				http.Redirect(w, r, safeTarget(target), http.StatusFound)
				return
			case errors.Is(err, account.ErrThrottled):
				f.Errors = append(f.Errors, p.throttleText(r))
			case errors.Is(err, account.ErrBadMFACode):
				code.Errors = append(code.Errors, err.Error())
			default:
				p.renderInternalError(w, r, err)
				return
			}
		}
	}
	p.render(w, r, "Frontend/Login/login-mfa.html.twig", map[string]any{"form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// logout ferme la session et renvoie vers la page de connexion.
func (p *Panel) logout(w http.ResponseWriter, r *http.Request) {
	if err := session.Destroy(r.Context()); err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

var tokenRe = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)

// autologin : connexion par jeton à usage unique (fichier <TokenDir>/.token_<jeton> contenant
// {"userName", "expiration"}, supprimé à chaque essai) ; refus en JSON 401. Écarts avec le
// PHP : jeton limité à [A-Za-z0-9]{16,128}, compte actif exigé, MFA exigée si activée,
// événement LOGIN enregistré.
func (p *Panel) autologin(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	unauthorized := func(msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": msg})
	}
	if !tokenRe.MatchString(token) || p.TokenDir == "" {
		unauthorized("Unauthorized")
		return
	}
	path := filepath.Join(p.TokenDir, ".token_"+token)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		unauthorized("Token file not found")
		return
	}
	data, err := os.ReadFile(path)
	_ = os.Remove(path) // usage unique, même en cas d'échec
	var t struct {
		UserName   string `json:"userName"`
		Expiration int64  `json:"expiration"`
	}
	if err != nil || json.Unmarshal(data, &t) != nil || t.UserName == "" || t.Expiration == 0 {
		unauthorized("Unauthorized")
		return
	}
	if p.Now().Unix() >= t.Expiration {
		unauthorized("Token expired")
		return
	}
	u, err := account.Repo{DB: p.DB}.ByUserName(r.Context(), t.UserName)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if u == nil || !u.Active {
		unauthorized("Unauthorized")
		return
	}
	c := requestClient(r)
	if err := account.RecordEvent(r.Context(), p.DB, account.Event{Name: account.EventLogin, UserName: u.UserName, UserRole: u.Role, IP: c.IP, UserAgent: c.UserAgent, Time: p.Now()}); err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	p.openSession(w, r, u)
}

// changeLocale : la locale est appliquée par localeMiddleware ; retour à la page
// précédente si elle appartient au panneau (le PHP redirigeait vers n'importe quel Referer).
func (p *Panel) changeLocale(w http.ResponseWriter, r *http.Request) {
	target := "/"
	if ref, err := url.Parse(r.Referer()); err == nil && ref.Path != "" && (ref.Host == "" || ref.Host == r.Host) {
		target = safeTarget(ref.RequestURI())
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// linkedUsers : comptes du panneau de rôle Utilisateur rattachés à chaque site (user_sites), par
// domaine, noms dans l'ordre alphabétique. Une ligne restée pour un compte passé administrateur
// ou gestionnaire de sites ne compte pas : ces rôles voient tous les sites.
func (p *Panel) linkedUsers(ctx context.Context) (map[string][]string, error) {
	rows, err := p.DB.QueryContext(ctx, `SELECT s.domain_name, u.user_name FROM user_sites us JOIN site s ON s.id = us.site_id JOIN user u ON u.id = us.user_id
		WHERE u.role = ? ORDER BY u.user_name ASC`, account.RoleUser)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var domain, name string
		if err := rows.Scan(&domain, &name); err != nil {
			return nil, err
		}
		out[domain] = append(out[domain], name)
	}
	return out, rows.Err()
}

// siteAliasNames : domaines associés de chaque site, par domaine principal (G-345).
func siteAliasNames(ctx context.Context, db *store.DB) (map[string][]any, error) {
	rows, err := db.QueryContext(ctx, `SELECT s.domain_name, d.name FROM w3panel_site_domain d JOIN site s ON s.id = d.site_id ORDER BY s.domain_name, d.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]any{}
	for rows.Next() {
		var domain, name string
		if err := rows.Scan(&domain, &name); err != nil {
			return nil, err
		}
		out[domain] = append(out[domain], name)
	}
	return out, rows.Err()
}

// sites : liste des sites (tous pour ROLE_ADMIN et ROLE_SITE_MANAGER, ceux de user_sites
// pour ROLE_USER ; tri par domaine). Colonne « User » (G-144) : comptes rattachés à chaque
// site, montrée aux seuls rôles qui voient tous les sites ; un Utilisateur n'apprend pas le
// nom des autres comptes rattachés à ses sites.
func (p *Panel) sites(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r.Context())
	linked := map[string][]string{}
	if u.SeesAllSites() {
		var err error
		if linked, err = p.linkedUsers(r.Context()); err != nil {
			p.renderInternalError(w, r, err)
			return
		}
	}
	// Domaines associés (G-345) : « +N » à côté du domaine, liste en info-bulle.
	aliases, err := siteAliasNames(r.Context(), p.DB)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	// Panne relevée par la sonde de disponibilité (G-306) : badge une fois la panne notifiée.
	query := `SELECT s.domain_name, s.type, s.user, s.suspended_at IS NOT NULL, COALESCE(u.alerted, 0), u.down_since, COALESCE(u.last_code, 0), COALESCE(u.last_error, '')
		FROM site s LEFT JOIN w3panel_site_uptime u ON u.site_id = s.id ORDER BY s.domain_name ASC`
	var args []any
	if !u.SeesAllSites() {
		query = `SELECT s.domain_name, s.type, s.user, s.suspended_at IS NOT NULL, COALESCE(u.alerted, 0), u.down_since, COALESCE(u.last_code, 0), COALESCE(u.last_error, '')
			FROM site s JOIN user_sites us ON us.site_id = s.id LEFT JOIN w3panel_site_uptime u ON u.site_id = s.id WHERE us.user_id = ? ORDER BY s.domain_name ASC`
		args = append(args, u.ID)
	}
	// Fuseau lu avant le curseur : userLocation interroge la base, et une requête faite pendant le
	// parcours prend une seconde connexion ; quelques affichages simultanés vidaient la réserve de
	// connexions et s'attendaient les uns les autres (ARC2-085).
	loc := p.userLocation(r)
	rows, err := p.DB.QueryContext(r.Context(), query, args...)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	defer rows.Close()
	sites := []any{}
	for rows.Next() {
		var domain, typ, user, lastError string
		var down, lastCode int
		var suspended bool
		var downSince sql.NullTime
		if err := rows.Scan(&domain, &typ, &user, &suspended, &down, &downSince, &lastCode, &lastError); err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		names := []any{}
		for _, n := range linked[domain] {
			names = append(names, n)
		}
		v := map[string]any{"domainName": domain, "type": typ, "user": user, "linkedUsers": names, "aliases": aliases[domain], "suspended": suspended}
		if down == 1 {
			v["down"] = uptime.Describe(lastCode, lastError)
			v["downLabel"] = uptime.Label(lastCode)
			if downSince.Valid {
				v["downSince"] = downSince.Time.In(loc).Format(dateTimeLayout)
			}
		}
		sites = append(sites, v)
	}
	if err := rows.Err(); err != nil {
		p.renderInternalError(w, r, fmt.Errorf("liste des sites : %w", err))
		return
	}
	// Suspension (G-412) : boutons pour l'administrateur seulement (D1) ; badge pour tous (D4).
	p.render(w, r, "Frontend/Site/index.html.twig", map[string]any{"user": userView(u), "sites": sites, "showLinkedUsers": u.SeesAllSites(),
		"canSuspend": u.IsAdmin(), "suspendCSRF": siteSuspendCSRF})
}

// Bornes des données reçues avant authentification (audit AE-3 et AE-4).
const (
	maxLoginForm    = 64 << 10 // corps du formulaire de connexion
	maxUserNameKept = 180      // nom d'utilisateur gardé en session (« last_username »)
	maxTargetPath   = 2048     // adresse gardée en session pour y revenir après connexion
)

// truncateRunes coupe une chaîne à n caractères au plus.
func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
