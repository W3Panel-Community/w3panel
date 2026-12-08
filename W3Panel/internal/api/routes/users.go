package routes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/auth"
	"w3panel/internal/session"
	"w3panel/internal/validate"
)

// Utilisateurs du panneau (docs/doc_api.md ; G-162) : {user} est l'identifiant stable du
// compte (numérique), car son nom peut changer (PATCH accepte userName).

// User : compte du panneau.
type User struct {
	ID        int64    `json:"id" doc:"identifiant stable, à utiliser dans les chemins"`
	UserName  string   `json:"userName"`
	FirstName string   `json:"firstName"`
	LastName  string   `json:"lastName"`
	Email     string   `json:"email"`
	Role      string   `json:"role" enum:"admin,site-manager,user"`
	Active    bool     `json:"active"`
	MFA       bool     `json:"mfa" doc:"double authentification activée"`
	Timezone  string   `json:"timezone"`
	Sites     []string `json:"sites" doc:"sites rattachés (ROLE_USER seulement ; les autres rôles voient tous les sites)"`
}

// NewUserInput : POST /users (wpanelctl user:add).
type NewUserInput struct {
	UserName  string   `json:"userName"`
	Email     string   `json:"email"`
	FirstName string   `json:"firstName"`
	LastName  string   `json:"lastName"`
	Password  string   `json:"password"`
	Role      string   `json:"role,omitempty" doc:"admin, site-manager ou user (ROLE_ADMIN, ROLE_SITE_MANAGER, ROLE_USER acceptés) ; défaut user"`
	Sites     []string `json:"sites,omitempty" doc:"obligatoire pour ROLE_USER : domaines existants"`
	Timezone  string   `json:"timezone,omitempty" doc:"défaut UTC"`
	Active    *bool    `json:"active,omitempty" doc:"défaut true"`
}

// UserPatch : PATCH /users/{user} ; champs absents inchangés.
type UserPatch struct {
	UserName  *string   `json:"userName,omitempty"`
	Email     *string   `json:"email,omitempty"`
	FirstName *string   `json:"firstName,omitempty"`
	LastName  *string   `json:"lastName,omitempty"`
	Role      *string   `json:"role,omitempty"`
	Sites     *[]string `json:"sites,omitempty"`
	Timezone  *string   `json:"timezone,omitempty"`
	Active    *bool     `json:"active,omitempty"`
}

// PasswordInput : PUT /users/{user}/password.
type PasswordInput struct {
	Password string `json:"password"`
}

// MeUser : utilisateur du panneau auquel la clé est rattachée, et ce qu'il voit.
type MeUser struct {
	ID       int64    `json:"id"`
	UserName string   `json:"userName"`
	Role     string   `json:"role" enum:"admin,site-manager,user"`
	AllSites bool     `json:"allSites" doc:"voit tous les sites (administrateur, gestionnaire de sites)"`
	Sites    []string `json:"sites" doc:"sites rattachés quand allSites est faux"`
}

// MeKey : clé utilisée pour la requête (jamais son secret).
type MeKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"`
	AllowedIPs []string   `json:"allowedIps" doc:"adresses ou réseaux d'où la clé peut être utilisée"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty" doc:"fin de validité ; absent : la clé n'expire pas"`
}

// Me : GET /users/me. Les droits d'une requête sont ceux de l'utilisateur, limités par les
// portées de la clé.
type Me struct {
	User *MeUser `json:"user" doc:"null : clé sans utilisateur, droits d'un administrateur"`
	Key  MeKey   `json:"key"`
}

var userFieldRename = map[string]string{"plainPassword": "password"}

// normalizeRole : ROLE_* ou alias de wpanelctl user:add (admin, site-manager, user).
func normalizeRole(r string) string {
	r = strings.TrimSpace(r)
	if r == "" {
		return account.RoleUser
	}
	if !strings.HasPrefix(r, "ROLE_") {
		r = "ROLE_" + strings.ToUpper(strings.ReplaceAll(r, "-", "_"))
	}
	return r
}

// apiRole : rôle du panneau (ROLE_*) dans la forme de l'API, en minuscules comme en entrée
// (AX-40, audit du 22 nov. 2026).
func apiRole(r string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(r, "ROLE_")), "_", "-")
}

// userView convertit un utilisateur du panneau en réponse de l'API (sites compris).
func (d *Deps) userView(ctx context.Context, u *account.User) (*User, error) {
	repo := account.Repo{DB: d.PanelDB}
	sites, err := repo.SitesOf(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	if sites == nil {
		sites = []string{}
	}
	tz := ""
	if u.TimezoneID.Valid {
		if tz, err = repo.TimezoneName(ctx, u.TimezoneID.Int64); err != nil {
			return nil, err
		}
	}
	return &User{ID: u.ID, UserName: u.UserName, FirstName: u.FirstName, LastName: u.LastName, Email: u.Email, Role: apiRole(u.Role), Active: u.Active, MFA: u.MFA, Timezone: tz, Sites: sites}, nil
}

// loadUser charge un utilisateur par son identifiant, tel qu'il est dans le chemin (404 s'il
// n'existe pas, ou si ce n'est pas un identifiant : un nom d'utilisateur n'est pas une adresse).
func (d *Deps) loadUser(ctx context.Context, param string) (*account.User, error) {
	id, err := strconv.ParseInt(param, 10, 64)
	if err != nil || id < 1 || strconv.FormatInt(id, 10) != param {
		return nil, api.NotFound("USER_NOT_FOUND", "utilisateur inconnu : "+param)
	}
	u, err := account.Repo{DB: d.PanelDB}.ByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, api.NotFound("USER_NOT_FOUND", "utilisateur inconnu : "+param)
	}
	return u, nil
}

// userPath : adresse d'un utilisateur.
func userPath(id int64) string { return api.Prefix + "/users/" + strconv.FormatInt(id, 10) }

// checkUser : validation commune à la création et à la modification (mêmes règles que le
// formulaire d'administration : contraintes du compte, rôle, sites, fuseau). Rend les
// domaines rattachés, ou une erreur 422 VALIDATION_FAILED.
func (d *Deps) checkUser(ctx context.Context, n *account.NewUser, excludeID int64, passwordRequired bool, tz string, sites []string) ([]string, *api.Error, error) {
	n.Normalize()
	id, err := account.Repo{DB: d.PanelDB}.TimezoneID(ctx, tz)
	if err != nil {
		return nil, nil, err
	}
	n.TimezoneID = id
	viol, err := n.ValidateFor(ctx, d.PanelDB, excludeID, passwordRequired)
	if err != nil {
		return nil, nil, err
	}
	if !account.ValidRole(n.Role) {
		viol["role"] = append(viol["role"], validate.MsgChoice)
	}
	if id == 0 {
		viol["timezone"] = []string{"fuseau horaire inconnu : " + tz}
	}
	domains, msgs, err := account.ResolveSites(ctx, d.PanelDB, n.Role, strings.Join(sites, ","), excludeID)
	if err != nil {
		return nil, nil, err
	}
	if len(msgs) > 0 {
		viol["sites"] = append(viol["sites"], msgs...)
	}
	for k, v := range viol {
		if len(v) == 0 {
			delete(viol, k)
		}
	}
	if len(viol) > 0 {
		return nil, violations("VALIDATION_FAILED", viol, userFieldRename), nil
	}
	return domains, nil, nil
}

// closeSessions ferme toutes les sessions du panneau d'un utilisateur.
func (d *Deps) closeSessions(ctx context.Context, userID int64) {
	if _, err := session.NewStore(d.PanelDB).DestroyAll(ctx, userID); err != nil {
		d.Log.Error("api : fermeture des sessions", "utilisateur", userID, "erreur", err)
	}
}

var errLastAdmin = api.Conflict("LAST_ADMIN", account.MsgLastAdmin)

// registerUsers déclare les routes des utilisateurs du panneau.
func registerUsers(s *api.Server, d *Deps) {
	s.Add(
		api.Route{Method: "GET", Path: "/users/me", Access: api.AccessUser, Tag: "Utilisateurs", Summary: "Utilisateur et clé de la requête", Response: Me{},
			Description: "L'utilisateur du panneau auquel la clé est rattachée (`user`, ou `null` pour une clé sans utilisateur, qui a les droits d'un " +
				"administrateur), ce qu'il voit, et la clé utilisée : portées, adresses autorisées, fin de validité. Aucune portée requise.",
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				ips := make([]string, 0, len(c.Key.AllowedIPs))
				for _, p := range c.Key.AllowedIPs {
					ips = append(ips, p.String())
				}
				out := Me{Key: MeKey{ID: c.Key.ID, Name: c.Key.Name, Scopes: c.Key.Scopes, AllowedIPs: ips, CreatedAt: c.Key.CreatedAt, LastUsedAt: c.Key.LastUsed, ExpiresAt: c.Key.ExpiresAt}}
				if u := principalFrom(ctx); u != nil {
					me := &MeUser{ID: u.ID, UserName: u.UserName, Role: apiRole(u.Role), AllSites: u.SeesAllSites(), Sites: []string{}}
					if !me.AllSites {
						sites, err := account.Repo{DB: d.PanelDB}.SitesOf(ctx, u.ID)
						if err != nil {
							return nil, err
						}
						me.Sites = append(me.Sites, sites...)
					}
					out.User = me
				}
				return out, nil
			}},
		api.Route{Method: "GET", Path: "/users", Paginated: true, Tag: "Utilisateurs", Summary: "Liste des utilisateurs", Scope: apikey.ScopeUsersRead, Response: []User{},
			Query: []api.Param{{Name: "role", Description: "un ou plusieurs rôles : admin, site-manager, user"}},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				roles, err := api.FilterValues(c.R, "role", "admin", "site-manager", "user", account.RoleAdmin, account.RoleSiteManager, account.RoleUser)
				if err != nil {
					return nil, err
				}
				for i, r := range roles {
					roles[i] = normalizeRole(r)
				}
				users, _, err := account.Repo{DB: d.PanelDB}.AdminList(ctx)
				if err != nil {
					return nil, err
				}
				out := []User{}
				for i := range users {
					if roles != nil && !slices.Contains(roles, users[i].Role) {
						continue
					}
					v, err := d.userView(ctx, &users[i])
					if err != nil {
						return nil, err
					}
					out = append(out, *v)
				}
				return out, nil
			}},
		api.Route{Method: "GET", Path: "/users/{user}", Tag: "Utilisateurs", Summary: "Fiche d'un utilisateur", Scope: apikey.ScopeUsersRead, Response: User{}, Errors: []string{"USER_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				u, err := d.loadUser(c.R.Context(), c.Param("user"))
				if err != nil {
					return nil, err
				}
				return d.userView(c.R.Context(), u)
			}},
		api.Route{Method: "POST", Path: "/users", Tag: "Utilisateurs", Summary: "Créer un utilisateur", Scope: apikey.ScopeUsersWrite, Request: NewUserInput{}, Response: User{}, Status: 201,
			Description: "Équivalent de `wpanelctl user:add` et du formulaire d'administration.", Errors: []string{"VALIDATION_FAILED"},
			Handle: func(c *api.Ctx) (any, error) {
				var in NewUserInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				// E-mail en minuscules, comme wpanelctl user:add (le formulaire du panneau garde la casse).
				n := account.NewUser{UserName: in.UserName, Email: strings.ToLower(strings.TrimSpace(in.Email)), FirstName: in.FirstName, LastName: in.LastName, Password: strings.TrimSpace(in.Password), Role: normalizeRole(in.Role)}
				tz := strings.TrimSpace(in.Timezone)
				if tz == "" {
					tz = "UTC"
				}
				if err := requireAdminScopeFor(c, n.Role); err != nil {
					return nil, err
				}
				domains, verr, err := d.checkUser(ctx, &n, 0, true, tz, in.Sites)
				if err != nil || verr != nil {
					return nil, firstError(verr, err)
				}
				active := in.Active == nil || *in.Active
				if _, err := account.CreateUser(ctx, d.PanelDB, n, active, domains, d.Now()); err != nil {
					return nil, err
				}
				d.audit(ctx, c, account.EventAdminUserAdd, map[string]any{"userName": n.UserName, "firstName": n.FirstName, "lastName": n.LastName, "email": n.Email, "role": n.Role, "sites": strings.Join(domains, ", ")})
				u, err := account.Repo{DB: d.PanelDB}.ByUserName(ctx, n.UserName)
				if err != nil {
					return nil, err
				}
				if u == nil {
					return nil, errors.New("utilisateur créé introuvable : " + n.UserName)
				}
				c.W.Header().Set("Location", userPath(u.ID))
				c.Message = "utilisateur créé"
				return d.userView(ctx, u)
			}},
		api.Route{Method: "PATCH", Path: "/users/{user}", Tag: "Utilisateurs", Summary: "Modifier un utilisateur", Scope: apikey.ScopeUsersWrite, Request: UserPatch{}, Response: User{},
			Description: "Champs absents inchangés ; le nom peut changer, l'identifiant du chemin reste. Le mot de passe se change par PUT /users/{user}/password. Désactiver un compte ferme ses sessions. " +
				"Retirer le dernier administrateur actif est refusé (409).",
			Errors: []string{"USER_NOT_FOUND", "VALIDATION_FAILED", "LAST_ADMIN"},
			Handle: func(c *api.Ctx) (any, error) {
				var in UserPatch
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				u, err := d.loadUser(ctx, c.Param("user"))
				if err != nil {
					return nil, err
				}
				cur, err := d.userView(ctx, u)
				if err != nil {
					return nil, err
				}
				pick := func(p *string, v string) string {
					if p != nil {
						return *p
					}
					return v
				}
				n := account.NewUser{UserName: pick(in.UserName, u.UserName), Email: pick(in.Email, u.Email), FirstName: pick(in.FirstName, u.FirstName),
					LastName: pick(in.LastName, u.LastName), Role: u.Role}
				if in.Role != nil {
					n.Role = normalizeRole(*in.Role)
				}
				sites := cur.Sites
				if in.Sites != nil {
					sites = *in.Sites
				}
				active := u.Active
				if in.Active != nil {
					active = *in.Active
				}
				if err := requireAdminScopeFor(c, u.Role, n.Role); err != nil {
					return nil, err
				}
				domains, verr, err := d.checkUser(ctx, &n, u.ID, false, pick(in.Timezone, cur.Timezone), sites)
				if err != nil || verr != nil {
					return nil, firstError(verr, err)
				}
				switch err := account.UpdateUser(ctx, d.PanelDB, u.ID, n, active, domains, d.Now()); {
				case errors.Is(err, account.ErrLastAdmin):
					return nil, errLastAdmin
				case err != nil:
					return nil, err
				}
				if !active && u.Active {
					d.closeSessions(ctx, u.ID)
				}
				data := map[string]any{"userName": n.UserName, "firstName": n.FirstName, "lastName": n.LastName, "email": n.Email, "role": n.Role, "sites": strings.Join(domains, ", ")}
				data["status"] = map[bool]int{true: 1, false: 0}[active]
				d.audit(ctx, c, account.EventAdminUserUpdate, data)
				u, err = d.loadUser(ctx, c.Param("user"))
				if err != nil {
					return nil, err
				}
				return d.userView(ctx, u)
			}},
		api.Route{Method: "DELETE", Path: "/users/{user}", Tag: "Utilisateurs", Summary: "Supprimer un utilisateur", Scope: apikey.ScopeUsersWrite, Confirm: "user",
			Description: "Équivalent de `wpanelctl user:delete --force`. Supprimer le dernier administrateur actif est refusé (409). Réponse 204, sans corps.",
			Status:      204, Errors: []string{"USER_NOT_FOUND", "LAST_ADMIN"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				u, err := d.loadUser(ctx, c.Param("user"))
				if err != nil {
					return nil, err
				}
				if err := requireAdminScopeFor(c, u.Role); err != nil {
					return nil, err
				}
				// Cas d'usage commun au panneau et à wpanelctl (G-211, AG-62) : dernier
				// administrateur refusé, sessions fermées, clés d'API révoquées (AX-3).
				var keys account.KeyRevoker
				if d.APIDB != nil {
					keys = &apikey.Store{DB: d.APIDB}
				}
				res, err := (account.Repo{DB: d.PanelDB}).DeleteUser(ctx, u.ID, keys)
				if errors.Is(err, account.ErrLastAdmin) {
					return nil, errLastAdmin
				} else if err != nil {
					return nil, err
				}
				// Journalisé après la suppression (elle était journalisée avant, même en cas d'échec : AF-8).
				d.audit(ctx, c, account.EventAdminUserDelete, map[string]any{"userName": u.UserName, "firstName": u.FirstName, "lastName": u.LastName, "email": u.Email, "role": u.Role})
				if res.KeysErr != nil {
					d.Log.Warn("clés d'API du compte supprimé non révoquées", "utilisateur", u.UserName, "erreur", res.KeysErr)
				}
				return nil, nil
			}},
		api.Route{Method: "PUT", Path: "/users/{user}/password", Tag: "Utilisateurs", Summary: "Changer le mot de passe", Scope: apikey.ScopeUsersWrite, Request: PasswordInput{},
			Description: "Équivalent de `wpanelctl user:reset:password`. Ferme toutes les sessions du compte. Réponse 204, sans corps.", Status: 204, Errors: []string{"USER_NOT_FOUND", "VALIDATION_FAILED"},
			Handle: func(c *api.Ctx) (any, error) {
				var in PasswordInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				u, err := d.loadUser(ctx, c.Param("user"))
				if err != nil {
					return nil, err
				}
				if err := requireAdminScopeFor(c, u.Role); err != nil {
					return nil, err
				}
				pass := strings.TrimSpace(in.Password)
				if n := len([]rune(pass)); n < account.PasswordMinLength || n > account.PasswordMaxLength {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées par W3Panel",
						map[string][]string{"password": {fmt.Sprintf("de %d à %d caractères", account.PasswordMinLength, account.PasswordMaxLength)}})
				}
				hash, err := auth.HashPassword(pass)
				if err != nil {
					return nil, err
				}
				if err := (account.Repo{DB: d.PanelDB}).SetPasswordHash(ctx, u.ID, hash, d.Now()); err != nil {
					return nil, err
				}
				d.closeSessions(ctx, u.ID)
				d.audit(ctx, c, account.EventAdminUserUpdate, map[string]any{"userName": u.UserName, "password": "changed"})
				return nil, nil
			}},
		api.Route{Method: "DELETE", Path: "/users/{user}/mfa", Tag: "Utilisateurs", Summary: "Désactiver la double authentification", Scope: apikey.ScopeUsersWrite, Confirm: "user",
			Description: "Équivalent de `wpanelctl user:disable:mfa`. Affaiblit la protection du compte : `?confirm=<identifiant>` exigé, comme pour les autres " +
				"opérations sensibles. Réponse 204, sans corps.",
			Status: 204, Errors: []string{"USER_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				u, err := d.loadUser(ctx, c.Param("user"))
				if err != nil {
					return nil, err
				}
				if err := requireAdminScopeFor(c, u.Role); err != nil {
					return nil, err
				}
				if err := (account.Repo{DB: d.PanelDB}).SetMFA(ctx, u.ID, false, d.Now()); err != nil {
					return nil, err
				}
				d.audit(ctx, c, account.EventAdminUserUpdate, map[string]any{"userName": u.UserName, "mfa": 0})
				return nil, nil
			}},
	)
}

// firstError renvoie l'erreur ordinaire si elle existe, sinon l'erreur d'API (appel
// réservé au cas où l'une des deux n'est pas nil).
func firstError(a *api.Error, err error) error {
	if err != nil {
		return err
	}
	return a
}

// requireAdminScopeFor refuse (403 INSUFFICIENT_SCOPE) une action sur un compte
// administrateur ou gestionnaire de sites sans la portée admin : créer ou promouvoir un administrateur, modifier ou
// supprimer un administrateur, changer son mot de passe ou retirer sa double
// authentification. Sans ce contrôle, la portée users:write équivalait à admin (audit AE-2).
func requireAdminScopeFor(c *api.Ctx, roles ...string) error {
	for _, role := range roles {
		// Gestionnaire de sites compris (AX-22, audit du 22 nov. 2026) : prendre son compte
		// (mot de passe, double authentification) donnait tous ses droits dans le panneau à une
		// clé qui n'a que users:write.
		if (role == account.RoleAdmin || role == account.RoleSiteManager) && !c.Key.Allows(apikey.ScopeAdmin) {
			return &api.Error{Status: http.StatusForbidden, Code: "INSUFFICIENT_SCOPE", Message: "portée requise : admin (compte administrateur ou gestionnaire de sites)"}
		}
	}
	return nil
}
