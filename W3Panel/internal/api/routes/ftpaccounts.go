package routes

import (
	"context"
	"strings"
	"time"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/siteusers"
)

// Comptes FTPS d'un site (G-249, plan des comptes FTPS multiples, lot 4, réalisé : G-246 à G-249) : le compte principal
// <compte>.ftp, sur tout le dossier du compte du site, et jusqu'à 19 autres, chacun enfermé dans
// un dossier de la racine web du site. Mêmes règles que le panneau et wpanelctl (G-247).

// FTPAccount : un compte FTPS d'un site.
type FTPAccount struct {
	Name        string    `json:"name" doc:"nom après « <user>. » ; ftp : compte principal"`
	Login       string    `json:"login" doc:"nom de connexion FTPS (<user>.<name>)"`
	Main        bool      `json:"main" doc:"compte principal : tout le dossier du compte du site, ni supprimé ni déplacé"`
	Directory   string    `json:"directory" doc:"dossier, relatif au dossier du compte du site (« . » pour le compte principal)"`
	Path        string    `json:"path" doc:"chemin complet du dossier"`
	Unavailable string    `json:"unavailable,omitempty" doc:"dossier refusé par le serveur à la dernière écriture (absent, lien symbolique, autre propriétaire) : le compte ne peut pas se connecter"`
	CreatedAt   time.Time `json:"createdAt"`
}

// NewFTPAccount : POST /sites/{site}/ftp-accounts.
type NewFTPAccount struct {
	Name      string `json:"name" doc:"2 à 16 caractères : minuscules, chiffres, tirets ; ftp est réservé"`
	Directory string `json:"directory,omitempty" doc:"dossier de la racine web du site, existant : relatif à la racine web, ou chemin complet ; absent : la racine web"`
	Password  string `json:"password" doc:"différent de tous les autres mots de passe du site (SSH/SFTP et FTPS)"`
}

// FTPAccountPatch : PATCH /sites/{site}/ftp-accounts/{name}.
type FTPAccountPatch struct {
	Password  *string `json:"password,omitempty" doc:"nouveau mot de passe ; compte principal compris"`
	Directory *string `json:"directory,omitempty" doc:"nouveau dossier (pas pour le compte principal)"`
}

// ftpAccountView : vue d'un compte.
func ftpAccountView(st *site.Site, a siteusers.FTPAccount) FTPAccount {
	path := "/home/" + st.User
	if !a.Main {
		path += "/" + a.Directory
	}
	return FTPAccount{Name: a.Name, Login: a.Login, Main: a.Main, Directory: a.Directory, Path: path, Unavailable: a.Unavailable, CreatedAt: a.CreatedAt}
}

// ftpAccountError traduit les refus du service : compte inconnu (404), FTP fermé, compte principal
// et plafond (409), le reste en 422.
func ftpAccountError(v siteusers.Violations) error {
	for _, msgs := range v {
		for _, m := range msgs {
			switch m {
			case siteusers.MsgFTPAccountUnknown:
				return api.NotFound("FTP_ACCOUNT_NOT_FOUND", "compte FTPS inconnu pour ce site")
			case siteusers.MsgFTPClosed:
				return api.Conflict("FTP_CLOSED", "le FTP est fermé pour ce site (Paramètres > SSH / FTP)")
			case siteusers.MsgFTPAccountMain:
				return api.Conflict("FTP_ACCOUNT_MAIN", "le compte FTPS principal ne se supprime pas et garde le dossier du compte du site")
			case siteusers.MsgFTPAccountLimit:
				return api.Conflict("FTP_ACCOUNT_LIMIT", "le site a déjà 20 comptes FTPS")
			}
		}
	}
	return violations("VALIDATION_FAILED", v, nil)
}

// findFTPAccount : un compte du site par son nom.
func (d *Deps) findFTPAccount(ctx context.Context, st *site.Site, name string) (FTPAccount, error) {
	list, err := d.Services.SiteUsers.FTPAccounts(ctx, st)
	if err != nil {
		return FTPAccount{}, err
	}
	for _, a := range list {
		if a.Name == name {
			return ftpAccountView(st, a), nil
		}
	}
	return FTPAccount{}, api.NotFound("FTP_ACCOUNT_NOT_FOUND", "compte FTPS inconnu pour ce site : "+name)
}

// registerFTPAccounts déclare les routes des comptes FTPS d'un site.
func registerFTPAccounts(s *api.Server, d *Deps) {
	const tag = "Comptes SSH, SFTP, FTP"
	notFound := []string{"SITE_NOT_FOUND", "FTP_ACCOUNT_NOT_FOUND"}
	s.Add(
		api.Route{Method: "GET", Path: "/sites/{site}/ftp-accounts", Access: api.AccessUser, Tag: tag, Summary: "Comptes FTPS d'un site", Scope: apikey.ScopeSitesRead,
			Description: "Compte principal d'abord (s'il a un mot de passe), puis les autres par nom, avec leur dossier. Jamais de mot de passe.",
			Response:    []FTPAccount{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				list, err := d.Services.SiteUsers.FTPAccounts(ctx, st)
				if err != nil {
					return nil, err
				}
				out := []FTPAccount{}
				for _, a := range list {
					out = append(out, ftpAccountView(st, a))
				}
				return out, nil
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/ftp-accounts/{name}", Access: api.AccessUser, Tag: tag, Summary: "Fiche d'un compte FTPS", Scope: apikey.ScopeSitesRead,
			Response: FTPAccount{}, Errors: notFound,
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				return d.findFTPAccount(ctx, st, c.Param("name"))
			}},
		api.Route{Method: "POST", Path: "/sites/{site}/ftp-accounts", Access: api.AccessUser, Tag: tag, Summary: "Ajouter un compte FTPS", Scope: apikey.ScopeSitesWrite,
			Description: "Le compte ne voit que son dossier, qui doit exister dans la racine web du site. 20 comptes au plus par site, compte principal compris. " +
				"Le mot de passe du compte principal se pose par PUT …/login (ftpPassword) ou PATCH …/ftp-accounts/ftp.",
			Request: NewFTPAccount{}, Response: FTPAccount{}, Status: 201, Errors: []string{"SITE_NOT_FOUND", "VALIDATION_FAILED", "FTP_CLOSED", "FTP_ACCOUNT_LIMIT"},
			Handle: func(c *api.Ctx) (any, error) {
				var in NewFTPAccount
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				name := strings.TrimSpace(in.Name)
				v, err := d.Services.SiteUsers.CreateFTPAccount(ctx, st, siteusers.FTPAccountInput{Name: name, Directory: in.Directory, Password: in.Password})
				if err != nil {
					return nil, err
				}
				if len(v) > 0 {
					return nil, ftpAccountError(v)
				}
				d.audit(ctx, c, "SITE_FTP_ACCOUNT_ADD", map[string]any{"site": st.DomainName, "ftpUser": st.User + "." + name, "directory": siteusers.NormalizeFTPDirectory(st, in.Directory)})
				return d.findFTPAccount(ctx, st, name)
			}},
		api.Route{Method: "PATCH", Path: "/sites/{site}/ftp-accounts/{name}", Access: api.AccessUser, Tag: tag, Summary: "Modifier un compte FTPS", Scope: apikey.ScopeSitesWrite,
			Description: "`password` (compte principal compris), `directory` (sauf le compte principal). Les sessions ouvertes du compte sont coupées.",
			Request:     FTPAccountPatch{}, Response: FTPAccount{}, Errors: append([]string{"VALIDATION_FAILED", "FTP_CLOSED", "FTP_ACCOUNT_MAIN"}, notFound...),
			Handle: func(c *api.Ctx) (any, error) {
				var in FTPAccountPatch
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				if in.Password == nil && in.Directory == nil {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"password": {"rien à modifier"}})
				}
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				name := c.Param("name")
				// Compte principal : pas cherché (G-285, LP-AUDIT-176) ; absent de la liste tant qu'il
				// n'a pas de mot de passe, le PATCH le pose, comme dit la documentation.
				if name != rootop.FTPMainName {
					if _, err := d.findFTPAccount(ctx, st, name); err != nil {
						return nil, err
					}
				}
				svc := d.Services.SiteUsers
				// Mot de passe contrôlé avant tout changement (G-285, LP-AUDIT-177) : un mot de passe
				// refusé ne laisse plus le dossier déjà changé.
				if in.Password != nil && in.Directory != nil {
					v, err := svc.CheckFTPAccountPassword(ctx, st, name, *in.Password)
					if err != nil {
						return nil, err
					}
					if len(v) > 0 {
						return nil, ftpAccountError(v)
					}
				}
				if in.Directory != nil {
					v, err := svc.SetFTPAccountDirectory(ctx, st, name, *in.Directory)
					if err != nil {
						return nil, err
					}
					if len(v) > 0 {
						return nil, ftpAccountError(v)
					}
					d.audit(ctx, c, "SITE_FTP_ACCOUNT_DIRECTORY", map[string]any{"site": st.DomainName, "ftpUser": st.User + "." + name, "directory": siteusers.NormalizeFTPDirectory(st, *in.Directory)})
				}
				if in.Password != nil {
					v, err := svc.SetFTPAccountPassword(ctx, st, name, *in.Password)
					if err != nil {
						return nil, err
					}
					if len(v) > 0 {
						// Le compte principal passe par le formulaire de G-244 : son champ s'appelle
						// ftpPassword dans le service.
						return nil, ftpAccountError(renameField(v, "ftpPassword", "password"))
					}
					d.audit(ctx, c, "SITE_FTP_ACCOUNT_PASSWORD", map[string]any{"site": st.DomainName, "ftpUser": st.User + "." + name})
				}
				return d.findFTPAccount(ctx, st, name)
			}},
		api.Route{Method: "DELETE", Path: "/sites/{site}/ftp-accounts/{name}", Access: api.AccessUser, Tag: tag, Summary: "Supprimer un compte FTPS", Scope: apikey.ScopeSitesWrite, Confirm: "name",
			Description: "Sessions du compte coupées ; les fichiers restent. Le compte principal ne se supprime pas (409). Réponse 204, sans corps.",
			Status:      204, Errors: append([]string{"FTP_ACCOUNT_MAIN"}, notFound...),
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				name := c.Param("name")
				v, err := d.Services.SiteUsers.DeleteFTPAccount(ctx, st, name)
				if err != nil {
					return nil, err
				}
				if len(v) > 0 {
					return nil, ftpAccountError(v)
				}
				d.audit(ctx, c, "SITE_FTP_ACCOUNT_DELETE", map[string]any{"site": st.DomainName, "ftpUser": st.User + "." + name})
				return nil, nil
			}},
	)
}

// renameField renomme un champ de validation.
func renameField(v siteusers.Violations, from, to string) siteusers.Violations {
	if msgs, ok := v[from]; ok {
		delete(v, from)
		v[to] = append(v[to], msgs...)
	}
	return v
}
