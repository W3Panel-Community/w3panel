package routes

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/site"
	"w3panel/internal/siteusers"
)

// Comptes SSH, SFTP et FTP d'un site (docs/doc_api.md ; G-164) : /sites/{site}/accounts.
// Un nom de compte est unique sur le serveur, tous types confondus : {account} désigne un seul
// compte, dont `type` dit la nature. Mêmes règles que le panneau (longueurs réglées, mot de
// passe SFTP permis ou non, G-130) ; comptes créés et modifiés par w3panel-root. Un compte
// d'un autre site répond 404, comme un compte inconnu. /users reste réservé aux personnes du
// panneau.

// Account : compte SSH, SFTP ou FTP d'un site (jamais son mot de passe).
type Account struct {
	UserName      string    `json:"userName"`
	Type          string    `json:"type" enum:"ssh,sftp,ftp"`
	Site          string    `json:"site" doc:"domaine du site"`
	HomeDirectory string    `json:"homeDirectory,omitempty" doc:"ftp : dossier du compte, sous /home/<utilisateur du site>"`
	PasswordSet   bool      `json:"passwordSet" doc:"un mot de passe est posé (toujours vrai pour ssh et ftp)"`
	SSHKeyCount   *int      `json:"sshKeyCount,omitempty" doc:"ssh, sftp : nombre de clés publiques (détail : …/ssh-keys)"`
	CreatedAt     time.Time `json:"createdAt"`
}

// AccountPatch : PATCH /sites/{site}/accounts/{account} ; champs absents inchangés.
type AccountPatch struct {
	HomeDirectory *string   `json:"homeDirectory,omitempty" doc:"ftp seulement"`
	SSHKeys       *[]string `json:"sshKeys,omitempty" doc:"ssh, sftp seulement : remplace toutes les clés"`
}

// AccountPassword : PUT /sites/{site}/accounts/{account}/password.
type AccountPassword struct {
	Password string `json:"password"`
}

// SSHKey : clé publique d'un compte.
type SSHKey struct {
	Key         string `json:"key" doc:"ligne OpenSSH : type, clé, commentaire"`
	Fingerprint string `json:"fingerprint,omitempty" doc:"empreinte SHA256 ; absente si la ligne n'est pas une clé lisible"`
}

// SSHKeysInput : PUT /sites/{site}/accounts/{account}/ssh-keys.
type SSHKeysInput struct {
	SSHKeys []string `json:"sshKeys" doc:"remplace toutes les clés ; liste vide : plus aucune clé"`
}

// keyLines : clés enregistrées (une par ligne) en liste, lignes vides retirées.
func keyLines(stored string) []string {
	out := []string{}
	for _, l := range strings.Split(stored, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// Bornes des clés SSH d'un compte (AX-21) : une clé RSA de 16 384 bits fait environ 2,8 Kio.
const (
	maxSSHKeys      = 50
	maxSSHKeyLength = 16 << 10
)

// joinKeys : clés reçues en une par ligne ; 422 pour une clé vide ou sur plusieurs lignes (elle
// ajouterait des lignes au fichier des clés).
func joinKeys(keys []string) (string, *api.Error) {
	// Nombre et longueur bornés (AX-21, audit du 22 nov. 2026) : chaque clé devient une ligne du
	// fichier authorized_keys.
	if len(keys) > maxSSHKeys {
		return "", api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"sshKeys": {fmt.Sprintf("%d clés au plus", maxSSHKeys)}})
	}
	clean := make([]string, 0, len(keys))
	for _, k := range keys {
		k = strings.TrimSpace(k)
		if k == "" || len(k) > maxSSHKeyLength || strings.ContainsFunc(k, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return "", api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"sshKeys": {"une clé publique OpenSSH par élément, sur une seule ligne"}})
		}
		clean = append(clean, k)
	}
	return strings.Join(clean, "\n"), nil
}

// sshKeysView : clés d'un compte avec leur empreinte.
func sshKeysView(stored string) []SSHKey {
	out := []SSHKey{}
	for _, l := range keyLines(stored) {
		k := SSHKey{Key: l}
		if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l)); err == nil {
			k.Fingerprint = ssh.FingerprintSHA256(pub)
		}
		out = append(out, k)
	}
	return out
}

// accountView : compte en objet de l'API.
func accountView(st *site.Site, a siteusers.Listed) Account {
	out := Account{UserName: a.UserName, Type: a.Kind, Site: st.DomainName, PasswordSet: a.PasswordSet, CreatedAt: a.CreatedAt}
	if a.Kind == siteusers.FTP {
		out.HomeDirectory = strings.TrimRight(a.HomeDirectory, "/")
	} else {
		n := len(keyLines(a.SSHKeys))
		out.SSHKeyCount = &n
	}
	return out
}

// siteAccount : site {site} et son compte {account} ; 404 ACCOUNT_NOT_FOUND s'il n'existe pas
// ou appartient à un autre site.
func (d *Deps) siteAccount(c *api.Ctx) (*site.Site, *siteusers.Listed, error) {
	ctx := c.R.Context()
	st, err := d.loadSite(ctx, c.Param("site"))
	if err != nil {
		return nil, nil, err
	}
	a, err := d.Services.SiteUsers.Find(ctx, st, c.Param("account"))
	if errors.Is(err, siteusers.ErrNotFound) {
		return nil, nil, api.NotFound("ACCOUNT_NOT_FOUND", "compte inconnu pour ce site : "+c.Param("account"))
	}
	if err != nil {
		return nil, nil, err
	}
	return st, a, nil
}

// accountEvent : événement d'audit d'un compte, celui du panneau (« SITE_FTP_USER_ADD »…).
func accountEvent(kind, action string) string {
	return "SITE_" + strings.ToUpper(kind) + "_USER_" + action
}

// updateAccount enregistre un compte par le service du panneau, qui réécrit le dossier (ftp)
// ou les clés (ssh, sftp) : les valeurs qui ne changent pas sont celles du compte. Rend le
// compte relu.
func (d *Deps) updateAccount(c *api.Ctx, st *site.Site, a *siteusers.Listed, in siteusers.Input, data map[string]any) (*siteusers.Listed, error) {
	ctx := c.R.Context()
	v, err := d.Services.SiteUsers.Update(ctx, a.Kind, st, &a.Account, in)
	if err != nil {
		return nil, err
	}
	if len(v) > 0 {
		return nil, violations("VALIDATION_FAILED", v, nil)
	}
	data["site"], data["userName"] = st.DomainName, a.UserName
	d.audit(ctx, c, accountEvent(a.Kind, "EDIT"), data)
	return d.Services.SiteUsers.Find(ctx, st, a.UserName)
}

// currentInput : valeurs actuelles d'un compte, point de départ d'une modification.
func currentInput(a *siteusers.Listed) siteusers.Input {
	return siteusers.Input{HomeDirectory: a.HomeDirectory, SSHKeys: a.SSHKeys}
}

// warnOutsideHtdocs : dossier FTP hors de htdocs : permis, avec le même avertissement que le
// panneau (le compte lit et modifie les autres fichiers du site, G-084).
func warnOutsideHtdocs(c *api.Ctx, st *site.Site, a *siteusers.Listed) {
	if a.Kind == siteusers.FTP && siteusers.OutsideHtdocs(st, a.HomeDirectory) {
		c.Message = "dossier hors de htdocs : ce compte FTP lit et modifie aussi les autres fichiers du site (sauvegardes, journaux, fichiers de configuration)"
	}
}

// registerAccounts déclare les routes des comptes SSH, SFTP et FTP d'un site.
func registerAccounts(s *api.Server, d *Deps) {
	const tag = "Comptes SSH, SFTP, FTP"
	notFound := []string{"SITE_NOT_FOUND", "ACCOUNT_NOT_FOUND"}
	s.Add(
		api.Route{Method: "GET", Path: "/sites/{site}/accounts", Access: api.AccessUser, Paginated: true, Tag: tag, Summary: "Comptes d'un site", Scope: apikey.ScopeSitesRead,
			Description: "Comptes SSH, SFTP et FTP du site, par nom. Jamais de mot de passe.",
			Query: []api.Param{{Name: "type", Description: "un ou plusieurs types : ssh, sftp, ftp"},
				{Name: "sort", Description: "userName (défaut) ou createdAt ; préfixe - pour l'ordre décroissant"}},
			Response: []Account{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				types, err := api.FilterValues(c.R, "type", siteusers.SSH, siteusers.SFTP, siteusers.FTP)
				if err != nil {
					return nil, err
				}
				field, desc, err := api.SortParam(c.R, "userName", "createdAt")
				if err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				list, err := d.Services.SiteUsers.List(ctx, st)
				if err != nil {
					return nil, err
				}
				out := []Account{}
				for _, a := range list {
					if types == nil || slices.Contains(types, a.Kind) {
						out = append(out, accountView(st, a))
					}
				}
				if field == "createdAt" {
					sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
				}
				if desc {
					slices.Reverse(out)
				}
				return out, nil
			}},
		// Plus de création de compte (G-240) : un site n'a qu'un compte, le sien. Les comptes créés
		// avant restent consultables, modifiables et supprimables.
		api.Route{Method: "GET", Path: "/sites/{site}/accounts/{account}", Access: api.AccessUser, Tag: tag, Summary: "Fiche d'un compte", Scope: apikey.ScopeSitesRead,
			Response: Account{}, Errors: notFound,
			Handle: func(c *api.Ctx) (any, error) {
				st, a, err := d.siteAccount(c)
				if err != nil {
					return nil, err
				}
				return accountView(st, *a), nil
			}},
		api.Route{Method: "PATCH", Path: "/sites/{site}/accounts/{account}", Access: api.AccessUser, Tag: tag, Summary: "Modifier un compte", Scope: apikey.ScopeSitesWrite,
			Description: "`homeDirectory` pour un compte ftp, `sshKeys` pour un compte ssh ou sftp (remplace toutes les clés). Le nom ne change pas ; " +
				"le mot de passe se change par PUT …/password.",
			Request: AccountPatch{}, Response: Account{}, Errors: append([]string{"VALIDATION_FAILED"}, notFound...),
			Handle: func(c *api.Ctx) (any, error) {
				var in AccountPatch
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				st, a, err := d.siteAccount(c)
				if err != nil {
					return nil, err
				}
				bad := map[string][]string{}
				if in.HomeDirectory != nil && a.Kind != siteusers.FTP {
					bad["homeDirectory"] = []string{"champ sans objet pour un compte " + a.Kind}
				}
				if in.SSHKeys != nil && a.Kind == siteusers.FTP {
					bad["sshKeys"] = []string{"champ sans objet pour un compte ftp"}
				}
				if in.HomeDirectory == nil && in.SSHKeys == nil {
					bad[map[bool]string{true: "homeDirectory", false: "sshKeys"}[a.Kind == siteusers.FTP]] = []string{"rien à modifier"}
				}
				if len(bad) > 0 {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", bad)
				}
				input, data := currentInput(a), map[string]any{}
				if in.HomeDirectory != nil {
					input.HomeDirectory = strings.TrimSpace(*in.HomeDirectory)
					data["homeDirectory"] = siteusers.NormalizeHome(input.HomeDirectory)
				}
				if in.SSHKeys != nil {
					keys, kerr := joinKeys(*in.SSHKeys)
					if kerr != nil {
						return nil, kerr
					}
					input.SSHKeys, data["sshKeys"] = keys, keys
				}
				if a, err = d.updateAccount(c, st, a, input, data); err != nil {
					return nil, err
				}
				warnOutsideHtdocs(c, st, a)
				return accountView(st, *a), nil
			}},
		api.Route{Method: "DELETE", Path: "/sites/{site}/accounts/{account}", Access: api.AccessUser, Tag: tag, Summary: "Supprimer un compte", Scope: apikey.ScopeSitesWrite, Confirm: "account",
			Description: "Sessions du compte coupées, compte retiré du système. Compte ssh : son dossier personnel est supprimé ; comptes sftp et ftp : le dossier, " +
				"qui est celui du site, reste. Réponse 204, sans corps.",
			Status: 204, Errors: notFound,
			Handle: func(c *api.Ctx) (any, error) {
				st, a, err := d.siteAccount(c)
				if err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				if err := d.Services.SiteUsers.Delete(ctx, a.Kind, &a.Account); err != nil {
					return nil, err
				}
				d.audit(ctx, c, accountEvent(a.Kind, "DELETE"), map[string]any{"site": st.DomainName, "userName": a.UserName})
				return nil, nil
			}},
		api.Route{Method: "PUT", Path: "/sites/{site}/accounts/{account}/password", Access: api.AccessUser, Tag: tag, Summary: "Changer le mot de passe d'un compte", Scope: apikey.ScopeSitesWrite,
			Description: "Longueur minimale réglée dans le panneau. Compte sftp : refusé (409) tant que le mot de passe SSH/SFTP n'est pas permis pour son site. Réponse 204, sans corps.",
			Request:     AccountPassword{}, Status: 204, Errors: append([]string{"VALIDATION_FAILED", "SFTP_PASSWORD_DISABLED"}, notFound...),
			Handle: func(c *api.Ctx) (any, error) {
				var in AccountPassword
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				st, a, err := d.siteAccount(c)
				if err != nil {
					return nil, err
				}
				password := strings.TrimSpace(in.Password)
				if password == "" {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"password": {"obligatoire"}})
				}
				if a.Kind == siteusers.SFTP {
					access, err := d.Services.SiteUsers.SiteAccess(c.R.Context(), st.ID)
					if err != nil {
						return nil, err
					}
					if !access.Password {
						return nil, api.Conflict("SFTP_PASSWORD_DISABLED", "le mot de passe SSH/SFTP n'est pas permis pour ce site (Paramètres > SSH / FTP)")
					}
				}
				input := currentInput(a)
				input.Password = password
				if _, err := d.updateAccount(c, st, a, input, map[string]any{"passwordChanged": true}); err != nil {
					return nil, err
				}
				return nil, nil
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/accounts/{account}/ssh-keys", Access: api.AccessUser, Paginated: true, Tag: tag, Summary: "Clés publiques d'un compte", Scope: apikey.ScopeSitesRead,
			Description: "Comptes ssh et sftp. Chaque clé avec son empreinte SHA256.",
			Response:    []SSHKey{}, Errors: append([]string{"SSH_KEYS_NOT_SUPPORTED"}, notFound...),
			Handle: func(c *api.Ctx) (any, error) {
				_, a, err := d.siteAccount(c)
				if err != nil {
					return nil, err
				}
				if a.Kind == siteusers.FTP {
					return nil, errNoSSHKeys
				}
				return sshKeysView(a.SSHKeys), nil
			}},
		api.Route{Method: "PUT", Path: "/sites/{site}/accounts/{account}/ssh-keys", Access: api.AccessUser, Tag: tag, Summary: "Remplacer les clés publiques d'un compte", Scope: apikey.ScopeSitesWrite,
			Description: "Comptes ssh et sftp : remplace toutes les clés. Compte sftp : clés sans option, de type accepté, contrôlées de nouveau du côté root ; " +
				"la dernière clé ne se retire pas d'un compte sans mot de passe.",
			Request: SSHKeysInput{}, Response: []SSHKey{}, Errors: append([]string{"VALIDATION_FAILED", "SSH_KEYS_NOT_SUPPORTED"}, notFound...),
			Handle: func(c *api.Ctx) (any, error) {
				var in SSHKeysInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				st, a, err := d.siteAccount(c)
				if err != nil {
					return nil, err
				}
				if a.Kind == siteusers.FTP {
					return nil, errNoSSHKeys
				}
				keys, kerr := joinKeys(in.SSHKeys)
				if kerr != nil {
					return nil, kerr
				}
				input := currentInput(a)
				input.SSHKeys = keys
				if a, err = d.updateAccount(c, st, a, input, map[string]any{"sshKeys": keys}); err != nil {
					return nil, err
				}
				return sshKeysView(a.SSHKeys), nil
			}},
	)
}

// errNoSSHKeys : un compte FTP n'a pas de clés.
var errNoSSHKeys = api.Unprocessable("SSH_KEYS_NOT_SUPPORTED", "un compte ftp n'a pas de clés SSH", nil)
