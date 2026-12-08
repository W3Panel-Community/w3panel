package waf

import (
	"context"

	"w3panel/internal/account"
	"w3panel/internal/store"
)

// Droits sur le pare-feu applicatif des sites (G-120, G-121, demandes de l'utilisateur du
// 18 nov. 2026) : l'administrateur, le gestionnaire de sites et l'Utilisateur, toujours, sur les
// sites auxquels ils ont accès (l'accès au site est contrôlé à part : site.Repo.CanAccess ;
// l'Utilisateur n'a que les sites qui lui sont rattachés). Les réglages du serveur (page
// Protection du serveur : niveau de paranoïa, seuils, mode des nouveaux sites) restent à
// l'administrateur seul (wafGlobalAllowed). Contrôlé sur chaque route, pas seulement à
// l'affichage.

// CanManage indique si un compte de ce rôle peut voir et régler le pare-feu applicatif des sites
// auxquels il a accès (rôle inconnu ou vide : refusé).
func CanManage(_ context.Context, _ *store.DB, role string) bool {
	switch role {
	case account.RoleAdmin, account.RoleSiteManager, account.RoleUser:
		return true
	default:
		return false
	}
}
