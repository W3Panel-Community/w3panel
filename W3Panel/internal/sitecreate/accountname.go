package sitecreate

// Compte Unix d'un site choisi librement (G-341, demande de l'utilisateur du 2 déc. 2026 : « les
// noms et user de la base de données et le compte unix peuvent être choisis librement, maximum
// 6 caractères » ; champ vide au départ). Remplace le compte déduit du domaine (G-310) ; les
// sites existants gardent leur compte. Longueur portée à 6 à 12 caractères (G-357, demande du
// 2 déc. 2026 : « le compte unix doit obligatoirement faire 6 caractères minimum »).

// MinAccountName, MaxAccountName : longueurs d'un compte Linux de site.
const (
	MinAccountName = 6
	MaxAccountName = 12
)
