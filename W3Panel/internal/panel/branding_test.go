package panel

import (
	"strings"
	"testing"

	"w3panel/internal/account"
)

// Marque (demande de l'utilisateur, 14 et 15 nov. 2026 ; logos W3Panel le 4 déc. 2026 ; titre,
// pied de page et liens d'accueil en W3Panel le 5 déc., G-402) : logo, favicon et nom sur la
// connexion, la création du premier administrateur et les pages connectées ; plus aucun
// logo ni nom de l'éditeur ; le src du logo de l'en-tête est une seule adresse (le PHP
// collait deux URL à la suite).
func TestW3PanelBranding(t *testing.T) {
	e := setup(t)
	check := func(page, body string, want ...string) {
		t.Helper()
		for _, w := range append(want, "<title>W3Panel", `<meta name="description" content="W3Panel">`, `title="W3Panel"`) {
			if !strings.Contains(body, w) {
				t.Errorf("%s : %q absent", page, w)
			}
		}
		old := "Go" + "Panel" // ancien nom du produit, écrit en deux morceaux pour TestNoOldProductName
		// Nom d'avant 0.40.0 et abréviation de son compte, en deux morceaux pour TestNoLegacyNames :
		// ni titre, ni logo, ni image sous ces noms.
		legacy, legacyAccount := "Light"+"Panel", "l"+"panel"
		for _, bad := range []string{legacy, strings.ToLower(legacy), legacyAccount, "images/logo.svg", "images/logo-dark.svg", old, strings.ToLower(old)} {
			if strings.Contains(body, bad) {
				t.Errorf("%s : %q présent", page, bad)
			}
		}
	}
	_, body := e.get(t, "/admin/user/creation")
	check("création de l'administrateur", body, "w3panel-logo.png", "w3panel-logo-dark.png")

	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	_, body = e.get(t, "/login")
	check("connexion", body, `alt="W3Panel"`, "w3panel-logo.png", "w3panel-logo-dark.png", "/assets/images/favicon.svg", "/assets/images/favicon.ico", "/assets/images/apple-touch-icon.png")

	e.login(t, "admin", "admin123!")
	// Nouvelle interface : logo de la barre latérale (clair et sombre).
	_, body = e.get(t, "/")
	check("/", body, "w3panel-logo.png", "w3panel-logo-dark.png")
	_, body = e.get(t, "/admin/users")
	check("/admin/users", body, "w3panel-logo.png", "w3panel-logo-dark.png")
	if !strings.Contains(body, " W3Panel · v") {
		t.Error("pied de page : nom du produit absent")
	}

}
