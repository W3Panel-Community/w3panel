package panel

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/uiskin"
)

// G-297 : les thèmes règlent aussi le fond, le menu latéral, la barre du haut, les cartes, les
// boutons, les champs et les tableaux, par des variables --lp-* déclarées une fois avec les
// valeurs de Nordique (clair et sombre), puis redéfinies par chaque thème en clair et en sombre.
func TestSkinStylesG297(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	css := read("../../web/src/app.css")

	// Valeurs par défaut, posées aussi sur chaque [data-skin] (aperçus de la page Theme).
	light := regexp.MustCompile(`(?s):root,\n\[data-skin\] \{\n(.*?)\n\}`).FindStringSubmatch(css)
	dark := regexp.MustCompile(`(?s)\.dark,\n\.dark\[data-skin\],\n\.dark \[data-skin\] \{\n(.*?)\n\}`).FindStringSubmatch(css)
	if light == nil || dark == nil {
		t.Fatal("app.css : blocs des valeurs par défaut des thèmes absents")
	}
	declared := map[string]bool{}
	for _, m := range regexp.MustCompile(`(--lp-[a-z-]+):`).FindAllStringSubmatch(light[1], -1) {
		declared[m[1]] = true
	}
	// Le mode sombre ne redéfinit que des variables déclarées en clair.
	for _, m := range regexp.MustCompile(`(--lp-[a-z-]+):`).FindAllStringSubmatch(dark[1], -1) {
		if !declared[m[1]] {
			t.Errorf("valeur sombre par défaut sans valeur claire : %s", m[1])
		}
	}
	// Toute variable lue ou posée dans la feuille est déclarée par défaut (faute de frappe : la
	// propriété tomberait à sa valeur initiale sans erreur).
	for _, m := range regexp.MustCompile(`(--lp-[a-z-]+)`).FindAllStringSubmatch(css, -1) {
		if !declared[m[1]] {
			t.Errorf("app.css : %s n'a pas de valeur par défaut", m[1])
		}
	}

	// Chaque thème hors Nordique : bloc de couleurs et bloc de style en clair, bloc sombre.
	for _, sk := range uiskin.Skins {
		if sk.ID == uiskin.Default {
			continue
		}
		if n := strings.Count(css, "\n"+`[data-skin="`+sk.ID+`"] {`); n != 2 {
			t.Errorf("%s : %d blocs clairs, 2 attendus (couleurs, style)", sk.ID, n)
		}
		if !strings.Contains(css, `.dark[data-skin="`+sk.ID+`"],`+"\n"+`.dark [data-skin="`+sk.ID+`"] {`) {
			t.Errorf("%s : bloc sombre absent", sk.ID)
		}
	}

	// Mise en page : fond, menu latéral (avec ses deux logos) et barre du haut suivent le thème.
	for file, want := range map[string][]string{
		"../../web/templates/Layout/base.html.twig":                 {`<body class="app-body `},
		"../../web/templates/UI/sidebar.html.twig":                  {`class="app-sidebar `, `class="app-logo-light `, `class="app-logo-dark `},
		"../../web/templates/Layout/app.html.twig":                  {`<header class="app-header `},
		"../../web/templates/Frontend/User/Account/theme.html.twig": {`class="skin-preview `, `class="skin-preview-sidebar `, `class="skin-preview-btn `},
	} {
		src := read(file)
		for _, w := range want {
			if !strings.Contains(src, w) {
				t.Errorf("%s : %q absent", file, w)
			}
		}
	}
	if strings.Contains(read("../../web/templates/UI/sidebar.html.twig"), "bg-white") {
		t.Error("sidebar : fond codé en dur (il vient du thème)")
	}
}
