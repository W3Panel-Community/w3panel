package panel

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Thème « Nordique » (demande de l'utilisateur, 15 nov. 2026, G-051) : valeurs du thème dans
// web/src/app.css, et aucun gabarit ni script ne réintroduit les couleurs de l'ancienne
// interface (bleu, violet, indigo), un dégradé ou une ombre hors de celles du thème.
func TestNordiqueTheme(t *testing.T) {
	css, err := os.ReadFile("../../web/src/app.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`@import "@fontsource-variable/inter";`, `--font-sans: "Inter Variable"`,
		"--color-primary-500: #ff0900;", "--color-primary-600: #e00800;", "--color-primary-50: #fff1f0;", "--color-primary-700: #bc0700;",
		"--color-gray-50: #f8fafc;", "--color-gray-200: #e2e8f0;", "--color-gray-300: #cbd5e1;", "--color-gray-600: #475569;", "--color-gray-900: #171717;",
		"--radius-lg: 0px;", "--radius-xl: 0px;", "--radius-base: 0px;",
		"--shadow-sm: 0 0 #0000;", "--shadow-modal: 0 10px 30px rgba(0, 0, 0, 0.08);", "--shadow-dropdown: 0 4px 12px rgba(0, 0, 0, 0.06);",
		"--default-transition-duration: 150ms;",
		// Bouton principal, entrée active du menu, en-tête de tableau : valeurs par défaut des
		// variables des thèmes (G-297), celles de Nordique.
		"--lp-btn-primary-bg: var(--color-primary-500);", "--lp-btn-primary-hover-bg: var(--color-primary-600);",
		"--lp-btn-primary-fg: var(--color-white);",
		".btn-secondary {\n    @apply bg-gray-900 text-white hover:bg-gray-800",
		"--lp-side-active-bg: var(--color-primary-50);", "--lp-side-active-fg: var(--color-primary-600);",
		"bg-primary-50 text-primary-600", // entrée active des menus hors barre latérale
		"--lp-th-bg: var(--color-gray-100);", "--lp-th-fg: var(--color-gray-700);",
	} {
		if !strings.Contains(string(css), want) {
			t.Errorf("app.css : %q absent", want)
		}
	}
	forbidden := regexp.MustCompile(`\b(?:[a-z:]+:)?(?:bg-gradient-to-[a-z]+|(?:from|to|via|bg|text|border|ring)-(?:blue|violet|indigo|purple)-\d+|badge-blue)\b`)
	err = filepath.WalkDir("../../web", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "node_modules" {
			return filepath.SkipDir
		}
		if d.IsDir() || !(strings.HasSuffix(path, ".twig") || strings.HasSuffix(path, ".js")) || strings.HasSuffix(path, ".test.js") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if m := forbidden.FindString(string(b)); m != "" {
			t.Errorf("%s : %q hors du thème", path, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
