package doccheck

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// legacyNamePattern : noms d'avant W3Panel 0.40.0, retirés à la demande de l'utilisateur du
// 8 déc. 2026 (todo_renommage-w3panel.md) : l'ancien nom du produit, partout, sans tenir compte
// de la casse ; l'abréviation de l'ancien compte et les préfixes de clés en début de mot
// seulement (« Kontrolpanel », « modelPanel » ne comptent pas). Reconstitués à partir de leurs
// lettres : ce test ne les contient donc pas lui-même.
var legacyNamePattern = regexp.MustCompile(`(?i:` + letters(string([]byte{'l', 'i', 'g', 'h', 't', 'p', 'a', 'n', 'e', 'l'})) + `)|(?:^|[^A-Za-z0-9])(?:` +
	letters(string([]byte{'l', 'p', 'a', 'n', 'e', 'l'})) + `|` + letters(string([]byte{'L', 'p', 'a', 'n', 'e', 'l'})) + `|` + letters(string([]byte{'L', 'P', 'a', 'n', 'e', 'l'})) + `|` +
	letters(string([]byte{'L', 'P', 'A', 'N', 'E', 'L'})) + `|` + letters(string([]byte{'l', 'p', 'c', 'a', 'c', 'h', 'e'})) + `|` + letters(string([]byte{'l', 'p', 's', 'i', 't', 'e'})) + `_|` +
	letters(string([]byte{'l', 'p', 'p', 'r', 'o', 'c'})) + `)`)

// letters écrit un mot lettre par lettre en expression régulière ([a][b]…).
func letters(word string) string {
	var b strings.Builder
	for _, r := range word {
		b.WriteString("[" + string(r) + "]")
	}
	return b.String()
}

// legacyNameExceptions : fichiers et dossiers (préfixe se terminant par /) où les anciens noms
// restent, parce que la mise à jour des serveurs installés avant 0.40.0 en a besoin. Tout
// disparaît avec la fin de la compatibilité (D8), sauf l'ancienne adresse du site de
// distribution, qui reste en redirection.
var legacyNameExceptions = map[string]string{
	"internal/legacyname/": "anciens noms, pour la migration des serveurs",
	// Ancienne adresse du site de distribution : redirection 301 vers w3panel.siladel.fr ;
	// passage de l'ancien paquet au nouveau par le script de mise à jour (lot R3).
	"packaging/release-site/":       "ancienne adresse du site de distribution, passage de l'ancien paquet",
	"packaging/releasesite_test.go": "ancienne adresse du site de distribution, passage de l'ancien paquet",
	// Le nouveau paquet remplace l'ancien (Conflicts, Replaces : fichiers communs).
	"packaging/debian/control": "remplacement de l'ancien paquet",
	// version_check_url d'avant G-429 remplacée à la mise à jour.
	"packaging/w3panel-setup":     "ancienne adresse du contrôle de version",
	"packaging/packaging_test.go": "ancienne adresse du contrôle de version, lien de l'ancienne commande",
	// Lien de l'ancienne commande pour les scripts des administrateurs.
	"packaging/build-deb.sh": "lien de l'ancienne commande",
	// Seul document qui décrit le passage d'un serveur d'avant 0.40.0 (table des anciens noms).
	"docs/doc_passage-w3panel.md": "passage aux noms W3Panel",
	// Matrices de référence produites par une bibliothèque tierce pour ces textes exacts
	// (TestMatchesReferenceQRCode) : les changer les invaliderait.
	"internal/qrcode/testdata/reference-m.txt": "données de référence tierces",
}

func legacyExcepted(relative string) bool {
	// Documents locaux, jamais commités (todo_, lot_, audit_, comparaisons) : hors dépôt.
	if strings.HasPrefix(relative, "docs/") {
		name := strings.TrimPrefix(relative, "docs/")
		if !strings.HasPrefix(name, "doc_") || strings.HasPrefix(name, "doc_comparaison-") {
			return true
		}
	}
	for prefix := range legacyNameExceptions {
		if relative == prefix || (strings.HasSuffix(prefix, "/") && strings.HasPrefix(relative, prefix)) {
			return true
		}
	}
	return false
}

// TestNoLegacyNames : aucun fichier de W3Panel (contenu ou nom) ne contient un nom d'avant
// 0.40.0, hors exceptions documentées.
func TestNoLegacyNames(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if skippedDirectories[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		relative, _ := filepath.Rel(root, path)
		relative = filepath.ToSlash(relative)
		if legacyExcepted(relative) {
			return nil
		}
		if legacyNamePattern.MatchString(relative) {
			t.Errorf("%s : nom de fichier d'avant 0.40.0", relative)
		}
		if _, excepted := vendorNameExceptions[relative]; excepted {
			return nil // données tierces compressées ou aléatoires
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if loc := legacyNamePattern.FindIndex(content); loc != nil {
			line := 1 + bytes.Count(content[:loc[0]], []byte("\n"))
			t.Errorf("%s:%d : nom d'avant 0.40.0", relative, line)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
