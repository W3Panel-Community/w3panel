package doccheck

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// forbiddenVendorNames : noms de l'ancien éditeur et ancien nom du produit, interdits partout dans W3Panel (code,
// tests, commentaires, gabarits, traductions, packaging, ressources, documentation ; demande
// de l'utilisateur du 14 nov. 2026). Les noms sont reconstitués à partir de leurs lettres :
// ce test ne les contient donc pas lui-même. Recherche sans tenir compte de la casse.
var forbiddenVendorNames = []string{
	string([]byte{'c', 'l', 'p'}),
	string([]byte{'c', 'l', 'o', 'u', 'd', 'p', 'a', 'n', 'e', 'l'}),
	string([]byte{'c', 'l', 'o', 'u', 'd', 'f', 'r', 'o', 'n', 't'}),
	// Ancien nom du produit, remplacé par W3Panel (demande de l'utilisateur, 15 nov. 2026).
	string([]byte{'g', 'o', 'p', 'a', 'n', 'e', 'l'}),
}

// vendorNameExceptions : fichiers où l'un de ces mots est une donnée tierce exacte, sans
// rapport avec l'éditeur, et qu'on ne peut pas modifier sans la fausser.
var vendorNameExceptions = map[string]string{
	// Liste publique des suffixes : domaine du CDN d'Amazon (décision de l'utilisateur).
	"internal/psl/public_suffix_list.dat": "domaine tiers d'Amazon",
	// Empreintes d'intégrité npm (base64 aléatoire).
	"web/package-lock.json": "empreintes d'intégrité",
	// Adminer officiel figé (TestAdminerPinned) : trois lettres tombent par hasard dans ses
	// données compressées (ressources intégrées), sans rapport avec l'éditeur.
	"packaging/adminer/adminer.php": "données compressées d'Adminer",
	// Archive officielle d'OWASP CRS figée (TestWAFRulesArchivesPinned) : trois lettres tombent
	// par hasard dans les octets compressés ; le contenu décompressé n'en contient aucune
	// (vérifié le 17 nov. 2026).
	"packaging/waf/sources/coreruleset-4.25.2-minimal.tar.gz": "données compressées de CRS",
}

// skippedDirectories : dossiers produits ou téléchargés, et dossiers locaux jamais commités
// (.git/info/exclude : todo_*, décisions, script d'export qui garde les anciens chemins du
// dépôt pour ses anciens commits), absents du dépôt.
var skippedDirectories = map[string]bool{"node_modules": true, "dist": true, "build": true, ".git": true, "todo": true, "docs_local": true}

// TestNoVendorNames : aucun fichier de W3Panel (contenu ou nom) ne contient un nom de
// l'ancien éditeur, hors exceptions documentées.
func TestNoVendorNames(t *testing.T) {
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
		lowerName := strings.ToLower(relative)
		for _, name := range forbiddenVendorNames {
			if strings.Contains(lowerName, name) {
				t.Errorf("%s : nom de fichier interdit", relative)
			}
		}
		if _, excepted := vendorNameExceptions[relative]; excepted {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lowerContent := bytes.ToLower(content)
		for _, name := range forbiddenVendorNames {
			if index := bytes.Index(lowerContent, []byte(name)); index >= 0 {
				line := 1 + bytes.Count(lowerContent[:index], []byte("\n"))
				t.Errorf("%s:%d : nom de l'ancien éditeur", relative, line)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
