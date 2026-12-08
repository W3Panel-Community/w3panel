package antivirus

// Contrôle des fichiers du cœur de WordPress par leurs empreintes officielles (lot A5 de
// docs/todo_antivirus.md, décision G-224) : « wp core verify-checksums », sous l'identité du
// site, à chaque analyse d'un site PHP. Il trouve ce qu'aucun antivirus ne voit : un fichier du
// cœur modifié. Seul « File doesn't verify against checksum » est une détection (pseudo-
// signature WPSignature) ; un fichier du cœur absent ou un fichier en trop dans wp-admin ou
// wp-includes est une information (A0 : 21 fichiers livrés par WordPress 7.1.5 signalés à tort
// « should not exist »). Empreintes indisponibles (api.wordpress.org injoignable, version
// inconnue) : mention dans le compte rendu de l'analyse, pas d'échec.

import (
	"context"
	"fmt"
	"path"
	"strings"
	"unicode"

	"w3panel/internal/site"
	"w3panel/internal/system"
)

// WPSignature : pseudo-signature d'un fichier du cœur de WordPress modifié.
const WPSignature = "WordPress.ModifiedCoreFile"

// Messages de WP-CLI (core verify-checksums, WP-CLI 2.12).
const (
	wpModified = "Warning: File doesn't verify against checksum: "
	wpMissing  = "Warning: File doesn't exist: "
	wpExtra    = "Warning: File should not exist: "
	wpNotWP    = "Error: This does not seem to be a WordPress install"
	wpMismatch = "Error: WordPress installation doesn't verify against checksums."
)

// wpResult : bilan du contrôle de WordPress d'un site.
type wpResult struct {
	found          []detection
	missing, extra int
	note           string // compte rendu (anglais), vide si rien à dire
}

// wpRoot : dossier racine du site, sous htdocs (RootDirectory est relatif à htdocs).
func wpRoot(st *site.Site) string {
	return path.Clean("/home/" + st.User + "/htdocs/" + strings.Trim(st.RootDirectory, "/"))
}

// checkWordPress contrôle le cœur de WordPress d'un site PHP (rien pour les autres types).
func (s *Scanner) checkWordPress(ctx context.Context, st *site.Site) wpResult {
	if st.Type != site.TypePHP {
		return wpResult{}
	}
	root := wpRoot(st)
	c, err := system.WPVerifyChecksums(st.User, root)
	if err != nil {
		return wpResult{note: "WordPress core files not checked: " + err.Error()}
	}
	res, err := s.Run.Run(ctx, c)
	if err != nil {
		return wpResult{note: "WordPress core files not checked: the check failed."}
	}
	home := "/home/" + st.User
	return parseWPChecksums(string(res.Stdout)+"\n"+string(res.Stderr), strings.TrimPrefix(root, home+"/"))
}

// parseWPChecksums lit la sortie de « wp core verify-checksums » ; rel : racine du site
// relative au dossier du compte (htdocs/<domaine>).
func parseWPChecksums(out, rel string) wpResult {
	var r wpResult
	var problem string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, wpNotWP):
			return wpResult{} // pas une installation de WordPress
		case strings.HasPrefix(line, wpModified):
			f := strings.TrimPrefix(line, wpModified)
			if !validWPFile(f) {
				continue
			}
			r.found = append(r.found, detection{path: rel + "/" + f, signature: WPSignature})
		case strings.HasPrefix(line, wpMissing):
			r.missing++
		case strings.HasPrefix(line, wpExtra):
			r.extra++
		case strings.HasPrefix(line, "Error: ") && line != wpMismatch && problem == "":
			problem = cleanMessage(strings.TrimPrefix(line, "Error: "))
		}
	}
	var notes []string
	if problem != "" && len(r.found) == 0 && r.missing == 0 && r.extra == 0 {
		notes = append(notes, "WordPress core files not checked: "+problem)
	}
	if r.missing > 0 || r.extra > 0 {
		notes = append(notes, fmt.Sprintf("WordPress: %d core file(s) missing and %d unexpected file(s) in wp-admin or wp-includes (information only: check with wp core verify-checksums).", r.missing, r.extra))
	}
	r.note = strings.Join(notes, " ")
	return r
}

// validWPFile : chemin relatif propre (tel que l'écrit WP-CLI), sans « .. » ni caractère de
// contrôle.
func validWPFile(f string) bool {
	return f != "" && len(f) <= 1024 && !strings.HasPrefix(f, "/") && path.Clean(f) == f && f != ".." && !strings.HasPrefix(f, "../") &&
		!strings.ContainsFunc(f, unicode.IsControl)
}

// cleanMessage : message d'erreur d'un programme, sans caractère de contrôle, 200 caractères au
// plus.
func cleanMessage(m string) string {
	m = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(m))
	if r := []rune(m); len(r) > 200 {
		m = string(r[:200]) + "…"
	}
	return m
}
