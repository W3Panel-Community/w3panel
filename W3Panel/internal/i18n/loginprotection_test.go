package i18n_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"w3panel/internal/i18n"
	"w3panel/internal/loginprotection"
)

// Sécurité > Login Protection (G-397 à G-399) : libellés traduits dans les 33 langues le
// 5 déc. 2026 (lot K5, G-400, décision D6 ; identifiants w3panel-g400-*). Tout texte des
// gabarits de l'onglet, tout message de ses pages et toute erreur de saisie doit avoir une cible
// dans chaque langue : un libellé ajouté sans traduction fait échouer l'essai.
func TestLoginProtectionLabelsG400(t *testing.T) {
	c, err := i18n.Default()
	if err != nil {
		t.Fatal(err)
	}
	labels := map[string]bool{"Login Protection": true}
	add := func(re *regexp.Regexp, paths ...string) {
		t.Helper()
		for _, p := range paths {
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range re.FindAllStringSubmatch(string(data), -1) {
				labels[strings.ReplaceAll(m[1], `\"`, `"`)] = true
			}
		}
	}
	dir := "../../web/templates/Admin/Security/LoginProtection"
	pages, _ := filepath.Glob(dir + "/*.twig")
	partials, _ := filepath.Glob(dir + "/Partial/*.twig")
	if len(pages) < 3 || len(partials) < 1 {
		t.Fatalf("gabarits de Login Protection introuvables : %v %v", pages, partials)
	}
	add(regexp.MustCompile(`\bt\("((?:[^"\\]|\\.)*)"`), append(pages, partials...)...)
	add(regexp.MustCompile(`translator\(r\)\("((?:[^"\\]|\\.)*)"\)`), "../panel/loginprotection.go")
	for _, e := range []error{
		loginprotection.ErrPanelAttempts, loginprotection.ErrMinutes, loginprotection.ErrAddress,
		loginprotection.ErrNetworkWide, loginprotection.ErrNote, loginprotection.ErrDuplicate,
		loginprotection.ErrTooMany, loginprotection.ErrSSHTries, loginprotection.ErrSSHPenalty,
		loginprotection.ErrSSHMax,
	} {
		labels[e.Error()] = true
	}
	if len(labels) < 70 {
		t.Fatalf("%d libellés relevés, au moins 70 attendus : le relevé ne lit plus les gabarits", len(labels))
	}
	// Mots que la langue écrit comme l'anglais (cible égale à la source dans son catalogue).
	same := map[string]string{
		"fr": "Exceptions Note Services Service Actions",
		"de": "Service Services Status", "da": "Note Service Services Status",
		"bs": "Status", "nl": "Status", "id": "Status", "pl": "Status", "pt_BR": "Status", "ro": "Status", "sr_rs": "Status",
	}
	list := make([]string, 0, len(labels))
	for l := range labels {
		list = append(list, l)
	}
	sort.Strings(list)
	for _, l := range i18n.Locales {
		if l.Code == i18n.DefaultLocale {
			continue
		}
		allowed := map[string]bool{}
		for _, w := range strings.Fields(same[l.Code]) {
			allowed[w] = true
		}
		for _, s := range list {
			if got := c.Trans(s, "messages", l.Code, nil); got == s && !allowed[s] {
				t.Errorf("%s : %q non traduit", l.Code, s)
			}
		}
	}
	got := c.Trans("Your address %ip% is not in the exceptions: repeated failed logins from it block you like anyone else.", "messages", "fr", map[string]string{"%ip%": "203.0.113.7"})
	if want := "Votre adresse 203.0.113.7 n'est pas dans les exceptions : des connexions échouées répétées depuis cette adresse vous bloquent comme tout le monde."; got != want {
		t.Errorf("paramètre : %q", got)
	}
}
