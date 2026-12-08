package panel

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/databases"
	"w3panel/internal/i18n"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/routes"
	"w3panel/internal/secret"
	"w3panel/internal/system"
)

// legacyFieldClasses : classes que le code Go pose encore sur les champs qu'il génère
// (internal/form). Le CSS ne les définit pas : ces champs ne sont stylés que dans un
// conteneur .form-modern, qui style les champs par leur type (web/src/app.css).
var legacyFieldClasses = []string{"form-control", "form-select", "form-check-input", "btn-blue", "btn-gray"}

var (
	htmlTagRe   = regexp.MustCompile(`<(/?)([a-zA-Z][a-zA-Z0-9-]*)([^>]*)>`)
	htmlClassRe = regexp.MustCompile(`\bclass="([^"]*)"`)
	htmlTypeRe  = regexp.MustCompile(`\btype="([^"]*)"`)
	voidTags    = map[string]bool{"input": true, "img": true, "br": true, "hr": true, "meta": true, "link": true, "source": true, "col": true, "area": true, "wbr": true}
)

// unstyledFields renvoie les champs à classe de l'ancienne interface qui ne sont dans aucun
// conteneur .form-modern (page sans style, comme la page API Keys vue sur la VM de test).
func unstyledFields(body string) []string {
	type open struct {
		tag    string
		modern bool
	}
	var stack []open
	inModern := func() bool {
		for _, o := range stack {
			if o.modern {
				return true
			}
		}
		return false
	}
	var bad []string
	for _, m := range htmlTagRe.FindAllStringSubmatch(body, -1) {
		closing, tag, attrs := m[1] == "/", strings.ToLower(m[2]), m[3]
		if closing {
			for i := len(stack) - 1; i >= 0; i-- {
				if stack[i].tag == tag {
					stack = stack[:i]
					break
				}
			}
			continue
		}
		classes := ""
		if c := htmlClassRe.FindStringSubmatch(attrs); c != nil {
			classes = " " + c[1] + " "
		}
		if typ := htmlTypeRe.FindStringSubmatch(attrs); typ == nil || typ[1] != "hidden" {
			for _, legacy := range legacyFieldClasses {
				if strings.Contains(classes, " "+legacy+" ") && !inModern() {
					bad = append(bad, strings.TrimSpace(m[0]))
					break
				}
			}
		}
		if !voidTags[tag] && !strings.HasSuffix(attrs, "/") {
			stack = append(stack, open{tag, strings.Contains(classes, " form-modern ")})
		}
	}
	return bad
}

// Toutes les pages du panneau (table des routes et pages propres à W3Panel), rendues pour
// un administrateur avec un site d'essai : aucun champ généré hors d'un .form-modern.
func TestGeneratedFieldsAreStyled(t *testing.T) {
	e := setup(t)
	e.p.System = &system.Fake{}
	c, _ := secret.New([]byte("app-secret"))
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) { return &panelFakeAdmin{}, nil }}
	check := func(page, body string) {
		t.Helper()
		for _, f := range unstyledFields(body) {
			t.Errorf("%s : champ hors de .form-modern : %s", page, f)
		}
	}
	_, body := e.get(t, "/admin/user/creation")
	check("/admin/user/creation", body)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	_, body = e.get(t, "/login")
	check("/login", body)
	e.seedSite(t)
	e.login(t, "admin", "admin123!")
	paths := []string{"/admin/api-keys", "/admin/zfs/settings", "/admin/zfs/snapshots", "/settings", "/security"}
	for _, r := range routes.All() {
		if strings.Contains(r.Path, "delete") || strings.Contains(r.Path, "logout") {
			continue
		}
		paths = append(paths, concretePath(r.Path))
	}
	pages := 0
	for _, p := range paths {
		resp, body := e.get(t, p)
		if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
			continue
		}
		pages++
		check(p, body)
	}
	// 45 au moins jusqu'à G-240, qui retire les deux pages de création de comptes d'un site.
	if pages < 43 {
		t.Fatalf("%d pages HTML seulement", pages)
	}
	// Le contrôle lui-même : un champ hors conteneur est signalé, un champ dedans ne l'est pas.
	if len(unstyledFields(`<form><input class="form-control" type="text"></form>`)) != 1 ||
		len(unstyledFields(`<div class="card form-modern"><input class="form-control"></div>`)) != 0 {
		t.Fatal("unstyledFields ne détecte pas correctement")
	}
}

// G-209 (AG-44 à AG-46, AG-58) : bouton d'envoi d'un formulaire moderne en couleur principale
// seulement s'il n'a pas la sienne (un bouton de suppression restait orange) ; fenêtre de
// confirmation nommée (ARIA), focus sur « Cancel » (Entrée ne confirme pas une suppression),
// ton neutre et libellé de l'action réglables ; traductions françaises sans confusion avec les
// sauvegardes ni entre « Reboot » et « Restart ».
func TestConfirmAndButtonStyles(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if !strings.Contains(read("../../web/src/app.css"), `.form-modern button[type="submit"]:not(.btn-danger, .btn-secondary, .btn-ghost, .icon-btn) {`) {
		t.Error("app.css : bouton d'envoi coloré par-dessus .btn-danger")
	}
	dialog := read("../../web/templates/UI/confirm-dialog.html.twig")
	for _, want := range []string{`aria-labelledby="confirm-dialog-title"`, `aria-describedby="confirm-dialog-message"`, `data-confirm-cancel`, `data-default-label=`} {
		if !strings.Contains(dialog, want) {
			t.Errorf("fenêtre de confirmation : %q absent", want)
		}
	}
	js := read("../../web/src/behaviors.js")
	for _, want := range []string{`(dialog.querySelector('[data-confirm-cancel]') || ok).focus();`, `tone: confirmEl.dataset.confirmTone`, `label: confirmEl.dataset.confirmLabel`} {
		if !strings.Contains(js, want) {
			t.Errorf("behaviors.js : %q absent", want)
		}
	}
	cat, _ := i18n.Default()
	for src, want := range map[string]string{"Save": "Enregistrer", "Saving": "Enregistrement en cours", "Backups": "Sauvegardes", "Reboot": "Redémarrer le serveur", "Restart": "Redémarrer"} {
		if got := cat.Trans(src, "messages", "fr", nil); got != want {
			t.Errorf("%q traduit %q, attendu %q", src, got, want)
		}
	}
}
