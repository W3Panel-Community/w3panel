package view

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"w3panel/internal/form"
)

func engine(t *testing.T) *Engine {
	t.Helper()
	e, err := New("2.5.5")
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func anon(locale string) *Request {
	return &Request{
		Locale:    locale,
		CSRFToken: func(id string) string { return "tok-" + id },
		Cookies:   map[string]string{},
		Controller: func(name string) (string, error) {
			return "<!--" + name[strings.LastIndex(name, ":")+1:] + "-->", nil
		},
	}
}

// Page de connexion (nouvelle interface, G-038) rendue sans erreur, traduite, avec jeton
// CSRF et les fichiers du build Vite (aucune feuille Bootstrap).
func TestRenderLoginPage(t *testing.T) {
	e := engine(t)
	var b strings.Builder
	err := e.Render(&b, "Frontend/Login/login.html.twig", anon("fr"), map[string]any{
		"authenticationError": nil, "lastUserName": "",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		`name="_csrf_token" value="tok-authenticate"`,
		`<link rel="stylesheet" href="/assets/build/main-`,
		`<script type="module" src="/assets/build/main-`,
		`name="userName"`,
		`Se connecter`, // « Log In » dans messages.fr.xlf
	} {
		if !strings.Contains(out, want) {
			t.Errorf("absent : %q", want)
		}
	}
	if strings.Contains(out, "{{") || strings.Contains(out, "{%") || strings.Contains(out, "bootstrap") {
		t.Error("balise non rendue ou Bootstrap chargé")
	}
}

// Pages de la nouvelle interface : celles qui étendent Layout/base.html.twig, directement
// ou non ; les fragments et les gabarits absents (dont ceux de l'ancienne interface,
// retirés en F8) ne le sont pas.
func TestIsModern(t *testing.T) {
	e := engine(t)
	for name, want := range map[string]bool{
		"Layout/base.html.twig":              true,
		"Layout/site.html.twig":              true,
		"Frontend/Login/login.html.twig":     true,
		"Frontend/Site/index.html.twig":      true,
		"Frontend/Site/databases.html.twig":  true,
		"Frontend/Site/settings.html.twig":   true,
		"Admin/Settings/index.html.twig":     true,
		"Admin/User/index.html.twig":         true,
		"Admin/layout.html.twig":             false,
		"Frontend/layout.html.twig":          false,
		"Partial/flash-messages.html.twig":   false,
		"UI/footer.html.twig":                false,
		"Frontend/Login/login-mfa.html.twig": true,
		"Frontend/Site/vhost.html.twig":      true,
		"absent.html.twig":                   false,
	} {
		if got := e.IsModern(name); got != want {
			t.Errorf("%s : %v, attendu %v", name, got, want)
		}
	}
}

func TestRenderLoginError(t *testing.T) {
	e := engine(t)
	var b strings.Builder
	err := e.Render(&b, "Frontend/Login/login.html.twig", anon("en"), map[string]any{
		"authenticationError": map[string]any{"messageKey": "Invalid credentials.", "messageData": map[string]any{}},
		"lastUserName":        "<admin>",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Invalid credentials.") {
		t.Fatal("message d'erreur absent")
	}
	if strings.Contains(b.String(), "<admin>") {
		t.Fatal("valeur non échappée")
	}
}

func TestTransParamsEscaped(t *testing.T) {
	e := engine(t)
	var b strings.Builder
	err := e.Render(&b, "Admin/Aws/Partial/error-message.html.twig", anon("en"), map[string]any{"errorMessage": "<script>x</script>"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "<script>x") || !strings.Contains(b.String(), "&lt;script&gt;x") {
		t.Fatalf("paramètre de traduction non échappé : %s", b.String())
	}
}

func TestPHPDate(t *testing.T) {
	ts := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	for f, want := range map[string]string{"M j, Y H:i:s": "Mar 4, 2026 05:06:07", "M j, Y": "Mar 4, 2026", "Y": "2026", `\Y`: "Y"} {
		if got, err := PHPDate(f, ts); err != nil || got != want {
			t.Errorf("%q : %q %v", f, got, err)
		}
	}
	if _, err := PHPDate("U", ts); err == nil {
		t.Error("lettre inconnue acceptée")
	}
}

func TestRenderMFAPageWithForm(t *testing.T) {
	e := engine(t)
	f := form.New("login_mfa", "/login/mfa")
	f.Add(&form.Field{Name: "mfaCode", Kind: form.Text, Required: true, Label: "Authentication Code", Errors: []string{"This value is not valid."},
		Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg mfa-code"}, {Key: "placeholder", Value: "Enter authentication code"}, {Key: "autocomplete", Value: "off"}}})
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: "Submit", Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-login"}}})
	var b strings.Builder
	if err := e.Render(&b, "Frontend/Login/login-mfa.html.twig", anon("de"), map[string]any{"form": f, "formErrors": f.ErrorMessages(func(s string) string { return s })}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		`<form name="login_mfa" method="post" action="/login/mfa">`,
		`id="login_mfa_mfaCode" name="login_mfa[mfaCode]" required="required"`,
		`field-error`, // erreur du champ signalée (nouvelle interface)
		`<input type="hidden" id="login_mfa__token" name="login_mfa[_token]" value="tok-login_mfa" /></form>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("absent : %q", want)
		}
	}
}

// json_attr : JSON échappé pour un attribut (aucune sortie possible de l'attribut).
func TestJSONAttrEscaped(t *testing.T) {
	e := engine(t)
	e.loader = rootLoader{fstest.MapFS{"a.twig": {Data: []byte(`<div data-x="{{ v|json_attr }}"></div>`)}}}
	var b strings.Builder
	if err := e.Render(&b, "a.twig", anon("en"), map[string]any{"v": map[string]any{"k": `"><script>x</script>`}}); err != nil {
		t.Fatal(err)
	}
	want := `<div data-x="{&#34;k&#34;:&#34;\&#34;\u003e\u003cscript\u003ex\u003c/script\u003e&#34;}"></div>`
	if got := b.String(); got != want {
		t.Fatal(got)
	}
}
