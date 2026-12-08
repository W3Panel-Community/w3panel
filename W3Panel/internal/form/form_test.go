package form

import (
	_ "embed"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// HTML de référence des formulaires (vecteurs figés).
//
//go:embed testdata/forms.json
var vectorsJSON []byte

func ident(s string) string { return s }

func demo() *Form {
	f := New("site_demo", "/site/new")
	f.CSRFID = ""
	f.Add(&Field{Name: "code", Kind: Text, Required: true, Label: "Authentication Code", Errors: []string{"This value is not valid."},
		Attr: []Attr{{"class", "form-control form-control-lg mfa-code"}, {"placeholder", "Enter authentication code"}, {"autocomplete", "off"}}})
	f.Add(&Field{Name: "password", Kind: Password, Required: true, Attr: []Attr{{"class", "form-control"}}})
	f.Add(&Field{Name: "note", Kind: Textarea, Value: `a <b> & "c"`, Attr: []Attr{{"rows", "3"}}})
	f.Add(&Field{Name: "enabled", Kind: Checkbox, Checked: true, Label: "Enabled"})
	f.Add(&Field{Name: "version", Kind: Choice, Required: true, Value: "8.4", Attr: []Attr{{"class", "form-select"}},
		Options: []Option{{Value: "8.3", Label: "PHP 8.3"}, {Value: "8.4", Label: "PHP 8.4", Attr: []Attr{{"data-php-version", "8.4"}}}}})
	sel := "Select"
	f.Add(&Field{Name: "engine", Kind: Choice, Required: true, Placeholder: &sel, Options: []Option{{Value: "mysql", Label: "MySQL"}, {Value: "mariadb", Label: "MariaDB"}}})
	f.Add(&Field{Name: "port", Kind: Integer, Value: "3306"})
	f.Add(&Field{Name: "email", Kind: Email, Required: true, Value: "a@b.c"})
	f.Add(&Field{Name: "submit", Kind: Submit, Label: "Submit", Attr: []Attr{{"class", "btn btn-blue"}}})
	return f
}

func TestMatchesSymfonyHTML(t *testing.T) {
	var want map[string]string
	if err := json.Unmarshal(vectorsJSON, &want); err != nil {
		t.Fatal(err)
	}
	f := demo()
	got := map[string]string{"start": f.Start()}
	for _, fd := range f.Fields {
		got["widget:"+fd.Name] = fd.Widget(ident)
		if fd.Kind != Submit {
			got["label:"+fd.Name] = fd.LabelHTML([]Attr{{"class", "col-form-label"}}, ident)
		}
	}
	got["errors:code"] = f.Field("code").ErrorsHTML(ident)
	got["errors:password"] = f.Field("password").ErrorsHTML(ident)

	m := New("login_mfa", "/login/mfa")
	m.CSRFID = ""
	m.Add(&Field{Name: "mfaCode", Kind: Text, Required: true, Label: "Authentication Code"})
	m.Add(&Field{Name: "remember", Kind: Hidden, Value: "x"})
	m.Add(&Field{Name: "submit", Kind: Submit, Label: "Submit"})
	got["page"] = m.Start() + m.Field("mfaCode").Widget(ident) + m.End(ident)

	d := New("site_delete", "/site/a.com/settings")
	d.Attr = []Attr{{"id", "nodejs-settings-form"}}
	d.Add(&Field{Name: "cancel", Kind: Button, Label: "Cancel", Attr: []Attr{{"class", "btn btn-lg btn-gray"}, {"data-bs-dismiss", "modal"}}})
	d.Add(&Field{Name: "domainName", Kind: Text, Disabled: true, Value: "a.com"})
	d.Add(&Field{Name: "submit", Kind: Submit, Label: "Delete Site", Attr: []Attr{{"class", "btn"}, {"disabled", "disabled"}}})
	got["start_attr"] = d.Start()
	for _, n := range []string{"cancel", "domainName", "submit"} {
		got["widget4:"+n] = d.Field(n).Widget(ident)
	}

	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s\n Go     : %s\n Symfony: %s", k, got[k], w)
		}
	}
}

func TestCSRFTokenField(t *testing.T) {
	f := New("login_mfa", "/login/mfa")
	f.SetToken("T<1>")
	if got := f.End(ident); got != `<input type="hidden" id="login_mfa__token" name="login_mfa[_token]" value="T&lt;1&gt;" /></form>` {
		t.Fatal(got)
	}
}

func TestBind(t *testing.T) {
	f := New("site_demo", "")
	f.Add(&Field{Name: "name", Kind: Text})
	f.Add(&Field{Name: "pass", Kind: Password})
	f.Add(&Field{Name: "on", Kind: Checkbox, Checked: true})
	f.Add(&Field{Name: "multi", Kind: Choice, Multiple: true})
	v := url.Values{
		"site_demo[name]":    {"  bob \u200b"},
		"site_demo[pass]":    {" secret "},
		"site_demo[multi][]": {"a", "b"},
		"site_demo[_token]":  {"good"},
	}
	v["site_demo[multi]"] = v["site_demo[multi][]"]
	r := httptest.NewRequest("POST", "/", strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !f.Submitted(r) {
		t.Fatal("formulaire non détecté")
	}
	ok := f.Bind(r, func(id, tok string) bool { return id == "site_demo" && tok == "good" })
	if !ok || f.Field("name").Value != "bob" || f.Field("pass").Value != " secret " || f.Field("on").Checked || len(f.Field("multi").Values) != 2 {
		t.Fatalf("lecture : %v %+v", ok, f.Fields)
	}
	f2 := New("site_demo", "")
	if f2.Bind(r, func(string, string) bool { return false }) || f2.Valid() {
		t.Fatal("jeton invalide accepté")
	}
}

func TestHumanizeAndErrors(t *testing.T) {
	if humanize("siteUserPassword") != "Site user password" || humanize("domain_name") != "Domain name" {
		t.Fatal(humanize("siteUserPassword"))
	}
	f := New("x", "")
	f.Add(&Field{Name: "siteUser", Kind: Text, Errors: []string{"This value is too short."}})
	f.Errors = []string{"Global"}
	if got := strings.Join(f.ErrorMessages(ident), "|"); got != "Global|Site user: This value is too short." {
		t.Fatal(got)
	}
}

// G-210 (AG-55) : erreurs des champs et erreurs globales passées au traducteur, à l'affichage
// (form_errors) comme dans la liste des erreurs de la page ; sans traducteur : telles quelles.
func TestErrorsTranslated(t *testing.T) {
	f := New("f", "/x")
	f.Add(&Field{Name: "a", Kind: Text, Label: "Name"})
	f.Errors = append(f.Errors, "Global.")
	f.Field("a").Errors = append(f.Field("a").Errors, "Bad.")
	tr := func(s string) string { return "[" + s + "]" }
	if got := f.Field("a").ErrorsHTML(tr); got != "<ul><li>[Bad.]</li></ul>" {
		t.Fatalf("form_errors : %q", got)
	}
	if got := strings.Join(f.ErrorMessages(tr), "|"); got != "[Global.]|[Name]: [Bad.]" {
		t.Fatalf("erreurs de la page : %q", got)
	}
	if got := f.Field("a").ErrorsHTML(nil); got != "<ul><li>Bad.</li></ul>" {
		t.Fatalf("sans traducteur : %q", got)
	}
}
