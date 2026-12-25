package extpage

import (
	"encoding/base64"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

const testPage = `{"ui":1,"title":"Créer","later":true,"blocks":[
 {"type":"alert","level":"warning","text":"<b>"},
 {"type":"hologram","text":"x"},
 {"type":"table","columns":["Nom"],"rows":[{"cells":["a"],"actions":[{"action":"drop","label":"X","value":"a"}]}]},
 {"type":"form","id":"create","submit":"OK","fields":[
  {"type":"text","name":"domain","label":"Domaine","required":true,"max":20},
  {"type":"slider","name":"future","label":"?"},
  {"type":"number","name":"port","label":"Port","min":1,"max":100,"value":8},
  {"type":"select","name":"version","label":"Version","options":[{"value":"1","label":"Un"},{"value":"2","label":"Deux"}],"value":"2"},
  {"type":"password","name":"pass","label":"Mot de passe","value":"jamais"},
  {"type":"toggle","name":"send","label":"Envoyer","shows":["mail"]},
  {"type":"email","name":"mail","label":"E-mail","required":true},
  {"type":"textarea","name":"note","label":"Note"}]}]}`

func parsed(t *testing.T) *Page {
	t.Helper()
	p, err := Parse([]byte(testPage))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParse(t *testing.T) {
	p := parsed(t)
	if len(p.Blocks) != 3 || len(p.Warnings) != 2 {
		t.Fatalf("blocs %d, avertissements %q", len(p.Blocks), p.Warnings)
	}
	f := p.Form("create")
	if len(f.Fields) != 7 || f.Fields[1].Value != "8" || f.Fields[2].Value != "2" || f.Fields[5].ShownBy != "send" {
		t.Errorf("champs : %+v", f.Fields)
	}
	if f.Fields[3].Value != "" {
		t.Error("mot de passe repris du module")
	}
}

func TestParseRefusals(t *testing.T) {
	form := func(fields string) string {
		return `{"ui":1,"title":"T","blocks":[{"type":"form","id":"f","submit":"S","fields":[` + fields + `]}]}`
	}
	for name, page := range map[string]string{
		"json":            `{`,
		"version":         `{"ui":2,"title":"T"}`,
		"sans titre":      `{"ui":1}`,
		"contrôle":        `{"ui":1,"title":"a\u0007"}`,
		"utf-8":           "{\"ui\":1,\"title\":\"\xff\"}",
		"trop grande":     `{"ui":1,"title":"` + strings.Repeat("a", MaxSize) + `"}`,
		"lignes":          `{"ui":1,"title":"T","blocks":[{"type":"table","columns":["a"],"rows":[` + strings.Repeat(`{"cells":["x"]},`, 1000) + `{"cells":["x"]}]}]}`,
		"cellules":        `{"ui":1,"title":"T","blocks":[{"type":"table","columns":["a","b"],"rows":[{"cells":["x"]}]}]}`,
		"lien externe":    `{"ui":1,"title":"T","blocks":[{"type":"link","page":"https://x","label":"L"}]}`,
		"tâche":           `{"ui":1,"title":"T","blocks":[{"type":"progress","job":"../x"}]}`,
		"nom de champ":    form(`{"type":"text","name":"a]b","label":"L"}`),
		"champ en double": form(`{"type":"text","name":"a","label":"L"},{"type":"text","name":"a","label":"L"}`),
		"choix en double": form(`{"type":"select","name":"a","label":"L","options":[{"value":"1"},{"value":"1"}]}`),
		"toggle imbriqué": form(`{"type":"toggle","name":"a","label":"L","shows":["b"]},{"type":"toggle","name":"b","label":"L"}`),
		"montré deux fois": form(`{"type":"toggle","name":"a","label":"L","shows":["c"]},{"type":"toggle","name":"b","label":"L","shows":["c"]},` +
			`{"type":"text","name":"c","label":"L"}`),
		"se montre":   form(`{"type":"toggle","name":"a","label":"L","shows":["a"]}`),
		"max":         form(`{"type":"text","name":"a","label":"L","max":99999999}`),
		"type valeur": form(`{"type":"checkbox","name":"a","label":"L","value":"oui"}`),
	} {
		if _, err := Parse([]byte(page)); !errors.Is(err, ErrPage) {
			t.Errorf("%s : %v", name, err)
		}
	}
}

func TestReply(t *testing.T) {
	r, err := ParseReply([]byte(`{"redirect":"installed","job":"j_1","flash":{"level":"étrange","text":"Fait"}}`))
	if err != nil || r.Redirect != "installed" || r.Job != "j_1" || r.Flash.Level != "info" {
		t.Fatalf("%+v, %v", r, err)
	}
	if r, err = ParseReply([]byte(testPage)); err != nil || r.Page == nil {
		t.Fatalf("page : %v", err)
	}
	for _, s := range []string{`{"redirect":""}`, `{"redirect":"//evil.test"}`, `{"redirect":"a","job":"x"}`, `{}`} {
		if _, err := ParseReply([]byte(s)); !errors.Is(err, ErrPage) {
			t.Errorf("%s : %v", s, err)
		}
	}
}

func TestSignedDefinition(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	s := Signer{Key: Key([]byte("secret")), Now: func() time.Time { return now }}
	c := Context{Module: "demo", Version: "1.0.0", Page: "new", User: 7}
	tok, err := s.Form(c, parsed(t).Form("create"))
	if err != nil {
		t.Fatal(err)
	}
	if d, err := s.Verify(c, tok); err != nil || d.Action != "create" || !d.Form || len(d.Fields) != 7 {
		t.Fatalf("%+v, %v", d, err)
	}
	payload, sig, _ := strings.Cut(tok, ".")
	b, _ := base64.RawURLEncoding.DecodeString(payload)
	forged := base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(b), `"n":"domain"`, `"n":"admin1"`, 1))) + "." + sig
	other := func(f func(*Context)) Context { x := c; f(&x); return x }
	for name, x := range map[string]struct {
		c   Context
		tok string
		s   Signer
	}{
		"modifiée":     {c, forged, s},
		"vide":         {c, "", s},
		"utilisateur":  {other(func(c *Context) { c.User = 8 }), tok, s},
		"module":       {other(func(c *Context) { c.Module = "autre" }), tok, s},
		"version":      {other(func(c *Context) { c.Version = "1.1.0" }), tok, s},
		"page":         {other(func(c *Context) { c.Page = "installed" }), tok, s},
		"autre secret": {c, tok, Signer{Key: Key([]byte("x")), Now: s.Now}},
		"sans clé":     {c, tok, Signer{Now: s.Now}},
		"périmée":      {c, tok, Signer{Key: s.Key, Now: func() time.Time { return now.Add(Lifetime) }}},
	} {
		if _, err := x.s.Verify(x.c, x.tok); !errors.Is(err, ErrDefinition) {
			t.Errorf("%s : %v", name, err)
		}
	}
	if _, err := (Signer{Now: s.Now}).Button(c, &Button{Action: "a"}); err == nil {
		t.Error("signé sans clé")
	}
	if Key(nil) != nil {
		t.Error("clé tirée d'un secret vide")
	}
}

func definition(t *testing.T) *Definition {
	t.Helper()
	s := Signer{Key: []byte("k"), Now: time.Now}
	tok, err := s.Form(Context{}, parsed(t).Form("create"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.Verify(Context{}, tok)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRead(t *testing.T) {
	d := definition(t)
	good := func() url.Values {
		return url.Values{"_token": {"x"}, "v[domain]": {" a.test "}, "v[port]": {"80"}, "v[version]": {"1"}, "v[pass]": {" p "}, "v[mail]": {"pas une adresse"}, "v[note]": {"a\r\nb"}}
	}
	in, err := d.Read(good())
	// « mail » est masqué par « send » : ni exigé, ni contrôlé, ni transmis.
	want := map[string]any{"domain": "a.test", "port": int64(80), "version": "1", "pass": " p ", "send": false, "note": "a\nb"}
	if err != nil || len(in.Errors) != 0 || !reflect.DeepEqual(in.Values, want) {
		t.Fatalf("%#v, %v, %v", in, in.Errors, err)
	}
	for name, change := range map[string][2]string{
		"domain": {"v[domain]", ""}, "port": {"v[port]", "101"}, "version": {"v[version]", "3"}, "mail": {"v[send]", "1"},
	} {
		v := good()
		v.Set(change[0], change[1])
		if in, err := d.Read(v); err != nil || len(in.Errors) != 1 || len(in.Errors[name]) == 0 {
			t.Errorf("%s : %v, %v", name, in.Errors, err)
		}
	}
	v := good()
	v.Set("v[domain]", strings.Repeat("é", 21))
	if in, _ := d.Read(v); len(in.Errors["domain"]) == 0 {
		t.Error("longueur non contrôlée")
	}
	for _, k := range []string{"v[admin]", "v[future]", "v[domain", "v[]"} {
		v := good()
		v.Set(k, "1")
		if _, err := d.Read(v); !errors.Is(err, ErrUndeclared) {
			t.Errorf("%s : %v", k, err)
		}
	}
	v = good()
	v.Add("v[domain]", "b.test")
	if _, err := d.Read(v); !errors.Is(err, ErrUndeclared) {
		t.Errorf("valeur double : %v", err)
	}
}

func TestRefill(t *testing.T) {
	d := definition(t)
	in, err := d.Read(url.Values{"v[domain]": {""}, "v[version]": {"9"}, "v[pass]": {"secret"}, "v[send]": {"1"}, "v[mail]": {"x"}})
	if err != nil {
		t.Fatal(err)
	}
	p := parsed(t)
	p.Refill("create", in)
	p.AddErrors("create", in.Errors)
	f := p.Form("create").Fields
	if f[2].Value != "2" || f[3].Value != "" || !f[4].Checked || f[5].Value != "x" || len(f[0].Errors) != 1 || len(f[5].Errors) != 1 {
		t.Errorf("%+v", f)
	}
}
