package extmodule

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSchema(t *testing.T) {
	s, err := ParseSchema([]byte(`{"type":"object","required":["name"],"properties":{"name":{"type":"string","minLength":2,"maxLength":4,"enum":["ab","été"]},
		"n":{"type":"integer"},"f":{"type":"number"},"b":{"type":"boolean"},"o":{"type":"object","required":["x"],"properties":{"x":{"type":"string"}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for body, fields := range map[string]string{
		`{"name":"été","n":3,"f":1.5,"b":true,"o":{"x":""}}`: "",
		`{}`: "name", `{"name":"a"}`: "name", `{"name":"abcde"}`: "name", `{"name":1}`: "name", `{"name":null}`: "name",
		`{"name":"ab","n":1.5}`: "n", `{"name":"ab","n":1e300}`: "n", `{"name":"ab","f":"1"}`: "f", `{"name":"ab","b":0}`: "b",
		`{"name":"ab","o":{}}`: "o.x", `{"name":"ab","o":[]}`: "o", `{"name":"ab","o":{"x":"","y":1}}`: "o.y", `{"name":"ab","z":1}`: "z", `[]`: "", `null`: "",
	} {
		var v any
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatal(err)
		}
		got := s.Validate(v)
		if ok := len(got) == 0; ok != (fields == "" && body[0] == '{') {
			t.Errorf("%s : %v", body, got)
		}
		if fields != "" && got[fields] == nil {
			t.Errorf("%s : %v, attendu %s", body, got, fields)
		}
	}
}

func TestSchemaRefusals(t *testing.T) {
	deep := strings.Repeat(`{"type":"object","properties":{"a":`, 5) + `{"type":"string"}` + strings.Repeat(`}}`, 5)
	for _, raw := range []string{`[]`, `null`, `{}`, `{"type":"string"}`, `{"type":"object","pattern":"x"}`, `{"type":"object","additionalProperties":true}`,
		`{"type":"object","required":["x"]}`, `{"type":"object","properties":{"a":{"type":"array"}}}`, `{"type":"object","properties":{"a":null}}`,
		`{"type":"object","properties":{"a":{"type":"integer","maxLength":1}}}`, `{"type":"object","properties":{"a":{"type":"string","enum":[]}}}`,
		`{"type":"object","properties":{"a":{"type":"string","maxLength":-1}}}`, deep} {
		if _, err := ParseSchema([]byte(raw)); err == nil {
			t.Errorf("accepté : %s", raw)
		}
	}
}

func TestManifestRoutes(t *testing.T) {
	check := func(routes string) error {
		m := manifestMap()
		m["api"] = json.RawMessage(routes)
		_, err := ParseManifest(encode(t, m))
		return err
	}
	const get = `{"method":"GET","scope":"read","min_role":"client","path":`
	if err := check(`[` + get + `"a/{x}"},` + get + `"a/b"},` + get + `"a/{y}/c","site":true},` + get + `"d","summary":{"en":"D"}}]`); err != nil {
		t.Fatal(err)
	}
	for _, routes := range []string{
		`[` + get + `"a/{x}"},` + get + `"{y}/b"}]`,    // indécidable
		`[` + get + `"a/{x}"},` + get + `"a/{y}"}]`,    // même route
		`[` + get + `"{x}/{x}"}]`,                      // paramètre en double
		`[` + get + `"a","schema":{"type":"object"}}]`, // GET sans corps
		`[` + get + `"a","summary":{"fr":"A"}}]`,       // anglais requis
		`[{"method":"POST","path":"a","scope":"write","min_role":"admin","schema":{"type":"object","oneOf":[]}}]`,
	} {
		if check(routes) == nil {
			t.Errorf("accepté : %s", routes)
		}
	}
}
