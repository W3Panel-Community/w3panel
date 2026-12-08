package phpjson

import (
	"strings"
	"testing"
)

const sample = `{"b":1,"a":{"x":[],"y":{}},"u":"é/<&>😀","n":null,"t":true,"l":[1,"2"],"f":1.50}`

func TestEncode(t *testing.T) {
	var m Object
	if err := m.UnmarshalJSON([]byte(sample)); err != nil {
		t.Fatal(err)
	}
	pretty, _ := m.Encode(true)
	want := "{\n    \"b\": 1,\n    \"a\": {\n        \"x\": [],\n        \"y\": []\n    },\n    \"u\": \"\\u00e9\\/<&>\\ud83d\\ude00\",\n    \"n\": null,\n    \"t\": true,\n    \"l\": [\n        1,\n        \"2\"\n    ],\n    \"f\": 1.50\n}"
	if pretty != want {
		t.Fatalf("pretty :\n%s", pretty)
	}
	compact, _ := m.Encode(false)
	if compact != "{\"b\":1,\"a\":{\"x\":[],\"y\":[]},\"u\":\"\\u00e9\\/<&>\\ud83d\\ude00\",\"n\":null,\"t\":true,\"l\":[1,\"2\"],\"f\":1.50}" {
		t.Fatalf("compact : %q", compact)
	}
	var empty Object
	if s, _ := empty.Encode(true); s != "[]" {
		t.Fatal(s)
	}
	m.Set("b", []byte("2"))
	m.SetValue("z", "x")
	if s, _ := m.Encode(false); !strings.HasPrefix(s, `{"b":2,`) || !strings.HasSuffix(s, `,"z":"x"}`) {
		t.Fatalf("Set : %s", s)
	}
}
