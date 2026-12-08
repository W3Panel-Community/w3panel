package phpjson

import "testing"

func TestPrintR(t *testing.T) {
	o, err := DecodeOrdered([]byte(`{"b":1,"a":true,"z":false,"n":null,"s":"x y","l":[],"o":{"k":[1,{"m":"v"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	want := "Array\n(\n    [b] => 1\n    [a] => 1\n    [z] => \n    [n] => \n    [s] => x y\n    [l] => Array\n        (\n        )\n\n" +
		"    [o] => Array\n        (\n            [k] => Array\n                (\n                    [0] => 1\n                    [1] => Array\n                        (\n                            [m] => v\n                        )\n\n                )\n\n        )\n\n)\n"
	if got := PrintR(o); got != want {
		t.Fatalf("print_r :\n%q\nattendu :\n%q", got, want)
	}
	if _, err := DecodeOrdered([]byte(`[1]`)); err == nil {
		t.Fatal("tableau accepté comme objet")
	}
}
