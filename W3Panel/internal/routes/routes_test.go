package routes

import (
	"strings"
	"testing"
)

func TestTableComplete(t *testing.T) {
	// 118 jusqu'à G-240, qui retire la création des comptes SSH et FTP d'un site.
	if n := len(All()); n != 116 {
		t.Fatalf("%d routes, 116 attendues", n)
	}
	for _, r := range All() {
		if strings.Contains(r.Path, "{{") {
			t.Fatalf("accolades doubles restantes : %s", r.Path)
		}
	}
}

func TestPath(t *testing.T) {
	cases := []struct {
		name   string
		params map[string]any
		want   string
	}{
		{"wpanel_login", nil, "/login"},
		{"wpanel_site", map[string]any{"domainName": "www.example.com"}, "/site/www.example.com"},
		{"wpanel_site_ftp_user_edit", map[string]any{"domainName": "a.com", "userName": "bob"}, "/site/a.com/user/ftp/edit/bob"},
		{"wpanel_site", map[string]any{"domainName": "a b@c:d"}, "/site/a%20b@c:d"},
		{"wpanel_site", map[string]any{"domainName": "a.com", "token": "x y", "b": 1}, "/site/a.com?b=1&token=x%20y"},
	}
	for _, tc := range cases {
		got, err := Path(tc.name, tc.params)
		if err != nil || got != tc.want {
			t.Errorf("%s %v : %q %v, attendu %q", tc.name, tc.params, got, err, tc.want)
		}
	}
	for _, bad := range []map[string]any{nil, {"domainName": ""}, {"domainName": "a/b"}} {
		if _, err := Path("wpanel_site", bad); err == nil {
			t.Errorf("accepté : %v", bad)
		}
	}
	if _, err := Path("wpanel_nope", nil); err == nil {
		t.Error("route inconnue acceptée")
	}
}
