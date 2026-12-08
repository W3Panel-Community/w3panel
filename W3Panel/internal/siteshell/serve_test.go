package siteshell

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/module"
)

// fakeHost : comptes connus de root (les autres sont refusés).
type fakeHost map[string]module.SiteAccount

func (h fakeHost) SiteAccount(name string) (module.SiteAccount, error) {
	if a, ok := h[name]; ok {
		return a, nil
	}
	return module.SiteAccount{}, errors.New("compte inconnu")
}

// G-404 : dossier de travail d'une action : vide (dossier du site) ou relatif, propre, sans « .. ».
func TestCheckDir(t *testing.T) {
	for _, ok := range []string{"", "htdocs", "htdocs/www.example.com", "app/.env.d", ".config", "a@b+c_d-e"} {
		if err := CheckDir(ok); err != nil {
			t.Errorf("%q refusé : %v", ok, err)
		}
	}
	for _, bad := range []string{"/htdocs", "../other", "htdocs/../..", "htdocs/", "./htdocs", "a//b", "-rf", "a b", "a/%h", "..", ".", strings.Repeat("a/", MaxDirDepth) + "a"} {
		if err := CheckDir(bad); !errors.Is(err, ErrRefused) {
			t.Errorf("%q accepté", bad)
		}
	}
}

// G-404 : « w3panel-root shell run » : demande contrôlée (champs inconnus, commandes non
// normalisées, durée, PHP), compte relu par root, dossier résolu sous le dossier du site, puis
// les commandes sous le compte du site ; réponse JSON. Refus : code module.RootRefused, rien
// n'est lancé.
func TestMain(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "htdocs", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(home, "dehors")); err != nil {
		t.Fatal(err)
	}
	h := fakeHost{"site1": {Name: "site1", UID: 1003, GID: 1003, Home: home}}
	var argvs [][]string
	x := func(_ context.Context, argv, _ []string, out *TailBuffer) (int, error) {
		argvs = append(argvs, argv)
		out.Write([]byte("fait\n"))
		return 3, nil
	}
	req := func(m map[string]any) *strings.Reader {
		b, _ := json.Marshal(m)
		return strings.NewReader(string(b))
	}
	var stdout bytes.Buffer
	code, err := Main(context.Background(), h, []string{"run"}, req(map[string]any{"account": "site1", "dir": "htdocs/app", "commands": "php -v", "timeoutSec": 600}), &stdout, x)
	if err != nil || code != 0 || len(argvs) != 1 {
		t.Fatalf("code %d, %v, %d lancements", code, err, len(argvs))
	}
	if !slices.Contains(argvs[0], "--working-directory="+filepath.Join(home, "htdocs", "app")) || !slices.Contains(argvs[0], "--uid=1003") ||
		!slices.Contains(argvs[0], "--description=W3Panel: action of site1") || !slices.Contains(argvs[0], "RuntimeMaxSec=600") {
		t.Fatalf("ligne : %q", argvs[0])
	}
	var res Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil || res.Code != 3 || res.Output != "fait\n" {
		t.Fatalf("réponse %q : %v", stdout.String(), err)
	}
	// Dossier vide : le dossier du site.
	argvs = nil
	if code, err := Main(context.Background(), h, []string{"run"}, req(map[string]any{"account": "site1", "commands": "ls", "timeoutSec": 60}), &bytes.Buffer{}, x); code != 0 || err != nil ||
		!slices.Contains(argvs[0], "--working-directory="+home) {
		t.Fatalf("dossier du site : %d %v", code, err)
	}
	argvs = nil
	for name, tc := range map[string]struct {
		args []string
		req  map[string]any
	}{
		"opération":         {[]string{"exec"}, map[string]any{"account": "site1", "commands": "ls", "timeoutSec": 60}},
		"compte inconnu":    {[]string{"run"}, map[string]any{"account": "root", "commands": "ls", "timeoutSec": 60}},
		"champ inconnu":     {[]string{"run"}, map[string]any{"account": "site1", "commands": "ls", "timeoutSec": 60, "uid": 0}},
		"remontée":          {[]string{"run"}, map[string]any{"account": "site1", "dir": "../x", "commands": "ls", "timeoutSec": 60}},
		"lien qui sort":     {[]string{"run"}, map[string]any{"account": "site1", "dir": "dehors", "commands": "ls", "timeoutSec": 60}},
		"dossier absent":    {[]string{"run"}, map[string]any{"account": "site1", "dir": "absent", "commands": "ls", "timeoutSec": 60}},
		"sans commande":     {[]string{"run"}, map[string]any{"account": "site1", "commands": "", "timeoutSec": 60}},
		"non normalisées":   {[]string{"run"}, map[string]any{"account": "site1", "commands": "ls  \n", "timeoutSec": 60}},
		"durée":             {[]string{"run"}, map[string]any{"account": "site1", "commands": "ls", "timeoutSec": 3600}},
		"version de PHP":    {[]string{"run"}, map[string]any{"account": "site1", "commands": "ls", "timeoutSec": 60, "php": "8.3;id"}},
		"compte système":    {[]string{"run"}, map[string]any{"account": "daemon", "commands": "ls", "timeoutSec": 60}},
		"demande illisible": {[]string{"run"}, nil},
	} {
		in := req(tc.req)
		if tc.req == nil {
			in = strings.NewReader("{")
		}
		if code, err := Main(context.Background(), h, tc.args, in, &bytes.Buffer{}, x); code != module.RootRefused || err == nil {
			t.Errorf("%s : code %d, %v", name, code, err)
		}
	}
	if len(argvs) != 0 {
		t.Fatalf("lancé malgré un refus : %q", argvs)
	}
}
