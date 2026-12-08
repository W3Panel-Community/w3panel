package gitexec

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/module"
	"w3panel/internal/siteshell"
)

// directShell : commandes lancées directement (sh -e -c) dans le dossier de travail de la ligne
// de systemd-run, sous le compte des essais.
func directShell(ctx context.Context, argv, _ []string, out *siteshell.TailBuffer) (int, error) {
	dir := ""
	for _, a := range argv {
		if d, ok := strings.CutPrefix(a, "--working-directory="); ok {
			dir = d
		}
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", "-e", "-c", argv[len(argv)-1])
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, out, out
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

// G-403 : commandes après la mise à jour : demande contrôlée (commandes normalisées, PHP,
// durée, dossier), lancées dans le dossier du dépôt ; un code non nul est une réponse normale.
func TestServeCommands(t *testing.T) {
	acct := testAccount(t)
	if acct.UID < 1000 {
		t.Skip("compte des essais sous 1000")
	}
	os.MkdirAll(filepath.Join(acct.Home, "htdocs/app"), 0o750)
	req := func(cmds, php string, timeout int, dir string) string {
		b, _ := json.Marshal(Request{Op: OpCommands, Account: "site", Dir: dir, Commands: cmds, PHP: php, TimeoutSec: timeout})
		return string(b)
	}
	serve := func(in string) (int, Response) {
		var out strings.Builder
		code, _ := Serve(ctx, fakeHost{acct}, Ops{Runner: &directRunner{}, Shell: directShell}, strings.NewReader(in), &out)
		var r Response
		json.Unmarshal([]byte(out.String()), &r)
		return code, r
	}
	code, r := serve(req("pwd\necho erreur >&2\ntouch built", "", 600, "htdocs/app"))
	if code != 0 || r.Commands == nil || r.Commands.Code != 0 || r.Commands.Output != filepath.Join(acct.Home, "htdocs/app")+"\nerreur\n" {
		t.Fatalf("%d %+v", code, r.Commands)
	}
	if _, err := os.Stat(filepath.Join(acct.Home, "htdocs/app/built")); err != nil {
		t.Fatal("commandes non lancées dans le dossier du dépôt")
	}
	// sh -e : la première commande en échec arrête les suivantes.
	if code, r = serve(req("echo un\nfalse\necho deux", "", 600, "htdocs/app")); code != 0 || r.Commands.Code != 1 || r.Commands.Output != "un\n" {
		t.Fatalf("échec : %d %+v", code, r.Commands)
	}
	for name, in := range map[string]string{
		"vide":       req("", "", 600, "htdocs/app"),
		"brutes":     req("echo a \n", "", 600, "htdocs/app"),
		"php":        req("php -v", "8.3;id", 600, "htdocs/app"),
		"durée":      req("id", "", 7200, "htdocs/app"),
		"dossier":    req("id", "", 600, "../autre"),
		"réservé":    req("id", "", 600, "logs"),
		"absent":     req("id", "", 600, "htdocs/absent"),
		"compte":     strings.Replace(req("id", "", 600, "htdocs/app"), `"site"`, `"autre"`, 1),
		"php absent": req("id", "4.0", 600, "htdocs/app"),
	} {
		if code, _ := serve(in); code != module.RootRefused {
			t.Errorf("%s : code %d", name, code)
		}
	}
}
