package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (h *harness) runVhost(caller, dir string, args ...string) (int, string) {
	var out, errw bytes.Buffer
	e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: caller, Now: func() time.Time { return h.now },
		Registry: Registry(), AppName: "W3Panel CLI", VhostTemplatesDir: dir}
	return Run(ctx, e, args), out.String() + errw.String()
}

func TestVhostTemplateCommands(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	if code, out := h.runVhost("wpanel", filepath.Join(dir, "x"), "vhost-templates:import", "--delay=true"); code != 1 || out != "Directory \""+filepath.Join(dir, "x")+"/\" does not exist.\n" {
		t.Fatalf("dossier absent : %d %q", code, out)
	}
	os.MkdirAll(filepath.Join(dir, "wordpress"), 0o755)
	os.MkdirAll(filepath.Join(dir, "static"), 0o755)
	os.WriteFile(filepath.Join(dir, "wordpress", "WordPress"), []byte("#{\"rootDirectory\":\"/\",\"phpVersion\":\"8.3\"}\nserver { {{server_name}} {{root}} }"), 0o644)
	os.WriteFile(filepath.Join(dir, "static", "Static"), []byte("server { {{server_name}} {{root}} }"), 0o644)
	if code, out := h.runVhost("wpanel", dir, "vhost-templates:import"); code != 0 || out != "2 Vhost Templates have been imported.\n" {
		t.Fatalf("import : %d %q", code, out)
	}
	tpl := filepath.Join(t.TempDir(), "my.tpl")
	os.WriteFile(tpl, []byte("#{\"rootDirectory\":\"/public/\"}\nserver { {{server_name}} {{root}} }\n"), 0o644)
	if code, out := h.runVhost("root", dir, "vhost-template:add", "--name=My App", "--file="+tpl); code != 0 || out != "Vhost Template \"My App\" has been added.\n" {
		t.Fatalf("ajout : %d %q", code, out)
	}
	if code, out := h.runVhost("root", dir, "vhost-template:add", "--name=My App", "--file="+tpl); code != 1 || out != "Vhost Template \"My App\" already exist.\n" {
		t.Fatalf("doublon : %d %q", code, out)
	}
	if code, out := h.runVhost("root", dir, "vhost-template:add", "--name=X", "--file=/nonexistent"); code != 1 || out != "Vhost Template cannot be empty.\n" {
		t.Fatalf("fichier absent : %d %q", code, out)
	}
	code, out := h.runVhost("root", dir, "vhost-templates:list")
	want := "+-----------+----------------+--------+\n| Name      | Root Directory | Type   |\n+-----------+----------------+--------+\n| My App    | public         | Custom |\n| WordPress |                | System |\n+-----------+----------------+--------+\n"
	if code != 0 || out != want {
		t.Fatalf("liste :\n%s", out)
	}
	if code, out := h.runVhost("root", dir, "vhost-template:view", "--name=My App"); code != 0 || out != "server { {{server_name}} {{root}} }\n" {
		t.Fatalf("vue : %d %q", code, out)
	}
	if code, out := h.runVhost("root", dir, "vhost-template:delete", "--name=My App"); code != 0 || out != "Vhost Template \"My App\" has been deleted.\n" {
		t.Fatalf("suppression : %d %q", code, out)
	}
	if code, out := h.runVhost("root", dir, "vhost-template:view", "--name=My App"); code != 1 || out != "Vhost Template \"My App\" does not exist.\n" {
		t.Fatalf("vue après suppression : %d %q", code, out)
	}
	if code, _ := h.runVhost("wpanel", dir, "vhost-template:add", "--name=a", "--file=b"); code != 1 {
		t.Fatal("ajout accessible à wpanel")
	}
}
