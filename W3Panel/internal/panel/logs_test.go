package panel

import (
	"encoding/json"
	"strings"
	"testing"

	"w3panel/internal/system"
)

func TestLogPages(t *testing.T) {
	e, run := accountsEnv(t)
	run.Responses["liste des journaux"] = system.FakeResponse{Result: system.Result{Stdout: []byte("access.log\nerror.log\n\"><script>x</script>.log\n")}}
	run.Responses["lecture du journal"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`203.0.113.7 - - [13/Nov/2026:10:00:00 +0000] "GET /<b>x HTTP/1.1" 404 12 "-" "UA"` + "\n")}}
	_, body := e.get(t, "/site/www.example.test/logs")
	if !strings.Contains(body, `<option value="25" selected="selected">25</option>`) || !strings.Contains(body, `<button type="button" id="site_logs_update"`) ||
		// Noms de fichiers insérés comme texte (new Option, web/src/logs.js), points JSON du site.
		!strings.Contains(body, `data-files-url="/site/www.example.test/`) || !strings.Contains(body, `data-content-url="/site/www.example.test/`) {
		t.Fatalf("page : %s", body)
	}
	decode := func(path string) map[string]any {
		resp, body := e.get(t, path)
		if resp.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("%s : %s", path, resp.Header.Get("Content-Type"))
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := decode("/site/www.example.test/load-logfiles?service=nginx"); len(m["logfiles"].([]any)) != 2 {
		t.Fatalf("%v", m)
	}
	if m := decode("/site/www.example.test/load-logfiles?service=../.."); len(m) != 0 {
		t.Fatalf("service hors liste : %v", m)
	}
	if m := decode("/site/www.example.test/log-file-content?service=nginx&logFile=../../../../etc/shadow&numberOfLines=25"); len(m) != 0 {
		t.Fatalf("traversée : %v", m)
	}
	m := decode("/site/www.example.test/log-file-content?service=nginx&logFile=access.log&numberOfLines=25")
	html, _ := m["logMessagesHtml"].(string)
	if !strings.Contains(html, "bg-amber-400") /* 404 : couleur d'avertissement */ || !strings.Contains(html, "/&lt;b&gt;x") || strings.Contains(html, "<b>x") {
		t.Fatalf("contenu : %q", html)
	}
	for _, c := range run.Snapshot() {
		if (c.Program == system.ProgTail || c.Program == system.ProgLs) && c.As != "example" {
			t.Fatal("journal lu hors de l'identité du site")
		}
	}
}
