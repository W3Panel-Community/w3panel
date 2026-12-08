package sitelogs

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"w3panel/internal/system"
)

var ctx = context.Background()

func TestParseAccess(t *testing.T) {
	content := `203.0.113.7 - - [13/Nov/2026:10:00:00 +0000] "GET /index.php?a=1 HTTP/2.0" 200 1234 "https://ref.example/" "Mozilla/5.0 (X11)"
2001:db8::1 - bob [13/Nov/2026:23:30:05 +0100] "POST /login HTTP/1.1" 302 - "-" "curl/8"
garbage line
198.51.100.2 - - [13/Nov/2026:10:00:01 +0000] "-" 400 0 "-" "-"`
	paris, _ := time.LoadLocation("Europe/Paris")
	got := ParseAccess(content, paris)
	want := []AccessEntry{
		{"203.0.113.7", "-", "2026-11-13 11:00:00", "13/Nov/2026:10:00:00 +0000", "GET", "/index.php?a=1", "2.0", "200", "1234", "https://ref.example/", "Mozilla/5.0 (X11)"},
		{"2001:db8::1", "bob", "2026-11-13 23:30:05", "13/Nov/2026:23:30:05 +0100", "POST", "/login", "1.1", "302", "", "-", "curl/8"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
}

func TestParseErrors(t *testing.T) {
	nginx := `2026/11/13 10:00:00 [error] 1234#1234: *56 open() "/home/u/htdocs/x" failed (2: No such file), client: 203.0.113.7, server: example.com, request: "GET /x HTTP/1.1", host: "example.com"
2026/11/13 10:00:01 [notice] 1#1: signal process started`
	if got := ParseNginxError(nginx); len(got) != 1 || !strings.Contains(got[0], "*56 open()") {
		t.Fatalf("%v", got)
	}
	php := "[13-Nov-2026 10:00:00 UTC] PHP Fatal error:  Uncaught Exception: boom in /x.php:3\nStack trace:\n#0 {main}\n  thrown in /x.php on line 3\n[13-Nov-2026 10:00:01 UTC] PHP Warning:  Undefined variable $a in /y.php on line 2\nsans crochet"
	got := ParsePHPFPM(php)
	if len(got) != 2 || !strings.HasSuffix(got[0], "thrown in /x.php on line 3") || !strings.HasPrefix(got[1], "[13-Nov-2026 10:00:01 UTC] PHP Warning") {
		t.Fatalf("%q", got)
	}
}

func lsFake(listing string) *system.Fake {
	return &system.Fake{Responses: map[string]system.FakeResponse{"liste des journaux": {Result: system.Result{Stdout: []byte(listing)}}}}
}

func TestFilesAndRead(t *testing.T) {
	run := lsFake("access.log\naccess.log.1\naccess.log.2.gz\nerror.log\n<img src=x onerror=alert(1)>.log\nnotes.txt\n")
	files, err := Files(ctx, run, "example", "nginx")
	if err != nil || !reflect.DeepEqual(files, []string{"access.log", "access.log.1", "access.log.2.gz", "error.log"}) {
		t.Fatalf("%v %v", files, err)
	}
	if c := run.Calls[0]; c.As != "example" || c.Args[len(c.Args)-1] != "/var/log/w3panel/nginx/example" {
		t.Fatalf("%+v", c)
	}
	for _, svc := range []string{"..", "../../etc", "varnish-cache", ""} {
		if _, err := Files(ctx, run, "example", svc); !errors.Is(err, ErrInvalid) {
			t.Errorf("service %q accepté", svc)
		}
	}
	for _, c := range []struct {
		name  string
		lines int
	}{{"../../../../etc/shadow", 25}, {"notes.txt", 25}, {"access.log", 26}, {"access.log", 100000}} {
		if _, err := Read(ctx, run, "example", "nginx", c.name, c.lines); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q %d accepté", c.name, c.lines)
		}
	}
	run.Responses["lecture du journal"] = system.FakeResponse{Result: system.Result{Stdout: []byte("  l1\nl2\n")}}
	got, err := Read(ctx, run, "example", "nginx", "access.log", 25)
	last := run.Calls[len(run.Calls)-1]
	if err != nil || got != "l1\nl2" || last.Program != system.ProgTail || last.As != "example" || strings.Join(last.Args, " ") != "-n 25 -- /var/log/w3panel/nginx/example/access.log" {
		t.Fatalf("%q %v %+v", got, err, last)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte("a\nb\nc\n"))
	zw.Close()
	run.Responses["lecture du journal"] = system.FakeResponse{Result: system.Result{Stdout: buf.Bytes()}}
	if got, err := Read(ctx, run, "example", "nginx", "access.log.2.gz", 10); err != nil || got != "a\nb\nc" {
		t.Fatalf("%q %v", got, err)
	}
}

// AX-8 (audit de l'API du 22 nov. 2026) : un journal compressé est lu jusqu'au bout et ses
// dernières lignes sont rendues (et non celles d'un début tronqué) ; une ligne immense est
// coupée ; au-delà de la limite décompressée, erreur.
func TestLastLines(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 200000; i++ {
		fmt.Fprintf(&b, "ligne %d\n", i)
	}
	got, err := lastLines(strings.NewReader(b.String()), 3, 1<<30)
	if err != nil || got != "ligne 199998\nligne 199999\nligne 200000" {
		t.Fatalf("%q %v", got, err)
	}
	if got, _ := lastLines(strings.NewReader("a\r\nb"), 5, 1<<20); got != "a\nb" {
		t.Fatalf("sans fin de ligne finale : %q", got)
	}
	long := strings.Repeat("x", 3*maxLineLength) + "\nfin\n"
	if got, err := lastLines(strings.NewReader(long), 2, 1<<30); err != nil || got != strings.Repeat("x", maxLineLength)+"\nfin" {
		t.Fatalf("ligne immense : %d caractères, %v", len(got), err)
	}
	if _, err := lastLines(strings.NewReader(b.String()), 3, 1000); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("limite : %v", err)
	}
}
