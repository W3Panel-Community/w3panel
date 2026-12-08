package site

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/tlsconf"
)

func TestPHPVersionsOrderLikeArsort(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"7.4", "8.4", "8.1", "8.3", "x.y", "8"} {
		os.Mkdir(filepath.Join(dir, v), 0o755)
	}
	os.WriteFile(filepath.Join(dir, "9.9"), nil, 0o644) // fichier, pas dossier
	if got := strings.Join(PHPVersions(dir), ","); got != "8.4,8.3,8.1,7.4" {
		t.Fatal(got)
	}
	if PHPVersions(filepath.Join(dir, "absent")) != nil {
		t.Fatal("dossier absent : liste vide attendue")
	}
}

func TestPythonVersionsNaturalOrder(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"python3.9", "python3.12", "python3.10", "python3", "python3-config", "python3.12m"} {
		os.WriteFile(filepath.Join(dir, f), nil, 0o755)
	}
	if got := strings.Join(PythonVersions(dir), ","); got != "3.12,3.10,3.9" {
		t.Fatal(got)
	}
}

func TestCertificateDomains(t *testing.T) {
	pem, _, _ := tlsconf.SelfSigned([]string{"a.test", "b.test", "192.0.2.7"}, time.Hour, time.Now())
	if got := strings.Join(Certificate{PEM: string(pem)}.Domains(), ", "); got != "a.test, b.test, 192.0.2.7" {
		t.Fatal(got)
	}
	if len(Certificate{PEM: "illisible"}.Domains()) != 0 {
		t.Fatal("PEM illisible : liste vide attendue (comme le PHP)")
	}
}

func TestCronSchedule(t *testing.T) {
	c := CronJob{Minute: "*/5", Hour: "1", Day: "*", Month: "2", Weekday: "0"}
	if c.Schedule() != "*/5 1 * 2 0" {
		t.Fatal(c.Schedule())
	}
}
