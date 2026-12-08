package phpfpm

import (
	"strings"
	"testing"
)

// TestBuildUsesUnixSocket : le pool écoute sur un socket Unix réservé à nginx, jamais en TCP
// (audit AC-3), sous l'identité du site.
func TestBuildUsesUnixSocket(t *testing.T) {
	got := Build(Pool{Name: "www.example.com", Socket: SocketPath("example", "8.3"), User: "example", Group: "example", WebUser: "www-data"})
	want := "[www.example.com]\nlisten = /run/php/w3panel-example-8.3.sock\nlisten.owner = www-data\nlisten.group = www-data\nlisten.mode = 0660\nuser = example\ngroup = example\n"
	if !strings.HasPrefix(got, want) || strings.HasSuffix(got, "\n") {
		t.Fatal(got)
	}
	if strings.Contains(got, "127.0.0.1") || strings.Contains(got, "allowed_clients") {
		t.Fatalf("pool en TCP : %s", got)
	}
	if strings.Contains(got, "{{") {
		t.Fatalf("variable non remplacée : %s", got)
	}
}

// TestSocketPathFitsUnixLimit : le chemin du socket reste sous la limite des sockets Unix
// (107 octets), même pour le plus long nom d'utilisateur accepté (32 caractères).
func TestSocketPathFitsUnixLimit(t *testing.T) {
	if p := SocketPath(strings.Repeat("u", 32), "8.10"); len(p) > 107 {
		t.Fatalf("%s : %d octets", p, len(p))
	}
}

// TestPoolFile : emplacement du pool d'un site.
func TestPoolFile(t *testing.T) {
	if got := PoolFile(SiteDir, "8.4", "www.example.com"); got != "/etc/w3panel/php-fpm/8.4/www.example.com.conf" {
		t.Fatal(got)
	}
	if got := LegacyPoolFile("/etc/php", "8.4", "www.example.com"); got != "/etc/php/8.4/fpm/pool.d/www.example.com.conf" {
		t.Fatal(got)
	}
	if got := Unit("8.4", "www.example.com"); got != "w3panel-php-fpm@8.4-www.example.com.service" {
		t.Fatal(got)
	}
}
