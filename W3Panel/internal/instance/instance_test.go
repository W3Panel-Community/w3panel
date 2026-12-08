package instance

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const cpuinfo = "processor\t: 0\nmodel name\t: x\n\nprocessor\t: 1\nmodel name\t: x\n\nprocessor\t: 2\n"
const meminfo = "MemTotal:        8131564 kB\nMemFree:          123 kB\n"

func TestProbeDebian(t *testing.T) {
	root := writeFiles(t, map[string]string{"etc/debian_version": "12.7\n", "proc/cpuinfo": cpuinfo, "proc/meminfo": meminfo})
	config := map[string]string{"cloud": "hetzner"}
	p := Prober{Root: root, Config: func(_ context.Context, k string) (string, error) { return config[k], nil },
		Route: func() (netip.Addr, bool) { return netip.MustParseAddr("192.168.1.10"), true }}
	info, err := p.Probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.OSName != Debian || info.OSVersion != "12.7" || info.Cores != 3 || info.MemoryBytes != 8131564*1024 || info.CloudProvider != "hetzner" {
		t.Fatalf("info = %+v", info)
	}
	// Adresse privée de la route par défaut : pas d'IPv4 publique affichée.
	if info.IPv4 != "" {
		t.Fatalf("IPv4 = %q", info.IPv4)
	}
	if got := info.Template()["memory"].(func(string) string)("GB"); got != "8 GB" {
		t.Fatalf("mémoire = %q", got)
	}
}

func TestProbeUbuntuAndPublicIP(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"etc/lsb-release": "DISTRIB_ID=Ubuntu\n",
		"etc/os-release":  "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n",
	})
	route := func() (netip.Addr, bool) { return netip.MustParseAddr("51.15.20.30"), true }
	info, err := Prober{Root: root, Route: route}.Probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.OSName != Ubuntu || info.OSVersion != "24.04" || info.IPv4 != "51.15.20.30" {
		t.Fatalf("info = %+v", info)
	}
	// Le réglage public_ipv4 l'emporte.
	cfg := func(_ context.Context, k string) (string, error) {
		if k == "public_ipv4" {
			return " 198.51.99.4 \n", nil
		}
		return "", nil
	}
	info, _ = Prober{Root: root, Route: route, Config: cfg}.Probe(context.Background())
	if info.IPv4 != "198.51.99.4" {
		t.Fatalf("IPv4 = %q", info.IPv4)
	}
}

func TestIsPublicIPv4(t *testing.T) {
	for addr, want := range map[string]bool{
		"51.15.20.30": true, "8.8.8.8": true, "10.0.0.1": false, "172.16.4.4": false, "192.168.0.1": false,
		"100.64.1.1": false, "127.0.0.1": false, "169.254.1.1": false, "203.0.113.9": false, "2001:db8::1": false,
	} {
		if got := IsPublicIPv4(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s : %v", addr, got)
		}
	}
}

func TestHumanSize(t *testing.T) {
	for _, c := range []struct {
		b    int64
		want string
	}{{0, "0 GB"}, {-1, "0 GB"}, {50 << 30, "50 GB"}, {(3 << 30) / 2, "2 GB"}, {(5 << 30) / 4, "1 GB"}} {
		if got := HumanSize(c.b, "GB"); got != c.want {
			t.Errorf("%d : %q", c.b, got)
		}
	}
}

func TestCache(t *testing.T) {
	n := 0
	now := time.Unix(1000, 0)
	c := &Cache{Prober: Prober{Root: t.TempDir(), Config: func(context.Context, string) (string, error) { n++; return "", nil },
		Route: func() (netip.Addr, bool) { return netip.Addr{}, false }}, TTL: time.Minute, Now: func() time.Time { return now }}
	c.Get(context.Background())
	c.Get(context.Background())
	if n != 2 { // deux clés lues une seule fois
		t.Fatalf("lectures : %d", n)
	}
	now = now.Add(2 * time.Minute)
	c.Get(context.Background())
	if n != 4 {
		t.Fatalf("lectures après expiration : %d", n)
	}
}
