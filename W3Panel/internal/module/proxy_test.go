package module

import "testing"

// proxyFake : module d'essai qui reçoit les opérations des reverse proxys.
type proxyFake struct{ fake }

func (f *proxyFake) RegisterProxy(ProxyHost) {}

// G-480 : écrire le vhost de reverse proxys est réservé au seul module « advproxy ».
func TestProxyReservedToClosedList(t *testing.T) {
	r := &Registry{}
	for _, n := range []string{"git", "mcp", "staging", "demo", "advproxyx", "proxy"} {
		if err := r.Add(&proxyFake{fake{name: n}}); err == nil {
			t.Errorf("vhosts de reverse proxys donnés à %q", n)
		}
	}
	if err := r.Add(&proxyFake{fake{name: "advproxy"}}); err != nil {
		t.Fatal(err)
	}
	if len(proxyModules) != 1 {
		t.Fatalf("liste fermée élargie sans essai : %v", proxyModules)
	}
}
