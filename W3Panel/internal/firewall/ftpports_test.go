package firewall

import (
	"context"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// Ports du FTP (24 nov. 2026) : couverts par une règle ouverte à tous, plage entière ;
// statut d'UFW lu.
func TestMissingPorts(t *testing.T) {
	all := func(port string) Rule { return Rule{PortRange: port, Source: "0.0.0.0/0"} }
	for _, tc := range []struct {
		name  string
		rules []Rule
		plain bool
		want  string
	}{
		{"rien", nil, false, "21,49152-65534"},
		{"règle FTP du panneau", []Rule{all("20-21"), all("49152-65534")}, false, ""},
		{"IPv6 seule", []Rule{{PortRange: "21", Source: "::/0"}, {PortRange: "49152-65534", Source: "::/0"}}, false, ""},
		{"source restreinte", []Rule{{PortRange: "20-21", Source: "198.51.100.7"}, all("49152-65534")}, false, "21"},
		{"plage passive partielle", []Rule{all("21"), all("49152-60000")}, false, "49152-65534"},
		{"plage plus large", []Rule{all("21"), all("40000-65535")}, false, ""},
		{"FTP en clair", []Rule{all("20-21"), all("49152-65534")}, true, "2121"},
		{"FTP en clair ouvert", []Rule{all("2121"), all("49152-65534")}, true, ""},
	} {
		if got := strings.Join(MissingPorts(tc.rules, FTPPortsNeeded(tc.plain)), ","); got != tc.want {
			t.Errorf("%s : %q, attendu %q", tc.name, got, tc.want)
		}
	}
}

func TestFTPPortsState(t *testing.T) {
	s, _ := newService(t)
	run := &system.Fake{Responses: map[string]system.FakeResponse{"ufw status": {Result: system.Result{Stdout: []byte("Status: active\n")}}}}
	s.Run = run
	st, err := s.FTPPortsState(context.Background())
	if err != nil || !st.Active || !st.Known || st.Rules || strings.Join(st.Blocked(false), ",") != "21,49152-65534" || strings.Join(st.Blocked(true), ",") != "2121,49152-65534" {
		t.Fatalf("actif sans règle : %+v %v", st, err)
	}
	run.Responses["ufw status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("Status: inactive\n")}}
	if st, _ := s.FTPPortsState(context.Background()); st.Active || len(st.Blocked(false)) != 0 || len(st.MissingFTPS) != 2 {
		t.Fatalf("inactif : %+v", st)
	}
	run.Responses["ufw status"] = system.FakeResponse{Err: context.DeadlineExceeded}
	if st, _ := s.FTPPortsState(context.Background()); !st.Active || st.Known {
		t.Fatalf("statut illisible : %+v", st)
	}
}
