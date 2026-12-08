package appproxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// app : fausse application sur 127.0.0.1 qui répond « bonjour <ligne> ».
func app(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				io.WriteString(c, "bonjour "+line)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// relay lance le relais sur un socket Unix et rend son chemin et la fin de Serve.
func relay(t *testing.T, r *PortRelay) (string, chan error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "porte.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	return path, done
}

func ask(t *testing.T, path string) string {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "nginx\n")
	c.(*net.UnixConn).CloseWrite()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	out, _ := io.ReadAll(c)
	return string(out)
}

// G-266 (LP-AUDIT-151) : la connexion passe quand la socket acceptée appartient au compte du
// site (vraie table /proc/net/tcp : l'application d'essai tourne sous l'UID du test).
func TestPortRelayForwardsToOwnApplication(t *testing.T) {
	if _, err := os.Stat("/proc/net/tcp"); err != nil {
		t.Skip("/proc/net/tcp absent")
	}
	port := app(t)
	path, _ := relay(t, &PortRelay{Port: port})
	if got := ask(t, path); got != "bonjour nginx\n" {
		t.Fatalf("réponse : %q", got)
	}
}

// Application d'un autre compte sur le port (site B qui a pris le port de A) : connexion fermée
// sans rien transmettre ; application arrêtée : connexion fermée aussi.
func TestPortRelayRefusesOtherOwner(t *testing.T) {
	port := app(t)
	var mu sync.Mutex
	var logged []string
	path, _ := relay(t, &PortRelay{Port: port, UID: 1001, Owner: func(int, int) (int, error) { return 1002, nil },
		Log: func(l string) { mu.Lock(); logged = append(logged, l); mu.Unlock() }})
	if got := ask(t, path); got != "" {
		t.Fatalf("transmis à l'application d'un autre compte : %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(logged) != 1 || !strings.Contains(logged[0], "n'est pas tenu par le compte du site") {
		t.Fatalf("journal : %q", logged)
	}
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	free := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	path2, _ := relay(t, &PortRelay{Port: free})
	if got := ask(t, path2); got != "" {
		t.Fatalf("application arrêtée : %q", got)
	}
}

// Sans connexion pendant Idle, le relais s'arrête (la porte le relance à la suivante).
func TestPortRelayIdleExit(t *testing.T) {
	_, done := relay(t, &PortRelay{Port: 1, Idle: 200 * time.Millisecond})
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		done <- nil // pour le nettoyage
	case <-time.After(5 * time.Second):
		t.Fatal("relais toujours actif")
	}
}

// Lecture des tables : socket établie (01) côté application, en IPv4 et en IPv6 double pile ;
// une écoute (0A) ou une autre connexion ne comptent pas.
func TestProcOwner(t *testing.T) {
	dir := t.TempDir()
	tcp, tcp6 := filepath.Join(dir, "tcp"), filepath.Join(dir, "tcp6")
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	os.WriteFile(tcp, []byte(head+
		"   0: 0100007F:0BB9 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1002        0 1 1\n"+
		"   1: 0100007F:0BB9 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1001        0 2 1\n"+
		"   2: 0100007F:D431 0100007F:0BB9 01 00000000:00000000 00:00000000 00000000   999        0 3 1\n"), 0o644)
	os.WriteFile(tcp6, []byte(head+
		"   0: 0000000000000000FFFF00000100007F:0BBA 0000000000000000FFFF00000100007F:D432 01 00000000:00000000 00:00000000 00000000  1005        0 4 1\n"), 0o644)
	old := ProcFiles
	ProcFiles = []string{tcp, tcp6}
	defer func() { ProcFiles = old }()
	if uid, err := ProcOwner(0xD431, 0x0BB9); err != nil || uid != 1001 {
		t.Fatalf("IPv4 : %d %v", uid, err)
	}
	if uid, err := ProcOwner(0xD432, 0x0BBA); err != nil || uid != 1005 {
		t.Fatalf("IPv6 double pile : %d %v", uid, err)
	}
	if _, err := ProcOwner(0xD433, 0x0BB9); err == nil {
		t.Fatal("connexion inconnue trouvée")
	}
}
