package host

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Le socket privé ne sert que le compte du panneau : tout autre est coupé avant la lecture.
func TestRelayOwnAccountOnly(t *testing.T) {
	w := setup(t)
	for uid, want := range map[int]string{os.Getuid(): "HTTP", os.Getuid() + 1: ""} {
		path := filepath.Join(t.TempDir(), "r")
		ln, err := ListenRelay(path)
		if err != nil {
			t.Fatal(err)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("droits du socket : %v %v", st, err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); _ = w.runRelay(ctx, ln, uid) }()
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(c, "GET / HTTP/1.0\r\n\r\n") // coupé : l'écriture peut échouer
		b, err := io.ReadAll(c)
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Error("connexion laissée ouverte")
		}
		if got := string(b[:min(len(b), 4)]); got != want {
			t.Errorf("compte %d : %q", uid, b)
		}
		c.Close()
		cancel()
		<-done
	}
}
