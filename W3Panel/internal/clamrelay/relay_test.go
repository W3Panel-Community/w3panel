package clamrelay

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakeClamd : faux démon sur un socket Unix. Il note les octets reçus et le contenu des
// fichiers reçus par descripteur, répond « PONG », « stream: OK » ou « fd: OK », puis ferme
// (comme clamd hors session).
type fakeClamd struct {
	mu       sync.Mutex
	received bytes.Buffer
	files    []string
	conns    int
}

func (f *fakeClamd) serve(t *testing.T, ln *net.UnixListener) {
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		f.mu.Lock()
		f.conns++
		f.mu.Unlock()
		go f.handle(c)
	}
}

func (f *fakeClamd) handle(c *net.UnixConn) {
	defer c.Close()
	data := make([]byte, 1<<20)
	oob := make([]byte, syscall.CmsgSpace(4))
	var all []byte
	for {
		n, oobn, _, _, err := c.ReadMsgUnix(data, oob)
		all = append(all, data[:n]...)
		if oobn > 0 {
			msgs, _ := syscall.ParseSocketControlMessage(oob[:oobn])
			for _, m := range msgs {
				fds, _ := syscall.ParseUnixRights(&m)
				for _, fd := range fds {
					file := os.NewFile(uintptr(fd), "reçu")
					body, _ := io.ReadAll(file)
					file.Close()
					f.mu.Lock()
					f.files = append(f.files, string(body))
					f.mu.Unlock()
				}
			}
		}
		s := string(all)
		switch {
		case strings.HasPrefix(s, "zPING\x00"):
			f.done(all)
			c.Write([]byte("PONG\x00"))
			return
		case strings.HasPrefix(s, "zINSTREAM\x00") && bytes.HasSuffix(all, []byte{0, 0, 0, 0}):
			f.done(all)
			c.Write([]byte("stream: OK\x00"))
			return
		case strings.HasPrefix(s, "zFILDES\x00") && len(all) >= len("zFILDES\x00")+1:
			f.done(all)
			c.Write([]byte("fd: OK\x00"))
			return
		}
		if err != nil || n == 0 {
			f.done(all)
			return
		}
	}
}

func (f *fakeClamd) done(b []byte) {
	f.mu.Lock()
	f.received.Write(b)
	f.mu.Unlock()
}

func (f *fakeClamd) snapshot() (string, []string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.received.String(), append([]string(nil), f.files...), f.conns
}

// start lance le faux démon et le relais ; rend le chemin du socket public.
func start(t *testing.T) (string, *fakeClamd, *[]string) {
	t.Helper()
	dir := t.TempDir()
	upPath, pubPath := filepath.Join(dir, "clamd.sock"), filepath.Join(dir, "relais.sock")
	upLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: upPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upLn.Close() })
	f := &fakeClamd{}
	go f.serve(t, upLn)
	ln, err := Listen(pubPath, "")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logged []string
	r := &Relay{Upstream: upPath, Log: func(l string) { mu.Lock(); logged = append(logged, l); mu.Unlock() }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return pubPath, f, &logged
}

// exchange envoie des octets (et un descripteur facultatif après le premier envoi) et lit la
// réponse jusqu'à la fermeture.
func exchange(t *testing.T, path string, parts [][]byte, fd int) string {
	t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i, p := range parts {
		if i == 1 && fd >= 0 {
			if _, _, err := c.WriteMsgUnix(p, syscall.UnixRights(fd), nil); err != nil {
				t.Fatal(err)
			}
			continue
		}
		c.Write(p)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	out, _ := io.ReadAll(c)
	return string(out)
}

// G-264 (LP-AUDIT-143) : SHUTDOWN, RELOAD, STATS et l'analyse par chemin sont refusés sans
// rien envoyer au démon ; PING passe et sa réponse revient.
func TestRelayRefusesControlCommands(t *testing.T) {
	path, f, logged := start(t)
	for _, cmd := range []string{"zSHUTDOWN\x00", "nRELOAD\n", "SHUTDOWN\n", "zSTATS\x00", "zSCAN /etc/shadow\x00", "zMULTISCAN /home\x00", "zCONTSCAN /\x00", "nDETSTATSCLEAR\n"} {
		got := exchange(t, path, [][]byte{[]byte(cmd)}, -1)
		end := "\n"
		if cmd[0] == 'z' {
			end = "\x00"
		}
		if got != Refused+end {
			t.Errorf("%q : réponse %q", cmd, got)
		}
	}
	if _, _, conns := f.snapshot(); conns != 0 {
		t.Fatalf("démon joint pour une commande refusée : %d connexion(s)", conns)
	}
	if len(*logged) == 0 {
		t.Fatal("refus non inscrits au journal")
	}
	if got := exchange(t, path, [][]byte{[]byte("zPING\x00")}, -1); got != "PONG\x00" {
		t.Fatalf("PING : %q", got)
	}
}

// INSTREAM : blocs recopiés à l'octet près jusqu'au bloc de longueur 0, envoyés en plusieurs
// morceaux par le client.
func TestRelayInstream(t *testing.T) {
	path, f, _ := start(t)
	var stream []byte
	stream = append(stream, "zINSTREAM\x00"...)
	for _, chunk := range []string{"X5O!P%@AP[4\\PZX54(P^)7CC)7}", "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"} {
		stream = binary.BigEndian.AppendUint32(stream, uint32(len(chunk)))
		stream = append(stream, chunk...)
	}
	stream = append(stream, 0, 0, 0, 0)
	parts := [][]byte{stream[:5], stream[5:17], stream[17:]}
	if got := exchange(t, path, parts, -1); got != "stream: OK\x00" {
		t.Fatalf("réponse : %q", got)
	}
	if received, _, _ := f.snapshot(); received != string(stream) {
		t.Fatalf("reçu par le démon :\n%q\nattendu :\n%q", received, stream)
	}
}

// FILDES : le descripteur du client est repassé au démon, qui lit le même fichier.
func TestRelayFildes(t *testing.T) {
	path, f, _ := start(t)
	file := filepath.Join(t.TempDir(), "envoi.php")
	os.WriteFile(file, []byte("<?php echo 1;"), 0o600)
	fh, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	if got := exchange(t, path, [][]byte{[]byte("zFILDES\x00"), {0}}, int(fh.Fd())); got != "fd: OK\x00" {
		t.Fatalf("réponse : %q", got)
	}
	if _, files, _ := f.snapshot(); len(files) != 1 || files[0] != "<?php echo 1;" {
		t.Fatalf("fichier lu par le démon : %q", files)
	}
}

// Commande trop longue ou démon injoignable : connexion fermée, rien de transmis.
func TestRelayLimits(t *testing.T) {
	path, f, _ := start(t)
	if got := exchange(t, path, [][]byte{[]byte("z" + strings.Repeat("A", 200))}, -1); got != "" {
		t.Fatalf("commande trop longue : %q", got)
	}
	if _, _, conns := f.snapshot(); conns != 0 {
		t.Fatal("démon joint pour une commande trop longue")
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o660 {
		t.Fatalf("socket public : %v %v", st, err)
	}
}

// G-269 : démon injoignable : le client reçoit une erreur (pas une connexion fermée sans
// réponse, que « clamdscan --ping » prend pour un PONG).
func TestRelayDaemonUnavailable(t *testing.T) {
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "pub.sock")
	ln, err := Listen(pubPath, "")
	if err != nil {
		t.Fatal(err)
	}
	r := &Relay{Upstream: filepath.Join(dir, "absent.sock"), Log: func(string) {}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	for cmd, want := range map[string]string{"zPING\x00": Unavailable + "\x00", "nPING\n": Unavailable + "\n"} {
		if got := exchange(t, pubPath, [][]byte{[]byte(cmd)}, -1); got != want {
			t.Errorf("%q : réponse %q", cmd, got)
		}
	}
}

// LP-AUDIT-192 : un compte ne tient pas plus de MaxPerUID connexions (les suivantes reçoivent
// TooMany sans attendre) ; une place rendue resert. Avant, un site prenait les 32 places et
// neutralisait l'antivirus de tous.
func TestRelayPerUIDLimit(t *testing.T) {
	path, _, _ := start(t)
	var held []*net.UnixConn
	for i := 0; i < defaultMaxPerUID; i++ {
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("z")) // commande commencée, jamais finie
		held = append(held, c)
	}
	time.Sleep(200 * time.Millisecond)
	if got := exchange(t, path, [][]byte{[]byte("zPING\x00")}, -1); got != TooMany+"\n" {
		t.Fatalf("connexion de trop : %q", got)
	}
	held[0].Close()
	time.Sleep(200 * time.Millisecond)
	if got := exchange(t, path, [][]byte{[]byte("zPING\x00")}, -1); got != "PONG\x00" {
		t.Fatalf("place rendue : %q", got)
	}
	for _, c := range held[1:] {
		c.Close()
	}
}

// LP-AUDIT-192 : descripteur reçu pendant un INSTREAM, ou plus d'un descripteur en attente :
// connexion fermée, rien de plus transmis au démon.
func TestRelayRefusesStrayDescriptors(t *testing.T) {
	path, f, _ := start(t)
	file := filepath.Join(t.TempDir(), "x")
	os.WriteFile(file, []byte("x"), 0o600)
	fh, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	chunk := binary.BigEndian.AppendUint32(nil, 3)
	got := exchange(t, path, [][]byte{[]byte("zINSTREAM\x00"), append(chunk, "abc"...), {0, 0, 0, 0}}, int(fh.Fd()))
	if strings.Contains(got, "stream: OK") {
		t.Fatalf("descripteur accepté pendant INSTREAM : %q", got)
	}
	if received, files, _ := f.snapshot(); len(files) != 0 || strings.Contains(received, "abc") {
		t.Fatalf("transmis au démon : %q %q", received, files)
	}
	// Deux descripteurs d'un coup avant FILDES.
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fd := int(fh.Fd())
	if _, _, err := c.WriteMsgUnix([]byte("z"), syscall.UnixRights(fd, fd), nil); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if out, _ := io.ReadAll(c); len(out) != 0 {
		t.Fatalf("deux descripteurs : réponse %q", out)
	}
}
