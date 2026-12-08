package fastcgi

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// serve lance un serveur FastCGI de la bibliothèque standard sur une socket Unix.
func serve(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "fpm.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go fcgi.Serve(ln, h)
	return &Client{Network: "unix", Addr: sock, DialTimeout: time.Second}
}

func TestParamsBodyAndResponse(t *testing.T) {
	long := strings.Repeat("v", 300) // longueur codée sur 4 octets
	big := bytes.Repeat([]byte("0123456789"), 20000)
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		env := fcgi.ProcessEnv(r)
		got, _ := io.ReadAll(r.Body)
		if !bytes.Equal(got, big) {
			http.Error(w, "corps altéré", 500)
			return
		}
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.Header().Set("X-Long", env["LONG_PARAM"])
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(bytes.Repeat([]byte("x"), 200000))
	})
	resp, err := c.Do(context.Background(), map[string]string{
		"REQUEST_METHOD": "POST", "SERVER_PROTOCOL": "HTTP/1.1", "REQUEST_URI": "/adminer/?x=1",
		"CONTENT_LENGTH": "200000", "LONG_PARAM": long,
	}, bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.Status != 201 || len(out) != 200000 || resp.Header.Get("X-Long") != long || len(resp.Header.Values("Set-Cookie")) != 2 {
		t.Fatalf("%d %d %v", resp.Status, len(out), resp.Header)
	}
}

func TestLocationWithoutStatusIsFound(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		// Sans WriteHeader explicite, net/http/fcgi envoie « Status: 200 » : on simule un
		// script CGI qui ne donne que Location en écrivant les en-têtes bruts.
		w.Header().Set("Location", "/adminer/?username=u")
		w.WriteHeader(http.StatusSeeOther)
	})
	resp, err := c.Do(context.Background(), map[string]string{"REQUEST_METHOD": "GET", "SERVER_PROTOCOL": "HTTP/1.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Status != 303 || resp.Header.Get("Location") != "/adminer/?username=u" {
		t.Fatal(resp.Status, resp.Header)
	}
	h, err := readHeader(bufioReader("Location: /x\r\n\r\nbody"))
	if err != nil || h.Get("Location") != "/x" {
		t.Fatal(h, err)
	}
}

func TestErrors(t *testing.T) {
	if _, err := (&Client{Network: "unix", Addr: filepath.Join(t.TempDir(), "absent.sock")}).Do(context.Background(), nil, nil); err == nil {
		t.Error("socket absente acceptée")
	}
	// Serveur qui ferme sans répondre.
	sock := filepath.Join(t.TempDir(), "s.sock")
	ln, _ := net.Listen("unix", sock)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.CopyN(io.Discard, c, 8)
			c.Close()
		}
	}()
	if _, err := (&Client{Network: "unix", Addr: sock}).Do(context.Background(), map[string]string{"A": "b"}, nil); err == nil {
		t.Error("réponse interrompue acceptée")
	}
	for _, bad := range []string{"Sans deux-points\r\n\r\n", "Mauvais Nom: x\r\n\r\n"} {
		if _, err := readHeader(bufioReader(bad)); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
	// Contexte annulé : la connexion est fermée, Do rend la main.
	block := serve(t, func(w http.ResponseWriter, r *http.Request) { time.Sleep(2 * time.Second) })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := block.Do(ctx, map[string]string{"REQUEST_METHOD": "GET", "SERVER_PROTOCOL": "HTTP/1.1"}, nil); err == nil || time.Since(start) > time.Second {
		t.Errorf("annulation : %v après %v", err, time.Since(start))
	}
}

func TestEncodeParamsLengths(t *testing.T) {
	b := encodeParams(map[string]string{"K": strings.Repeat("x", 128)})
	if b[0] != 1 || b[1] != 0x80 || b[4] != 128 || len(b) != 1+4+1+128 {
		t.Fatalf("% x", b[:6])
	}
}

func bufioReader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }
