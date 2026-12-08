// Package fastcgi est un client FastCGI minimal (rôle « responder ») : une requête par
// connexion, paramètres CGI, corps de la requête sur STDIN, réponse CGI lue sur STDOUT
// (statut, en-têtes, puis corps en flux, que l'appelant relaie). La bibliothèque standard ne
// fournit que le côté serveur (net/http/fcgi), qui sert aux tests.
//
// Spécification : FastCGI 1.0 (records de 8 octets d'en-tête, paires nom-valeur).
package fastcgi

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

const (
	version1 = 1

	typeBeginRequest = 1
	typeAbortRequest = 2
	typeEndRequest   = 3
	typeParams       = 4
	typeStdin        = 5
	typeStdout       = 6
	typeStderr       = 7

	roleResponder = 1
	requestID     = 1
	maxContent    = 65535
	maxStderr     = 64 << 10
	maxHeader     = 1 << 20
)

// Client joint un serveur FastCGI (PHP-FPM). Network : « unix » ou « tcp ».
type Client struct {
	Network, Addr string
	// DialTimeout borne la connexion ; le reste de l'échange suit le contexte de la requête.
	DialTimeout time.Duration
}

// Response : réponse CGI. Body doit être fermé.
type Response struct {
	Status int
	Header http.Header
	Body   io.ReadCloser
	// Stderr : messages d'erreur du script (tronqués à 64 Kio), disponibles après lecture
	// complète du corps.
	Stderr func() string
}

// Do envoie params et le corps body (peut être nil), puis lit les en-têtes de la réponse.
// Statut : en-tête « Status » (retiré des en-têtes), sinon 302 si « Location » est présent,
// sinon 200 ; un statut illisible est une erreur. L'annulation de ctx ferme la connexion.
func (c *Client) Do(ctx context.Context, params map[string]string, body io.Reader) (*Response, error) {
	d := net.Dialer{Timeout: c.DialTimeout}
	conn, err := d.DialContext(ctx, c.Network, c.Addr)
	if err != nil {
		return nil, fmt.Errorf("fastcgi : connexion à %s : %w", c.Addr, err)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	fail := func(err error) (*Response, error) {
		stop()
		conn.Close()
		return nil, err
	}

	w := bufio.NewWriterSize(conn, 8<<10)
	var begin [8]byte
	binary.BigEndian.PutUint16(begin[0:2], roleResponder)
	if err := writeRecord(w, typeBeginRequest, begin[:]); err != nil {
		return fail(err)
	}
	if err := writeStream(w, typeParams, encodeParams(params)); err != nil {
		return fail(err)
	}
	if body != nil {
		buf := make([]byte, maxContent)
		for {
			n, rerr := body.Read(buf)
			if n > 0 {
				if err := writeRecord(w, typeStdin, buf[:n]); err != nil {
					return fail(err)
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				return fail(fmt.Errorf("fastcgi : lecture du corps : %w", rerr))
			}
		}
	}
	if err := writeRecord(w, typeStdin, nil); err != nil {
		return fail(err)
	}
	if err := w.Flush(); err != nil {
		return fail(fmt.Errorf("fastcgi : envoi : %w", err))
	}

	// Les records STDOUT alimentent un tube ; STDERR est conservé (tronqué).
	pr, pw := io.Pipe()
	stderr := &strings.Builder{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		pw.CloseWithError(readRecords(bufio.NewReader(conn), pw, stderr))
	}()
	br := bufio.NewReader(pr)
	header, err := readHeader(br)
	if err != nil {
		pr.CloseWithError(err)
		conn.Close()
		<-done
		stop()
		return nil, fmt.Errorf("fastcgi : en-têtes de la réponse : %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	status := http.StatusOK
	if s := header.Get("Status"); s != "" {
		code, err := strconv.Atoi(strings.Fields(s + " ")[0])
		if err != nil || code < 100 || code > 999 {
			pr.Close()
			conn.Close()
			<-done
			stop()
			return nil, fmt.Errorf("fastcgi : statut invalide %q", s)
		}
		status = code
		header.Del("Status")
	} else if header.Get("Location") != "" {
		status = http.StatusFound
	}
	return &Response{
		Status: status,
		Header: header,
		Body: &respBody{Reader: br, close: func() error {
			pr.Close()
			err := conn.Close()
			<-done
			stop()
			return err
		}},
		Stderr: func() string { <-done; return stderr.String() },
	}, nil
}

// respBody est le corps de la réponse FastCGI, qui ferme la connexion à sa fermeture.
type respBody struct {
	io.Reader
	close func() error
}

// Close ferme le corps et la connexion.
func (b *respBody) Close() error { return b.close() }

// readHeader lit les en-têtes HTTP renvoyés par le programme FastCGI.
func readHeader(br *bufio.Reader) (http.Header, error) {
	// Lecture ligne à ligne sur br (et non textproto, qui garderait une partie du corps
	// dans son propre tampon).
	h := http.Header{}
	total := 0
	for {
		line, err := br.ReadString('\n')
		total += len(line)
		if total > maxHeader {
			return nil, errors.New("en-têtes trop longs")
		}
		if err != nil {
			if err == io.EOF && strings.TrimSpace(line) == "" && len(h) > 0 {
				return h, nil
			}
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return h, nil
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || k == "" || strings.ContainsAny(k, " \t") {
			return nil, fmt.Errorf("ligne d'en-tête invalide %q", line)
		}
		h.Add(textproto.CanonicalMIMEHeaderKey(k), strings.TrimSpace(v))
	}
}

// readRecords lit les records jusqu'à END_REQUEST.
func readRecords(r *bufio.Reader, stdout io.Writer, stderr *strings.Builder) error {
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return fmt.Errorf("fastcgi : réponse interrompue : %w", err)
		}
		if hdr[0] != version1 {
			return fmt.Errorf("fastcgi : version %d", hdr[0])
		}
		typ := hdr[1]
		n := int(binary.BigEndian.Uint16(hdr[4:6]))
		pad := int(hdr[6])
		content := make([]byte, n)
		if _, err := io.ReadFull(r, content); err != nil {
			return err
		}
		if _, err := r.Discard(pad); err != nil {
			return err
		}
		switch typ {
		case typeStdout:
			if _, err := stdout.Write(content); err != nil {
				return err
			}
		case typeStderr:
			if room := maxStderr - stderr.Len(); room > 0 {
				stderr.Write(content[:min(room, len(content))])
			}
		case typeEndRequest:
			if len(content) >= 5 && content[4] != 0 {
				return fmt.Errorf("fastcgi : requête refusée (statut de protocole %d)", content[4])
			}
			return nil
		}
	}
}

// writeRecord écrit un enregistrement FastCGI.
func writeRecord(w io.Writer, typ byte, content []byte) error {
	pad := (8 - len(content)%8) % 8
	hdr := [8]byte{version1, typ}
	binary.BigEndian.PutUint16(hdr[2:4], requestID)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(content)))
	hdr[6] = byte(pad)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := w.Write(content); err != nil {
		return err
	}
	_, err := w.Write(make([]byte, pad))
	return err
}

// writeStream découpe data en records puis termine le flux par un record vide.
func writeStream(w io.Writer, typ byte, data []byte) error {
	for len(data) > 0 {
		n := min(len(data), maxContent)
		if err := writeRecord(w, typ, data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return writeRecord(w, typ, nil)
}

// encodeParams : paires nom-valeur FastCGI (longueur sur 1 octet sous 128, sinon 4 octets
// avec le bit de poids fort).
func encodeParams(params map[string]string) []byte {
	var b []byte
	putLen := func(n int) {
		if n < 128 {
			b = append(b, byte(n))
			return
		}
		b = binary.BigEndian.AppendUint32(b, uint32(n)|1<<31)
	}
	for k, v := range params {
		putLen(len(k))
		putLen(len(v))
		b = append(b, k...)
		b = append(b, v...)
	}
	return b
}
