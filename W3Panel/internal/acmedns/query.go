package acmedns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Interrogation directe d'un serveur DNS (sans résolveur de la machine ni cache) : contrôle
// de la délégation, des CNAME et des TXT (G-191).

// Answer : réponse reçue.
type Answer struct {
	RCode     dnsmessage.RCode
	Authority bool     // drapeau AA
	CNAME     []string // cibles CNAME (sans point final)
	TXT       []string
	NS        []string // dans la réponse ou la section d'autorité (délégation)
	A         []string // adresses A et AAAA
}

// QueryTimeout : attente d'une réponse.
const QueryTimeout = 4 * time.Second

// Query pose une question à server (adresse ou nom, port 53 si absent), en UDP puis en TCP si
// la réponse est tronquée.
func Query(ctx context.Context, server, name string, qtype dnsmessage.Type) (*Answer, error) {
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(strings.Trim(server, "[]"), "53")
	}
	qname, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, err
	}
	var idb [2]byte
	rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: qname, Type: qtype, Class: dnsmessage.ClassINET})
	req, err := b.Finish()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	var d net.Dialer
	resp, err := exchange(ctx, &d, "udp", server, req)
	if err == nil {
		var p dnsmessage.Parser
		if h, perr := p.Start(resp); perr == nil && h.Truncated {
			resp, err = exchange(ctx, &d, "tcp", server, req)
		}
	}
	if err != nil {
		return nil, err
	}
	return parseAnswer(resp, id)
}

func exchange(ctx context.Context, d *net.Dialer, network, server string, req []byte) ([]byte, error) {
	c, err := d.DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	if network == "tcp" {
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(req))), req...)); err != nil {
			return nil, err
		}
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return nil, err
		}
		resp := make([]byte, binary.BigEndian.Uint16(l[:]))
		_, err := io.ReadFull(c, resp)
		return resp, err
	}
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	return buf[:n], err
}

func parseAnswer(resp []byte, id uint16) (*Answer, error) {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return nil, err
	}
	if h.ID != id || !h.Response {
		return nil, errors.New("réponse DNS inattendue")
	}
	a := &Answer{RCode: h.RCode, Authority: h.Authoritative}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, err
	}
	collect := func(next func() (dnsmessage.ResourceHeader, error), skip func() error, body func(t dnsmessage.Type) error) error {
		for {
			rh, err := next()
			if errors.Is(err, dnsmessage.ErrSectionDone) {
				return nil
			}
			if err != nil {
				return err
			}
			if err := body(rh.Type); err != nil {
				return err
			}
		}
	}
	readBody := func(t dnsmessage.Type) error {
		switch t {
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err == nil {
				a.CNAME = append(a.CNAME, strings.TrimSuffix(strings.ToLower(r.CNAME.String()), "."))
			}
			return err
		case dnsmessage.TypeTXT:
			r, err := p.TXTResource()
			if err == nil {
				a.TXT = append(a.TXT, strings.Join(r.TXT, ""))
			}
			return err
		case dnsmessage.TypeNS:
			r, err := p.NSResource()
			if err == nil {
				a.NS = append(a.NS, strings.TrimSuffix(strings.ToLower(r.NS.String()), "."))
			}
			return err
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err == nil {
				a.A = append(a.A, net.IP(r.A[:]).String())
			}
			return err
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err == nil {
				a.A = append(a.A, net.IP(r.AAAA[:]).String())
			}
			return err
		}
		return nil
	}
	if err := collect(p.AnswerHeader, p.SkipAnswer, func(t dnsmessage.Type) error {
		if !knownType(t) {
			return p.SkipAnswer()
		}
		return readBody(t)
	}); err != nil {
		return a, nil
	}
	collect(p.AuthorityHeader, p.SkipAuthority, func(t dnsmessage.Type) error {
		if t != dnsmessage.TypeNS {
			return p.SkipAuthority()
		}
		return readBody(t)
	})
	return a, nil
}

func knownType(t dnsmessage.Type) bool {
	switch t {
	case dnsmessage.TypeCNAME, dnsmessage.TypeTXT, dnsmessage.TypeNS, dnsmessage.TypeA, dnsmessage.TypeAAAA:
		return true
	}
	return false
}

// QueryAny interroge chaque serveur jusqu'à une réponse (erreur : la dernière).
func QueryAny(ctx context.Context, servers []string, name string, qtype dnsmessage.Type) (*Answer, string, error) {
	var last error = fmt.Errorf("aucun serveur à interroger pour %s", name)
	for _, s := range servers {
		a, err := Query(ctx, s, name, qtype)
		if err == nil {
			return a, s, nil
		}
		last = err
	}
	return nil, "", last
}
