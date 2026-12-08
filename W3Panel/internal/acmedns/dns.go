package acmedns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Réponses DNS de la zone (serveur faisant autorité seulement) :
//   - question hors de la zone : REFUSED, sans réponse ; jamais de récursion (RA à 0) ;
//   - sommet de la zone : SOA et NS ; serveur de noms : A et AAAA des adresses configurées ;
//   - « <sous-domaine>.<zone> » d'un compte : ses TXT (TTL 1 s, comme acme-dns) ;
//   - autre nom de la zone : NXDOMAIN, avec le SOA ;
//   - ANY : réponse vide (RFC 8482), pour ne rien amplifier ;
//   - opération autre que QUERY : NOTIMP ; plus d'une question : FORMERR.
// Les réponses UDP sont bornées à 512 octets, ou à la taille annoncée par EDNS (1232 au plus) ;
// au-delà, la réponse est tronquée (TC) et le client repasse en TCP.

const (
	ttlTXT   = 1
	ttlOther = 3600
	maxUDP   = 1232
)

// Answer construit la réponse à une question reçue ; nil : rien à répondre (message
// illisible ou réponse reçue). udp : réponse bornée par la taille UDP (sinon 65535 octets).
func (s *Store) Answer(req []byte, udp bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(req)
	if err != nil || h.Response {
		return nil
	}
	reply := dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired}
	q, err := p.Question()
	if err != nil {
		reply.RCode = dnsmessage.RCodeFormatError
		return build(reply, nil, nil, nil, nil)
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		reply.RCode = dnsmessage.RCodeFormatError
		return build(reply, nil, nil, nil, nil)
	}
	limit := 512
	if udp {
		if err := p.SkipAllAnswers(); err == nil {
			if err := p.SkipAllAuthorities(); err == nil {
				for {
					ah, err := p.AdditionalHeader()
					if err != nil {
						break
					}
					if ah.Type == dnsmessage.TypeOPT && int(ah.Class) > limit {
						limit = min(int(ah.Class), maxUDP)
					}
					if p.SkipAdditional() != nil {
						break
					}
				}
			}
		}
	} else {
		limit = 65535
	}
	if h.OpCode != 0 {
		reply.RCode = dnsmessage.RCodeNotImplemented
		return build(reply, &q, nil, nil, nil)
	}
	cfg := s.Config()
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	if cfg.Zone == "" || q.Class != dnsmessage.ClassINET || (name != cfg.Zone && !strings.HasSuffix(name, "."+cfg.Zone)) {
		reply.RCode = dnsmessage.RCodeRefused
		return build(reply, &q, nil, nil, nil)
	}
	reply.Authoritative = true
	var answers []dnsmessage.Resource
	soa := s.soa(cfg)
	authority := []dnsmessage.Resource{soa}
	switch {
	case q.Type == dnsmessage.TypeALL:
	case name == cfg.Zone:
		switch q.Type {
		case dnsmessage.TypeSOA:
			answers, authority = []dnsmessage.Resource{soa}, nil
		case dnsmessage.TypeNS:
			answers, authority = []dnsmessage.Resource{{Header: hdr(q.Name, dnsmessage.TypeNS, ttlOther), Body: &dnsmessage.NSResource{NS: mustName(cfg.NS)}}}, nil
		}
	case name == cfg.NS:
		for _, a := range cfg.Addresses {
			ip, err := netip.ParseAddr(a)
			if err != nil {
				continue
			}
			switch {
			case ip.Is4() && q.Type == dnsmessage.TypeA:
				answers = append(answers, dnsmessage.Resource{Header: hdr(q.Name, dnsmessage.TypeA, ttlOther), Body: &dnsmessage.AResource{A: ip.As4()}})
			case ip.Is6() && q.Type == dnsmessage.TypeAAAA:
				answers = append(answers, dnsmessage.Resource{Header: hdr(q.Name, dnsmessage.TypeAAAA, ttlOther), Body: &dnsmessage.AAAAResource{AAAA: ip.As16()}})
			}
		}
		if len(answers) > 0 {
			authority = nil
		}
	default:
		sub := strings.TrimSuffix(name, "."+cfg.Zone)
		values, ok := s.TXT(sub)
		if !ok || strings.Contains(sub, ".") {
			reply.RCode = dnsmessage.RCodeNameError
			break
		}
		if q.Type == dnsmessage.TypeTXT {
			for _, v := range values {
				answers = append(answers, dnsmessage.Resource{Header: hdr(q.Name, dnsmessage.TypeTXT, ttlTXT), Body: &dnsmessage.TXTResource{TXT: []string{v}}})
			}
			if len(answers) > 0 {
				authority = nil
			}
		}
	}
	msg := build(reply, &q, answers, authority, nil)
	if len(msg) > limit {
		reply.Truncated = true
		msg = build(reply, &q, nil, nil, nil)
	}
	return msg
}

func (s *Store) soa(cfg Config) dnsmessage.Resource {
	return dnsmessage.Resource{Header: hdr(mustName(cfg.Zone), dnsmessage.TypeSOA, ttlOther), Body: &dnsmessage.SOAResource{
		NS: mustName(cfg.NS), MBox: mustName("hostmaster." + cfg.Zone), Serial: s.Serial(),
		Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: 60,
	}}
}

func hdr(name dnsmessage.Name, t dnsmessage.Type, ttl uint32) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: name, Type: t, Class: dnsmessage.ClassINET, TTL: ttl}
}

func mustName(fqdn string) dnsmessage.Name {
	n, err := dnsmessage.NewName(strings.TrimSuffix(fqdn, ".") + ".")
	if err != nil {
		return dnsmessage.MustNewName(".")
	}
	return n
}

// build assemble un message ; une erreur (nom trop long…) donne SERVFAIL sans contenu.
func build(h dnsmessage.Header, q *dnsmessage.Question, answers, authority, additional []dnsmessage.Resource) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, 512), h)
	b.EnableCompression()
	err := b.StartQuestions()
	if err == nil && q != nil {
		err = b.Question(*q)
	}
	for _, sec := range []struct {
		start func() error
		rrs   []dnsmessage.Resource
	}{{b.StartAnswers, answers}, {b.StartAuthorities, authority}, {b.StartAdditionals, additional}} {
		if err == nil {
			err = sec.start()
		}
		for _, rr := range sec.rrs {
			if err != nil {
				break
			}
			err = addResource(&b, rr)
		}
	}
	var msg []byte
	if err == nil {
		msg, err = b.Finish()
	}
	if err != nil {
		h.RCode = dnsmessage.RCodeServerFailure
		h.Authoritative = false
		fb := dnsmessage.NewBuilder(nil, h)
		out, _ := fb.Finish()
		return out
	}
	return msg
}

func addResource(b *dnsmessage.Builder, rr dnsmessage.Resource) error {
	switch body := rr.Body.(type) {
	case *dnsmessage.AResource:
		return b.AResource(rr.Header, *body)
	case *dnsmessage.AAAAResource:
		return b.AAAAResource(rr.Header, *body)
	case *dnsmessage.NSResource:
		return b.NSResource(rr.Header, *body)
	case *dnsmessage.SOAResource:
		return b.SOAResource(rr.Header, *body)
	case *dnsmessage.TXTResource:
		return b.TXTResource(rr.Header, *body)
	}
	return errors.New("type d'enregistrement non géré")
}

// Limites d'un client : questions UDP par seconde et en rafale, connexions TCP simultanées.
const (
	udpRate     = 20
	udpBurst    = 50
	maxTCPConns = 64
	tcpIdle     = 10 * time.Second
)

// limiter : seau de jetons par source (UDP), pour qu'une adresse usurpée ne fasse pas du serveur
// un relais de trafic. Source : l'adresse IPv4, ou le /64 d'une adresse IPv6 (une machine en
// IPv6 dispose de tout un /64). Table bornée (G-203, AG-16) : au-delà de maxBuckets sources
// récentes, une source nouvelle est refusée jusqu'au nettoyage suivant ; sans borne, un flot de
// sources usurpées faisait grossir la table sans limite.
type limiter struct {
	mu      sync.Mutex
	buckets map[netip.Prefix]*bucket
	last    time.Time
}

// maxBuckets : nombre maximal de sources suivies par le limiteur (environ 10 Mo).
const maxBuckets = 100_000

// limiterKey : source d'une adresse pour le limiteur.
func limiterKey(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p
}

type bucket struct {
	tokens float64
	at     time.Time
}

func (l *limiter) allow(a netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[netip.Prefix]*bucket{}
	}
	key := limiterKey(a)
	b := l.buckets[key]
	if b == nil && (now.Sub(l.last) > time.Minute || len(l.buckets) >= maxBuckets) {
		for k, old := range l.buckets {
			if now.Sub(old.at) > time.Minute {
				delete(l.buckets, k)
			}
		}
		l.last = now
	}
	if b == nil {
		if len(l.buckets) >= maxBuckets {
			return false
		}
		b = &bucket{tokens: udpBurst, at: now}
		l.buckets[key] = b
	}
	b.tokens = min(udpBurst, b.tokens+now.Sub(b.at).Seconds()*udpRate)
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// ServeDNS écoute en UDP et en TCP sur chaque adresse (port donné) jusqu'à la fin de ctx.
// Une adresse qui ne peut pas être ouverte est signalée et sautée ; erreur seulement si
// aucune ne l'est.
func (s *Store) ServeDNS(ctx context.Context, addrs []string, port string, log *slog.Logger) error {
	var wg sync.WaitGroup
	var lim limiter
	opened := 0
	for _, a := range addrs {
		hp := net.JoinHostPort(a, port)
		pc, err := net.ListenPacket("udp", hp)
		if err != nil {
			log.Error("acme-dns : écoute UDP impossible", "adresse", hp, "erreur", err)
			continue
		}
		ln, err := net.Listen("tcp", hp)
		if err != nil {
			pc.Close()
			log.Error("acme-dns : écoute TCP impossible", "adresse", hp, "erreur", err)
			continue
		}
		opened++
		log.Info("acme-dns : écoute DNS", "adresse", hp)
		wg.Add(2)
		go func() { defer wg.Done(); s.serveUDP(ctx, pc, &lim) }()
		go func() { defer wg.Done(); s.serveTCP(ctx, ln) }()
	}
	if opened == 0 && len(addrs) > 0 {
		return errors.New("aucune adresse DNS ouverte")
	}
	wg.Wait()
	return nil
}

func (s *Store) serveUDP(ctx context.Context, pc net.PacketConn, lim *limiter) {
	go func() { <-ctx.Done(); pc.Close() }()
	buf := make([]byte, 4096)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		ap, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		ip, _ := netip.AddrFromSlice(ap.IP)
		if !lim.allow(ip.Unmap(), time.Now()) {
			continue
		}
		if out := s.Answer(buf[:n], true); out != nil {
			pc.WriteTo(out, from)
		}
	}
}

func (s *Store) serveTCP(ctx context.Context, ln net.Listener) {
	go func() { <-ctx.Done(); ln.Close() }()
	sem := make(chan struct{}, maxTCPConns)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { c.Close(); <-sem }()
			for {
				c.SetDeadline(time.Now().Add(tcpIdle))
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				req := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				out := s.Answer(req, false)
				if out == nil {
					return
				}
				msg := binary.BigEndian.AppendUint16(nil, uint16(len(out)))
				if _, err := c.Write(append(msg, out...)); err != nil {
					return
				}
			}
		}()
	}
}
