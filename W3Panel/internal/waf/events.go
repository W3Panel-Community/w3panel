package waf

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"

	"w3panel/internal/system"
)

// Événements du pare-feu d'un site (lot W4, G-103) : journal d'audit JSON de ModSecurity
// (/var/log/w3panel/modsecurity/<domaine>.log, une transaction par ligne, requêtes
// signalées seulement), lu par « w3panel-nginx-modules audit » (dossier fermé aux comptes
// des sites). Tout le contenu vient du client (adresse, URL, en-têtes, données trouvées) : il
// est affiché échappé et jamais réinjecté dans une configuration sans contrôle.

// MaxEvents : événements gardés (les plus récents) ; maxField : longueur gardée d'un texte.
const (
	MaxEvents = 100
	maxField  = 500
)

// evaluationRules : règles de CRS qui totalisent les points ou les journalisent (blocage,
// corrélation) ; affichées comme score, jamais proposées à l'exclusion (les exclure couperait
// tout blocage du site).
var evaluationRules = map[int]bool{949110: true, 959100: true, 980130: true, 980140: true, 980170: true}

// RuleHit : règle déclenchée par une requête.
type RuleHit struct {
	ID      int
	Message string
	Data    string // données trouvées (extrait de la requête)
}

// Event : requête signalée par le pare-feu.
type Event struct {
	Time     string // horodatage de ModSecurity (heure du serveur), tel quel
	ClientIP string
	Method   string
	URI      string
	Status   int
	Blocked  bool // requête interrompue par le pare-feu (403, 400…)
	Score    int  // score d'anomalie entrant (règle 949110), 0 s'il manque
	Rules    []RuleHit
	// CFConnectingIP : en-tête CF-Connecting-IP de la requête (adresse du visiteur derrière
	// Cloudflare), digne de foi seulement si ClientIP est une adresse de Cloudflare.
	CFConnectingIP string
}

// VisitorIP : adresse du visiteur, pour tous les sites (G-107). Depuis la 0.4.16, nginx
// applique real_ip aux plages de Cloudflare : ModSecurity journalise déjà l'adresse du visiteur.
// Une ligne où l'adresse est encore celle d'une plage de Cloudflare (journal écrit avant, ou
// fichier real_ip vide) : l'en-tête CF-Connecting-IP, s'il est une adresse, vide sinon
// (adresse inconnue). Un en-tête venu d'ailleurs peut être forgé : jamais retenu. Adresse
// illisible : vide.
func (e Event) VisitorIP(cloudflare []netip.Prefix) string {
	client, err := netip.ParseAddr(e.ClientIP)
	if err != nil || client.Zone() != "" {
		return ""
	}
	client = client.Unmap()
	if !inRanges(client, cloudflare) {
		return client.String()
	}
	visitor, err := netip.ParseAddr(strings.TrimSpace(e.CFConnectingIP))
	if err != nil || visitor.Zone() != "" {
		return ""
	}
	return visitor.Unmap().String()
}

// CloudflareProxy : adresse de Cloudflare par laquelle la requête est passée, si le journal la
// donne (ligne écrite sans real_ip) ; vide sinon.
func (e Event) CloudflareProxy(cloudflare []netip.Prefix) string {
	client, err := netip.ParseAddr(e.ClientIP)
	if err != nil || !inRanges(client.Unmap(), cloudflare) {
		return ""
	}
	return client.Unmap().String()
}

// ViaCloudflare : requête passée par le proxy de Cloudflare : adresse de connexion dans ses
// plages (sans real_ip), ou en-tête CF-Connecting-IP égal à l'adresse journalisée (real_ip).
func (e Event) ViaCloudflare(cloudflare []netip.Prefix) bool {
	if e.CloudflareProxy(cloudflare) != "" {
		return true
	}
	client, err1 := netip.ParseAddr(e.ClientIP)
	header, err2 := netip.ParseAddr(strings.TrimSpace(e.CFConnectingIP))
	return err1 == nil && err2 == nil && client.Unmap() == header.Unmap()
}

// inRanges : a est dans l'une des plages.
func inRanges(a netip.Addr, ranges []netip.Prefix) bool {
	for _, p := range ranges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Path : chemin de l'URL, sans la requête ; vide s'il ne peut pas servir à une exclusion
// (caractères hors de la liste blanche des chemins, encodage %, trop long).
func (e Event) Path() string {
	p, _, _ := strings.Cut(e.URI, "?")
	if strings.Contains(p, "%") || len(p) > MaxPathLength || !pathRe.MatchString(p) {
		return ""
	}
	return p
}

// auditLine : champs lus d'une transaction du journal JSON de libmodsecurity 3.
type auditLine struct {
	Transaction struct {
		ClientIP      string `json:"client_ip"`
		TimeStamp     string `json:"time_stamp"`
		IsInterrupted bool   `json:"is_interrupted"`
		Request       struct {
			Method  string            `json:"method"`
			URI     string            `json:"uri"`
			Headers map[string]string `json:"headers"`
		} `json:"request"`
		Response struct {
			HTTPCode int `json:"http_code"`
		} `json:"response"`
		Messages []struct {
			Message string `json:"message"`
			Details struct {
				RuleID string `json:"ruleId"`
				Data   string `json:"data"`
			} `json:"details"`
		} `json:"messages"`
	} `json:"transaction"`
}

// scoreMarker : « Inbound Anomaly Score Exceeded (Total Score: 20) » (règle 949110).
const scoreMarker = "Total Score: "

// ParseEvents lit un journal d'audit JSON : les MaxEvents dernières transactions, la plus
// récente d'abord. Une ligne illisible (première ligne coupée par la lecture de la fin du
// fichier, journal corrompu) est comptée dans skipped et ignorée.
func ParseEvents(data []byte) (events []Event, skipped int) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var l auditLine
		if err := json.Unmarshal(line, &l); err != nil || l.Transaction.TimeStamp == "" {
			skipped++
			continue
		}
		t := l.Transaction
		e := Event{Time: clip(t.TimeStamp), ClientIP: clip(t.ClientIP), Method: clip(t.Request.Method), URI: clip(t.Request.URI),
			Status: t.Response.HTTPCode, Blocked: t.IsInterrupted}
		for k, v := range t.Request.Headers {
			if strings.EqualFold(k, "CF-Connecting-IP") {
				e.CFConnectingIP = clip(v)
			}
		}
		seen := map[int]bool{}
		for _, m := range t.Messages {
			id, err := strconv.Atoi(m.Details.RuleID)
			if err != nil {
				continue
			}
			if evaluationRules[id] {
				if i := strings.Index(m.Message, scoreMarker); i >= 0 && id == 949110 {
					e.Score, _ = strconv.Atoi(strings.TrimRight(m.Message[i+len(scoreMarker):], ")"))
				}
				continue
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			e.Rules = append(e.Rules, RuleHit{ID: id, Message: clip(m.Message), Data: clip(m.Details.Data)})
		}
		events = append(events, e)
	}
	if sc.Err() != nil {
		skipped++
	}
	// Plus récent d'abord, MaxEvents au plus.
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	if len(events) > MaxEvents {
		events = events[:MaxEvents]
	}
	return events, skipped
}

// clip coupe un texte trop long (affichage).
func clip(s string) string {
	if len(s) <= maxField {
		return s
	}
	// Coupure sur une frontière de caractère UTF-8.
	cut := maxField
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

// Events lit les derniers événements du site (journal absent : aucun).
func (s *Service) Events(ctx context.Context, domain string) ([]Event, int, error) {
	cmd, err := system.NginxModulesAudit(domain)
	if err != nil {
		return nil, 0, err
	}
	res, err := s.Run.Run(ctx, cmd)
	if err != nil {
		return nil, 0, err
	}
	events, skipped := ParseEvents(res.Stdout)
	return events, skipped, nil
}
