package console

// Session de console côté panneau (todo_console.md §5, lot C2, G-352) : WebSocket ⇄ terminal.
//
// Protocole : trames binaires pour les données (frappes vers le terminal, sorties vers le
// navigateur) ; trames texte JSON pour les commandes :
//   - du navigateur : {"type":"resize","cols":…,"rows":…}, {"type":"signal","name":"INT"},
//     {"type":"ping"} ;
//   - du panneau : {"type":"ready",…}, {"type":"refused",…}, {"type":"closed","reason":…},
//     {"type":"pong"}.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"

	"w3panel/internal/module"
)

// Événements du journal d'audit : ouverture et fermeture (décision 5 : ni frappes ni sorties).
const (
	EventOpen  = "CONSOLE_OPEN"
	EventClose = "CONSOLE_CLOSE"
	EventKill  = "CONSOLE_KILL"
)

// Motifs de fin d'une session.
const (
	EndExit     = "exit"     // bash terminé (exit, Ctrl+D, durée maximale de l'unité)
	EndClosed   = "closed"   // WebSocket fermé : onglet fermé ou rechargé (décision 4)
	EndIdle     = "idle"     // ni entrée ni sortie pendant Limits.Idle
	EndDuration = "duration" // Limits.MaxDuration atteinte
	EndAccess   = "access"   // droit retiré (session, compte, site, module, case du site)
	EndKilled   = "killed"   // fermée depuis la page (administrateur ou propriétaire)
	EndError    = "error"
)

// Intervalles des contrôles (variables : essais).
var (
	recheckEvery = 60 * time.Second
	tickEvery    = 5 * time.Second
	stopTimeout  = 15 * time.Second
	waitTimeout  = 10 * time.Second
	// limitsHook ajuste les limites lues (essais : inactivité en secondes).
	limitsHook func(*Limits)
)

// control : commande en trame texte.
type control struct {
	Type   string `json:"type"`
	Cols   int    `json:"cols,omitempty"`
	Rows   int    `json:"rows,omitempty"`
	Name   string `json:"name,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// frame : trame reçue ou envoyée, avec son type.
type frame struct {
	text bool
	data []byte
}

var frameCodec = websocket.Codec{
	Marshal: func(v any) ([]byte, byte, error) {
		f := v.(frame)
		if f.text {
			return f.data, websocket.TextFrame, nil
		}
		return f.data, websocket.BinaryFrame, nil
	},
	Unmarshal: func(msg []byte, payloadType byte, v any) error {
		f := v.(*frame)
		f.text, f.data = payloadType == websocket.TextFrame, msg
		return nil
	},
}

func sendJSON(ws *websocket.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return frameCodec.Send(ws, frame{text: true, data: b})
}

// sessionView : session vue par le navigateur (refus d'un site plein, page).
type sessionView struct {
	ID    string `json:"id"`
	User  string `json:"user"`
	Since string `json:"since"`
}

func views(in []Info) []sessionView {
	out := []sessionView{}
	for _, i := range in {
		out = append(out, sessionView{ID: i.ID, User: i.UserName, Since: i.Started.UTC().Format(time.RFC3339)})
	}
	return out
}

// openArgs : arguments de « open » pour un site (§4) : dossier de départ = racine web, version
// PHP du site, durée de l'unité un peu au-delà de celle du panneau (le panneau ferme d'abord).
func openArgs(s module.SiteRef, id string, lim Limits) []string {
	dir := "."
	if s.RootDirectory != "" {
		dir = "htdocs/" + s.RootDirectory
	}
	php := "-"
	if phpRe.MatchString(s.PHPVersion) {
		php = s.PHPVersion
	}
	d := min(int(lim.MaxDuration/time.Second)+60, MaxDuration)
	return []string{s.User, id, dir, php, strconv.Itoa(d)}
}

// pacer borne le débit vers le navigateur (§7) : au-delà, la lecture du terminal ralentit, la
// commande est freinée sans être coupée.
type pacer struct {
	rate   float64
	tokens float64
	last   time.Time
}

func (p *pacer) take(n int) time.Duration {
	now := time.Now()
	if p.last.IsZero() {
		p.last, p.tokens = now, p.rate
	}
	p.tokens = min(p.rate, p.tokens+now.Sub(p.last).Seconds()*p.rate) - float64(n)
	p.last = now
	if p.tokens >= 0 {
		return 0
	}
	return time.Duration(-p.tokens / p.rate * float64(time.Second))
}

// serve : une session, du WebSocket ouvert à la fin. r est la requête d'ouverture (droits relus
// par h.Recheck, audit).
func (m *Module) serve(h module.PanelHost, r *http.Request, ws *websocket.Conn, s module.SiteRef, cols, rows int) {
	// Délais du serveur HTTP posés sur la connexion avant sa reprise : retirés.
	_ = ws.SetDeadline(time.Time{})
	ws.PayloadType = websocket.BinaryFrame
	defer ws.Close()
	// Requête détachée de l'annulation : l'audit de fin et l'arrêt de l'unité doivent aboutir.
	r = r.WithContext(context.WithoutCancel(r.Context()))
	ctx := r.Context()
	lim, err := ReadLimits(ctx, h.DB())
	if err != nil {
		_ = sendJSON(ws, control{Type: "refused", Reason: EndError})
		return
	}
	if limitsHook != nil {
		limitsHook(&lim)
	}
	ws.MaxPayloadBytes = lim.MaxFrame
	u := h.User(r)
	info := Info{ID: newID(), SiteID: s.ID, Domain: s.Domain, Account: s.User, UserID: u.ID, UserName: u.Name, Started: time.Now()}
	ends := make(chan string, 8)
	end := func(reason string) {
		select {
		case ends <- reason:
		default:
		}
	}
	if refusal, others := m.sessions.reserve(info, lim, end); refusal != "" {
		_ = sendJSON(ws, map[string]any{"type": "refused", "reason": refusal, "sessions": views(others), "perSite": lim.PerSite})
		return
	}
	defer m.sessions.release(info.ID)

	master, slave, err := openPTY()
	if err != nil {
		_ = sendJSON(ws, control{Type: "refused", Reason: EndError})
		return
	}
	defer master.Close()
	_ = setSize(master, cols, rows)
	cmd, err := h.RootCommand("open", openArgs(s, info.ID, lim)...)
	if err == nil {
		attach(cmd, slave)
		err = cmd.Start()
	}
	slave.Close()
	if err != nil {
		_ = sendJSON(ws, control{Type: "refused", Reason: EndError})
		return
	}
	audit := map[string]any{"site": s.Domain, "account": s.User, "session": info.ID}
	h.Audit(r, EventOpen, audit)
	cwd := "/home/" + s.User
	if s.RootDirectory != "" {
		cwd += "/htdocs/" + s.RootDirectory
	}
	_ = sendJSON(ws, map[string]any{"type": "ready", "session": info.ID, "user": s.User, "cwd": cwd,
		"idle": int(lim.Idle / time.Second), "max": int(lim.MaxDuration / time.Second)})

	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	reason := m.pump(h, r, ws, master, exited, s, lim, end, ends)

	_ = sendJSON(ws, control{Type: "closed", Reason: reason})
	_ = ws.Close()
	// Terminal fermé : sudo, systemd-run et bash reçoivent SIGHUP ; l'unité est arrêtée en plus
	// (Ctrl+] trois fois détache systemd-run, §6).
	master.Close()
	if _, err := h.Root(ctx, "stop", []string{s.User, info.ID}, nil, stopTimeout); err != nil {
		audit["stopError"] = err.Error()
	}
	waitOrKill(cmd, exited)
	audit["reason"] = reason
	audit["duration"] = int(time.Since(info.Started) / time.Second)
	h.Audit(r, EventClose, audit)
}

// waitOrKill attend la fin de sudo, puis le tue (même compte réel que le panneau).
func waitOrKill(cmd *exec.Cmd, exited <-chan struct{}) {
	select {
	case <-exited:
	case <-time.After(waitTimeout):
		_ = cmd.Process.Kill()
		<-exited
	}
}

// pump relaie les données jusqu'à la première cause de fin, qu'il rend.
func (m *Module) pump(h module.PanelHost, r *http.Request, ws *websocket.Conn, master *os.File, exited <-chan struct{}, s module.SiteRef, lim Limits, end func(string), ends chan string) string {
	var lastActive atomic.Int64
	touch := func() { lastActive.Store(time.Now().UnixNano()) }
	touch()
	start := time.Now()

	// Terminal → navigateur.
	go func() {
		buf := make([]byte, 32<<10)
		p := pacer{rate: float64(lim.OutputRate)}
		for {
			n, err := master.Read(buf)
			if n > 0 {
				touch()
				if err := frameCodec.Send(ws, frame{data: buf[:n]}); err != nil {
					end(EndClosed)
					return
				}
				if d := p.take(n); d > 0 {
					time.Sleep(d)
				}
			}
			if err != nil {
				// EIO : plus aucun programme sur le terminal ; fermeture : fin déjà décidée.
				end(EndExit)
				return
			}
		}
	}()
	// Navigateur → terminal.
	go func() {
		for {
			var f frame
			if err := frameCodec.Receive(ws, &f); err != nil {
				if errors.Is(err, websocket.ErrFrameTooLarge) {
					end(EndError)
				} else {
					end(EndClosed)
				}
				return
			}
			if !f.text {
				touch()
				if _, err := master.Write(f.data); err != nil {
					end(EndExit)
					return
				}
				continue
			}
			var c control
			if json.Unmarshal(f.data, &c) != nil {
				continue
			}
			switch c.Type {
			case "resize":
				_ = setSize(master, c.Cols, c.Rows)
			case "signal":
				if c.Name == "INT" {
					touch()
					_, _ = master.Write([]byte{3})
				}
			case "ping":
				_ = sendJSON(ws, control{Type: "pong"})
			}
		}
	}()
	tick := time.NewTicker(tickEvery)
	defer tick.Stop()
	nextCheck := time.Now().Add(recheckEvery)
	for {
		select {
		case reason := <-ends:
			return reason
		case <-exited:
			// Laisser passer la fin de la sortie (dernières lignes) avant de fermer.
			select {
			case reason := <-ends:
				return reason
			case <-time.After(500 * time.Millisecond):
				return EndExit
			}
		case now := <-tick.C:
			switch {
			case now.Sub(time.Unix(0, lastActive.Load())) >= lim.Idle:
				return EndIdle
			case now.Sub(start) >= lim.MaxDuration:
				return EndDuration
			case !now.Before(nextCheck):
				nextCheck = now.Add(recheckEvery)
				if !h.Recheck(r, s) {
					return EndAccess
				}
			}
		}
	}
}
