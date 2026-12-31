package logread

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"w3panel/internal/logevents"
)

// Le journal est lu en plusieurs flux, pour que journald écarte lui-même le plus d'entrées possible :
// il est indexé par champ, alors que lire et analyser une entrée coûte bien plus cher.
const (
	journalNative = "journal"       // priorité juste : journald filtre aussi sur le niveau
	journalText   = "journal-text"  // niveau dans le texte : toutes les entrées de ces unités
	journalCron   = "journal-cron"  // tâches du panneau, sans les autres entrées de cron.service
	journalMatch  = "journal-match" // sources sans unité, quand le reste du système n'est pas demandé
)

type journalGroup struct {
	key     string
	sources []string
	units   []string // vide, sans matches : tout le journal
	matches []string // conditions « CHAMP=valeur » de journalctl
	maxPrio int      // priorité la plus basse demandée (7 : toutes)
}

// journalGroups répartit les sources de journald. service : filtre de la demande.
func journalGroups(sources []logevents.Source, levels []logevents.Level, service string) []journalGroup {
	native := journalGroup{key: journalNative, maxPrio: priorityFor(levels)}
	match := journalGroup{key: journalMatch, maxPrio: native.maxPrio}
	text := journalGroup{key: journalText, maxPrio: 7}
	cron := journalGroup{key: journalCron, maxPrio: 7}
	// or ajoute une condition au groupe, à la place de celles qui y sont déjà (« + »).
	or := func(g *journalGroup, id string, m ...string) {
		if g.sources = append(g.sources, id); len(g.matches) > 0 {
			g.matches = append(g.matches, "+")
		}
		g.matches = append(g.matches, m...)
	}
	all := slices.ContainsFunc(sources, func(s logevents.Source) bool { return s.ID == "linux" }) && (service == "" || service == logevents.NoName)
	for _, s := range sources {
		switch {
		case s.Kind != logevents.Journal:
		case s.ID == "panel-cron":
			or(&cron, s.ID, "_SYSTEMD_UNIT=cron.service", "SYSLOG_IDENTIFIER="+s.Service)
		case s.TextLevel:
			text.sources, text.units = append(text.sources, s.ID), append(text.units, s.Units...)
		case all || len(s.Units) > 0:
			native.sources, native.units = append(native.sources, s.ID), append(native.units, s.Units...)
		case s.ID == "firewall":
			or(&match, s.ID, "_TRANSPORT=kernel")
		default: // linux : le service est le nom du programme, à défaut son unité
			or(&match, s.ID, "SYSLOG_IDENTIFIER="+service, "+", "_SYSTEMD_UNIT="+service+".service")
		}
	}
	if all {
		native.units = nil
	}
	// Seul le pare-feu change le niveau vers le bas sans que ce soit la priorité : un paquet refusé
	// est « warning » pour le noyau, INFO ici. Un filtre WARNING et plus l'écarte ensuite.
	return slices.DeleteFunc([]journalGroup{native, match, text, cron}, func(g journalGroup) bool { return len(g.sources) == 0 })
}

// priorityFor : priorité syslog du moins grave des niveaux demandés.
func priorityFor(levels []logevents.Level) int {
	if len(levels) == 0 {
		return 7
	}
	min := 4
	for _, l := range levels {
		if n := l.Rank(); n < min {
			min = n
		}
	}
	// WARNING contient des erreurs de sshd ramenées à ce niveau : -p 4 les garde (0 à 4).
	return []int{7, 6, 4, 3, 2}[min]
}

// journalFields : champs lus ; journalctl est deux fois plus rapide sans les autres.
const journalFields = "MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_PID,_UID,_TRANSPORT"

// args : arguments communs de journalctl. --all : sans lui, un message de plus de 4 Kio est rendu
// vide en JSON.
func (g journalGroup) args() []string {
	a := []string{"--no-pager", "--quiet", "--all", "--output=json", "--output-fields=" + journalFields}
	if g.maxPrio < 7 {
		a = append(a, "--priority="+strconv.Itoa(g.maxPrio))
	}
	for _, u := range g.units {
		a = append(a, "--unit="+u)
	}
	return append(a, g.matches...)
}

// startJournal lance journalctl ; il meurt avec ce programme.
func (e *Env) startJournal(ctx context.Context, args []string) (*exec.Cmd, *bufio.Reader, error) {
	cmd := exec.CommandContext(ctx, e.Journalctl, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C.UTF-8"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = time.Second
	cmd.Stderr = &firstBytes{max: 300}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return cmd, bufio.NewReaderSize(out, 256<<10), nil
}

type journalStream struct {
	env   *Env
	group journalGroup
	req   *Request
	after string

	cmd *exec.Cmd
	r   *bufio.Reader
}

func (s *journalStream) next(ctx context.Context) (entry, error) {
	if s.cmd == nil {
		// journalctl refuse --since avec une position : la date de début est contrôlée ici.
		args := append(s.group.args(), "--reverse", "--until=@"+strconv.FormatInt(s.req.Until.Unix()+1, 10))
		if s.after != "" {
			args = append(args, "--after-cursor="+s.after)
		} else {
			args = append(args, "--since=@"+strconv.FormatInt(s.req.Since.Unix(), 10))
		}
		var err error
		if s.cmd, s.r, err = s.env.startJournal(ctx, args); err != nil {
			return entry{}, err
		}
	}
	for {
		line, err := readLine(s.r, maxJournalLine)
		if err != nil {
			if ctx.Err() != nil {
				return entry{}, errBudget
			}
			if errors.Is(err, io.EOF) {
				if werr := s.wait(); werr != nil {
					return entry{}, werr
				}
			}
			return entry{}, err
		}
		x, ts, ok := s.group.decode(line, s.env.Loc, s.req.Quiet)
		if !ok {
			continue
		}
		if ts.Before(s.req.Since) {
			return entry{}, io.EOF
		}
		return x, nil
	}
}

func (s *journalStream) wait() error {
	err := waitJournal(s.cmd)
	s.cmd.Process = nil
	return err
}

// waitJournal : sans aucune entrée, journalctl sort en 0 ou en 1 selon les versions, sans rien
// écrire. Sans droit de lecture ou sur une position illisible, il l'écrit.
func waitJournal(cmd *exec.Cmd) error {
	err := cmd.Wait()
	if msg := cmd.Stderr.(*firstBytes).String(); err != nil && msg != "" {
		return fmt.Errorf("journalctl : %w : %s", err, msg)
	}
	return nil
}

// firstBytes garde le début de ce qui est écrit.
type firstBytes struct {
	strings.Builder
	max int
}

func (b *firstBytes) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); room > 0 {
		b.Builder.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (s *journalStream) close() {
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		_ = s.cmd.Wait()
	}
}

// decode lit une entrée JSON de journalctl. ok faux : ligne illisible. quiet : les entrées de routine
// (les trois quarts du journal) sont écartées avant l'analyse et le masquage, qui coûtent le plus.
func (g journalGroup) decode(line []byte, loc *time.Location, quiet bool) (entry, time.Time, bool) {
	var m struct {
		Cursor     string          `json:"__CURSOR"`
		Time       string          `json:"__REALTIME_TIMESTAMP"`
		Message    json.RawMessage `json:"MESSAGE"`
		Priority   json.RawMessage `json:"PRIORITY"`
		Identifier json.RawMessage `json:"SYSLOG_IDENTIFIER"`
		Unit       json.RawMessage `json:"_SYSTEMD_UNIT"`
		PID        json.RawMessage `json:"_PID"`
		UID        json.RawMessage `json:"_UID"`
		Transport  json.RawMessage `json:"_TRANSPORT"`
	}
	if json.Unmarshal(line, &m) != nil || m.Cursor == "" {
		return entry{}, time.Time{}, false
	}
	us, err := strconv.ParseInt(m.Time, 10, 64)
	if err != nil {
		return entry{}, time.Time{}, false
	}
	number := func(b json.RawMessage, def int) int {
		if n, err := strconv.Atoi(field(b)); err == nil {
			return n
		}
		return def
	}
	raw := logevents.Raw{Journal: true, Loc: loc, Time: time.UnixMicro(us), Text: field(m.Message), Priority: number(m.Priority, 6),
		Identifier: field(m.Identifier), Unit: field(m.Unit), PID: number(m.PID, 0), UID: number(m.UID, -1), Transport: field(m.Transport)}
	x := entry{pos: m.Cursor, at: raw.Time}
	src := logevents.ForJournal(raw)
	if quiet && src.ID == "linux" && routine[raw.Identifier] && logevents.PriorityLevel(raw.Priority).Rank() <= logevents.Info.Rank() {
		return x, raw.Time, true
	}
	if slices.Contains(g.sources, src.ID) {
		if x.event, x.ok = src.Event(raw); x.ok {
			x.event.Source = "journald"
		}
	}
	return x, raw.Time, true
}

// field : un champ de journald est une chaîne, une liste d'octets (texte non UTF-8), ou une liste
// de valeurs (champ répété) : la première est prise.
func field(b json.RawMessage) string {
	var s string
	if len(b) == 0 || json.Unmarshal(b, &s) == nil {
		return s
	}
	var bytes []int
	if json.Unmarshal(b, &bytes) == nil {
		out := make([]byte, len(bytes))
		for i, n := range bytes {
			out[i] = byte(n)
		}
		return string(out)
	}
	var list []json.RawMessage
	if json.Unmarshal(b, &list) == nil && len(list) > 0 && !strings.HasPrefix(string(list[0]), "[[") {
		return field(list[0])
	}
	return ""
}

const maxJournalLine = 4 << 20

// readLine lit une ligne sans son saut de ligne ; au-delà de max, la fin est jetée.
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var out []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(out) < max {
			out = append(out, part[:min(len(part), max-len(out))]...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return []byte(strings.TrimSuffix(string(out), "\n")), nil
	}
}
