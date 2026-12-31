// Package logread lit les journaux de la machine et les rend en événements (page Logs,
// todo_logs-structures.md, lot J2). Il est exécuté par la commande w3panel-logread, sous deux
// identités :
//
//   - root : journald, journaux du système en liste fermée, erreurs nginx des sites (dossiers de
//     root, qu'un site ne peut pas modifier) ;
//   - le compte d'un site : ses erreurs nginx et PHP, rien d'autre.
//
// Root n'ouvre jamais un fichier du dossier personnel d'un site. Aucun chemin n'est reçu : la
// demande ne contient que des identifiants de sources du registre de logevents.
//
// Rien n'est gardé en mémoire : les flux sont lus du plus récent au plus ancien et fusionnés par
// date, jusqu'à la taille de la page ou au budget de temps.
package logread

import (
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"w3panel/internal/logevents"
)

// Modes de lecture.
const (
	ModeQuery  = "query"  // une page, du plus récent au plus ancien
	ModeExport = "export" // comme query, plus long et plus grand
	ModeCount  = "count"  // nombre d'événements par niveau
	ModeFollow = "follow" // nouveaux événements, jusqu'à la fermeture de l'entrée standard
	ModeSince  = "since"  // du plus ancien au plus récent depuis une position, puis fin
)

// Modes : liste fermée.
var Modes = []string{ModeQuery, ModeExport, ModeCount, ModeFollow, ModeSince}

// Limites.
const (
	MaxPage     = 500
	MaxExport   = 50000
	MaxRequest  = 256 << 10
	MaxRange    = 7 * 24 * time.Hour
	maxWords    = 10
	maxSearch   = 200
	maxAccounts = 5000
	// maxRate : événements par seconde envoyés par follow ; le reste est compté, pas envoyé.
	maxRate = 200
	// margin : les lignes d'un fichier écrit par plusieurs processus ne sont pas parfaitement
	// triées ; la recherche par date garde cette marge.
	margin = time.Minute
)

// budget : durée de lecture d'un mode, et octets lus au plus dans un même flux de fichiers.
type budget struct {
	time  time.Duration
	bytes int64
}

var budgets = map[string]budget{
	ModeQuery:  {6 * time.Second, 128 << 20},
	ModeCount:  {10 * time.Second, 256 << 20},
	ModeExport: {60 * time.Second, 1 << 30},
	ModeSince:  {30 * time.Second, 256 << 20},
}

// Request : demande, en une ligne JSON sur l'entrée standard (une recherche en argument serait
// écrite par sudo dans le journal d'authentification).
type Request struct {
	Sources []string  `json:"sources,omitempty"` // identifiants ; vide : toutes celles de l'identité
	Since   time.Time `json:"since"`
	Until   time.Time `json:"until"`
	Limit   int       `json:"limit,omitempty"`
	// Cursors : par flux, position après laquelle reprendre (End.Cursors ou Event.ID).
	Cursors map[string]string `json:"cursors,omitempty"`

	Levels    []logevents.Level `json:"levels,omitempty"`
	Service   string            `json:"service,omitempty"`
	Category  string            `json:"category,omitempty"`
	Search    string            `json:"search,omitempty"` // mots, tous présents, sans casse
	RequestID string            `json:"request_id,omitempty"`
	// Accounts, Names : compte et domaines d'un site (filtre).
	Account string   `json:"account,omitempty"`
	Names   []string `json:"names,omitempty"`
	// Quiet écarte les entrées de routine du système (sudo, cron, sessions) au niveau INFO.
	Quiet bool `json:"quiet,omitempty"`

	words []string
}

// Line : une ligne de la sortie. Un seul champ est présent.
type Line struct {
	Event   *logevents.Event `json:"event,omitempty"`
	Dropped int              `json:"dropped,omitempty"` // follow : événements omis (débit)
	End     *End             `json:"end,omitempty"`     // dernière ligne, absente si la lecture a échoué
}

// End : fin d'une lecture.
type End struct {
	// Cursors : par flux, position jusqu'où tout ce qui correspond a été rendu.
	Cursors map[string]string `json:"cursors,omitempty"`
	// More : il reste des entrées plus anciennes à lire.
	More bool `json:"more,omitempty"`
	// Partial : arrêt sur le budget, pas sur la fin des journaux.
	Partial bool `json:"partial,omitempty"`
	// Reached (avec Partial) : date jusqu'où tous les flux ont été lus.
	Reached time.Time `json:"reached,omitzero"`
	// Archives : la période touche des archives compressées, qui ne sont pas lues.
	Archives bool                    `json:"archives,omitempty"`
	Counts   map[logevents.Level]int `json:"counts,omitempty"`
	// Failed : flux illisibles (identifiants), les autres ont été lus.
	Failed []string `json:"failed,omitempty"`
}

// ErrRequest : demande refusée.
var ErrRequest = errors.New("demande refusée")

// AccountRe : nom d'un compte de site.
var AccountRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Env : machine et identité (remplaçables dans les tests).
type Env struct {
	Account    string // vide : root
	Home       string // dossier personnel du compte
	LogDir     string // /var/log
	Journalctl string // /usr/bin/journalctl
	Loc        *time.Location
	Now        func() time.Time
	// Poll : intervalle de relecture d'un fichier suivi.
	Poll time.Duration
}

// allowed : sources que cette identité peut lire.
func (e *Env) allowed(s logevents.Source) bool {
	if e.Account == "" {
		return s.Scope == logevents.System || s.ID == "site-nginx-error"
	}
	return s.Scope == logevents.Site
}

// check contrôle la demande et la complète.
func (r *Request) check(mode string, e *Env) ([]logevents.Source, error) {
	bad := func(f string, a ...any) ([]logevents.Source, error) {
		return nil, fmt.Errorf("%w : "+f, append([]any{ErrRequest}, a...)...)
	}
	now := e.Now()
	if r.Until.IsZero() || r.Until.After(now) {
		r.Until = now
	}
	if r.Since.IsZero() || r.Since.After(r.Until) {
		return bad("période")
	}
	if r.Until.Sub(r.Since) > MaxRange+time.Hour {
		return bad("période de plus de 7 jours")
	}
	max := MaxPage
	if mode == ModeExport || mode == ModeSince {
		max = MaxExport
	}
	if r.Limit == 0 {
		r.Limit = max
	}
	if r.Limit < 0 || r.Limit > max {
		return bad("limite")
	}
	for _, l := range r.Levels {
		if l.Rank() < 0 {
			return bad("niveau %q", l)
		}
	}
	if r.Category != "" && !slices.Contains(logevents.Categories, r.Category) {
		return bad("catégorie %q", r.Category)
	}
	if r.Account != "" && !AccountRe.MatchString(r.Account) {
		return bad("compte")
	}
	if len(r.Search) > maxSearch || len(r.Service) > logevents.MaxMetaKey || len(r.RequestID) > 128 {
		return bad("filtre trop long")
	}
	r.words = strings.Fields(strings.ToLower(r.Search))
	if len(r.words) > maxWords {
		return bad("plus de %d mots", maxWords)
	}
	for k, c := range r.Cursors {
		if !validCursor(k, c) {
			return bad("position")
		}
	}
	var out []logevents.Source
	if len(r.Sources) == 0 {
		for _, s := range logevents.Sources() {
			if e.allowed(s) {
				out = append(out, s)
			}
		}
	}
	for _, id := range r.Sources {
		s, ok := logevents.ByID(id)
		if !ok || !e.allowed(s) {
			return bad("source %q", id)
		}
		out = append(out, s)
	}
	// Une source au service fixe qui n'est pas celui demandé ne donnerait rien. Le reste du système
	// n'a que deux catégories.
	out = slices.DeleteFunc(out, func(s logevents.Source) bool {
		own := s.Service != "" && s.ID != "module" // le service d'un module porte son nom
		return (own && r.Service != "" && s.Service != r.Service) ||
			(r.Category != "" && s.Category != r.Category && (s.ID != "linux" || r.Category != logevents.CategoryAuth))
	})
	return out, nil
}

// routine : entrées écrites par les tâches ordinaires du système, plusieurs par minute.
var routine = map[string]bool{"sudo": true, "su": true, "runuser": true, "CRON": true, "cron": true, "systemd": true, "systemd-logind": true, "(systemd)": true, "(sd-pam)": true}

// match applique les filtres à un événement déjà masqué. level faux : niveaux ignorés (compteurs).
func (r *Request) match(e *logevents.Event, level bool) bool {
	if e.Timestamp.Before(r.Since) || e.Timestamp.After(r.Until) {
		return false
	}
	if level && len(r.Levels) > 0 && !slices.Contains(r.Levels, e.Level) {
		return false
	}
	if (r.Service != "" && e.Service != r.Service) || (r.Category != "" && e.Category != r.Category) || (r.RequestID != "" && e.RequestID != r.RequestID) {
		return false
	}
	if r.Quiet && e.Level.Rank() <= logevents.Info.Rank() && routine[e.Process] {
		return false
	}
	if (r.Account != "" || len(r.Names) > 0) && (r.Account == "" || e.Metadata["account"] != r.Account) && (e.Site == "" || !slices.Contains(r.Names, e.Site)) {
		return false
	}
	if len(r.words) == 0 {
		return true
	}
	var b strings.Builder
	for _, s := range []string{e.Message, e.Service, e.Site, e.RequestID, e.Stack} {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	for _, v := range e.Metadata {
		b.WriteString(v)
		b.WriteByte('\n')
	}
	text := strings.ToLower(b.String())
	for _, w := range r.words {
		if !strings.Contains(text, w) {
			return false
		}
	}
	return true
}

// entry : entrée lue dans un flux, avec sa position.
type entry struct {
	event logevents.Event
	ok    bool // false : illisible, seule la position compte
	pos   string
	at    time.Time // zéro : date illisible
}

// stream : flux lu du plus récent au plus ancien.
type stream interface {
	// next rend l'entrée suivante ; io.EOF à la fin de la période, errBudget au budget.
	next(ctx context.Context) (entry, error)
	close()
}

var errBudget = errors.New("budget de lecture épuisé")

// head : flux et sa prochaine entrée.
type head struct {
	key     string
	s       stream
	cur     entry
	at      time.Time // date de cur ; celle d'avant si elle est illisible
	cursor  string    // jusqu'où tout a été rendu
	done    bool
	partial bool
	failed  bool
}

// advance lit l'entrée suivante, quelle qu'elle soit.
func (h *head) advance(ctx context.Context) {
	x, err := h.s.next(ctx)
	switch {
	case errors.Is(err, io.EOF):
		h.done = true
	case errors.Is(err, errBudget) || ctx.Err() != nil:
		h.done, h.partial = true, true
	case err != nil:
		h.done, h.failed = true, true
	default:
		if h.cur = x; !x.at.IsZero() {
			h.at = x.at
		}
	}
}

// Run exécute une demande et écrit les lignes de sortie. stop fermé : fin demandée (follow).
func Run(ctx context.Context, e *Env, mode string, r Request, out io.Writer) error {
	sources, err := r.check(mode, e)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	if mode == ModeFollow || mode == ModeSince {
		return follow(ctx, e, mode, &r, sources, enc)
	}
	b, ok := budgets[mode]
	if !ok {
		return fmt.Errorf("%w : mode", ErrRequest)
	}
	ctx, cancel := context.WithTimeout(ctx, b.time)
	defer cancel()
	heads, archives := open(ctx, e, &r, sources, mode, b.bytes)
	defer func() {
		cancel()
		for _, h := range heads {
			h.s.close()
		}
	}()
	end := End{Cursors: map[string]string{}, Archives: archives}
	if mode == ModeCount {
		end.Counts = count(ctx, heads, &r)
	} else {
		if end.Reached, err = merge(ctx, heads, &r, enc); err != nil {
			return err
		}
	}
	for _, h := range heads {
		if h.cursor != "" {
			end.Cursors[h.key] = h.cursor
		}
		end.Partial = end.Partial || h.partial
		end.More = end.More || !h.done || h.partial
		if h.failed {
			end.Failed = append(end.Failed, h.key)
		}
	}
	return enc.Encode(Line{End: &end})
}

// merge écrit les Limit événements les plus récents de tous les flux.
//
// Les flux avancent ensemble, entrée par entrée et par date, même quand rien n'y correspond : un
// flux sans résultat ne retient pas ceux des autres, et un arrêt sur le budget les laisse tous à la
// même date. Rien de plus ancien n'est rendu : la page suivante reprend de là, dans l'ordre.
func merge(ctx context.Context, heads []*head, r *Request, enc *json.Encoder) (reached time.Time, err error) {
	each(heads, func(h *head) { h.advance(ctx) })
	q := make(newest, 0, len(heads))
	stopped := false
	for _, h := range heads {
		if stopped = stopped || h.partial; !h.done {
			q = append(q, h)
		}
	}
	heap.Init(&q)
	last := r.Until
	for n := 0; len(q) > 0 && n < r.Limit && !stopped; {
		h := q[0]
		last = h.at
		if h.cur.ok && r.match(&h.cur.event, true) {
			h.cur.event.ID = h.key + "|" + h.cur.pos
			if err := enc.Encode(Line{Event: &h.cur.event}); err != nil {
				return last, err
			}
			n++
		}
		h.cursor = h.cur.pos
		if h.advance(ctx); h.done {
			heap.Pop(&q)
			stopped = h.partial
		} else {
			heap.Fix(&q, 0)
		}
	}
	if !stopped {
		return time.Time{}, nil
	}
	return last, nil
}

// newest : flux rangés par date de leur prochaine entrée, la plus récente d'abord.
type newest []*head

func (q newest) Len() int           { return len(q) }
func (q newest) Less(i, j int) bool { return q[i].at.After(q[j].at) }
func (q newest) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *newest) Push(x any)        { *q = append(*q, x.(*head)) }
func (q *newest) Pop() any {
	old := *q
	h := old[len(old)-1]
	*q = old[:len(old)-1]
	return h
}

func count(ctx context.Context, heads []*head, r *Request) map[logevents.Level]int {
	var mu sync.Mutex
	total := map[logevents.Level]int{}
	each(heads, func(h *head) {
		n := map[logevents.Level]int{}
		for h.advance(ctx); !h.done; h.advance(ctx) {
			if h.cur.ok && r.match(&h.cur.event, false) {
				n[h.cur.event.Level]++
			}
		}
		mu.Lock()
		defer mu.Unlock()
		for l, k := range n {
			total[l] += k
		}
	})
	return total
}

// each traite les flux en parallèle, quatre à la fois.
func each(heads []*head, do func(*head)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for _, h := range heads {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			do(h)
		}()
	}
	wg.Wait()
}

// open prépare les flux de la demande. archives : des archives compressées ont été laissées.
func open(ctx context.Context, e *Env, r *Request, sources []logevents.Source, mode string, bytes int64) ([]*head, bool) {
	var heads []*head
	levels := r.Levels
	if mode == ModeCount {
		levels = nil
	}
	for _, g := range journalGroups(sources, levels, r.Service) {
		heads = append(heads, &head{key: g.key, cursor: r.Cursors[g.key], s: &journalStream{env: e, group: g, req: r, after: r.Cursors[g.key]}})
	}
	archives := false
	for _, l := range e.logFiles(sources, r.Account) {
		s := &fileStream{env: e, log: l, req: r, left: bytes}
		if s.prepare(r.Cursors[l.key]) {
			archives = true
		}
		heads = append(heads, &head{key: l.key, cursor: r.Cursors[l.key], s: s})
	}
	return heads, archives
}

// SplitID sépare l'identifiant d'un événement en flux et position.
func SplitID(id string) (key, pos string, ok bool) { return strings.Cut(id, "|") }

var (
	fileCursorRe    = regexp.MustCompile(`^\d{1,20}:\d{1,19}:\d{1,19}$`)
	journalCursorRe = regexp.MustCompile(`^[A-Za-z0-9=;]{1,300}$`)
	streamKeyRe     = regexp.MustCompile(`^[A-Za-z0-9._/@-]{1,120}$`)
)

func validCursor(key, c string) bool {
	if !streamKeyRe.MatchString(key) {
		return false
	}
	if key == journalNative || strings.HasPrefix(key, journalNative+"-") {
		return journalCursorRe.MatchString(c)
	}
	return fileCursorRe.MatchString(c)
}
