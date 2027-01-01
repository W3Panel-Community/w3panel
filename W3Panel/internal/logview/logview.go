// Package logview réunit les journaux de la machine pour la page Logs, l'onglet Logs d'un site et
// wpanelctl (todo_logs-structures.md, lots J2 et J3).
//
// Il décide quelles identités lisent (Scope : ce que l'appelant a le droit de voir), lance
// w3panel-logread pour chacune, fusionne par date et tient une position unique pour la page
// suivante. L'appelant fixe Scope d'après les droits de l'utilisateur, jamais d'après la demande du
// navigateur.
package logview

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"w3panel/internal/logevents"
	"w3panel/internal/logread"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Limites.
const (
	DefaultPage = 100
	MaxPage     = logread.MaxPage
	MaxExport   = logread.MaxExport
	MaxRange    = logread.MaxRange
	// MaxReads : lectures simultanées pour tout le panneau.
	MaxReads = 4
	// MaxSiteReads : lectures simultanées des vues d'un site, en plus : les clients n'attendent pas
	// l'administrateur, ni lui eux.
	MaxSiteReads = 3
	// readWait : attente d'une place avant de refuser.
	readWait = 10 * time.Second
	// countTTL : durée pendant laquelle un compteur est repris sans relire les journaux.
	countTTL = 10 * time.Second
	maxCache = 200
	// maxExportBytes : taille gardée en mémoire pour un export ; au-delà, il est partiel.
	maxExportBytes = 50 << 20
)

// Erreurs.
var (
	// ErrBusy : trop de lectures en cours.
	ErrBusy = errors.New("journaux : trop de lectures en cours")
	// ErrFilter : filtre ou position invalide.
	ErrFilter = errors.New("journaux : filtre invalide")
)

// Scope : ce que l'appelant peut lire.
type Scope struct {
	// System : journaux du serveur et erreurs nginx de tous les sites (administrateur).
	System bool
	// Site : un seul site. Avec System, c'est un filtre ; sans System, c'est tout ce qui est
	// permis, et la lecture se fait sous le compte du site.
	Site *site.Site
}

// Filter : filtres choisis par l'utilisateur.
type Filter struct {
	Since, Until time.Time
	Levels       []logevents.Level
	Service      string
	Category     string
	Search       string
	RequestID    string
	Quiet        bool
	Limit        int
	Cursor       string // page suivante ; vide : la première
}

// Page : événements du plus récent au plus ancien.
type Page struct {
	Events []logevents.Event
	// Cursor : position de la page suivante ; vide : plus rien.
	Cursor string
	// Partial : lecture arrêtée sur son budget de temps ; Archives : la période touche des archives
	// compressées, non lues ; Failed : journaux illisibles.
	Partial, Archives bool
	Failed            []string
	// Until : fin de la période lue ; le temps réel reprend là.
	Until time.Time
}

// Counts : événements par niveau.
type Counts struct {
	Levels   map[logevents.Level]int
	Partial  bool // au moins ces nombres
	Archives bool
}

// Service lit les journaux.
type Service struct {
	DB  *store.DB
	Run system.Runner
	Now func() time.Time

	// exportBytes : essais seulement (0 : maxExportBytes).
	exportBytes int

	once  sync.Once
	slots [2]chan struct{} // système, sites
	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	at time.Time
	c  Counts
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) maxBytes() int {
	if s.exportBytes > 0 {
		return s.exportBytes
	}
	return maxExportBytes
}

// acquire prend une place de lecture.
func (s *Service) acquire(ctx context.Context, sc Scope) (func(), error) {
	s.once.Do(func() { s.slots = [2]chan struct{}{make(chan struct{}, MaxReads), make(chan struct{}, MaxSiteReads)} })
	slots := s.slots[0]
	if !sc.System {
		slots = s.slots[1]
	}
	t := time.NewTimer(readWait)
	defer t.Stop()
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-t.C:
		return nil, ErrBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// reader : une identité et sa demande.
type reader struct {
	account string // vide : root
	req     logread.Request
}

// readers : identités à lancer pour cette portée.
func (s *Service) readers(ctx context.Context, sc Scope, f Filter) ([]reader, error) {
	base := logread.Request{Since: f.Since, Until: f.Until, Levels: f.Levels, Service: f.Service, Category: f.Category, Search: f.Search, RequestID: f.RequestID, Quiet: f.Quiet}
	if sc.Site == nil {
		if !sc.System {
			return nil, fmt.Errorf("%w : portée vide", ErrFilter)
		}
		return []reader{{req: base}}, nil
	}
	if !sc.System {
		return []reader{{account: sc.Site.User, req: base}}, nil
	}
	names, err := s.names(ctx, sc.Site)
	if err != nil {
		return nil, err
	}
	// Root lit les journaux du système et l'erreur nginx du site ; le journal PHP est dans le
	// dossier du site, il est lu sous son compte.
	root, own := base, base
	root.Account, root.Names = sc.Site.User, names
	if sc.Site.Type == site.TypeReverseProxy {
		return []reader{{req: root}}, nil // pas de PHP (G-478)
	}
	own.Sources = []string{"site-php-error"}
	return []reader{{req: root}, {account: sc.Site.User, req: own}}, nil
}

// names : domaines du site, avec et sans « www. ».
func (s *Service) names(ctx context.Context, x *site.Site) ([]string, error) {
	out := []string{x.DomainName}
	rows, err := s.DB.QueryContext(ctx, `SELECT name FROM w3panel_site_domain WHERE site_id = ? ORDER BY name`, x.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	for _, n := range slices.Clone(out) {
		if rest, ok := strings.CutPrefix(n, "www."); ok {
			out = append(out, rest)
		} else {
			out = append(out, "www."+n)
		}
	}
	return out, rows.Err()
}

// sites : domaine principal de chaque compte.
func (s *Service) sites(ctx context.Context) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT user, domain_name FROM site`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var u, d string
		if err := rows.Scan(&u, &d); err != nil {
			return nil, err
		}
		out[u] = d
	}
	return out, rows.Err()
}

// label pose le site d'un événement. Le compte vient de l'emplacement du journal ; à défaut, le
// domaine lu dans le texte est gardé.
func label(e *logevents.Event, account string, sites map[string]string) {
	if account == "" {
		account = e.Metadata["account"]
	}
	if d := sites[account]; d != "" {
		e.Site = d
	}
}

// position : positions de toutes les lectures, avec la période (figée dès la première page : les
// nouveaux événements ne décalent pas les pages).
type position struct {
	Since   time.Time                    `json:"s"`
	Until   time.Time                    `json:"u"`
	Cursors map[string]map[string]string `json:"c"`
}

const maxCursor = 512 << 10

func (p position) encode() string {
	b, _ := json.Marshal(p)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodePosition(s string) (position, error) {
	var p position
	if len(s) > maxCursor {
		return p, ErrFilter
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || json.Unmarshal(b, &p) != nil || p.Until.IsZero() {
		return p, ErrFilter
	}
	return p, nil
}

func (s *Service) check(f *Filter, max int) error {
	if f.Limit == 0 {
		f.Limit = min(DefaultPage, max)
	}
	now := s.now()
	if f.Until.IsZero() || f.Until.After(now) {
		f.Until = now
	}
	if f.Limit < 1 || f.Limit > max || f.Since.IsZero() || !f.Since.Before(f.Until) || f.Until.Sub(f.Since) > MaxRange+time.Minute {
		return ErrFilter
	}
	return nil
}

// Query lit une page.
func (s *Service) Query(ctx context.Context, sc Scope, f Filter) (Page, error) {
	return s.page(ctx, sc, f, logread.ModeQuery, MaxPage)
}

// Export lit jusqu'à MaxExport événements en une fois.
func (s *Service) Export(ctx context.Context, sc Scope, f Filter) (Page, error) {
	f.Cursor = ""
	return s.page(ctx, sc, f, logread.ModeExport, MaxExport)
}

func (s *Service) page(ctx context.Context, sc Scope, f Filter, mode string, max int) (Page, error) {
	pos := position{Cursors: map[string]map[string]string{}}
	if f.Cursor != "" {
		p, err := decodePosition(f.Cursor)
		if err != nil {
			return Page{}, err
		}
		pos.Cursors, f.Since, f.Until = p.Cursors, p.Since, p.Until
	}
	if err := s.check(&f, max); err != nil {
		return Page{}, err
	}
	pos.Since, pos.Until = f.Since, f.Until
	readers, err := s.readers(ctx, sc, f)
	if err != nil {
		return Page{}, err
	}
	sites, err := s.sites(ctx)
	if err != nil {
		return Page{}, err
	}
	results, err := s.read(ctx, sc, mode, readers, func(r *reader) {
		r.req.Limit, r.req.Cursors = f.Limit, pos.Cursors[r.account]
	})
	if err != nil {
		return Page{}, err
	}
	out := Page{Until: f.Until}
	next := position{Since: f.Since, Until: f.Until, Cursors: map[string]map[string]string{}}
	taken := make([]int, len(results))
	for len(out.Events) < f.Limit {
		best := -1
		for i, r := range results {
			if taken[i] < len(r.events) && (best < 0 || r.events[taken[i]].Timestamp.After(results[best].events[taken[best]].Timestamp)) {
				best = i
			}
		}
		// Une lecture arrêtée sur sa durée n'est complète que jusqu'à sa date : rien de plus ancien
		// n'est rendu, la page suivante le reprendra dans l'ordre.
		if best < 0 || slices.ContainsFunc(results, func(r result) bool {
			return r.end.Partial && results[best].events[taken[best]].Timestamp.Before(r.end.Reached)
		}) {
			break
		}
		e := results[best].events[taken[best]]
		taken[best]++
		label(&e, readers[best].account, sites)
		out.Events = append(out.Events, e)
	}
	more := false
	for i, r := range results {
		more = more || r.end.More || taken[i] < len(r.events)
		next.Cursors[readers[i].account] = resume(readers[i].req.Cursors, r, taken[i])
		out.Partial = out.Partial || r.end.Partial
		out.Archives = out.Archives || r.end.Archives
		out.Failed = append(out.Failed, r.end.Failed...)
	}
	if more {
		out.Cursor = next.encode()
	}
	return out, nil
}

// resume : positions d'une lecture dont seuls les n premiers événements ont été gardés. Un flux dont
// un événement est laissé reprend après son dernier événement gardé.
func resume(before map[string]string, r result, n int) map[string]string {
	out := map[string]string{}
	for k, c := range r.end.Cursors {
		out[k] = c
	}
	for _, e := range r.events[n:] {
		key, _, _ := logread.SplitID(e.ID)
		if c, ok := before[key]; ok {
			out[key] = c
		} else {
			delete(out, key)
		}
	}
	for _, e := range r.events[n:] {
		left, _, _ := logread.SplitID(e.ID)
		for i := n - 1; i >= 0; i-- {
			if key, pos, _ := logread.SplitID(r.events[i].ID); key == left {
				out[key] = pos
				break
			}
		}
	}
	return out
}

// Since lit, du plus ancien au plus récent, les événements des sources du système arrivés après les
// positions données (surveillance des journaux). Le résultat porte les nouvelles positions.
func (s *Service) Since(ctx context.Context, r logread.Request) ([]logevents.Event, logread.End, error) {
	out, err := s.read(ctx, Scope{System: true}, logread.ModeSince, []reader{{req: r}}, nil)
	if err != nil {
		return nil, logread.End{}, err
	}
	return out[0].events, out[0].end, nil
}

// result : sortie d'une lecture.
type result struct {
	events []logevents.Event
	end    logread.End
}

// read lance les lectures ensemble. prepare complète chaque demande.
func (s *Service) read(ctx context.Context, sc Scope, mode string, readers []reader, prepare func(*reader)) ([]result, error) {
	release, err := s.acquire(ctx, sc)
	if err != nil {
		return nil, err
	}
	defer release()
	out := make([]result, len(readers))
	errs := make([]error, len(readers))
	var wg sync.WaitGroup
	for i := range readers {
		if prepare != nil {
			prepare(&readers[i])
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ended, size, cut := false, 0, false
			errs[i] = s.exec(ctx, mode, readers[i], nil, func(l logread.Line, n int) {
				if size += n; size > s.maxBytes() {
					cut = true
				}
				if l.Event != nil && !cut {
					out[i].events = append(out[i].events, *l.Event)
				}
				if l.End != nil {
					out[i].end, ended = *l.End, true
					out[i].end.Partial = l.End.Partial || cut
				}
			})
			if errs[i] == nil && !ended {
				errs[i] = errors.New("journaux : lecture interrompue")
			}
		}()
	}
	wg.Wait()
	// Le journal PHP d'un site peut manquer (compte absent de la machine) : le reste est montré.
	if len(readers) > 1 && errs[0] == nil && errs[1] != nil && ctx.Err() == nil {
		out[1], errs[1] = result{end: logread.End{Failed: []string{"site-php-error"}}}, nil
	}
	return out, errors.Join(errs...)
}

// exec lance w3panel-logread et passe chaque ligne de sa sortie à line. hold : garde l'entrée
// standard ouverte jusqu'à sa fermeture (suivi).
func (s *Service) exec(ctx context.Context, mode string, r reader, hold <-chan struct{}, line func(l logread.Line, size int)) error {
	c, err := system.LogRead(mode, r.account)
	if err != nil {
		return err
	}
	req, err := json.Marshal(r.req)
	if err != nil {
		return err
	}
	req = append(req, '\n')
	if hold == nil {
		c.Stdin = req
	} else {
		c.Input = io.MultiReader(bytes.NewReader(req), waitReader(hold))
	}
	w := &lineWriter{line: line}
	c.Output = w
	if _, err = s.Run.Run(ctx, c); err != nil {
		var se *system.Error
		if errors.As(err, &se) && se.Code == 2 && strings.Contains(se.Stderr, logread.ErrRequest.Error()) {
			return fmt.Errorf("%w : %s", ErrFilter, se.Stderr)
		}
		return err
	}
	return w.err
}

// waitReader : lecteur sans données, fini à la fermeture du canal.
type waitReader <-chan struct{}

func (c waitReader) Read([]byte) (int, error) {
	<-c
	return 0, io.EOF
}

// lineWriter découpe la sortie en lignes JSON.
type lineWriter struct {
	buf  []byte
	line func(l logread.Line, size int)
	err  error
}

// maxLine : une ligne plus longue qu'un événement borné est une anomalie.
const maxLine = 2 << 20

func (w *lineWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			if len(w.buf) > maxLine {
				w.err = errors.New("journaux : sortie illisible")
				return 0, w.err
			}
			// Copie de la fin seulement : le grand tampon ne grandit pas sans fin.
			w.buf = append([]byte(nil), w.buf...)
			return len(p), nil
		}
		var l logread.Line
		if err := json.Unmarshal(w.buf[:i], &l); err != nil {
			w.err = fmt.Errorf("journaux : sortie illisible : %w", err)
			return 0, w.err
		}
		w.buf = w.buf[i+1:]
		w.line(l, i)
	}
}

// Counts compte les événements par niveau (le filtre de niveau est ignoré).
func (s *Service) Counts(ctx context.Context, sc Scope, f Filter) (Counts, error) {
	f.Levels, f.Cursor, f.Limit = nil, "", 0
	relative := f.Until.IsZero()
	if err := s.check(&f, MaxPage); err != nil {
		return Counts{}, err
	}
	// Période finissant maintenant : sa clé avance par pas de countTTL.
	k := f
	if relative {
		k.Until, k.Since = time.Time{}, f.Since.Truncate(countTTL)
	}
	id := int64(0)
	if sc.Site != nil {
		id = sc.Site.ID
	}
	b, _ := json.Marshal([]any{sc.System, id, k})
	key := string(b)
	s.mu.Lock()
	if c, ok := s.cache[key]; ok && s.now().Sub(c.at) < countTTL {
		s.mu.Unlock()
		return c.c, nil
	}
	s.mu.Unlock()
	readers, err := s.readers(ctx, sc, f)
	if err != nil {
		return Counts{}, err
	}
	results, err := s.read(ctx, sc, logread.ModeCount, readers, nil)
	if err != nil {
		return Counts{}, err
	}
	out := Counts{Levels: map[logevents.Level]int{}}
	for _, r := range results {
		for l, n := range r.end.Counts {
			out.Levels[l] += n
		}
		out.Partial = out.Partial || r.end.Partial || len(r.end.Failed) > 0
		out.Archives = out.Archives || r.end.Archives
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cache == nil || len(s.cache) >= maxCache {
		s.cache = map[string]cached{}
	}
	s.cache[key] = cached{at: s.now(), c: out}
	return out, nil
}

// Follow envoie les nouveaux événements depuis f.Since jusqu'à l'annulation de ctx. emit est appelé
// par une seule goroutine à la fois ; dropped > 0 : événements omis (débit trop élevé). Une erreur
// d'emit arrête tout.
func (s *Service) Follow(ctx context.Context, sc Scope, f Filter, emit func(e *logevents.Event, dropped int) error) error {
	f.Cursor, f.Until, f.Limit = "", time.Time{}, 0
	now := s.now()
	if f.Since.IsZero() || f.Since.After(now) || now.Sub(f.Since) > time.Hour {
		f.Since = now
	}
	readers, err := s.readers(ctx, sc, f)
	if err != nil {
		return err
	}
	sites, err := s.sites(ctx)
	if err != nil {
		return err
	}
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	hold := make(chan struct{})
	go func() { <-ctx.Done(); close(hold) }()
	var mu sync.Mutex
	var failed error
	errs := make(chan error, len(readers))
	for _, r := range readers {
		go func() {
			errs <- s.exec(ctx, logread.ModeFollow, r, hold, func(l logread.Line, _ int) {
				mu.Lock()
				defer mu.Unlock()
				if failed != nil || ctx.Err() != nil || (l.Event == nil && l.Dropped == 0) {
					return
				}
				if l.Event != nil {
					label(l.Event, r.account, sites)
				}
				if failed = emit(l.Event, l.Dropped); failed != nil {
					cancel()
				}
			})
		}()
	}
	var first error
	for range readers {
		if err := <-errs; err != nil && first == nil && ctx.Err() == nil {
			first = err
		}
		cancel() // une lecture finie : tout le suivi est relancé par le navigateur
	}
	mu.Lock()
	defer mu.Unlock()
	if failed != nil {
		return failed
	}
	if parent.Err() != nil {
		return parent.Err()
	}
	return first
}

// SiteOf : site d'un nom de domaine, pour le filtre. nil s'il n'existe pas.
func (s *Service) SiteOf(ctx context.Context, name string) (*site.Site, error) {
	x, err := site.Repo{DB: s.DB}.ByName(ctx, name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return x, err
}
