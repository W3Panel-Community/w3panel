package logread

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"w3panel/internal/logevents"
)

// follow lit du plus ancien au plus récent : les nouvelles entrées jusqu'à l'annulation
// (ModeFollow), ou celles écrites depuis les positions données puis fin (ModeSince).
func follow(ctx context.Context, e *Env, mode string, r *Request, sources []logevents.Source, enc *json.Encoder) error {
	once := mode == ModeSince
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if once {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, budgets[mode].time)
		defer stop()
	} else {
		r.Until = e.Now().Add(100 * 365 * 24 * time.Hour)
	}
	type item struct {
		key string
		x   entry
		err error
	}
	items := make(chan item, 64)
	send := func(key string) func(entry) bool {
		return func(x entry) bool {
			select {
			case items <- item{key: key, x: x}:
				return true
			case <-ctx.Done():
				return false
			}
		}
	}
	var wg sync.WaitGroup
	start := func(key string, run func(emit func(entry) bool) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := run(send(key))
			if err != nil && ctx.Err() == nil {
				select {
				case items <- item{key: key, err: err}:
				case <-ctx.Done():
				}
			}
		}()
	}
	for _, g := range journalGroups(sources, r.Levels, r.Service) {
		if !once {
			// journalctl ne développe « w3panel-* » qu'à son démarrage : une unité créée ensuite (PHP
			// d'un nouveau site, module) ne serait pas suivie. decode trie les entrées, peu nombreuses.
			g.units, g.matches = nil, nil
		}
		start(g.key, func(emit func(entry) bool) error { return followJournal(ctx, e, g, r, once, emit) })
	}
	for _, l := range e.logFiles(sources, r.Account) {
		start(l.key, func(emit func(entry) bool) error { return followFile(ctx, e, l, r, once, emit) })
	}
	go func() { wg.Wait(); close(items) }()

	end := End{Cursors: map[string]string{}}
	for k, c := range r.Cursors {
		end.Cursors[k] = c
	}
	second := time.NewTicker(time.Second)
	defer second.Stop()
	sent, total, dropped := 0, 0, 0
	for {
		select {
		case it, open := <-items:
			if !open {
				if once {
					end.Partial = end.Partial || ctx.Err() != nil
					return enc.Encode(Line{End: &end})
				}
				return nil
			}
			if it.err != nil {
				end.Failed = append(end.Failed, it.key)
				continue
			}
			if once && total >= r.Limit {
				end.Partial = true // la suite sera lue au passage suivant, depuis les positions
				cancel()
				continue
			}
			end.Cursors[it.key] = it.x.pos
			if !it.x.ok || !r.match(&it.x.event, true) {
				continue
			}
			if !once && sent >= maxRate {
				dropped++
				continue
			}
			sent++
			total++
			it.x.event.ID = it.key + "|" + it.x.pos
			if err := enc.Encode(Line{Event: &it.x.event}); err != nil {
				return err
			}
		case <-second.C:
			sent = 0
			if dropped > 0 {
				if err := enc.Encode(Line{Dropped: dropped}); err != nil {
					return err
				}
				dropped = 0
			}
		}
	}
}

func followJournal(ctx context.Context, e *Env, g journalGroup, r *Request, once bool, emit func(entry) bool) error {
	run := func(position string) (bool, error) {
		args := append(g.args(), position)
		if !once {
			args = append(args, "--follow")
		}
		cmd, br, err := e.startJournal(ctx, args)
		if err != nil {
			return false, err
		}
		any := false
		for {
			line, err := readLine(br, maxJournalLine)
			if err != nil {
				werr := waitJournal(cmd)
				if ctx.Err() != nil {
					return any, nil
				}
				if errors.Is(err, io.EOF) {
					return any, werr
				}
				return any, err
			}
			if x, _, ok := g.decode(line, e.Loc, r.Quiet); ok {
				any = true
				if !emit(x) {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					return any, nil
				}
			}
		}
	}
	since := "--since=@" + strconv.FormatInt(r.Since.Unix(), 10)
	if c := r.Cursors[g.key]; c != "" {
		// Position effacée par la rétention du journal : reprise à la date de début.
		if any, err := run("--after-cursor=" + c); err == nil || any {
			return err
		}
	}
	_, err := run(since)
	return err
}

// tail : lecture en avant d'un journal, de fichier en fichier.
type tail struct {
	env  *Env
	log  logFile
	emit func(entry) bool

	f     *os.File
	ino   uint64
	off   int64 // fin de la dernière ligne lue
	lines []string
	size  int
	start int64
	end   int64
}

func followFile(ctx context.Context, e *Env, l logFile, r *Request, once bool, emit func(entry) bool) error {
	t := &tail{env: e, log: l, emit: emit}
	defer func() {
		if t.f != nil {
			t.f.Close()
		}
	}()
	list, _ := l.parts() // du plus récent au plus ancien
	from := int64(-1)    // -1 : cherché à la date de début
	if ino, _, end, ok := parsePos(r.Cursors[l.key]); ok {
		if i := locate(list, ino, end); i >= 0 {
			list, from = list[:i+1], end
		}
	}
	if from < 0 {
		// Le fichier courant est gardé même ancien : c'est lui qui est suivi ensuite.
		list = slices.DeleteFunc(list, func(p part) bool { return p.name != l.name && p.mtime.Before(r.Since) })
	}
	slices.Reverse(list)
	for _, p := range list {
		if err := t.open(p.name, from, r.Since); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		from = 0
		if ok, err := t.drain(ctx); err != nil || !ok {
			return err
		}
	}
	if once {
		t.flush()
		return nil
	}
	poll := time.NewTicker(e.Poll)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-poll.C:
		}
		before := t.off
		if ok, err := t.drain(ctx); err != nil || !ok {
			return err
		}
		if t.off == before && !t.flush() { // rien de neuf : l'entrée en attente est complète
			return nil
		}
		st, err := os.Lstat(l.dir + "/" + l.name)
		if err != nil {
			continue // entre deux fichiers d'une rotation
		}
		if t.f != nil && os.SameFile(st, t.stat()) {
			continue
		}
		// Nouveau fichier : l'ancien est lu jusqu'au bout avant de le quitter.
		if ok, err := t.drain(ctx); err != nil || !ok {
			return err
		}
		if !t.flush() {
			return nil
		}
		if err := t.open(l.name, 0, r.Since); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
}

func (t *tail) stat() os.FileInfo {
	st, _ := t.f.Stat()
	return st
}

// open passe à un autre fichier ; from -1 : à la date since.
func (t *tail) open(name string, from int64, since time.Time) error {
	f, st, err := openIn(t.log.dir, name, t.log.trusted)
	if err != nil {
		return err
	}
	if t.f != nil {
		t.f.Close()
	}
	if from < 0 {
		from, _ = t.log.seek(t.env, f, st.Size, since.Add(-margin))
	}
	t.f, t.ino, t.off = f, st.Ino, from
	return nil
}

// drain lit les lignes complètes jusqu'à la fin du fichier. Faux : arrêt demandé.
func (t *tail) drain(ctx context.Context) (bool, error) {
	if t.f == nil {
		return true, nil
	}
	if st := t.stat(); st != nil && st.Size() < t.off { // fichier vidé (copytruncate)
		if !t.flush() {
			return false, nil
		}
		t.off = 0
	}
	br := bufio.NewReaderSize(io.NewSectionReader(t.f, t.off, 1<<62), chunk)
	for ctx.Err() == nil {
		var line strings.Builder
		n := int64(0)
		for {
			part, err := br.ReadSlice('\n')
			n += int64(len(part))
			if line.Len() < 2*logevents.MaxRaw {
				line.Write(part)
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(err, io.EOF) {
				return true, nil // ligne en cours d'écriture : relue au passage suivant
			}
			if err != nil {
				return false, err
			}
			break
		}
		text := strings.TrimSuffix(line.String(), "\n")
		if t.log.source.NewEntry(text) {
			if !t.flush() {
				return false, nil
			}
			t.lines, t.size, t.start = []string{text}, len(text), t.off
		} else if len(t.lines) > 0 && t.size < 2*logevents.MaxRaw {
			t.lines, t.size = append(t.lines, text), t.size+len(text)
		}
		t.off += n
		t.end = t.off
	}
	return false, nil
}

// flush rend l'entrée en attente. Faux : arrêt demandé.
func (t *tail) flush() bool {
	if len(t.lines) == 0 {
		return true
	}
	x := t.log.event(t.env, strings.Join(t.lines, "\n"), t.ino, t.start, t.end)
	t.lines = nil
	return t.emit(x)
}
