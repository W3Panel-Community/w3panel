package logread

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"w3panel/internal/logevents"
)

// logFile : un journal et ses fichiers tournés.
type logFile struct {
	key     string // flux : « source/nom »
	source  logevents.Source
	dir     string
	name    string // fichier courant
	account string // site, pour les erreurs nginx lues par root
	// trusted : dossier que seul root doit pouvoir modifier.
	trusted bool
}

var (
	phpFpmLogRe   = regexp.MustCompile(`^php\d+\.\d+-fpm\.log$`)
	postgresLogRe = regexp.MustCompile(`^postgresql-\d+(?:\.\d+)?-[a-z0-9_]+\.log$`)
	// rotatedRe : suite du nom d'un fichier tourné.
	rotatedRe = regexp.MustCompile(`^(?:-\d{4}-\d\d-\d\d|\.\d{1,3})(\.gz)?$`)
)

// logFiles : journaux en fichiers des sources demandées. account : un seul site.
func (e *Env) logFiles(sources []logevents.Source, account string) []logFile {
	var out []logFile
	add := func(s logevents.Source, dir, name, acc string) {
		key := s.ID + "/" + name
		if acc != "" {
			key = s.ID + "/" + acc
		}
		out = append(out, logFile{key: key, source: s, dir: dir, name: name, account: acc, trusted: acc != "" && e.Account == ""})
	}
	list := func(s logevents.Source, dir string, re *regexp.Regexp) {
		entries, _ := os.ReadDir(dir)
		for _, x := range entries {
			if re.MatchString(x.Name()) {
				add(s, dir, x.Name(), "")
			}
		}
	}
	for _, s := range sources {
		switch s.ID {
		case "nginx-log":
			add(s, filepath.Join(e.LogDir, "nginx"), "error.log", "")
		case "php-fpm-log":
			list(s, e.LogDir, phpFpmLogRe)
		case "postgresql-log":
			list(s, filepath.Join(e.LogDir, "postgresql"), postgresLogRe)
		case "proftpd-log":
			add(s, filepath.Join(e.LogDir, "proftpd"), "proftpd.log", "")
		case "site-nginx-error":
			root := filepath.Join(e.LogDir, "w3panel", "nginx")
			if e.Account != "" {
				add(s, filepath.Join(root, e.Account), "error.log", e.Account)
				continue
			}
			entries, _ := os.ReadDir(root)
			for i, x := range entries {
				if i >= maxAccounts {
					break
				}
				if x.IsDir() && AccountRe.MatchString(x.Name()) && (account == "" || account == x.Name()) {
					add(s, filepath.Join(root, x.Name()), "error.log", x.Name())
				}
			}
		case "site-php-error":
			add(s, filepath.Join(e.Home, "logs", "php"), "error.log", e.Account)
		}
	}
	return out
}

var errUnsafe = errors.New("fichier refusé")

// openIn ouvre dir/name sans suivre de lien : le dossier de PostgreSQL appartient à postgres, celui
// de PHP au site. Fichier ordinaire, à un seul nom (pas de lien physique) ; pour un dossier de
// confiance, propriétaire root et personne d'autre en écriture.
func openIn(dir, name string, trusted bool) (*os.File, syscall.Stat_t, error) {
	var st syscall.Stat_t
	d, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, st, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	defer syscall.Close(d)
	if trusted {
		if err := syscall.Fstat(d, &st); err != nil {
			return nil, st, err
		}
		if int(st.Uid) != os.Geteuid() || st.Mode&0o022 != 0 {
			return nil, st, fmt.Errorf("%w : %s : dossier modifiable", errUnsafe, dir)
		}
	}
	// O_NONBLOCK : un tube nommé ne bloque pas l'ouverture.
	fd, err := syscall.Openat(d, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, st, &os.PathError{Op: "open", Path: filepath.Join(dir, name), Err: err}
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir, name))
	if err := syscall.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, st, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink > 1 {
		f.Close()
		return nil, st, fmt.Errorf("%w : %s", errUnsafe, f.Name())
	}
	return f, st, nil
}

// part : un fichier du journal, courant ou tourné.
type part struct {
	name  string
	ino   uint64
	size  int64
	mtime time.Time
}

// locate trouve dans list (du plus récent au plus ancien) le fichier d'une position. PostgreSQL
// tourne par copie puis vidage : une position au-delà de la fin du fichier courant désigne la même
// place dans la copie, c'est-à-dire le fichier suivant.
func locate(list []part, ino uint64, off int64) int {
	i := slices.IndexFunc(list, func(p part) bool { return p.ino == ino })
	if i >= 0 && off > list[i].size {
		if i+1 < len(list) && off <= list[i+1].size {
			return i + 1
		}
		return -1
	}
	return i
}

// parts : fichiers non compressés, du plus récent au plus ancien, et date de la dernière archive.
func (l logFile) parts() (list []part, archive time.Time) {
	entries, _ := os.ReadDir(l.dir)
	for _, x := range entries {
		rest, ok := strings.CutPrefix(x.Name(), l.name)
		if !ok {
			continue
		}
		m := rotatedRe.FindStringSubmatch(rest)
		if rest != "" && m == nil {
			continue
		}
		info, err := x.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if m != nil && m[1] != "" {
			if info.ModTime().After(archive) {
				archive = info.ModTime()
			}
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		list = append(list, part{name: x.Name(), ino: st.Ino, size: info.Size(), mtime: info.ModTime()})
	}
	slices.SortFunc(list, func(a, b part) int {
		if (a.name == l.name) != (b.name == l.name) { // le fichier courant d'abord, même vide
			if a.name == l.name {
				return -1
			}
			return 1
		}
		return b.mtime.Compare(a.mtime)
	})
	return list, archive
}

// parsePos : « inode:début:fin » d'une entrée.
func parsePos(s string) (ino uint64, start, end int64, ok bool) {
	p := strings.Split(s, ":")
	if len(p) != 3 {
		return 0, 0, 0, false
	}
	ino, e1 := strconv.ParseUint(p[0], 10, 64)
	start, e2 := strconv.ParseInt(p[1], 10, 64)
	end, e3 := strconv.ParseInt(p[2], 10, 64)
	return ino, start, end, e1 == nil && e2 == nil && e3 == nil && start >= 0 && end >= start
}

func formatPos(ino uint64, start, end int64) string { return fmt.Sprintf("%d:%d:%d", ino, start, end) }

// event analyse le texte d'une entrée de ce journal.
func (l logFile) event(e *Env, text string, ino uint64, start, end int64) entry {
	x := entry{pos: formatPos(ino, start, end)}
	x.event, x.ok = l.source.Event(logevents.Raw{Text: text, Loc: e.Loc})
	if x.ok {
		x.at = x.event.Timestamp
		x.event.Source = filepath.Join(l.dir, l.name)
		if l.account != "" {
			x.event.Metadata["account"] = l.account
		}
	}
	return x
}

// fileStream lit un journal du plus récent au plus ancien, fichiers tournés compris.
type fileStream struct {
	env  *Env
	log  logFile
	req  *Request
	left int64 // octets encore permis

	parts  []part
	resume int64 // début de la dernière entrée rendue, dans parts[0] ; -1 : fin du fichier
	f      *os.File
	ino    uint64
	r      *reverse
}

// prepare choisit les fichiers à lire. Vrai si la période touche une archive compressée.
func (s *fileStream) prepare(cursor string) bool {
	list, archive := s.log.parts()
	s.resume = -1
	if ino, start, _, ok := parsePos(cursor); ok {
		if i := locate(list, ino, start); i >= 0 {
			list, s.resume = list[i:], start
		} else {
			// Fichier compressé ou effacé depuis la page précédente : ce qui restait à lire y était.
			list = nil
		}
	}
	for i, p := range list {
		if p.mtime.Before(s.req.Since) {
			list = list[:i]
			break
		}
	}
	s.parts = list
	return !archive.Before(s.req.Since)
}

func (s *fileStream) close() {
	if s.f != nil {
		s.f.Close()
		s.f = nil
	}
}

func (s *fileStream) next(ctx context.Context) (entry, error) {
	for {
		if s.f == nil {
			if len(s.parts) == 0 {
				return entry{}, io.EOF
			}
			p := s.parts[0]
			s.parts = s.parts[1:]
			f, st, err := openIn(s.log.dir, p.name, s.log.trusted)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return entry{}, err
			}
			s.f, s.ino = f, st.Ino
			end := st.Size
			if s.resume >= 0 {
				end, s.resume = min(end, s.resume), -1
			} else if p.mtime.After(s.req.Until.Add(margin)) {
				_, end = s.log.seek(s.env, f, end, s.req.Until.Add(margin))
			}
			if s.r, err = newReverse(f, end, &s.left); err != nil {
				return entry{}, err
			}
		}
		if ctx.Err() != nil {
			return entry{}, errBudget
		}
		text, start, end, err := s.r.entry(s.log.source.NewEntry)
		if errors.Is(err, io.EOF) {
			s.close()
			continue
		}
		if err != nil {
			return entry{}, err
		}
		x := s.log.event(s.env, text, s.ino, start, end)
		if x.ok && x.event.Timestamp.Before(s.req.Since.Add(-margin)) {
			return entry{}, io.EOF
		}
		return x, nil
	}
}

// seek cherche la date t par dichotomie : les entrées avant lo ne sont pas plus récentes que t,
// celles après hi le sont toutes.
func (l logFile) seek(e *Env, f *os.File, size int64, t time.Time) (lo, hi int64) {
	hi = size
	buf := make([]byte, 64<<10)
	for hi-lo > int64(len(buf)) {
		mid := lo + (hi-lo)/2
		n, _ := f.ReadAt(buf, mid)
		at, off := time.Time{}, mid
		for b := buf[:n]; ; {
			// La première ligne est sans doute coupée : elle est passée.
			i := bytes.IndexByte(b, '\n')
			if i < 0 {
				break
			}
			b, off = b[i+1:], off+int64(i)+1
			j := bytes.IndexByte(b, '\n')
			if j < 0 {
				break
			}
			if line := string(b[:j]); l.source.NewEntry(line) {
				if x, ok := l.source.Event(logevents.Raw{Text: line, Loc: e.Loc}); ok {
					at = x.Timestamp
					break
				}
			}
		}
		switch {
		case at.IsZero() || off >= hi:
			return lo, hi // aucune entrée lisible dans cette zone : bornes sûres déjà trouvées
		case at.After(t):
			hi = off
		default:
			lo = mid
		}
	}
	return lo, hi
}

// reverse lit un fichier à l'envers, entrée par entrée.
type reverse struct {
	f    *os.File
	off  int64  // position de buf[0]
	buf  []byte // octets pas encore rendus ; finit par un saut de ligne, ou vide
	end  int64  // position de fin de la prochaine ligne rendue
	left *int64
}

const chunk = 64 << 10

// newReverse : les octets après le dernier saut de ligne (ligne en cours d'écriture) sont ignorés.
func newReverse(f *os.File, end int64, left *int64) (*reverse, error) {
	r := &reverse{f: f, off: end, end: end, left: left}
	for {
		if i := bytes.LastIndexByte(r.buf, '\n'); i >= 0 {
			r.buf = r.buf[:i+1]
			r.end = r.off + int64(i) + 1
			return r, nil
		}
		r.buf = nil
		if r.off == 0 {
			r.end = 0
			return r, nil
		}
		if err := r.fill(); err != nil {
			return nil, err
		}
	}
}

// fill ajoute le bloc précédent devant buf.
func (r *reverse) fill() error {
	n := min(int64(chunk), r.off)
	if *r.left < n {
		return errBudget
	}
	*r.left -= n
	b := make([]byte, n, int(n)+len(r.buf))
	if _, err := r.f.ReadAt(b, r.off-n); err != nil {
		return err // fichier raccourci pendant la lecture
	}
	r.buf = append(b, r.buf...)
	r.off -= n
	return nil
}

// line rend la ligne précédente, sans son saut de ligne.
func (r *reverse) line() (text []byte, start, end int64, err error) {
	for {
		if n := len(r.buf); n > 0 {
			i := bytes.LastIndexByte(r.buf[:n-1], '\n')
			if i >= 0 || r.off == 0 {
				text, start, end = r.buf[i+1:n-1], r.off+int64(i)+1, r.end
				r.buf, r.end = r.buf[:i+1], start
				return text, start, end, nil
			}
			// Ligne démesurée : seul son début est gardé.
			if n > 4*logevents.MaxRaw {
				r.buf = append(r.buf[:2*logevents.MaxRaw:2*logevents.MaxRaw], '\n')
			}
		} else if r.off == 0 {
			return nil, 0, 0, io.EOF
		}
		if err := r.fill(); err != nil {
			return nil, 0, 0, err
		}
	}
}

// entry rend l'entrée précédente : ses lignes, jusqu'à celle qui la commence.
func (r *reverse) entry(isNew func(string) bool) (text string, start, end int64, err error) {
	var lines [][]byte
	size := 0
	end = -1
	for {
		b, s, e, err := r.line()
		if err != nil {
			// Suite d'une entrée qui commence dans le fichier d'avant : ignorée.
			return "", 0, 0, err
		}
		if end < 0 {
			end = e
		}
		lines = append(lines, bytes.Clone(b))
		for size += len(b) + 1; size > 2*logevents.MaxRaw && len(lines) > 1; lines = lines[1:] {
			size -= len(lines[0]) + 1
		}
		if isNew(string(b)) {
			slices.Reverse(lines)
			return string(bytes.Join(lines, []byte("\n"))), s, end, nil
		}
	}
}
