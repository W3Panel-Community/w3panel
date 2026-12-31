// Package sqldump lit un dump SQL sans rien exécuter (G-464) : tables, vues et autres objets qu'il
// crée, remplit, modifie ou supprime. Le panneau refuse l'import d'un dump qui nomme un objet déjà
// présent dans la base : un dump commence en général par « DROP TABLE IF EXISTS », qui effacerait
// les données.
//
// C'est un garde-fou, pas une frontière de sécurité : du SQL construit à l'exécution (bloc DO,
// EXECUTE, procédure appelée) n'est pas vu. Le compte SQL de l'import est limité à la base, et la
// base est sauvegardée avant.
package sqldump

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

// Class : espace de noms d'un objet. Les tables, les vues, les séquences et les index de
// PostgreSQL partagent le même.
type Class byte

const (
	Relation Class = iota
	Routine        // procédure ou fonction (MySQL, MariaDB)
	Trigger        // déclencheur (MySQL, MariaDB)
	Event          // événement planifié (MySQL, MariaDB)
)

// Object : objet nommé par le dump. Schema : PostgreSQL seulement, vide si le dump ne le dit pas.
type Object struct {
	Class  Class
	Schema string
	Name   string
}

// Options : moteur visé et base qui reçoit le dump.
type Options struct {
	PostgreSQL bool
	Database   string
}

// Summary : ce que le dump contient.
type Summary struct {
	Created int      // tables et vues créées
	Objects []Object // objets nommés par le dump, chacun une fois, dans l'ordre
}

// ForbiddenError : instruction refusée (autre base, base supprimée, commande du client SQL).
type ForbiddenError struct{ Statement string }

func (e *ForbiddenError) Error() string { return "statement not allowed in a dump: " + e.Statement }

// ErrTooManyObjects : dump qui nomme plus de maxObjects objets.
var ErrTooManyObjects = errors.New("the dump names too many objects")

const (
	maxObjects = 100_000
	maxTokens  = 4096 // mots gardés par instruction (longue liste d'un DROP TABLE)
	maxName    = 256  // octets gardés d'un nom ou d'un mot
)

type kind byte

const (
	word   kind = iota // mot nu
	quoted             // nom entre guillemets ou accents graves
	str                // chaîne de texte (contenu ignoré)
	punct              // autre caractère
)

type token struct {
	kind kind
	text string
	up   string // mot nu en majuscules
}

type scanner struct {
	r    *bufio.Reader
	opt  Options
	sum  Summary
	seen map[Object]bool

	toks  []token
	delim string // séparateur d'instructions (MySQL : DELIMITER)
	exec  bool   // dans un commentaire exécutable /*!… */
	depth int    // blocs BEGIN ATOMIC … END ouverts (PostgreSQL)
	body  bool   // instruction CREATE FUNCTION ou PROCEDURE (PostgreSQL)
}

// Scan lit le dump jusqu'au bout. Une erreur de lecture de r est rendue telle quelle.
func Scan(r io.Reader, opt Options) (*Summary, error) {
	s := &scanner{r: bufio.NewReaderSize(r, 256<<10), opt: opt, seen: map[Object]bool{}, delim: ";"}
	if b, _ := s.r.Peek(3); string(b) == "\xef\xbb\xbf" {
		_, _ = s.r.Discard(3)
	}
	err := s.run()
	if err == io.EOF {
		err = s.end()
	}
	if err != nil && err != io.EOF {
		return nil, err
	}
	return &s.sum, nil
}

// peek : caractère suivant, 0 à la fin.
func (s *scanner) peek() byte {
	b, _ := s.r.Peek(1)
	if len(b) == 0 {
		return 0
	}
	return b[0]
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c >= 0x80
}

func (s *scanner) run() error {
	for {
		c, err := s.r.ReadByte()
		if err != nil {
			return err
		}
		if c == s.delim[0] && s.atDelimiter() {
			if s.depth > 0 {
				continue
			}
			if err := s.end(); err != nil {
				return err
			}
			continue
		}
		switch {
		case isSpace(c):
		case c == '-' && s.peek() == '-' && s.lineComment():
			err = s.skipLine()
		case c == '#' && !s.opt.PostgreSQL:
			err = s.skipLine()
		case c == '/' && s.peek() == '*':
			err = s.comment()
		case s.exec && c == '*' && s.peek() == '/':
			_, _ = s.r.ReadByte()
			s.exec = false
		case c == '\'':
			// PostgreSQL : seule une chaîne E'…' a des échappements par « \ ».
			escapes := !s.opt.PostgreSQL
			if n := len(s.toks); s.opt.PostgreSQL && n > 0 && s.toks[n-1].kind == word && s.toks[n-1].up == "E" {
				escapes = true
			}
			if _, err = s.quote('\'', escapes); err == nil {
				s.add(token{kind: str})
			}
		case c == '"' || c == '`' && !s.opt.PostgreSQL:
			var name string
			if name, err = s.quote(c, c == '"' && !s.opt.PostgreSQL); err == nil {
				s.add(token{kind: quoted, text: name})
			}
		case c == '$' && s.opt.PostgreSQL:
			err = s.dollar()
		case c == '\\' && s.opt.PostgreSQL:
			err = s.meta()
		case isWord(c):
			err = s.word(c)
		default:
			s.add(token{kind: punct, text: string(rune(c))})
		}
		if err != nil {
			return err
		}
	}
}

// atDelimiter : le séparateur courant commence au caractère déjà lu ; le reste est consommé.
func (s *scanner) atDelimiter() bool {
	rest := s.delim[1:]
	if rest == "" {
		return true
	}
	b, _ := s.r.Peek(len(rest))
	if string(b) != rest {
		return false
	}
	_, _ = s.r.Discard(len(rest))
	return true
}

// lineComment : « -- » ouvre un commentaire ; MySQL veut une espace ou la fin de la ligne après.
func (s *scanner) lineComment() bool {
	if s.opt.PostgreSQL {
		return true
	}
	b, _ := s.r.Peek(2)
	return len(b) < 2 || b[1] <= ' '
}

func (s *scanner) skipLine() error {
	for {
		_, err := s.r.ReadSlice('\n')
		if err == nil || !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
	}
}

// readLine : reste de la ligne, coupé à maxName octets.
func (s *scanner) readLine() (string, error) {
	var out []byte
	for {
		b, err := s.r.ReadSlice('\n')
		out = append(out, b[:min(len(b), maxName-min(len(out), maxName))]...)
		if err == nil || !errors.Is(err, bufio.ErrBufferFull) {
			return strings.TrimRight(string(out), "\r\n"), err
		}
	}
}

// comment : « /* » ; « /*!40101 … */ » et « /*M!100100 … */ » de MySQL et MariaDB sont du SQL.
func (s *scanner) comment() error {
	_, _ = s.r.ReadByte() // *
	if !s.opt.PostgreSQL {
		b, _ := s.r.Peek(2)
		n := 0
		if len(b) > 0 && b[0] == '!' {
			n = 1
		} else if string(b) == "M!" {
			n = 2
		}
		if n > 0 {
			_, _ = s.r.Discard(n)
			version := ""
			for c := s.peek(); c >= '0' && c <= '9' && len(version) < 6; c = s.peek() {
				version += string(rune(c))
				_, _ = s.r.ReadByte()
			}
			// 999999 : version jamais atteinte (en-tête « enable the sandbox mode » de MariaDB).
			if version != "999999" {
				s.exec = true
				return nil
			}
		}
	}
	depth := 1
	var prev byte
	for {
		c, err := s.r.ReadByte()
		if err != nil {
			return err
		}
		switch {
		case prev == '*' && c == '/':
			if depth--; depth == 0 {
				return nil
			}
			c = 0
		case prev == '/' && c == '*' && s.opt.PostgreSQL: // imbriqués dans PostgreSQL
			depth++
			c = 0
		}
		prev = c
	}
}

// quote : suite d'une chaîne ou d'un nom ouvert par q ; q doublé vaut q. Rend le début du contenu.
func (s *scanner) quote(q byte, escapes bool) (string, error) {
	var out []byte
	for {
		c, err := s.r.ReadByte()
		if err != nil {
			return "", err
		}
		switch {
		case c == '\\' && escapes:
			if c, err = s.r.ReadByte(); err != nil {
				return "", err
			}
		case c == q:
			if s.peek() != q {
				return string(out), nil
			}
			_, _ = s.r.ReadByte()
		}
		if len(out) < maxName {
			out = append(out, c)
		}
	}
}

// dollar : chaîne $étiquette$ … $étiquette$ de PostgreSQL (corps des fonctions).
func (s *scanner) dollar() error {
	b, _ := s.r.Peek(maxName)
	n := 0
	for n < len(b) && b[n] != '$' && isWord(b[n]) {
		n++
	}
	if n >= len(b) || b[n] != '$' || n > 0 && b[0] >= '0' && b[0] <= '9' {
		s.add(token{kind: punct, text: "$"}) // paramètre « $1 »
		return nil
	}
	tag := "$" + string(b[:n+1])
	_, _ = s.r.Discard(n + 1)
	last := tag[len(tag)-1]
	tail := make([]byte, 0, 2*maxName)
	for {
		c, err := s.r.ReadByte()
		if err != nil {
			return err
		}
		if len(tail) == cap(tail) {
			tail = append(tail[:0], tail[len(tail)-len(tag):]...)
		}
		tail = append(tail, c)
		if c == last && strings.HasSuffix(string(tail[max(0, len(tail)-len(tag)):]), tag) {
			s.add(token{kind: str})
			return nil
		}
	}
}

// meta : commande de psql (« \connect », « \! »…), refusée ; pg_dump n'écrit que \restrict et
// \unrestrict.
func (s *scanner) meta() error {
	line, err := s.readLine()
	name, _, _ := strings.Cut(line, " ")
	if name != "restrict" && name != "unrestrict" {
		return &ForbiddenError{Statement: `\` + line}
	}
	return err
}

func (s *scanner) word(first byte) error {
	out := []byte{first}
	for c := s.peek(); isWord(c); c = s.peek() {
		// MySQL : un séparateur « $$ » peut suivre un mot sans espace.
		if c == s.delim[0] {
			if b, _ := s.r.Peek(len(s.delim)); string(b) == s.delim {
				break
			}
		}
		_, _ = s.r.ReadByte()
		if len(out) < maxName {
			out = append(out, c)
		}
	}
	t := token{kind: word, text: string(out), up: strings.ToUpper(string(out))}
	if len(s.toks) == 0 && !s.opt.PostgreSQL && t.up == "DELIMITER" {
		line, err := s.readLine()
		if d := strings.Fields(line); len(d) > 0 {
			s.delim = d[0]
		}
		return err
	}
	s.add(t)
	if s.opt.PostgreSQL {
		s.block(t.up)
	}
	return nil
}

// block suit les corps « BEGIN ATOMIC … END » de PostgreSQL, qui contiennent des « ; ».
func (s *scanner) block(w string) {
	switch w {
	case "FUNCTION", "PROCEDURE":
		s.body = s.body || s.toks[0].up == "CREATE" && len(s.toks) <= 4
	case "ATOMIC":
		if n := len(s.toks); s.body && s.depth == 0 && n > 1 && s.toks[n-2].up == "BEGIN" {
			s.depth = 1
		}
	case "CASE":
		if s.depth > 0 {
			s.depth++
		}
	case "END":
		if s.depth > 0 {
			s.depth--
		}
	}
}

func (s *scanner) add(t token) {
	if len(s.toks) < maxTokens {
		s.toks = append(s.toks, t)
	}
}

// end classe l'instruction qui vient de finir.
func (s *scanner) end() error {
	toks := s.toks
	s.toks, s.depth, s.body = s.toks[:0], 0, false
	if len(toks) == 0 {
		return nil
	}
	copyData, err := s.classify(toks)
	if err != nil || !copyData {
		return err
	}
	// COPY … FROM stdin : données jusqu'à la ligne « \. ».
	if err := s.skipLine(); err != nil {
		return err
	}
	for start := true; ; {
		b, err := s.r.ReadSlice('\n')
		if start && (string(b) == "\\.\n" || string(b) == "\\.\r\n") {
			return nil
		}
		start = err == nil
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
	}
}
