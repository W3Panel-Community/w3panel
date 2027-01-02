package rootop

import (
	"fmt"
	"slices"
	"strings"
)

// Analyse lexicale d'une configuration nginx, calquée sur ngx_conf_read_token (ngx_conf_file.c).
//
// Le contrôle du contenu d'un vhost (vhost.go) ne vaut que si w3panel-root découpe le texte
// exactement comme nginx : une différence laisserait écrire « access_log /etc/cron.d/x » sous
// une forme que le contrôle lirait autrement. Les règles de nginx sont donc reprises une à une,
// et tout ce qui est douteux est refusé plutôt qu'interprété :
//   - un mot finit à un espace, « ; » ou « { » (pas à « } », qui fait partie du mot) ;
//   - « # » n'ouvre un commentaire qu'en début de mot ;
//   - un antislash protège le caractère suivant, dans et hors des guillemets ; à la copie du
//     mot, seuls \" \' \\ perdent leur antislash et \t \r \n deviennent le caractère de
//     contrôle ;
//   - « ${ » dans un mot n'ouvre pas de bloc ;
//   - après un mot entre guillemets ne viennent qu'un espace, « ; », « { » ou « ) ».

// statement : une directive (mots, sans guillemets ni échappements) ou une fin de bloc.
type statement struct {
	words []string
	line  int  // ligne du premier mot
	block bool // la directive ouvre un bloc (« { »)
	end   bool // « } » : fin de bloc (words vide)
}

// maxNginxConf : taille au-delà de laquelle une configuration est refusée.
const maxNginxConf = 2 << 20

// lexNginx découpe une configuration en directives. Erreur : texte que nginx refuserait, ou
// que ce code ne sait pas lire comme lui.
func lexNginx(src []byte) ([]statement, error) {
	if len(src) > maxNginxConf {
		return nil, fmt.Errorf("configuration de plus de %d octets", maxNginxConf)
	}
	for _, c := range src {
		if c == 0 {
			return nil, fmt.Errorf("octet nul dans la configuration")
		}
	}
	var (
		out                                []statement
		words                              []string
		wordLine                           int
		line                               = 1
		start                              int
		lastSpace                          = true
		sharp, variable, quoted, needSpace bool
		sQuoted, dQuoted                   bool
	)
	// finish : directive terminée par « ; » ou « { ».
	finish := func(block bool) error {
		if len(words) == 0 {
			return fmt.Errorf("ligne %d : « ; » ou « { » inattendu", line)
		}
		out = append(out, statement{words: words, line: wordLine, block: block})
		words = nil
		return nil
	}
	// addWord copie le mot src[start:end] comme nginx (échappements compris).
	addWord := func(end int) {
		var b strings.Builder
		for i := start; i < end; i++ {
			if src[i] == '\\' && i+1 < end {
				switch src[i+1] {
				case '"', '\'', '\\':
					i++
				case 't':
					b.WriteByte('\t')
					i++
					continue
				case 'r':
					b.WriteByte('\r')
					i++
					continue
				case 'n':
					b.WriteByte('\n')
					i++
					continue
				}
			}
			b.WriteByte(src[i])
		}
		if len(words) == 0 {
			wordLine = line
		}
		words = append(words, b.String())
	}
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if ch == '\n' {
			line++
			sharp = false
		}
		if sharp {
			continue
		}
		if quoted {
			quoted = false
			continue
		}
		if needSpace {
			switch ch {
			case ' ', '\t', '\r', '\n':
				lastSpace, needSpace = true, false
				continue
			case ';':
				needSpace, lastSpace = false, true
				if err := finish(false); err != nil {
					return nil, err
				}
				continue
			case '{':
				needSpace, lastSpace = false, true
				if err := finish(true); err != nil {
					return nil, err
				}
				continue
			case ')':
				lastSpace, needSpace = true, false
			default:
				return nil, fmt.Errorf("ligne %d : caractère %q inattendu après un guillemet fermant", line, ch)
			}
		}
		if lastSpace {
			start = i
			switch ch {
			case ' ', '\t', '\r', '\n':
				continue
			case ';':
				if err := finish(false); err != nil {
					return nil, err
				}
				continue
			case '{':
				if err := finish(true); err != nil {
					return nil, err
				}
				continue
			case '}':
				if len(words) != 0 {
					return nil, fmt.Errorf("ligne %d : « } » inattendu", line)
				}
				out = append(out, statement{line: line, end: true})
				continue
			case '#':
				sharp = true
				continue
			case '\\':
				quoted, lastSpace = true, false
				continue
			case '"':
				start++
				dQuoted, lastSpace = true, false
				continue
			case '\'':
				start++
				sQuoted, lastSpace = true, false
				continue
			case '$':
				variable, lastSpace = true, false
				continue
			default:
				lastSpace = false
				continue
			}
		}
		if ch == '{' && variable {
			continue
		}
		variable = false
		switch {
		case ch == '\\':
			quoted = true
			continue
		case ch == '$':
			variable = true
			continue
		}
		found := false
		switch {
		case dQuoted:
			if ch == '"' {
				dQuoted, needSpace, found = false, true, true
			}
		case sQuoted:
			if ch == '\'' {
				sQuoted, needSpace, found = false, true, true
			}
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '{':
			lastSpace, found = true, true
		}
		if !found {
			continue
		}
		addWord(i)
		// Un mot terminé par un saut de ligne a été compté sur la ligne suivante.
		if ch == '\n' && len(words) == 1 {
			wordLine = line - 1
		}
		switch ch {
		case ';':
			if err := finish(false); err != nil {
				return nil, err
			}
		case '{':
			if err := finish(true); err != nil {
				return nil, err
			}
		}
	}
	switch {
	case sQuoted || dQuoted:
		return nil, fmt.Errorf("guillemet non fermé")
	case quoted:
		return nil, fmt.Errorf("antislash en fin de configuration")
	case !lastSpace || needSpace || len(words) != 0:
		return nil, fmt.Errorf("directive sans « ; » en fin de configuration")
	}
	return out, nil
}

// Directive : directive d'une configuration nginx (mots sans guillemets ni échappements).
type Directive struct {
	Name string
	Args []string
	Line int
}

// Directives : directives de src dans l'ordre, découpées comme nginx (lexNginx) ; les fins de
// bloc sont omises. Sert au contrôle du vhost modifié par le module MCP (G-425).
func Directives(src []byte) ([]Directive, error) {
	stmts, err := lexNginx(src)
	if err != nil {
		return nil, err
	}
	var out []Directive
	for _, s := range stmts {
		if s.end || len(s.words) == 0 {
			continue
		}
		out = append(out, Directive{Name: s.words[0], Args: s.words[1:], Line: s.line})
	}
	return out, nil
}

// Placed : directive d'une configuration nginx, avec les blocs qui la contiennent (G-506).
type Placed struct {
	Directive
	// Block : la directive ouvre un bloc (« { »).
	Block bool
	// Path : blocs englobants, du plus large au plus proche. Chacun est le nom du bloc suivi de
	// ses arguments, séparés par un octet nul. Les blocs server du niveau du fichier portent en
	// plus leur rang (« server#0 », « server#1 »…) : le bloc du port 80 et celui du port 443 ne
	// se confondent pas.
	Path []string
}

// Key : nom et arguments de la directive, en une chaîne comparable.
func (d Directive) Key() string {
	return d.Name + "\x00" + strings.Join(d.Args, "\x00")
}

// Placement : directives de src dans l'ordre, découpées comme nginx (lexNginx), chacune avec ses
// blocs englobants. Erreur si les accolades ne s'équilibrent pas. Sert au contrôle du vhost
// modifié par un jeton MCP (internal/vhostguard).
func Placement(src []byte) ([]Placed, error) {
	stmts, err := lexNginx(src)
	if err != nil {
		return nil, err
	}
	var (
		out     []Placed
		path    []string
		servers int
	)
	for _, s := range stmts {
		if s.end {
			if len(path) == 0 {
				return nil, fmt.Errorf("ligne %d : « } » sans bloc ouvert", s.line)
			}
			path = path[:len(path)-1]
			continue
		}
		if len(s.words) == 0 {
			continue
		}
		d := Placed{Directive: Directive{Name: s.words[0], Args: s.words[1:], Line: s.line}, Block: s.block, Path: slices.Clone(path)}
		out = append(out, d)
		if s.block {
			key := d.Key()
			if len(path) == 0 && d.Name == "server" {
				key = fmt.Sprintf("server#%d", servers)
				servers++
			}
			if path = append(path, key); len(path) > maxVhostDepth {
				return nil, fmt.Errorf("ligne %d : blocs trop imbriqués", s.line)
			}
		}
	}
	if len(path) != 0 {
		return nil, fmt.Errorf("« } » manquant")
	}
	return out, nil
}
