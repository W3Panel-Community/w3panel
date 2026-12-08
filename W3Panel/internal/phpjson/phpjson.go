// Package phpjson reproduit json_encode de PHP (avec ou sans JSON_PRETTY_PRINT) pour des
// tableaux associatifs dont l'ordre des clés compte : barres obliques et caractères non
// ASCII échappés, < > & laissés tels quels, 4 espaces d'indentation, objet vide → [].
package phpjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Object : objet JSON de premier niveau, ordre des clés conservé (tableau associatif PHP).
type Object struct {
	keys   []string
	values map[string]json.RawMessage
}

// Keys renvoie les clés dans l'ordre.
func (m *Object) Keys() []string { return m.keys }

// Get renvoie la valeur brute d'une clé.
func (m *Object) Get(k string) (json.RawMessage, bool) {
	v, ok := m.values[k]
	return v, ok
}

// Set ajoute ou remplace une clé (une clé remplacée garde sa place, comme array_merge).
func (m *Object) Set(k string, v json.RawMessage) {
	if m.values == nil {
		m.values = map[string]json.RawMessage{}
	}
	if _, ok := m.values[k]; !ok {
		m.keys = append(m.keys, k)
	}
	m.values[k] = v
}

// SetValue encode v (json.Marshal ; panique si v n'est pas encodable) puis l'ajoute.
func (m *Object) SetValue(k string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	m.Set(k, b)
}

// UnmarshalJSON lit un objet JSON en gardant l'ordre de ses clés.
func (m *Object) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return errors.New("objet JSON attendu")
	}
	*m = Object{values: map[string]json.RawMessage{}}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		m.Set(kt.(string), raw)
	}
	_, err = dec.Token()
	return err
}

// Encode rend l'objet comme json_encode (pretty : JSON_PRETTY_PRINT).
func (m *Object) Encode(pretty bool) (string, error) {
	if len(m.keys) == 0 {
		return "[]", nil // tableau PHP vide
	}
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, k := range m.keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		if pretty {
			buf.WriteString("\n    ")
		}
		buf.WriteString(String(k))
		buf.WriteByte(':')
		if pretty {
			buf.WriteByte(' ')
		}
		if err := writeValue(&buf, m.values[k], 1, pretty); err != nil {
			return "", err
		}
	}
	if pretty {
		buf.WriteByte('\n')
	}
	buf.WriteByte('}')
	return buf.String(), nil
}

// Reencode réécrit une valeur JSON quelconque au format de PHP.
func Reencode(raw json.RawMessage, pretty bool) (string, error) {
	var buf bytes.Buffer
	if err := writeValue(&buf, raw, 0, pretty); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// writeValue écrit une valeur JSON à la manière de json_encode du PHP.
func writeValue(buf *bytes.Buffer, raw json.RawMessage, depth int, pretty bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := writeToken(buf, dec, depth, pretty); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("JSON : données en trop")
	}
	return nil
}

// writeToken écrit l'élément JSON suivant (objet, tableau ou valeur simple).
func writeToken(buf *bytes.Buffer, dec *json.Decoder, depth int, pretty bool) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	switch v := t.(type) {
	case json.Delim:
		closing, isObj := byte(']'), v == '{'
		if isObj {
			closing = '}'
		}
		if !dec.More() {
			_, err := dec.Token()
			buf.WriteString("[]") // json_decode(…, true) : objet vide → tableau vide
			return err
		}
		buf.WriteByte(byte(v))
		for n := 0; dec.More(); n++ {
			if n > 0 {
				buf.WriteByte(',')
			}
			if pretty {
				buf.WriteString("\n" + strings.Repeat("    ", depth+1))
			}
			if isObj {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				buf.WriteString(String(kt.(string)) + ":")
				if pretty {
					buf.WriteByte(' ')
				}
			}
			if err := writeToken(buf, dec, depth+1, pretty); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
		if pretty {
			buf.WriteString("\n" + strings.Repeat("    ", depth))
		}
		buf.WriteByte(closing)
	case string:
		buf.WriteString(String(v))
	case json.Number:
		buf.WriteString(v.String())
	case bool:
		buf.WriteString(strconv.FormatBool(v))
	case nil:
		buf.WriteString("null")
	default:
		return fmt.Errorf("JSON : jeton %T inattendu", t)
	}
	return nil
}

// String encode une chaîne comme json_encode sans option.
func String(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '/':
			b.WriteString(`\/`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		case r > 0xffff:
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
		case r >= 0x80:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
