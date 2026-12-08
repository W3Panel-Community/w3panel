package phpjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Ordered : tableau associatif PHP (ordre des clés conservé) ; les valeurs sont des chaînes,
// des json.Number, des booléens, nil, des *Ordered ou des []any.
type Ordered struct {
	Keys   []string
	Values map[string]any
}

// NewOrdered renvoie un tableau vide.
func NewOrdered() *Ordered { return &Ordered{Values: map[string]any{}} }

// Set ajoute ou remplace une clé (array_merge : une clé existante garde sa place).
func (o *Ordered) Set(k string, v any) {
	if _, ok := o.Values[k]; !ok {
		o.Keys = append(o.Keys, k)
	}
	o.Values[k] = v
}

// DecodeOrdered lit un objet JSON en conservant l'ordre des clés (json_decode(…, true)).
func DecodeOrdered(raw []byte) (*Ordered, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := decodeValue(dec)
	if err != nil {
		return nil, err
	}
	o, ok := v.(*Ordered)
	if !ok {
		return nil, fmt.Errorf("objet JSON attendu")
	}
	return o, nil
}

// decodeValue lit une valeur JSON en gardant l'ordre des clés des objets.
func decodeValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		if t == '{' {
			o := NewOrdered()
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				v, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				o.Set(kt.(string), v)
			}
			_, err := dec.Token()
			return o, err
		}
		var list []any
		for dec.More() {
			v, err := decodeValue(dec)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err := dec.Token()
		return list, err
	default:
		return t, nil
	}
}

// PrintR : print_r($value, true) de PHP pour les valeurs décodées d'un JSON.
func PrintR(v any) string {
	var b strings.Builder
	printR(&b, v, 0)
	return b.String()
}

// printR écrit une valeur à la manière de print_r du PHP.
func printR(b *strings.Builder, v any, indent int) {
	switch t := v.(type) {
	case *Ordered:
		b.WriteString("Array\n")
		printHash(b, indent, len(t.Keys), func(i int) (string, any) { return t.Keys[i], t.Values[t.Keys[i]] })
	case []any:
		b.WriteString("Array\n")
		printHash(b, indent, len(t), func(i int) (string, any) { return fmt.Sprint(i), t[i] })
	case bool:
		if t {
			b.WriteString("1")
		}
	case nil:
	case string:
		b.WriteString(t)
	default:
		fmt.Fprint(b, t)
	}
}

// printHash : print_hash de ext/standard (retrait de 4 espaces, valeurs imbriquées à +8).
func printHash(b *strings.Builder, indent, n int, at func(int) (string, any)) {
	pad := func(k int) { b.WriteString(strings.Repeat(" ", k)) }
	pad(indent)
	b.WriteString("(\n")
	for i := 0; i < n; i++ {
		k, v := at(i)
		pad(indent + 4)
		b.WriteString("[" + k + "] => ")
		printR(b, v, indent+8)
		b.WriteString("\n")
	}
	pad(indent)
	b.WriteString(")\n")
}
