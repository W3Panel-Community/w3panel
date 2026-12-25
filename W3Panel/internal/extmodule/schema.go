package extmodule

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

// Schema : corps d'une route d'API (protocole, §7). Sous-ensemble de JSON Schema : tout autre
// mot-clé est refusé à l'empaquetage plutôt qu'ignoré, pour qu'un module ne croie pas à un
// contrôle qui n'a pas lieu.
type Schema struct {
	Type        string             `json:"type"`
	Description string             `json:"description"`
	Properties  map[string]*Schema `json:"properties"`
	Required    []string           `json:"required"`
	Enum        []string           `json:"enum"`
	MinLength   *int               `json:"minLength"`
	MaxLength   *int               `json:"maxLength"`
}

const maxSchemaDepth = 5

// ParseSchema lit le schéma d'une route : un objet.
func ParseSchema(raw []byte) (*Schema, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s Schema
	if err := dec.Decode(&s); err != nil {
		return nil, invalid("schema : %v", err)
	}
	if s.Type != "object" {
		return nil, invalid("schema : type object attendu à la racine")
	}
	return &s, s.check("schema", 1)
}

func (s *Schema) check(at string, depth int) error {
	if depth > maxSchemaDepth {
		return invalid("%s : plus de %d niveaux", at, maxSchemaDepth)
	}
	switch s.Type {
	case "object", "string", "integer", "number", "boolean":
	default:
		return invalid("%s : type %q", at, s.Type)
	}
	if s.Type != "object" && (s.Properties != nil || s.Required != nil) {
		return invalid("%s : properties et required pour un objet seulement", at)
	}
	if s.Type != "string" && (s.Enum != nil || s.MinLength != nil || s.MaxLength != nil) {
		return invalid("%s : enum, minLength et maxLength pour un texte seulement", at)
	}
	if (s.MinLength != nil && *s.MinLength < 0) || (s.MaxLength != nil && *s.MaxLength < 0) || (s.Enum != nil && len(s.Enum) == 0) {
		return invalid("%s : borne ou liste invalide", at)
	}
	for _, name := range s.Required {
		if s.Properties[name] == nil {
			return invalid("%s : champ requis %q absent de properties", at, name)
		}
	}
	for name, p := range s.Properties {
		if p == nil || name == "" {
			return invalid("%s : propriété %q vide", at, name)
		}
		if err := p.check(at+"."+name, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// Validate contrôle un corps ; refus par champ (« a.b »). Un champ hors du schéma est refusé,
// comme sur les autres routes de l'API.
func (s *Schema) Validate(body any) map[string][]string {
	out := map[string][]string{}
	s.validate("", body, out)
	return out
}

func (s *Schema) validate(at string, v any, out map[string][]string) {
	refuse := func(format string, a ...any) { out[at] = append(out[at], fmt.Sprintf(format, a...)) }
	switch s.Type {
	case "object":
		o, ok := v.(map[string]any)
		if !ok {
			refuse("objet attendu")
			return
		}
		sub := func(name string) string { return strings.TrimPrefix(at+"."+name, ".") }
		for _, name := range s.Required {
			if _, ok := o[name]; !ok {
				out[sub(name)] = append(out[sub(name)], "champ requis")
			}
		}
		for name, val := range o {
			if p := s.Properties[name]; p != nil {
				p.validate(sub(name), val, out)
			} else {
				out[sub(name)] = append(out[sub(name)], "champ inconnu")
			}
		}
	case "string":
		t, ok := v.(string)
		if !ok {
			refuse("texte attendu")
			return
		}
		n := utf8.RuneCountInString(t)
		if s.MinLength != nil && n < *s.MinLength {
			refuse("%d caractères au moins", *s.MinLength)
		}
		if s.MaxLength != nil && n > *s.MaxLength {
			refuse("%d caractères au plus", *s.MaxLength)
		}
		if s.Enum != nil && !slices.Contains(s.Enum, t) {
			refuse("une valeur parmi : %s", strings.Join(s.Enum, ", "))
		}
	case "integer":
		// Au-delà de 2^53, un nombre JSON n'est plus exact.
		if f, ok := v.(float64); !ok || f != math.Trunc(f) || math.Abs(f) > 1<<53 {
			refuse("entier attendu")
		}
	case "number":
		if _, ok := v.(float64); !ok {
			refuse("nombre attendu")
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			refuse("booléen attendu")
		}
	}
}
