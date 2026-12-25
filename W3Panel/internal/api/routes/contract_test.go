package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"w3panel/internal/api"
)

// Contrat (AX-15, audit du 22 nov. 2026) : chaque réponse obtenue par le banc d'essai est
// confrontée à la spécification générée (statut déclaré, forme de data, enveloppe d'erreur).
// C'est ce qui laissait passer des schémas faux (structures embarquées) et des statuts non
// déclarés (202 d'une variante longue).

// specCache : spécification décodée en valeurs JSON génériques, une fois par serveur d'essai.
var specCache sync.Map // *api.Server → *contractSpec

type contractSpec struct {
	doc   map[string]any
	paths []specPath
}

type specPath struct {
	re  *regexp.Regexp
	ops map[string]any
}

func (e *testEnv) spec() *contractSpec {
	if v, ok := specCache.Load(e.srv); ok {
		return v.(*contractSpec)
	}
	var extra []api.Route // modules externes (lot O6)
	if e.srv.Dynamic != nil {
		var err error
		if extra, _, err = e.srv.Dynamic(context.Background()); err != nil {
			e.t.Fatal(err)
		}
	}
	raw, err := json.Marshal(e.srv.OpenAPI(extra...))
	if err != nil {
		e.t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		e.t.Fatal(err)
	}
	cs := &contractSpec{doc: doc}
	for p, ops := range doc["paths"].(map[string]any) {
		pat := "^" + regexp.MustCompile(`\\\{[A-Za-z0-9_]+\\\}`).ReplaceAllString(regexp.QuoteMeta(p), `[^/]+`) + "$"
		cs.paths = append(cs.paths, specPath{re: regexp.MustCompile(pat), ops: ops.(map[string]any)})
	}
	// Chemins fixes avant les chemins à paramètre (/host/backup-types avant /host/{x}).
	sort.Slice(cs.paths, func(i, j int) bool {
		return strings.Count(cs.paths[i].re.String(), "[^/]+") < strings.Count(cs.paths[j].re.String(), "[^/]+")
	})
	specCache.Store(e.srv, cs)
	return cs
}

// checkContract contrôle une réponse ; les écarts sont des erreurs du test en cours.
func (e *testEnv) checkContract(method, path string, status int, env map[string]json.RawMessage) {
	e.t.Helper()
	path, _, _ = strings.Cut(path, "?")
	cs := e.spec()
	var op map[string]any
	for _, sp := range cs.paths {
		if sp.re.MatchString(path) {
			op, _ = sp.ops[strings.ToLower(method)].(map[string]any)
			break
		}
	}
	if op == nil {
		return // 404 ou 405 du routeur : hors contrat d'une route
	}
	resps := op["responses"].(map[string]any)
	if _, declared := resps[strconv.Itoa(status)]; status >= 400 && !declared {
		if resps["default"] == nil {
			e.t.Errorf("contrat %s %s : pas de réponse d'erreur déclarée", method, path)
		}
		var er struct{ Code, Message, RequestID string }
		if err := json.Unmarshal(env["error"], &er); err != nil || er.Code == "" || er.Message == "" {
			e.t.Errorf("contrat %s %s : %d sans enveloppe d'erreur", method, path, status)
			return
		}
		// Un code, un statut (AX-39) : table de internal/api/errcodes.go.
		if want, ok := api.ErrorStatus(er.Code); !ok {
			e.t.Errorf("contrat %s %s : code %s absent de la table des erreurs", method, path, er.Code)
		} else if want != status {
			e.t.Errorf("contrat %s %s : code %s rendu en %d, %d dans la table", method, path, er.Code, status, want)
		}
		return
	}
	resp, ok := resps[strconv.Itoa(status)].(map[string]any)
	if !ok {
		e.t.Errorf("contrat %s %s : statut %d non déclaré", method, path, status)
		return
	}
	content, _ := resp["content"].(map[string]any)
	js, _ := content["application/json"].(map[string]any)
	if js == nil {
		return // 204 ou réponse brute
	}
	sch := js["schema"].(map[string]any)["properties"].(map[string]any)["data"].(map[string]any)
	var data any
	if raw, ok := env["data"]; ok {
		_ = json.Unmarshal(raw, &data)
	}
	for _, msg := range cs.validate(data, sch, "data") {
		e.t.Errorf("contrat %s %s (%d) : %s", method, path, status, msg)
	}
}

// validate : écarts entre la valeur JSON v et le schéma (sous-ensemble utilisé par
// openapi.go : $ref, allOf, object fermé, array, types simples, enum).
func (cs *contractSpec) validate(v any, sch map[string]any, at string) []string {
	if ref, ok := sch["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, "#/components/schemas/")
		sch = cs.doc["components"].(map[string]any)["schemas"].(map[string]any)[name].(map[string]any)
	}
	var out []string
	if variants, ok := sch["anyOf"].([]any); ok {
		for _, s := range variants {
			if len(cs.validate(v, s.(map[string]any), at)) == 0 {
				return nil
			}
		}
		return []string{fmt.Sprintf("%s : %v ne correspond à aucune variante", at, v)}
	}
	if typ, _ := sch["type"].(string); typ == "null" {
		if v != nil {
			return []string{fmt.Sprintf("%s : null attendu", at)}
		}
		return nil
	}
	if all, ok := sch["allOf"].([]any); ok {
		for _, s := range all {
			out = append(out, cs.validate(v, s.(map[string]any), at)...)
		}
	}
	if enum, ok := sch["enum"].([]any); ok && v != nil {
		found := false
		for _, e := range enum {
			found = found || e == v
		}
		if !found {
			out = append(out, fmt.Sprintf("%s : %v hors de l'énumération %v", at, v, enum))
		}
	}
	typ, _ := sch["type"].(string)
	bad := func(want string) []string {
		return append(out, fmt.Sprintf("%s : %s attendu, %T reçu (%v)", at, want, v, v))
	}
	switch typ {
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			return bad("objet")
		}
		props, _ := sch["properties"].(map[string]any)
		if req, ok := sch["required"].([]any); ok {
			for _, r := range req {
				if _, ok := m[r.(string)]; !ok {
					out = append(out, fmt.Sprintf("%s : champ obligatoire %q absent", at, r))
				}
			}
		}
		for k, val := range m {
			if ps, ok := props[k].(map[string]any); ok {
				out = append(out, cs.validate(val, ps, at+"."+k)...)
				continue
			}
			switch ap := sch["additionalProperties"].(type) {
			case bool:
				if !ap {
					out = append(out, fmt.Sprintf("%s : champ %q non déclaré", at, k))
				}
			case map[string]any:
				out = append(out, cs.validate(val, ap, at+"."+k)...)
			}
		}
	case "array":
		a, ok := v.([]any)
		if !ok {
			return bad("liste")
		}
		if items, ok := sch["items"].(map[string]any); ok {
			for i, it := range a {
				out = append(out, cs.validate(it, items, fmt.Sprintf("%s[%d]", at, i))...)
			}
		}
	case "string":
		if _, ok := v.(string); !ok {
			return bad("chaîne")
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return bad("booléen")
		}
	case "integer":
		if f, ok := v.(float64); !ok || f != math.Trunc(f) {
			return bad("entier")
		}
	case "number":
		if _, ok := v.(float64); !ok {
			return bad("nombre")
		}
	}
	return out
}

// Tout code déclaré par une route (Errors) a son statut dans la table (AX-39, AX-42).
func TestDeclaredErrorCodesKnown(t *testing.T) {
	e := newEnv(t)
	for _, rt := range e.srv.Routes() {
		for _, c := range rt.Errors {
			if _, ok := api.ErrorStatus(c); !ok && !api.IsJobErrorCode(c) {
				t.Errorf("%s %s : code %s absent de la table des erreurs", rt.Method, rt.Path, c)
			}
		}
	}
}
