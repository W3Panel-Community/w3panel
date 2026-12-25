package api

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// OpenAPI construit la spécification 3.1 à partir de la table des routes : chemins,
// portées, corps et réponses (schémas déduits des types Go par réflexion, balises json, doc
// et enum), erreurs communes. extra : routes ajoutées à la table (Server.Dynamic).
func (s *Server) OpenAPI(extra ...Route) map[string]any {
	g := &schemaGen{components: map[string]any{}}
	g.components["Error"] = map[string]any{
		"type": "object", "required": []string{"error"},
		"properties": map[string]any{
			"error": map[string]any{"type": "object", "required": []string{"code", "message", "details", "requestId"}, "properties": map[string]any{
				"code": map[string]any{"type": "string"}, "message": map[string]any{"type": "string"},
				"details": map[string]any{"type": "array", "items": map[string]any{"type": "object", "required": []string{"message"},
					"properties": map[string]any{"field": map[string]any{"type": "string"}, "message": map[string]any{"type": "string"}}}},
				"requestId": map[string]any{"type": "string", "description": "identifiant de la requête (aussi dans l'en-tête X-Request-Id)"},
			}},
		},
	}
	g.components["Pagination"] = map[string]any{
		"type": "object", "required": []string{"page", "perPage", "total", "totalPages"},
		"properties": map[string]any{"page": map[string]any{"type": "integer"}, "perPage": map[string]any{"type": "integer"},
			"total": map[string]any{"type": "integer"}, "totalPages": map[string]any{"type": "integer"}},
	}
	errResp := func(desc string) map[string]any {
		return map[string]any{"description": desc, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/Error"}}}}
	}
	paths := map[string]any{}
	tags := map[string]bool{}
	paramRe := regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)
	for _, rt := range append(slices.Clone(s.routes), extra...) {
		tags[rt.Tag] = true
		status := rt.Status
		if status == 0 {
			status = http.StatusOK
		}
		data := map[string]any{}
		if rt.Response != nil {
			data = g.schema(reflect.TypeOf(rt.Response))
		}
		metaProps := map[string]any{"message": map[string]any{"type": "string"}}
		if rt.Paginated {
			metaProps["pagination"] = map[string]any{"$ref": "#/components/schemas/Pagination"}
		}
		meta := map[string]any{"type": "object", "properties": metaProps}
		envelope := func(desc string, data map[string]any) map[string]any {
			return map[string]any{"description": desc, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
				"type": "object", "required": []string{"data", "meta"},
				"properties": map[string]any{"data": data, "meta": meta},
			}}}}
		}
		success := envelope(http.StatusText(status), data)
		if status == http.StatusNoContent {
			success = map[string]any{"description": http.StatusText(status)}
		}
		if rt.Raw {
			success = map[string]any{"description": http.StatusText(status), "content": map[string]any{rt.RawType: map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}}
		}
		op := map[string]any{
			"operationId": operationID(rt),
			"tags":        []string{rt.Tag},
			"summary":     rt.Summary,
			"security":    []map[string]any{{"bearerAuth": []string{}}},
			"responses":   map[string]any{strconv.Itoa(status): success},
		}
		for _, a := range rt.Alt {
			ad := map[string]any{}
			if a.Response != nil {
				ad = g.schema(reflect.TypeOf(a.Response))
			}
			desc := http.StatusText(a.Status)
			if a.Description != "" {
				desc += " : " + a.Description
			}
			op["responses"].(map[string]any)[strconv.Itoa(a.Status)] = envelope(desc, ad)
		}
		desc := rt.Description
		if rt.Scope != "" {
			desc = strings.TrimSpace(desc + "\n\nPortée requise : `" + rt.Scope + "`.")
			op["x-required-scope"] = rt.Scope
		}
		role := map[string]string{AccessAdmin: "administrateur", AccessManager: "gestionnaire de sites", AccessUser: "utilisateur (limité à ses sites)"}[rt.Access]
		desc = strings.TrimSpace(desc + "\n\nRôle minimal de l'utilisateur de la clé : " + role + ".")
		op["x-required-role"] = map[string]string{AccessAdmin: "admin", AccessManager: "site-manager", AccessUser: "user"}[rt.Access]
		if len(rt.Errors) > 0 {
			desc = strings.TrimSpace(desc + "\n\nCodes d'erreur : `" + strings.Join(rt.Errors, "`, `") + "`.")
		}
		if desc != "" {
			op["description"] = desc
		}
		var params []any
		for _, m := range paramRe.FindAllStringSubmatch(rt.Path, -1) {
			params = append(params, map[string]any{"name": m[1], "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
		}
		for _, q := range rt.Query {
			params = append(params, map[string]any{"name": q.Name, "in": "query", "required": q.Required, "description": q.Description, "schema": map[string]any{"type": "string"}})
		}
		if rt.Paginated {
			params = append(params,
				map[string]any{"name": "page", "in": "query", "description": "page, à partir de 1", "schema": map[string]any{"type": "integer", "minimum": 1, "default": 1}},
				map[string]any{"name": "perPage", "in": "query", "description": "éléments par page", "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": MaxPerPage, "default": DefaultPerPage}})
		}
		if rt.Method == http.MethodPost {
			params = append(params, map[string]any{"name": "Idempotency-Key", "in": "header",
				"description": "Facultatif. Une requête renvoyée avec la même clé (24 h, par clé d'API) reçoit la réponse de la première, sans que l'opération soit refaite ; même clé pour une autre requête : 422 `IDEMPOTENCY_KEY_REUSED` ; première requête en cours : 409 `IDEMPOTENCY_IN_PROGRESS`.",
				"schema":      map[string]any{"type": "string", "pattern": "^[A-Za-z0-9._:-]{1,128}$"}})
		}
		if rt.Confirm != "" {
			params = append(params, map[string]any{"name": "confirm", "in": "query", "required": true,
				"description": "Doit être égal à {" + rt.Confirm + "} (opération destructive)", "schema": map[string]any{"type": "string"}})
		}
		if len(params) > 0 {
			op["parameters"] = params
		}
		if rt.Request != nil {
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": g.schema(reflect.TypeOf(rt.Request))}}}
		}
		if rt.RequestSchema != nil {
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": rt.RequestSchema}}}
		}
		// Erreurs (G-177, AX-42) : une seule réponse « default » par route ; sa description
		// donne, par statut, les codes que la route peut rendre : communs, liés à sa forme
		// (corps, POST, liste, confirmation, tâche), puis les siens (Errors).
		op["responses"].(map[string]any)["default"] = errResp(errorCodesDoc(routeErrorCodes(rt)))
		p, _ := paths[Prefix+rt.Path].(map[string]any)
		if p == nil {
			p = map[string]any{}
			paths[Prefix+rt.Path] = p
		}
		p[strings.ToLower(rt.Method)] = op
	}
	var tagList []any
	names := make([]string, 0, len(tags))
	for t := range tags {
		names = append(names, t)
	}
	sort.Strings(names)
	for _, t := range names {
		tagList = append(tagList, map[string]any{"name": t})
	}
	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title": "W3Panel API", "version": s.Version,
			"description": "API REST d'administration de W3Panel. Authentification : `Authorization: Bearer <clé>` (clés créées dans Admin → Clés d'API du panneau ou par `w3panel-api keys create`). Essais depuis Swagger UI : bouton **Authorize**, coller la clé `lpk_…` ; les boutons « Try it out » apparaissent une fois la clé acceptée par l'API. " +
				"Réponses : `{data, meta}` en cas de succès, `{error: {code, message, details, requestId}}` en cas d'erreur. " +
				"Listes paginées : `?page=` et `?perPage=` (20 par défaut, 100 au plus), total dans `meta.pagination`. " +
				"Opérations longues : 202 avec une tâche à suivre par GET /api/v1/jobs/{id}. Opérations destructives : `?confirm=<valeur du dernier paramètre du chemin>` (sauf certificats et tâches cron).",
		},
		"servers": []any{map[string]any{"url": "/"}},
		"tags":    tagList,
		"paths":   paths,
		"components": map[string]any{"schemas": g.components, "securitySchemes": map[string]any{"bearerAuth": map[string]any{"type": "http", "scheme": "bearer",
			"description": "Clé d'API `lpk_<identifiant>_<secret>`. Dans Swagger UI, la clé est vérifiée par GET /api/v1/users/me avant d'ouvrir les essais ; elle n'est jamais enregistrée dans le navigateur."}}},
	}
}

// operationID calcule l'identifiant OpenAPI d'une route (méthode et chemin).
func operationID(rt Route) string {
	clean := strings.NewReplacer("{", "", "}", "", "-", "_").Replace(rt.Path)
	parts := strings.FieldsFunc(clean, func(r rune) bool { return r == '/' })
	return strings.ToLower(rt.Method) + "_" + strings.Join(parts, "_")
}

// schemaGen produit les schémas OpenAPI des types Go et les range dans components.
type schemaGen struct{ components map[string]any }

var (
	timeType = reflect.TypeOf(time.Time{})
	// rawType : JSON brut (résultat d'une tâche, propre à l'opération) : valeur libre, et non
	// une liste d'octets (AX-15).
	rawType = reflect.TypeOf(json.RawMessage{})
)

// schema renvoie le schéma OpenAPI d'un type Go (référence pour les structures).
func (g *schemaGen) schema(t reflect.Type) map[string]any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == timeType:
		return map[string]any{"type": "string", "format": "date-time"}
	case t == rawType:
		return map[string]any{"description": "valeur JSON propre à l'opération"}
	case t.Kind() == reflect.String:
		return map[string]any{"type": "string"}
	case t.Kind() == reflect.Bool:
		return map[string]any{"type": "boolean"}
	case t.Kind() >= reflect.Int && t.Kind() <= reflect.Uint64:
		return map[string]any{"type": "integer"}
	case t.Kind() == reflect.Float32 || t.Kind() == reflect.Float64:
		return map[string]any{"type": "number"}
	case t.Kind() == reflect.Slice || t.Kind() == reflect.Array:
		return map[string]any{"type": "array", "items": g.schema(t.Elem())}
	case t.Kind() == reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": g.schema(t.Elem())}
	case t.Kind() == reflect.Struct:
		if t.Name() == "" {
			return g.object(t)
		}
		if _, ok := g.components[t.Name()]; !ok {
			g.components[t.Name()] = map[string]any{} // réservé (types récursifs)
			g.components[t.Name()] = g.object(t)
		}
		return map[string]any{"$ref": "#/components/schemas/" + t.Name()}
	}
	return map[string]any{}
}

// object décrit une structure Go en objet OpenAPI fermé ; un champ est obligatoire s'il n'est
// ni omitempty ni un pointeur. Une structure embarquée sans nom JSON voit ses champs remontés au
// premier niveau, comme encoding/json les écrit (AX-13, audit du 22 nov. 2026).
func (g *schemaGen) object(t reflect.Type) map[string]any {
	props := map[string]any{}
	var required []string
	g.fields(t, props, &required)
	o := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		sort.Strings(required)
		o["required"] = slices.Compact(required) // champ embarqué redéfini au premier niveau
	}
	return o
}

// fields ajoute à props et required les champs JSON de la structure t.
func (g *schemaGen) fields(t reflect.Type, props map[string]any, required *[]string) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if f.Anonymous && name == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				g.fields(ft, props, required)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		sc := g.schema(f.Type)
		if d := f.Tag.Get("doc"); d != "" {
			if _, ref := sc["$ref"]; ref {
				sc = map[string]any{"allOf": []any{sc}, "description": d}
			} else {
				sc["description"] = d
			}
		}
		if e := f.Tag.Get("enum"); e != "" {
			sc["enum"] = strings.Split(e, ",")
		}
		omit := strings.Contains(opts, "omitempty")
		if f.Type.Kind() == reflect.Pointer && !omit {
			// Pointeur sans omitempty : présent, mais null quand il est vide (AX-15).
			sc = map[string]any{"anyOf": []any{sc, map[string]any{"type": "null"}}}
		}
		props[name] = sc
		if !omit && f.Type.Kind() != reflect.Pointer {
			*required = append(*required, name)
		}
	}
}

//go:embed openapi/swaggerui
var swaggerFS embed.FS

// docsIndex : page de Swagger UI, en disposition complète (barre du haut avec le choix de la
// définition, StandaloneLayout, G-176). La documentation se lit sans clé ; les essais demandent
// une clé d'API, saisie par le bouton « Authorize » de Swagger UI (G-174, G-176).
const docsIndex = `<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>W3Panel API</title><link rel="stylesheet" href="swagger-ui.css">
<style>html{box-sizing:border-box;overflow-y:scroll}*,*:before,*:after{box-sizing:inherit}body{margin:0;background:#fafafa}</style></head>
<body><div id="swagger-ui"></div><script src="swagger-ui-bundle.js"></script><script src="swagger-ui-standalone-preset.js"></script><script src="init.js"></script></body></html>
`

// docsInit : script de la page (sans script en ligne : la politique de sécurité de la page
// l'interdit), qui charge la spécification à l'adresse specURL. Sans clé acceptée, Swagger UI est
// construit sans méthode d'envoi : aucun bouton « Try it out ». La clé se saisit par le bouton
// « Authorize » : un greffon enveloppe l'action authorize de Swagger UI, contrôle la forme
// lpk_<id>_<secret>, puis vérifie la clé par GET meURL (point d'accès sans portée, sans cookie).
// Acceptée, Swagger UI est reconstruit avec les envois permis et la clé posée comme jeton ;
// refusée, l'erreur s'affiche dans la fenêtre « Authorize ». « Logout » referme les essais. La
// clé reste en mémoire dans la page : persistAuthorization faux, rien dans le stockage du
// navigateur.
func docsInit(specURL, meURL string) string {
	u, _ := json.Marshal(specURL)
	m, _ := json.Marshal(meURL)
	return `(function () {
  "use strict";
  var specURL = ` + string(u) + `, meURL = ` + string(m) + `;
  var keyRe = /^lpk_[0-9a-f]{12}_[A-Za-z0-9_-]{43}$/;
  var all = ["get", "put", "post", "delete", "patch"];
  var current = "";
  function authErr(system, message) {
    system.errActions.clear({authId: "bearerAuth"});
    system.errActions.newAuthErr({authId: "bearerAuth", source: "auth", level: "error", message: message});
  }
  var gate = function () {
    return {statePlugins: {auth: {wrapActions: {
      authorize: function (ori, system) {
        return function (payload) {
          var v = payload && payload.bearerAuth && payload.bearerAuth.value;
          var key = v ? String(v).trim() : "";
          if (key && key === current) { return ori(payload); }
          if (!keyRe.test(key)) {
            authErr(system, "Clé invalide : une clé d'API de la forme lpk_<identifiant>_<secret> est attendue.");
            return;
          }
          fetch(meURL, {headers: {"Authorization": "Bearer " + key}, credentials: "omit", cache: "no-store"})
            .then(function (r) {
              if (r.ok) {
                build(key);
              } else if (r.status === 401 || r.status === 403) {
                // Refus de l'adresse : message de l'API (adresse vue, réseau à ajouter).
                r.json().then(function (b) {
                  var e = b && b.error;
                  if (e && e.code === "IP_NOT_ALLOWED_FOR_KEY") {
                    authErr(system, "Clé valable, mais " + e.message + ".");
                  } else if (e && e.code === "API_KEY_EXPIRED") {
                    authErr(system, "Clé expirée : la régénérer dans Admin → Clés d'API.");
                  } else {
                    authErr(system, "Clé refusée par l'API (inconnue, expirée ou révoquée).");
                  }
                }, function () { authErr(system, "Clé refusée par l'API (inconnue, expirée ou révoquée)."); });
              } else {
                authErr(system, "L'API ne répond pas (HTTP " + r.status + ") : réessayer plus tard.");
              }
            }, function () { authErr(system, "L'API est injoignable : réessayer plus tard."); });
        };
      },
      logout: function (ori) {
        return function (names) {
          var r = ori(names);
          if (current) { build(""); }
          return r;
        };
      }
    }}}};
  };
  function build(key) {
    current = key;
    var ui = SwaggerUIBundle({
      urls: [{url: specURL, name: "W3Panel API v1"}], dom_id: "#swagger-ui", deepLinking: true, persistAuthorization: false,
      presets: [SwaggerUIBundle.presets.apis, SwaggerUIStandalonePreset], layout: "StandaloneLayout",
      docExpansion: "list", defaultModelRendering: "example", defaultModelsExpandDepth: 1, defaultModelExpandDepth: 1,
      validatorUrl: null, supportedSubmitMethods: key ? all : [], plugins: [gate],
      onComplete: function () { if (key) { ui.preauthorizeApiKey("bearerAuth", key); } }
    });
    window.ui = ui;
  }
  build("");
})();
`
}

// docsHandler : documentation du service, spécification sur /api/v1/openapi.json.
func docsHandler() http.Handler { return DocsHandler("/api/v1/openapi.json") }

// DocsHandler : Swagger UI 5.34.0 servi localement (aucun CDN, aucun script inline) sous
// /api/docs/, qui charge la spécification à l'adresse specURL. Le panneau s'en sert pour servir
// la documentation sur son propre port (G-172) ; l'appelant sert la spécification. La page est
// publique ; les essais demandent une clé d'API vérifiée sur Prefix/users/me (G-174).
func DocsHandler(specURL string) http.Handler {
	init := docsInit(specURL, Prefix+"/users/me")
	sub, _ := fs.Sub(swaggerFS, "openapi/swaggerui")
	files := http.StripPrefix("/api/docs/", http.FileServer(http.FS(sub)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		switch r.URL.Path {
		case "/api/docs/":
			h.Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(docsIndex))
		case "/api/docs/init.js":
			h.Set("Content-Type", "text/javascript; charset=utf-8")
			_, _ = w.Write([]byte(init))
		case "/api/docs/swagger-ui.css", "/api/docs/swagger-ui-bundle.js", "/api/docs/swagger-ui-standalone-preset.js":
			files.ServeHTTP(w, r)
		default:
			writeError(w, NotFound("NOT_FOUND", "ressource inconnue"))
		}
	})
}

// routeErrorCodes : codes d'erreur qu'une route peut rendre.
func routeErrorCodes(rt Route) []string {
	codes := []string{"UNAUTHENTICATED", "INVALID_API_KEY", "API_KEY_EXPIRED", "INSUFFICIENT_ROLE", "IP_NOT_ALLOWED_FOR_KEY",
		"KEY_USER_DISABLED", "RATE_LIMITED", "TOO_MANY_FAILED_AUTH", "INTERNAL_ERROR"}
	if rt.Scope != "" {
		codes = append(codes, "INSUFFICIENT_SCOPE")
	}
	if rt.Request != nil || rt.RequestSchema != nil {
		codes = append(codes, "INVALID_JSON", "BODY_TOO_LARGE", "UNSUPPORTED_MEDIA_TYPE", "VALIDATION_FAILED")
	}
	if rt.Method == http.MethodPost {
		codes = append(codes, "INVALID_IDEMPOTENCY_KEY", "IDEMPOTENCY_IN_PROGRESS", "IDEMPOTENCY_KEY_REUSED")
	}
	if rt.Paginated {
		codes = append(codes, "INVALID_PAGINATION")
	}
	for _, q := range rt.Query {
		switch {
		case q.Name == "sort":
			codes = append(codes, "INVALID_SORT")
		case q.Name == "confirm":
		case rt.Paginated:
			// Filtre de liste (FilterValues) ou autre paramètre (période, source…).
			codes = append(codes, "INVALID_FILTER", "INVALID_PARAMETER")
		default:
			codes = append(codes, "INVALID_PARAMETER")
		}
	}
	if rt.Confirm != "" {
		codes = append(codes, "CONFIRMATION_REQUIRED")
	}
	// Écriture sur un site ou ses bases : verrou du site (OPS-07, G-376).
	if rt.Method != http.MethodGet && (strings.Contains(rt.Path, "{site}") || strings.HasPrefix(rt.Path, "/databases")) {
		codes = append(codes, "SITE_BUSY", "SITE_NOT_FOUND")
	}
	job := rt.Status == http.StatusAccepted
	for _, a := range rt.Alt {
		job = job || a.Status == http.StatusAccepted
	}
	if job {
		codes = append(codes, "JOB_ALREADY_RUNNING", "TOO_MANY_JOBS", "SERVICE_STOPPING")
	}
	return append(codes, rt.Errors...)
}
