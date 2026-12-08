package web

import (
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"w3panel/internal/frontend"
)

// Ressources statiques servies sous /assets/ : les images de web/public/assets et les
// fichiers produits par Vite dans build/ (noms à empreinte), intégrés par internal/frontend.

var contentTypes = map[string]string{
	".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".map": "application/json",
	".svg": "image/svg+xml", ".png": "image/png", ".gif": "image/gif", ".jpg": "image/jpeg", ".ico": "image/x-icon",
	".woff": "font/woff", ".woff2": "font/woff2", ".ttf": "font/ttf", ".otf": "font/otf", ".crt": "application/x-x509-ca-cert",
}

// startTime sert de date de modification (fichiers figés à la compilation).
var startTime = time.Now()

// assetsHandler sert GET /assets/… avec les en-têtes « expires 30d » et
// « Access-Control-Allow-Origin: * ». Le paramètre
// ?v= ajouté par asset() ne sert qu'à invalider les caches.
//
// Fichiers de build/ : nom à empreinte, donc cache d'un an et « immutable ».
// Front non compilé (frontend.ErrNotBuilt) : tout est 404 ; le panneau refuse de toute
// façon de démarrer sans ses gabarits.
func assetsHandler() http.Handler {
	sub, err := frontend.Assets()
	if err != nil {
		return http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/assets/")
		// Lecture dans le système de fichiers intégré uniquement : pas de traversée
		// possible ; « .. » et chemins non canoniques refusés par principe.
		// Fichiers cachés (.keep du dépôt) jamais servis.
		if name == "" || strings.Contains(name, "..") || path.Clean(name) != name ||
			strings.HasPrefix(name, ".") || strings.Contains(name, "/.") {
			http.NotFound(w, r)
			return
		}
		f, err := sub.Open(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || st.IsDir() {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		if ct, ok := contentTypes[path.Ext(name)]; ok {
			h.Set("Content-Type", ct)
		} else {
			h.Set("Content-Type", "application/octet-stream")
		}
		if strings.HasPrefix(name, "build/") {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "max-age=2592000")
			h.Set("Expires", time.Now().Add(30*24*time.Hour).UTC().Format(http.TimeFormat))
		}
		h.Set("Access-Control-Allow-Origin", "*")
		rs, ok := f.(io.ReadSeeker)
		if !ok {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		http.ServeContent(w, r, name, startTime, rs)
	})
}
