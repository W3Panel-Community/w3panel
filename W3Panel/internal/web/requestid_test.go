package web

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Un identifiant par requête, dans la réponse et dans le journal, panique comprise ; celui du client
// est ignoré.
func TestRequestID(t *testing.T) {
	var b bytes.Buffer
	h := New(Options{Log: slog.New(slog.NewTextHandler(&b, nil)), Register: func(mux *http.ServeMux) {
		mux.HandleFunc("GET /ok", func(_ http.ResponseWriter, r *http.Request) { LoggerFrom(r.Context()).Warn("dans la page") })
		mux.HandleFunc("GET /panique", func(http.ResponseWriter, *http.Request) { panic("oups") })
	}})
	seen := map[string]bool{}
	for path, lines := range map[string]int{"/ok": 2, "/panique": 1, "/absent": 1} {
		b.Reset()
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set(RequestIDHeader, "0123456789abcdef")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		id := w.Header().Get(RequestIDHeader)
		if !ValidRequestID(id) || id == "0123456789abcdef" || seen[id] {
			t.Errorf("%s : identifiant %q", path, id)
		}
		seen[id] = true
		if n := strings.Count(b.String(), "request_id="+id); n != lines {
			t.Errorf("%s : %d lignes avec l'identifiant\n%s", path, n, b.String())
		}
	}
	for _, bad := range []string{"", "0123456789ABCDEF", "0123456789abcdef0", "../../../../../x"} {
		if ValidRequestID(bad) {
			t.Errorf("%q accepté", bad)
		}
	}
}
