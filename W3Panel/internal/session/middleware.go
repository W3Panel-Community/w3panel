package session

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
)

// ctxKey est la clé de contexte de la session.
type ctxKey struct{}

// handle relie une session à une requête.
type handle struct {
	st        *Store
	s         *Session
	destroyed bool
	secure    bool
}

// From renvoie la session de la requête (jamais nil sous Middleware, nil hors de lui).
func From(ctx context.Context) *Session {
	if h, ok := ctx.Value(ctxKey{}).(*handle); ok {
		return h.s
	}
	return nil
}

// Rotate change l'identifiant de la session de la requête (panique hors de Middleware).
func Rotate(ctx context.Context) error {
	h := ctx.Value(ctxKey{}).(*handle)
	return h.st.Rotate(ctx, h.s)
}

// Destroy supprime la session de la requête et efface le cookie (panique hors de
// Middleware).
func Destroy(ctx context.Context) error {
	h := ctx.Value(ctxKey{}).(*handle)
	h.destroyed = true
	return h.st.Destroy(ctx, h.s)
}

// Middleware charge la session du cookie (ou en prépare une nouvelle) et l'enregistre
// avant l'envoi des en-têtes de réponse. secure : cookie réservé à HTTPS.
func Middleware(st *Store, secure bool, log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var s *Session
			c, err := r.Cookie(Name(secure))
			// Ancien cookie sans préfixe __Host- (avant G-205) : plus jamais lu en HTTPS
			// (LP-AUDIT-201), seulement effacé. Un domaine voisin du panneau (le site d'un client
			// sur le même domaine enregistrable) pouvait le poser et faire entrer un
			// administrateur dans une session choisie ; la migration de G-205 (0.6.5) est passée.
			legacy := false
			if secure {
				_, lerr := r.Cookie(CookieName)
				legacy = lerr == nil
			}
			if err == nil {
				loaded, err := st.Load(r.Context(), c.Value)
				if err != nil {
					log.Error("session", "erreur", err)
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				s = loaded
			}
			if s == nil {
				fresh, err := st.New()
				if err != nil {
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				s = fresh
			}
			h := &handle{st: st, s: s, secure: secure}
			cw := &commitWriter{ResponseWriter: w, commit: func() bool {
				if legacy {
					http.SetCookie(w, legacyCookie(""))
				}
				if h.destroyed {
					http.SetCookie(w, ExpiredCookie(secure))
					return true
				}
				cookie, err := st.Commit(r.Context(), h.s, secure)
				if err != nil {
					log.Error("session", "erreur", err)
					return false
				}
				if cookie != nil { // première écriture, ou session anonyme modifiée
					http.SetCookie(w, cookie)
				}
				return true
			}}
			next.ServeHTTP(cw, r.WithContext(context.WithValue(r.Context(), ctxKey{}, h)))
			if !cw.done { // réponse vide : enregistrer quand même
				cw.WriteHeader(http.StatusOK)
			}
		})
	}
}

// commitWriter exécute commit juste avant l'envoi des en-têtes.
type commitWriter struct {
	http.ResponseWriter
	commit func() bool
	done   bool
}

// WriteHeader enregistre la session avant le premier envoi des en-têtes ; si
// l'enregistrement échoue, la réponse part en 500 à la place de code.
func (c *commitWriter) WriteHeader(code int) {
	if !c.done {
		c.done = true
		if !c.commit() {
			c.ResponseWriter.WriteHeader(http.StatusInternalServerError)
			return
		}
	}
	c.ResponseWriter.WriteHeader(code)
}

// Write enregistre la session avant le premier envoi du corps.
func (c *commitWriter) Write(b []byte) (int, error) {
	if !c.done {
		c.WriteHeader(http.StatusOK)
	}
	return c.ResponseWriter.Write(b)
}

// Unwrap donne accès à la réponse d'origine.
func (c *commitWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// Hijack reprend la connexion (WebSocket de la console, G-352). La session est enregistrée
// d'abord, comme avant un envoi d'en-têtes ; plus rien n'est écrit ensuite (sans cela, la fin du
// middleware écrivait un code sur la connexion reprise).
func (c *commitWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if !c.done {
		c.done = true
		if !c.commit() {
			return nil, nil, errors.New("session : enregistrement impossible avant la reprise de la connexion")
		}
	}
	return http.NewResponseController(c.ResponseWriter).Hijack()
}
