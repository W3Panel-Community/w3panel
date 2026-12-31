package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"regexp"
)

// RequestIDHeader : identifiant de la requête, rendu dans chaque réponse du panneau et de l'API et
// écrit dans leurs journaux (attribut request_id, filtre « Request ID » de la page Logs). Celui
// qu'un client envoie est ignoré : il pourrait mêler ses requêtes à celles d'un autre.
const RequestIDHeader = "X-Request-Id"

var requestIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// ValidRequestID : forme d'un identifiant tiré par NewRequestID.
func ValidRequestID(s string) bool { return requestIDRe.MatchString(s) }

// NewRequestID tire un identifiant de requête aléatoire.
func NewRequestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// RequestID renvoie l'identifiant de la requête (vide hors du serveur web du panneau).
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(keyRequestID).(string)
	return id
}

// requestID donne son identifiant à chaque requête.
func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := NewRequestID()
		w.Header().Set(RequestIDHeader, id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyRequestID, id)))
	})
}
