package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"

	"w3panel/internal/store"
)

// Clé d'idempotence (docs/doc_api.md, Conventions ; G-157 ; audit de l'API : API-16). Un client qui
// renvoie une requête POST avec le même en-tête « Idempotency-Key » (délai dépassé, double
// envoi) reçoit la réponse de la première, sans que l'opération soit refaite : pas de second
// site, pas de seconde tâche. La clé vaut pour une clé d'API, pendant IdempotencyTTL.
//
//   - même clé, même requête (méthode, chemin, corps) : réponse rejouée, en-tête
//     « Idempotent-Replayed: true » ;
//   - même clé, autre requête : 422 IDEMPOTENCY_KEY_REUSED ;
//   - première requête encore en cours : 409 IDEMPOTENCY_IN_PROGRESS ;
//   - réponse 5xx : rien n'est gardé, la requête peut être retentée.
//
// Sans l'en-tête, rien ne change.

// IdempotencyTTL : durée pendant laquelle une réponse est gardée et rejouée.
const IdempotencyTTL = 24 * time.Hour

// idempotencyKeyRe : forme d'une clé d'idempotence.
var idempotencyKeyRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Table api_idempotency : créée avec les autres tables de la base de l'API (apikey.Schema).

// captureWriter garde le code et le corps de la réponse en plus de les transmettre.
type captureWriter struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

// WriteHeader retient le premier code HTTP avant de le transmettre.
func (c *captureWriter) WriteHeader(code int) {
	if c.status == 0 {
		c.status = code
	}
	c.ResponseWriter.WriteHeader(code)
}

// Write garde le corps (les réponses de l'API sont petites) et le transmet.
func (c *captureWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	c.body.Write(b)
	return c.ResponseWriter.Write(b)
}

// Unwrap donne accès à la réponse d'origine (http.ResponseController).
func (c *captureWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// idempotent traite l'en-tête Idempotency-Key d'une requête POST authentifiée. handled : la
// réponse est déjà écrite (rejeu ou refus). Sinon la requête continue avec w2 (qui garde la
// idempotencyStale : au-delà, une requête encore « en cours » est tenue pour abandonnée ; bien
// plus long que la durée d'une requête synchrone.
const idempotencyStale = 10 * time.Minute

// réponse) et finish, à appeler à la fin pour l'enregistrer.
func (s *Server) idempotent(w http.ResponseWriter, r *http.Request, keyID string) (w2 http.ResponseWriter, finish func(), handled bool) {
	idem := r.Header.Get("Idempotency-Key")
	if idem == "" || r.Method != http.MethodPost || s.AuditDB == nil {
		return w, func() {}, false
	}
	if !idempotencyKeyRe.MatchString(idem) {
		writeError(w, BadRequest("INVALID_IDEMPOTENCY_KEY", "Idempotency-Key : 1 à 128 caractères parmi lettres, chiffres, « . », « _ », « : », « - »"))
		return w, nil, true
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeError(w, &Error{Status: http.StatusRequestEntityTooLarge, Code: "BODY_TOO_LARGE", Message: "corps limité à 1 Mio"})
		return w, nil, true
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	// Chaîne de requête comprise (AX-26) : deux POST qui ne diffèrent que par elle sont deux
	// requêtes différentes.
	sum := sha256.Sum256(append([]byte(r.Method+" "+r.URL.RequestURI()+"\n"), body...))
	fingerprint := hex.EncodeToString(sum[:])
	ctx, now := r.Context(), s.now()
	// Réponses trop anciennes retirées au passage (celle de cette clé comprise), et requêtes
	// restées « en cours » au-delà de idempotencyStale : processus arrêté net ou écriture finale
	// perdue, la clé ne reste pas bloquée 24 h (AX-26).
	if _, err := s.AuditDB.ExecContext(ctx, `DELETE FROM api_idempotency WHERE created_at < ? OR (status = 0 AND created_at < ?)`,
		store.FormatTime(now.Add(-IdempotencyTTL)), store.FormatTime(now.Add(-idempotencyStale))); err != nil {
		s.logger().Warn("api : idempotence, purge", "erreur", err)
	}
	res, err := s.AuditDB.ExecContext(ctx, `INSERT INTO api_idempotency (key_id, idem_key, fingerprint, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (key_id, idem_key) DO NOTHING`, keyID, idem, fingerprint, store.FormatTime(now))
	if err != nil {
		s.logger().Error("api : idempotence", "erreur", err)
		writeError(w, &Error{Status: 500, Code: "INTERNAL_ERROR", Message: "erreur interne"})
		return w, nil, true
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var prev string
		var status int
		var response sql.NullString
		err := s.AuditDB.QueryRowContext(ctx, `SELECT fingerprint, status, response FROM api_idempotency WHERE key_id = ? AND idem_key = ?`, keyID, idem).Scan(&prev, &status, &response)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			// Retirée entre-temps (réponse 5xx de la première requête) : au client de retenter.
			writeError(w, Conflict("IDEMPOTENCY_IN_PROGRESS", "la première requête de cette clé vient de se terminer en erreur : retenter"))
		case err != nil:
			s.logger().Error("api : idempotence", "erreur", err)
			writeError(w, &Error{Status: 500, Code: "INTERNAL_ERROR", Message: "erreur interne"})
		case prev != fingerprint:
			writeError(w, Unprocessable("IDEMPOTENCY_KEY_REUSED", "cette clé d'idempotence a déjà servi pour une autre requête", nil))
		case status == 0:
			w.Header().Set("Retry-After", "5")
			writeError(w, Conflict("IDEMPOTENCY_IN_PROGRESS", "la première requête de cette clé est encore en cours"))
		default:
			h := w.Header()
			h.Set("Content-Type", "application/json; charset=utf-8")
			h.Set("Cache-Control", "no-store")
			h.Set("Idempotent-Replayed", "true")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, response.String)
		}
		return w, nil, true
	}
	cw := &captureWriter{ResponseWriter: w}
	return cw, func() {
		// Contexte non annulé : la réponse est gardée même si le client s'est déconnecté.
		bg := context.WithoutCancel(ctx)
		if cw.status == 0 || cw.status >= 500 || transientRefusal(cw.status, cw.body.Bytes()) {
			if _, err := s.AuditDB.ExecContext(bg, `DELETE FROM api_idempotency WHERE key_id = ? AND idem_key = ?`, keyID, idem); err != nil {
				s.logger().Warn("api : idempotence", "erreur", err)
			}
			return
		}
		if _, err := s.AuditDB.ExecContext(bg, `UPDATE api_idempotency SET status = ?, response = ? WHERE key_id = ? AND idem_key = ?`,
			cw.status, cw.body.String(), keyID, idem); err != nil {
			s.logger().Warn("api : idempotence", "erreur", err)
		}
	}, false
}

// transientRefusal (G-207, AG-37) : refus passager, à rejouer plus tard avec la même clé ; il
// n'est pas gardé (il l'était 24 h, contre son Retry-After) : 429 (trop de tâches, trop de
// requêtes), 428 (confirmation attendue), 409 JOB_ALREADY_RUNNING (même opération en cours).
// Les autres 409 (conflit d'état durable) restent gardés.
func transientRefusal(status int, body []byte) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusPreconditionRequired:
		return true
	case http.StatusConflict:
		var env struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		return json.Unmarshal(body, &env) == nil && env.Error.Code == "JOB_ALREADY_RUNNING"
	}
	return false
}
