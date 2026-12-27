package panel

import (
	"bufio"
	"encoding/base64"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"w3panel/internal/addrkey"
	"w3panel/internal/auth"
	"w3panel/internal/hostadmin"
	"w3panel/internal/web"
)

// BasicAuthGuard : protection du panneau par HTTP Basic Auth. Le vhost nginx du PHP
// appliquait auth_basic quand le fichier d'identifiants existait ; le panneau Go servant
// HTTPS lui-même, la règle est reprise ici : fichier absent, accès libre ; fichier présent,
// identifiants exigés ; fichier illisible, accès refusé (échec fermé).
type BasicAuthGuard struct {
	File    string
	Limiter *auth.Limiter // échecs par adresse, IPv6 par /64 (nginx n'en limitait pas)
	Now     func() time.Time

	mu       sync.Mutex
	stamp    fileStamp
	accepted map[[32]byte]bool // en-têtes déjà vérifiés pour cet état du fichier
}

// fileStamp identifie une version du fichier d'identifiants (date de modification, taille).
type fileStamp struct {
	mod  time.Time
	size int64
}

// basicAuthCacheMax : nombre d'en-têtes acceptés retenus ; au-delà, le cache est vidé.
const basicAuthCacheMax = 256

// unauthorized répond 401 avec la demande d'authentification de base.
func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
	http.Error(w, "401 Authorization Required", http.StatusUnauthorized)
}

// now renvoie l'heure courante (horloge du test si fournie).
func (g *BasicAuthGuard) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// Wrap protège next. /.well-known/ et /healthz restent
// libres ; trop d'échecs depuis une adresse : 429.
func (g *BasicAuthGuard) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known" || strings.HasPrefix(r.URL.Path, "/.well-known/") || r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		st, err := os.Stat(g.File)
		if errors.Is(err, fs.ErrNotExist) {
			next.ServeHTTP(w, r)
			return
		}
		log := web.LoggerFrom(r.Context())
		if err != nil {
			log.Error("identifiants basic auth illisibles, accès refusé", "erreur", err)
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		stamp := fileStamp{st.ModTime(), st.Size()}
		header := r.Header.Get("Authorization")
		if header == "" {
			unauthorized(w)
			return
		}
		digest := hostadmin.HeaderDigest(header)
		if g.cached(stamp, digest) {
			next.ServeHTTP(w, r)
			return
		}
		key := "basic-auth-ip:" + addrkey.Of(web.ClientIP(r.Context()))
		if g.Limiter != nil && !g.Limiter.Reserve(g.now(), auth.Key{Name: key}) { // compté avant vérification (AM-1)
			http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
			return
		}
		user, password, ok := parseBasic(header)
		if !ok {
			unauthorized(w)
			return
		}
		valid, err := g.verify(user, password)
		if err != nil {
			log.Error("identifiants basic auth illisibles, accès refusé", "erreur", err)
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		if !valid {
			unauthorized(w)
			return
		}
		if g.Limiter != nil {
			g.Limiter.Succeed(key)
		}
		g.remember(stamp, digest)
		next.ServeHTTP(w, r)
	})
}

// parseBasic décode l'en-tête « Authorization: Basic … » en identifiant et mot de passe.
func parseBasic(h string) (string, string, bool) {
	enc, ok := strings.CutPrefix(h, "Basic ")
	if !ok {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", "", false
	}
	user, password, ok := strings.Cut(string(raw), ":")
	return user, password, ok
}

// verify contrôle l'identifiant et le mot de passe contre le fichier d'identifiants.
func (g *BasicAuthGuard) verify(user, password string) (bool, error) {
	f, err := os.Open(g.File)
	if err != nil {
		return false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if hostadmin.VerifyLine(sc.Text(), user, password) {
			return true, nil
		}
	}
	return false, sc.Err()
}

// cached indique si cette empreinte a déjà été acceptée pour cette version du fichier.
func (g *BasicAuthGuard) cached(stamp fileStamp, d [32]byte) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stamp != stamp {
		g.stamp, g.accepted = stamp, map[[32]byte]bool{}
		return false
	}
	return g.accepted[d]
}

// remember retient une empreinte acceptée pour la version courante du fichier.
func (g *BasicAuthGuard) remember(stamp fileStamp, d [32]byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stamp != stamp {
		return
	}
	if len(g.accepted) >= basicAuthCacheMax {
		g.accepted = map[[32]byte]bool{}
	}
	g.accepted[d] = true
}
