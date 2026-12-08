package session

import (
	"context"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/store"
)

var ctx = context.Background()

func newStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	st := NewStore(db)
	st.Now = func() time.Time { return now }
	return st, &now
}

func TestSaveLoadAndHashedID(t *testing.T) {
	st, _ := newStore(t)
	s, _ := st.New()
	s.UserID = 7
	s.MarkDirty()
	if err := st.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	got, err := st.Load(ctx, s.IDForTest())
	if err != nil || got == nil || got.UserID != 7 {
		t.Fatalf("relecture : %+v %v", got, err)
	}
	var n int
	st.DB.QueryRow("SELECT COUNT(*) FROM w3panel_session WHERE id_hash = ?", s.IDForTest()).Scan(&n)
	if n != 0 {
		t.Fatal("identifiant stocké en clair")
	}
	if g, _ := st.Load(ctx, "inconnu"); g != nil {
		t.Fatal("session inconnue chargée")
	}
}

func TestExpiry(t *testing.T) {
	st, now := newStore(t)
	s, _ := st.New()
	s.MarkDirty()
	st.Save(ctx, s)

	*now = now.Add(23 * time.Hour)
	got, _ := st.Load(ctx, s.IDForTest())
	if got == nil {
		t.Fatal("session expirée trop tôt")
	}
	st.Save(ctx, got) // dernière activité mise à jour

	// Activité régulière : l'expiration absolue (7 j) s'applique quand même.
	for i := 0; i < 7; i++ {
		*now = now.Add(23 * time.Hour)
		if got, _ = st.Load(ctx, s.IDForTest()); got != nil {
			st.Save(ctx, got)
		}
	}
	if got != nil {
		t.Fatal("expiration absolue non appliquée")
	}

	s2, _ := st.New()
	s2.MarkDirty()
	st.Save(ctx, s2)
	*now = now.Add(25 * time.Hour)
	if g, _ := st.Load(ctx, s2.IDForTest()); g != nil {
		t.Fatal("expiration d'inactivité non appliquée")
	}
}

func TestRotateInvalidatesOldID(t *testing.T) {
	st, _ := newStore(t)
	s, _ := st.New()
	s.MarkDirty()
	st.Save(ctx, s)
	old, oldToken := s.IDForTest(), s.CSRFToken("form")
	if err := st.Rotate(ctx, s); err != nil {
		t.Fatal(err)
	}
	st.Save(ctx, s)
	if g, _ := st.Load(ctx, old); g != nil {
		t.Fatal("ancien identifiant encore valide après rotation")
	}
	if s.ValidCSRF("form", oldToken) {
		t.Fatal("ancien jeton CSRF encore valide après rotation")
	}
}

func TestCSRF(t *testing.T) {
	st, _ := newStore(t)
	a, _ := st.New()
	b, _ := st.New()
	tok := a.CSRFToken("site_php")
	if !a.ValidCSRF("site_php", tok) {
		t.Fatal("jeton valide refusé")
	}
	if a.ValidCSRF("autre_formulaire", tok) || b.ValidCSRF("site_php", tok) || a.ValidCSRF("site_php", "") {
		t.Fatal("jeton accepté hors de son formulaire ou de sa session")
	}
}

func TestCleanUp(t *testing.T) {
	st, now := newStore(t)
	s, _ := st.New()
	s.MarkDirty()
	st.Save(ctx, s)
	*now = now.Add(49 * time.Hour)
	n, err := st.CleanUp(ctx, 48*time.Hour)
	if err != nil || n != 1 {
		t.Fatalf("purge : %d %v", n, err)
	}
}

func TestMiddlewareCookieFlow(t *testing.T) {
	st, _ := newStore(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /read", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", 0)))
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		Rotate(r.Context())
		s := From(r.Context())
		s.UserID = 42
		s.MarkDirty()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /whoami", func(w http.ResponseWriter, r *http.Request) {
		if From(r.Context()).UserID == 42 {
			w.Write([]byte("42"))
		}
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		Destroy(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	h := Middleware(st, true, log)(mux)

	// Une lecture sans modification ne crée ni session ni cookie.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/read", nil))
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("cookie posé sans session")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/login", nil))
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Name != HostCookieName || cookies[0].Path != "/" || cookies[0].Domain != "" {
		t.Fatalf("cookie de session : %+v", cookies)
	}

	// LP-AUDIT-201 : cookie sans __Host- (d'avant G-205, ou posé par un domaine voisin) : jamais
	// relu en HTTPS, jamais reposé sous le nouveau nom, seulement effacé.
	req0 := httptest.NewRequest("GET", "/whoami", nil)
	req0.AddCookie(&http.Cookie{Name: CookieName, Value: cookies[0].Value})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req0)
	got := map[string]*http.Cookie{}
	for _, c := range rec.Result().Cookies() {
		got[c.Name] = c
	}
	if rec.Body.String() == "42" || got[HostCookieName] != nil || got[CookieName] == nil || got[CookieName].MaxAge >= 0 {
		t.Fatalf("ancien cookie : %q %+v", rec.Body.String(), got)
	}
	// En HTTP (développement local) : nom sans préfixe (__Host- exige Secure).
	if Name(false) != CookieName || Name(true) != HostCookieName {
		t.Fatal("noms du cookie")
	}

	req := httptest.NewRequest("GET", "/whoami", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Body.String() != "42" {
		t.Fatal("session non relue")
	}

	req = httptest.NewRequest("POST", "/logout", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if c := rec.Result().Cookies(); len(c) != 1 || c[0].MaxAge >= 0 {
		t.Fatalf("cookie non effacé : %+v", c)
	}
	req = httptest.NewRequest("GET", "/whoami", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Body.String() == "42" {
		t.Fatal("session encore valide après déconnexion")
	}
}

// TestDeletedSessionNotRecreated : une requête qui a chargé la session avant sa suppression
// (déconnexion, autres sessions fermées) ne la recrée pas en l'enregistrant (audit AM-3).
func TestDeletedSessionNotRecreated(t *testing.T) {
	st, now := newStore(t)
	s, _ := st.New()
	s.UserID = 7
	s.MarkDirty()
	if err := st.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(2 * touchInterval)
	stale, err := st.Load(ctx, s.IDForTest()) // requête longue d'un voleur de cookie
	if err != nil || stale == nil {
		t.Fatal(err)
	}
	other, _ := st.New()
	if _, err := st.DestroyOthers(ctx, 7, other); err != nil { // la victime ferme les autres sessions
		t.Fatal(err)
	}
	stale.MarkDirty()
	if err := st.Save(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Load(ctx, s.IDForTest()); got != nil {
		t.Fatal("session supprimée recréée par une requête en cours")
	}
}

// countRows renvoie le nombre de sessions enregistrées en base.
func countRows(t *testing.T, st *Store) (n int) {
	t.Helper()
	if err := st.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_session`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestAnonymousSessionLivesInCookie (AM-11) : une session anonyme (jeton CSRF de
// connexion, adresse de retour) n'écrit rien en base ; son cookie scellé la restitue, un
// cookie altéré ou expiré est ignoré, et le secret applicatif la rend valable après un
// redémarrage.
func TestAnonymousSessionLivesInCookie(t *testing.T) {
	st, now := newStore(t)
	st.SetSecret([]byte("secret applicatif"))
	s, _ := st.New()
	tok := s.CSRFToken("authenticate") // rend la session neuve « à enregistrer »
	s.Values = map[string]string{"target_path": "/sites?a=1&b=2"}
	cookie, err := st.Commit(ctx, s, true)
	if err != nil || cookie == nil {
		t.Fatalf("commit : %v %v", cookie, err)
	}
	if !strings.HasPrefix(cookie.Value, anonPrefix) || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie anonyme : %+v", cookie)
	}
	if n := countRows(t, st); n != 0 {
		t.Fatalf("%d session(s) anonyme(s) en base", n)
	}
	if strings.Contains(cookie.Value, "sites") {
		t.Fatal("contenu du cookie lisible")
	}

	// Même secret, autre Store (redémarrage) : session relue, jeton toujours valide.
	restarted := NewStore(st.DB)
	restarted.Now = st.Now
	restarted.SetSecret([]byte("secret applicatif"))
	got, err := restarted.Load(ctx, cookie.Value)
	if err != nil || got == nil || !got.ValidCSRF("authenticate", tok) || got.Values["target_path"] != "/sites?a=1&b=2" {
		t.Fatalf("relecture : %+v %v", got, err)
	}
	// Autre secret, cookie altéré ou tronqué : ignorés.
	other := NewStore(st.DB)
	other.SetSecret([]byte("autre secret"))
	if g, _ := other.Load(ctx, cookie.Value); g != nil {
		t.Fatal("cookie accepté avec un autre secret")
	}
	b := []byte(cookie.Value)
	b[len(b)-5] ^= 1
	for _, v := range []string{string(b), cookie.Value[:len(cookie.Value)-3], anonPrefix, anonPrefix + "!!!", anonPrefix + strings.Repeat("A", maxAnonCookie)} {
		if g, _ := st.Load(ctx, v); g != nil {
			t.Fatalf("cookie altéré accepté : %.40s", v)
		}
	}
	// Inactivité : même règle que les sessions en base.
	*now = now.Add(st.Idle + time.Minute)
	if g, _ := st.Load(ctx, cookie.Value); g != nil {
		t.Fatal("cookie anonyme expiré accepté")
	}
}

// TestAnonymousSessionBecomesStoredOnLogin (AM-11) : à la connexion, la session passe en
// base sous un nouvel identifiant, même si le code oublie Rotate ; le cookie anonyme ne
// devient jamais un identifiant de session.
func TestAnonymousSessionBecomesStoredOnLogin(t *testing.T) {
	st, _ := newStore(t)
	for _, rotate := range []bool{true, false} {
		s, _ := st.New()
		s.CSRFToken("authenticate")
		cookie, _ := st.Commit(ctx, s, true)
		s, _ = st.Load(ctx, cookie.Value)
		if rotate {
			if err := st.Rotate(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		s.UserID = 7
		s.MarkDirty()
		stored, err := st.Commit(ctx, s, true)
		if err != nil || stored == nil || strings.HasPrefix(stored.Value, anonPrefix) || len(stored.Value) != 43 {
			t.Fatalf("rotate=%v : cookie après connexion %+v %v", rotate, stored, err)
		}
		if g, _ := st.Load(ctx, stored.Value); g == nil || g.UserID != 7 {
			t.Fatalf("rotate=%v : session connectée non relue", rotate)
		}
	}
	if n := countRows(t, st); n != 2 {
		t.Fatalf("%d sessions en base, 2 attendues", n)
	}
	// Un cookie anonyme qui prétendrait porter un utilisateur est refusé.
	s, _ := st.New()
	s.UserID = 7
	value, err := st.seal(s)
	if err != nil {
		t.Fatal(err)
	}
	if g, _ := st.Load(ctx, value); g != nil {
		t.Fatal("cookie anonyme avec utilisateur accepté")
	}
}

// TestAnonymousCookieStaysSmall (AM-11) : au-delà de la taille qu'acceptent les
// navigateurs, les valeurs puis les messages sont abandonnés, jamais le jeton CSRF.
func TestAnonymousCookieStaysSmall(t *testing.T) {
	st, _ := newStore(t)
	s, _ := st.New()
	tok := s.CSRFToken("authenticate")
	s.Values = map[string]string{"target_path": strings.Repeat("&\"<", 2048)}
	s.AddFlash("danger", strings.Repeat("é", 100))
	cookie, err := st.Commit(ctx, s, true)
	if err != nil || len(cookie.Value) > maxAnonCookie {
		t.Fatalf("cookie de %d octets : %v", len(cookie.Value), err)
	}
	g, _ := st.Load(ctx, cookie.Value)
	if g == nil || !g.ValidCSRF("authenticate", tok) || g.Values != nil || len(g.Flashes) != 1 {
		t.Fatalf("session réduite : %+v", g)
	}
}

// TestLegacyAnonymousRowReplaced (AM-11) : une session anonyme écrite en base par une
// version précédente passe dans un cookie à sa prochaine modification.
func TestLegacyAnonymousRowReplaced(t *testing.T) {
	st, _ := newStore(t)
	s, _ := st.New()
	s.MarkDirty()
	if err := st.Save(ctx, s); err != nil { // ancien comportement
		t.Fatal(err)
	}
	loaded, _ := st.Load(ctx, s.IDForTest())
	loaded.AddFlash("info", "x")
	cookie, err := st.Commit(ctx, loaded, true)
	if err != nil || cookie == nil || !strings.HasPrefix(cookie.Value, anonPrefix) {
		t.Fatalf("commit : %+v %v", cookie, err)
	}
	if n := countRows(t, st); n != 0 {
		t.Fatalf("ancienne ligne anonyme conservée (%d)", n)
	}
}

// G-352 : une connexion reprise (WebSocket) enregistre la session avant, et le middleware
// n'écrit plus rien ensuite (le serveur journalisait « WriteHeader on hijacked connection »).
func TestMiddlewareHijack(t *testing.T) {
	st, _ := newStore(t)
	var logs strings.Builder
	h := Middleware(st, false, slog.New(slog.NewTextHandler(io.Discard, nil)))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		From(r.Context()).UserID = 9
		From(r.Context()).MarkDirty()
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		buf.WriteString("HTTP/1.1 101 Switching Protocols\r\n\r\nbonjour")
		buf.Flush()
		conn.Close()
	}))
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(&logs, "", 0)
	srv.Start()
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	out, _ := io.ReadAll(conn)
	if !strings.HasPrefix(string(out), "HTTP/1.1 101") || !strings.HasSuffix(string(out), "bonjour") {
		t.Fatalf("%q", out)
	}
	time.Sleep(50 * time.Millisecond)
	if logs.Len() != 0 {
		t.Fatalf("journal du serveur : %s", logs.String())
	}
	var n int
	st.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_session`).Scan(&n)
	if n != 1 {
		t.Fatalf("session non enregistrée avant la reprise : %d", n)
	}
}
