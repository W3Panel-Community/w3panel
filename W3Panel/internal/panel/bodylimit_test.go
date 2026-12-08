package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/session"
)

// sessionData renvoie le contenu de toutes les sessions enregistrées en base, plus celui de
// la session du navigateur de test (cookie scellé d'une session anonyme, AM-11).
func sessionData(t *testing.T, e *env) string {
	t.Helper()
	rows, err := e.p.DB.Query(`SELECT data FROM w3panel_session`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var all strings.Builder
	for rows.Next() {
		var d string
		rows.Scan(&d)
		all.WriteString(d)
	}
	u, _ := url.Parse(e.srv.URL)
	for _, c := range e.c.Jar.Cookies(u) {
		if c.Name != session.CookieName {
			continue
		}
		s, err := e.p.Sessions.Load(context.Background(), c.Value)
		if err != nil {
			t.Fatal(err)
		}
		if s != nil {
			b, _ := json.Marshal(s.Data)
			all.Write(b)
		}
	}
	return all.String()
}

// TestLoginRejectsMultipartBeforeAuth : un formulaire de connexion en multipart n'est pas
// analysé (aucun fichier temporaire avant authentification) ; il est traité comme un envoi
// sans jeton (audit AE-3).
func TestLoginRejectsMultipartBeforeAuth(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	_, page := e.get(t, "/login")
	tok := regexp.MustCompile(`name="_csrf_token" value="([^"]+)"`).FindStringSubmatch(page)[1]
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("_csrf_token", tok) // jeton valide : seul le format multipart doit faire refuser
	mw.WriteField("userName", "admin")
	mw.WriteField("password", "admin123!")
	fw, _ := mw.CreateFormFile("upload", "big.bin")
	fw.Write(bytes.Repeat([]byte("x"), 1<<20))
	mw.Close()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/login", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Location") != "/login" {
		t.Fatalf("connexion multipart : %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// TestLoginKeepsBoundedUserName : le nom saisi n'est gardé en session qu'après le contrôle
// CSRF, et tronqué ; une adresse trop longue n'est pas gardée comme cible (audit AE-4).
func TestLoginKeepsBoundedUserName(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	long := strings.Repeat("n", 5000)
	e.post(t, "/login", url.Values{"userName": {long}, "password": {"x"}, "_csrf_token": {"faux"}})
	if strings.Contains(sessionData(t, e), "nnnnnnnnnn") {
		t.Fatal("nom gardé en session sans jeton CSRF valide")
	}
	_, body := e.get(t, "/login")
	tok := regexp.MustCompile(`name="_csrf_token" value="([^"]+)"`).FindStringSubmatch(body)
	if tok == nil {
		t.Fatal("jeton de connexion absent")
	}
	e.post(t, "/login", url.Values{"userName": {long}, "password": {"x"}, "_csrf_token": {tok[1]}})
	data := sessionData(t, e)
	if !strings.Contains(data, strings.Repeat("n", maxUserNameKept)) || strings.Contains(data, strings.Repeat("n", maxUserNameKept+1)) {
		t.Fatal("nom non tronqué à maxUserNameKept")
	}
	e.get(t, "/sites?"+strings.Repeat("q", maxTargetPath))
	if strings.Contains(sessionData(t, e), "qqqqqqqqqq") {
		t.Fatal("adresse trop longue gardée comme cible")
	}
}

// TestBodyLimit : un corps plus grand que maxBody n'est pas lu (audit AE-3).
func TestBodyLimit(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	_, body := e.get(t, "/login")
	tok := regexp.MustCompile(`name="_csrf_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	v := url.Values{"userName": {"admin"}, "password": {"admin123!"}, "_csrf_token": {tok}, "pad": {strings.Repeat("p", maxBody)}}
	if resp := e.post(t, "/login", v); resp.Header.Get("Location") != "/login" {
		t.Fatalf("corps de %d octets accepté : %q", len(v.Encode()), resp.Header.Get("Location"))
	}
}

// TestFileManagerTransfersBounded : au plus deux transferts du gestionnaire de fichiers en
// même temps ; les suivants attendent une place (audit AM-7).
func TestFileManagerTransfersBounded(t *testing.T) {
	var releases []func()
	for i := 0; i < cap(fileManagerSlots); i++ {
		release, ok := acquireTransfer(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
		if !ok {
			t.Fatalf("place %d refusée", i)
		}
		releases = append(releases, release)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, ok := acquireTransfer(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil).WithContext(ctx)); ok {
		t.Fatal("troisième transfert accepté")
	}
	for _, r := range releases {
		r()
	}
	release, ok := acquireTransfer(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if !ok {
		t.Fatal("place libérée non disponible")
	}
	release()
}

// TestLongOperationOutlivesWriteTimeout : une opération longue (création de site…) répond
// même au-delà du délai d'écriture général du serveur (audit AM-6).
func TestLongOperationOutlivesWriteTimeout(t *testing.T) {
	for _, extend := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if extend {
				extendForLongOperation(w)
			}
			time.Sleep(300 * time.Millisecond)
			w.Write([]byte("fini"))
		}))
		srv.Config.WriteTimeout = 100 * time.Millisecond
		srv.Start()
		resp, err := srv.Client().Get(srv.URL)
		got := ""
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			got = string(b)
		}
		srv.Close()
		if extend && got != "fini" {
			t.Fatalf("réponse perdue malgré le délai allongé : %v %q", err, got)
		}
		if !extend && got == "fini" {
			t.Fatal("le délai d'écriture du serveur d'essai n'est pas appliqué : test sans valeur")
		}
	}
}

// G-206 (AG-09) : une place de transfert par compte du panneau (429 pour un second transfert du
// même compte, sans prendre de place du serveur) ; un autre compte en obtient une ; libérée, la
// place du compte se reprend.
func TestFileManagerOneTransferPerAccount(t *testing.T) {
	as := func(id int64) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		return r.WithContext(context.WithValue(r.Context(), keyUser, &account.User{ID: id}))
	}
	release, ok := acquireTransfer(httptest.NewRecorder(), as(7))
	if !ok {
		t.Fatal("première place refusée")
	}
	rec := httptest.NewRecorder()
	if _, ok := acquireTransfer(rec, as(7)); ok || rec.Code != http.StatusTooManyRequests || len(fileManagerSlots) != 1 {
		t.Fatalf("second transfert du même compte : %v %d, places prises %d", ok, rec.Code, len(fileManagerSlots))
	}
	other, ok := acquireTransfer(httptest.NewRecorder(), as(8))
	if !ok {
		t.Fatal("autre compte refusé")
	}
	other()
	release()
	again, ok := acquireTransfer(httptest.NewRecorder(), as(7))
	if !ok {
		t.Fatal("place du compte non libérée")
	}
	again()
}

// G-206 (AG-09) : un envoi qui ne reçoit plus rien est coupé au bout du délai d'inactivité
// (idleReader), au lieu de garder sa place jusqu'au délai des transferts.
func TestFileManagerUploadIdleTimeout(t *testing.T) {
	got := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := &idleReader{r: r.Body, rc: http.NewResponseController(w), idle: 200 * time.Millisecond, end: time.Now().Add(time.Hour)}
		_, err := io.Copy(io.Discard, body)
		got <- err
	}))
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\ndébut")
	select {
	case err := <-got:
		if err == nil {
			t.Fatal("envoi muet lu jusqu'au bout")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("envoi muet non coupé")
	}
}
