package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/secret"
	"w3panel/internal/store"
	"w3panel/internal/taskstate"
)

var ctx = context.Background()

var now = time.Date(2026, 11, 13, 3, 15, 0, 0, time.UTC)

// fakeAPI : faux service (API + métadonnées) qui enregistre les appels modifiants.
type fakeAPI struct {
	mu       sync.Mutex
	srv      *httptest.Server
	token    string
	calls    []string // « MÉTHODE chemin corps »
	handlers map[string]func(w http.ResponseWriter, r *http.Request)
	fail500  int // nombre de réponses 500 à renvoyer d'abord
}

func newFake(t *testing.T, token string) *fakeAPI {
	f := &fakeAPI{token: token, handlers: map[string]func(http.ResponseWriter, *http.Request){}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		if f.fail500 > 0 {
			f.fail500--
			f.mu.Unlock()
			w.WriteHeader(500)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodGet {
			f.calls = append(f.calls, strings.TrimSpace(r.Method+" "+r.URL.RequestURI()+" "+string(body)))
		}
		f.mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Header.Get("Authorization") != "Bearer "+f.token {
			w.WriteHeader(401)
			io.WriteString(w, `{"error":{"message":"unable to authenticate"}}`)
			return
		}
		key := r.Method + " " + r.URL.Path
		if h, ok := f.handlers[key]; ok {
			h(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, "{}")
			return
		}
		w.WriteHeader(404)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAPI) on(method, path string, status int, body string) {
	f.handlers[method+" "+path] = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

func (f *fakeAPI) api(token string) API {
	return API{BaseURL: f.srv.URL + "/api", Token: token, Sleep: func(time.Duration) {}}
}

func (f *fakeAPI) meta() Metadata { return Metadata{BaseURL: f.srv.URL + "/meta"} }

func (f *fakeAPI) modifying() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func day(n int) string { return now.AddDate(0, 0, -n).Format(time.RFC3339) }

// --- Hetzner --------------------------------------------------------------------------------

func hetznerFake(t *testing.T) *fakeAPI {
	f := newFake(t, "good")
	f.on("GET", "/meta/instance-id", 200, "42\n")
	f.on("GET", "/api/servers/42", 200, `{"server":{"id":42,"name":"web1"}}`)
	img := func(id, from int, status string, created string, protected bool, size float64) string {
		return fmt.Sprintf(`{"id":%d,"type":"snapshot","status":%q,"description":"snap-%d","image_size":%v,"created":%q,"protection":{"delete":%v},"created_from":{"id":%d}}`,
			id, status, id, size, created, protected, from)
	}
	f.handlers["GET /api/images"] = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("type") != "snapshot" {
			w.WriteHeader(400)
			return
		}
		switch r.URL.Query().Get("page") {
		case "1":
			fmt.Fprintf(w, `{"images":[%s,%s,%s,%s,%s],"meta":{"pagination":{"next_page":2}}}`,
				img(1, 42, "available", day(10), false, 1234.5), img(2, 42, "available", day(1), false, 2.25),
				img(3, 42, "available", day(20), true, 1), img(4, 42, "creating", day(15), false, 0), img(5, 99, "available", day(30), false, 1))
		case "2":
			fmt.Fprintf(w, `{"images":[%s],"meta":{"pagination":{"next_page":null}}}`, img(6, 42, "available", day(8), false, 3))
		}
	}
	f.on("GET", "/api/images/5", 200, `{"image":`+img(5, 99, "available", day(30), false, 1)+`}`)
	f.on("GET", "/api/images/1", 200, `{"image":`+img(1, 42, "available", day(10), false, 1234.5)+`}`)
	return f
}

func TestHetzner(t *testing.T) {
	f := hetznerFake(t)
	bad := &Hetzner{API: f.api("bad"), Metadata: f.meta()}
	if err := bad.Check(ctx); !Unauthorized(err) {
		t.Fatalf("jeton refusé non détecté : %v", err)
	}
	h := &Hetzner{API: f.api("good"), Metadata: f.meta(), Now: func() time.Time { return now }}
	if err := h.Check(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := h.Snapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range list {
		ids = append(ids, s.ID)
	}
	// Images du serveur 42 seulement, pages suivies, plus récente d'abord.
	if strings.Join(ids, ",") != "2,6,1,4,3" || list[2].Size != "1,234.5" || !list[4].DeleteProtected {
		t.Fatalf("%v %+v", ids, list)
	}
	if s, err := h.Delete(ctx, "5"); s != nil || err != nil {
		t.Fatal("image d'un autre serveur supprimée")
	}
	if s, err := h.Delete(ctx, "../servers/42"); s != nil || err != nil {
		t.Fatal("identifiant non numérique accepté")
	}
	if s, err := h.Delete(ctx, "1"); err != nil || s == nil || s.Name != "snap-1" {
		t.Fatal(s, err)
	}
	if calls := f.modifying(); len(calls) != 1 || calls[0] != "DELETE /api/images/1" {
		t.Fatalf("%v", calls)
	}
	f.calls = nil
	if err := h.Clean(ctx, now.AddDate(0, 0, -7)); err != nil {
		t.Fatal(err)
	}
	// 1 et 6 : disponibles, plus de 7 jours ; 3 protégée, 4 en création, 5 autre serveur.
	if calls := f.modifying(); strings.Join(calls, ",") != "DELETE /api/images/6,DELETE /api/images/1" {
		t.Fatalf("rotation : %v", calls)
	}
	f.calls = nil
	name, err := h.Create(ctx, "", true)
	if err != nil || name != "web1-2026-11-13T03:15:00+00:00" {
		t.Fatal(name, err)
	}
	if calls := f.modifying(); len(calls) != 1 || !strings.HasPrefix(calls[0], `POST /api/servers/42/actions/create_image {"description":"web1-2026-11-13T03:15:00+00:00"`) {
		t.Fatalf("%v", calls)
	}
}

func TestRetryOnServerError(t *testing.T) {
	f := hetznerFake(t)
	f.fail500 = 1
	slept := time.Duration(0)
	h := &Hetzner{API: API{BaseURL: f.srv.URL + "/api", Token: "good", Sleep: func(d time.Duration) { slept += d }}, Metadata: f.meta()}
	f.fail500 = 0
	if err := h.Check(ctx); err != nil { // métadonnées lues avant la panne simulée
		t.Fatal(err)
	}
	f.fail500 = 1
	if _, err := h.Snapshots(ctx); err != nil || slept != 3*time.Second {
		t.Fatalf("reprise : %v %v", err, slept)
	}
	f.fail500 = 2
	var ae *APIError
	if _, err := h.Snapshots(ctx); !errors.As(err, &ae) || ae.Status != 500 {
		t.Fatalf("deux échecs : %v", err)
	}
}

func TestTLSVerified(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "{}") }))
	defer srv.Close()
	a := API{BaseURL: srv.URL, Sleep: func(time.Duration) {}}
	if err := a.Do(ctx, http.MethodGet, "x", nil, nil); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("certificat non vérifié : %v", err)
	}
}

// --- Vultr -----------------------------------------------------------------------------------

func TestVultr(t *testing.T) {
	f := newFake(t, "key")
	f.on("GET", "/meta/latest/meta-data/public-ipv4", 200, "203.0.113.7")
	f.handlers["GET /api/instances"] = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("main_ip") != "203.0.113.7" {
			io.WriteString(w, `{"instances":[]}`)
			return
		}
		io.WriteString(w, `{"instances":[{"id":"aaaa-1111","label":"web1"}]}`)
	}
	snap := func(id, desc, status string, created string, size int64) string {
		return fmt.Sprintf(`{"id":%q,"date_created":%q,"description":%q,"size":1,"compressed_size":%d,"status":%q}`, id, created, desc, size, status)
	}
	f.handlers["GET /api/snapshots"] = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cursor") == "" {
			fmt.Fprintf(w, `{"snapshots":[%s,%s],"meta":{"links":{"next":"c2"}}}`,
				snap("s1", "web1-aaaa-1111", "complete", day(10), 3*1024*1024*1024), snap("s2", "other-bbbb", "complete", day(30), 1))
			return
		}
		fmt.Fprintf(w, `{"snapshots":[%s],"meta":{"links":{"next":""}}}`, snap("s3", "x-aaaa-1111", "pending", day(20), 0))
	}
	f.on("GET", "/api/snapshots/s2", 200, `{"snapshot":`+snap("s2", "other-bbbb", "complete", day(30), 1)+`}`)
	v := &Vultr{API: f.api("key"), Metadata: f.meta()}
	list, err := v.Snapshots(ctx)
	if err != nil || len(list) != 2 || list[0].ID != "s1" || list[0].Size != "3 GB" || list[1].Size != "0" {
		t.Fatalf("%+v %v", list, err)
	}
	if s, _ := v.Delete(ctx, "s2"); s != nil {
		t.Fatal("instantané d'une autre instance supprimé")
	}
	name, err := v.Create(ctx, "manual", false)
	if err != nil || name != "manual-aaaa-1111" {
		t.Fatal(name, err)
	}
	if err := v.Clean(ctx, now.AddDate(0, 0, -7)); err != nil {
		t.Fatal(err)
	}
	if calls := f.modifying(); len(calls) != 2 || calls[0] != `POST /api/snapshots {"description":"manual-aaaa-1111","instance_id":"aaaa-1111"}` || calls[1] != "DELETE /api/snapshots/s1" {
		t.Fatalf("%v", calls)
	}
}

// L112 : l'instance est retrouvée par son identifiant v2 quand les métadonnées le donnent ;
// sinon par l'IPv4, et une adresse partagée par plusieurs instances est refusée.
func TestVultrInstanceLookup(t *testing.T) {
	f := newFake(t, "key")
	f.on("GET", "/meta/latest/meta-data/instance-v2-id", 200, "aaaa-1111\n")
	f.on("GET", "/meta/latest/meta-data/public-ipv4", 200, "203.0.113.7")
	f.on("GET", "/api/instances/aaaa-1111", 200, `{"instance":{"id":"aaaa-1111","label":"web1"}}`)
	f.on("GET", "/api/instances", 200, `{"instances":[{"id":"zzzz-9999","label":"autre"}]}`)
	v := &Vultr{API: f.api("key"), Metadata: f.meta()}
	if inst, err := v.instance(ctx); err != nil || inst.ID != "aaaa-1111" {
		t.Fatalf("par identifiant : %+v %v", inst, err)
	}

	f.on("GET", "/meta/latest/meta-data/instance-v2-id", 200, "../servers")
	if _, err := (&Vultr{API: f.api("key"), Metadata: f.meta()}).instance(ctx); err == nil {
		t.Fatal("identifiant invalide accepté")
	}

	delete(f.handlers, "GET /meta/latest/meta-data/instance-v2-id")
	f.on("GET", "/api/instances", 200, `{"instances":[{"id":"aaaa-1111"},{"id":"bbbb-2222"}]}`)
	if _, err := (&Vultr{API: f.api("key"), Metadata: f.meta()}).instance(ctx); err == nil || !strings.Contains(err.Error(), "plusieurs instances") {
		t.Fatalf("adresse partagée : %v", err)
	}
	f.on("GET", "/api/instances", 200, `{"instances":[{"id":"aaaa-1111","label":"web1"}]}`)
	if inst, err := (&Vultr{API: f.api("key"), Metadata: f.meta()}).instance(ctx); err != nil || inst.ID != "aaaa-1111" {
		t.Fatalf("repli par IPv4 : %+v %v", inst, err)
	}
}

// --- DigitalOcean ------------------------------------------------------------------------------

func TestDigitalOcean(t *testing.T) {
	f := newFake(t, "tok")
	f.on("GET", "/meta/id", 200, "777")
	f.on("GET", "/api/droplets/777", 200, `{"droplet":{"id":777,"name":"web1","volume_ids":["vol-1"]}}`)
	f.on("GET", "/api/volumes/vol-1", 200, `{"volume":{"id":"vol-1","name":"data"}}`)
	snap := func(id int, name string, res int, created string) string {
		return fmt.Sprintf(`{"id":"%d","name":%q,"created_at":%q,"resource_id":"%d","size_gigabytes":2.5}`, id, name, created, res)
	}
	f.handlers["GET /api/snapshots"] = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "1" {
			fmt.Fprintf(w, `{"snapshots":[%s,%s,%s],"links":{"pages":{"next":"%s/api/snapshots?page=2&per_page=200&resource_type=droplet"}}}`,
				snap(1, "web1-1-wpanel", 777, day(10)), snap(2, "manual", 777, day(10)), snap(3, "other-wpanel", 888, day(10)), f.srv.URL)
			return
		}
		fmt.Fprintf(w, `{"snapshots":[%s],"links":{}}`, snap(4, "web1-2-wpanel", 777, day(1)))
	}
	f.on("GET", "/api/volumes/vol-1/snapshots", 200, `{"snapshots":[`+snap(9, "data-x-wpanel", 0, day(9))+`,`+snap(10, "data-y-wpanel", 0, day(2))+`]}`)
	d := &DigitalOcean{API: f.api("tok"), Metadata: f.meta(), Now: func() time.Time { return now }}
	list, err := d.Snapshots(ctx)
	if err != nil || len(list) != 2 || list[0].ID != "4" || list[1].Size != "2.5" {
		t.Fatalf("%+v %v", list, err)
	}
	if s, _ := d.Delete(ctx, "3"); s != nil {
		t.Fatal("instantané d'un autre droplet supprimé")
	}
	if n, _ := d.DefaultName(ctx); n != fmt.Sprintf("web1-%d", now.Unix()) {
		t.Fatal(n)
	}
	name, err := d.Create(ctx, "manual", false)
	if err != nil || name != "manual-wpanel" {
		t.Fatal(name, err)
	}
	if err := d.Clean(ctx, now.AddDate(0, 0, -7)); err != nil {
		t.Fatal(err)
	}
	want := []string{`POST /api/droplets/777/actions {"name":"manual-wpanel","type":"snapshot"}`,
		fmt.Sprintf(`POST /api/volumes/vol-1/snapshots {"name":"data-2026-11-13-%d-wpanel"}`, now.Unix()),
		"DELETE /api/snapshots/1", "DELETE /api/snapshots/9"}
	if calls := f.modifying(); strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%v", calls)
	}
	// Lien de pagination vers un autre hôte : refusé (jeton jamais envoyé ailleurs).
	var leaked []string
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = append(leaked, r.Header.Get("Authorization"))
		io.WriteString(w, `{"snapshots":[]}`)
	}))
	defer evil.Close()
	f.handlers["GET /api/snapshots"] = func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"snapshots":[{"id":"1","name":"a-wpanel","resource_id":"777"}],"links":{"pages":{"next":"%s/steal"}}}`, evil.URL)
	}
	if _, err := d.Snapshots(ctx); err == nil || len(leaked) != 0 {
		t.Fatalf("pagination vers un autre hôte suivie : %v %v", err, leaked)
	}
}

// --- Service ---------------------------------------------------------------------------------

type stubProvider struct {
	checkErr, createErr, cleanErr error
	created                       []string
	cleanedBefore                 time.Time
}

func (s *stubProvider) Check(context.Context) error                       { return s.checkErr }
func (s *stubProvider) DefaultName(context.Context) (string, error)       { return "web1", nil }
func (s *stubProvider) Snapshots(context.Context) ([]Snapshot, error)     { return nil, nil }
func (s *stubProvider) Delete(context.Context, string) (*Snapshot, error) { return nil, nil }
func (s *stubProvider) Create(_ context.Context, name string, auto bool) (string, error) {
	s.created = append(s.created, fmt.Sprintf("%s/%v", name, auto))
	return name, s.createErr
}
func (s *stubProvider) Clean(_ context.Context, before time.Time) error {
	s.cleanedBefore = before
	return s.cleanErr
}

func serviceFixture(t *testing.T) (*Service, *store.DB) {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	return &Service{DB: db, Now: func() time.Time { return now }, Cipher: testCipher()}, db
}

func TestServiceCredentialAndAutomatic(t *testing.T) {
	svc, db := serviceFixture(t)
	stub := &stubProvider{}
	sp := SpecFor(Specs(nil), "hetzner")
	var gotCred string
	var gotUID string
	sp.New = func(c []string, uid string) Provider { gotCred, gotUID = c[0], uid; return stub }

	st, _ := svc.Load(ctx, sp)
	if st.Frequency != 12 || st.Retention != 7 || st.Automatic {
		t.Fatalf("valeurs par défaut : %+v", st)
	}
	stub.checkErr = &APIError{Status: 401}
	// Jeton bien formé refusé par l'API.
	if _, _, err := svc.SaveCredential(ctx, sp, []string{strings.Repeat("b", 64)}); !errors.Is(err, ErrInvalidCredential) {
		t.Fatal(err)
	}
	stub.checkErr = nil
	token := "9crEB30IharQZjZLa7DQEp1ktjysqYKoS24ClVZIxtrtQImooLgQImW5XOgiEmgZ"
	if _, changed, err := svc.SaveCredential(ctx, sp, []string{" " + token + " "}); err != nil || !changed || gotCred != token {
		t.Fatal(changed, err)
	}
	// Identifiant d'instance du panneau créé au premier besoin, puis stable.
	if len(gotUID) != 16 || !uidRe.MatchString(gotUID) {
		t.Fatalf("instance_uid %q", gotUID)
	}
	if again, _ := svc.InstanceUID(ctx); again != gotUID {
		t.Fatal("instance_uid régénéré")
	}
	mask := Mask(token)
	if mask != "********************mgZ" || strings.Contains(mask, token[:10]) || AuditMask(token) != "****EmgZ" {
		t.Fatalf("masques : %q %q", mask, AuditMask(token))
	}
	// Formulaire renvoyé sans modification : jeton conservé, pas d'appel à l'API.
	gotCred = ""
	if _, changed, err := svc.SaveCredential(ctx, sp, []string{mask}); err != nil || changed || gotCred != "" {
		t.Fatal(changed, err)
	}
	if _, _, err := svc.SaveCredential(ctx, sp, []string{"a\nb"}); !errors.Is(err, ErrInvalidCredential) {
		t.Fatal("caractère de contrôle accepté")
	}

	// Tâche planifiée : rien tant que les conditions ne sont pas réunies.
	if err := svc.RunAutomatic(ctx, sp, 12); err != nil || len(stub.created) != 0 {
		t.Fatal("lancée sans cloud ni activation")
	}
	db.Exec(`INSERT INTO config ("key", value) VALUES ('cloud', 'hetzner')`)
	svc.SaveAutomatic(ctx, sp, true, 6, 3)
	if err := svc.RunAutomatic(ctx, sp, 12); err != nil || len(stub.created) != 0 {
		t.Fatal("lancée pour une autre fréquence")
	}
	if err := svc.RunAutomatic(ctx, sp, 6); err != nil || strings.Join(stub.created, ",") != "/true" || !stub.cleanedBefore.Equal(now.AddDate(0, 0, -3)) {
		t.Fatalf("%v %v", stub.created, stub.cleanedBefore)
	}
	// LP-AUDIT-202 : réussite enregistrée (alerte de fraîcheur), oubliée une fois désactivée.
	if _, ok, _ := taskstate.Last(ctx, db, taskstate.CloudSnapshots); !ok {
		t.Fatal("instantané automatique réussi non enregistré")
	}
	// Création en échec : notification, pas de rotation.
	stub.createErr, stub.cleanedBefore = errors.New("quota"), time.Time{}
	if err := svc.RunAutomatic(ctx, sp, 6); !errors.Is(err, ErrFailed) || !stub.cleanedBefore.IsZero() {
		t.Fatal("rotation après un échec de création")
	}
	var subject, message string
	db.QueryRow(`SELECT subject, message FROM notification WHERE severity = 3`).Scan(&subject, &message)
	if subject != "Creating a Snapshot failed" || message != "quota" {
		t.Fatal(subject, message)
	}
	svc.SaveAutomatic(ctx, sp, false, 6, 3)
	stub.created = nil
	if svc.RunAutomatic(ctx, sp, 6); len(stub.created) != 0 {
		t.Fatal("lancée désactivée")
	}
	if _, ok, _ := taskstate.Last(ctx, db, taskstate.CloudSnapshots); ok {
		t.Fatal("suivi gardé après la désactivation")
	}
}

func TestAPIErrorMessage(t *testing.T) {
	for in, want := range map[string]string{`{"error":{"message":"bad\ntoken"}}`: "bad token", `{"message":"nope"}`: "nope", `{"error":"x"}`: "x", `<html>`: ""} {
		if got := apiMessage([]byte(in)); got != want {
			t.Errorf("%s : %q", in, got)
		}
	}
	b, _ := json.Marshal(strings.Repeat("a", 400))
	if got := apiMessage([]byte(`{"message":` + string(b) + `}`)); len(got) != 300 {
		t.Fatal(len(got))
	}
}

// Identifiant à plusieurs champs (AWS) : la clé d'accès est réaffichée, le secret masqué ;
// renvoyer le masque garde le secret enregistré même si la clé d'accès change.
func TestServiceMultiFieldCredential(t *testing.T) {
	svc, db := serviceFixture(t)
	stub := &stubProvider{}
	sp := SpecFor(Specs(nil), "aws")
	var got []string
	sp.New = func(c []string, _ string) Provider { got = c; return stub }
	secret := "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	if _, changed, err := svc.SaveCredential(ctx, sp, []string{"AKIAOLDOLDOLDOLD1", secret}); err != nil || !changed {
		t.Fatal(err)
	}
	st, _ := svc.Load(ctx, sp)
	shown := sp.Display(st)
	if shown[0] != "AKIAOLDOLDOLDOLD1" || shown[1] != "********************KEY" {
		t.Fatalf("%q", shown)
	}
	saved, changed, err := svc.SaveCredential(ctx, sp, []string{"AKIANEWNEWNEWNEW2", shown[1]})
	if err != nil || !changed || saved[1] != secret || strings.Join(got, ",") != "AKIANEWNEWNEWNEW2,"+secret {
		t.Fatal(saved, changed, err)
	}
	if _, _, err := svc.SaveCredential(ctx, sp, []string{"AKIANEW"}); !errors.Is(err, ErrInvalidCredential) {
		t.Fatal("nombre de champs non contrôlé")
	}

	// Échecs de la tâche planifiée : sujets des notifications du PHP pour AWS.
	db.Exec(`INSERT INTO config ("key", value) VALUES ('cloud', 'aws')`)
	svc.SaveAutomatic(ctx, sp, true, 3, 7)
	stub.cleanErr = errors.New("throttled")
	if err := svc.RunAutomatic(ctx, sp, 3); !errors.Is(err, ErrFailed) {
		t.Fatal(err)
	}
	var subject string
	db.QueryRow(`SELECT subject FROM notification WHERE severity = 3`).Scan(&subject)
	if subject != "Cleaning old AWS images failed" {
		t.Fatal(subject)
	}

	// Clé GCE : JSON multiligne accepté, réaffiché sans clé privée.
	gsp := SpecFor(Specs(nil), "gce")
	gsp.New = func(c []string, _ string) Provider { got = c; return stub }
	raw := serviceAccountJSON(t, testRSAKey(t), GCETokenURL)
	var pretty map[string]any
	json.Unmarshal([]byte(raw), &pretty)
	b, _ := json.MarshalIndent(pretty, "", "\t")
	if _, changed, err := svc.SaveCredential(ctx, gsp, []string{string(b)}); err != nil || !changed {
		t.Fatal(err)
	}
	gst, _ := svc.Load(ctx, gsp)
	masked := gsp.Display(gst)[0]
	if strings.Contains(masked, "PRIVATE KEY") {
		t.Fatal("clé privée réaffichée")
	}
	got = nil
	if _, changed, err := svc.SaveCredential(ctx, gsp, []string{masked}); err != nil || changed || got != nil {
		t.Fatal("masque de la clé enregistré comme clé", changed, err)
	}
}

// Forme des valeurs d'accès (24 nov. 2026) : refus avant l'appel à l'API, message du champ
// avec un exemple ; la valeur inchangée (masque) n'est pas recontrôlée.
func TestCredentialFormat(t *testing.T) {
	svc, _ := serviceFixture(t)
	called := false
	for _, tc := range []struct {
		cloud, field string
		values       []string
		msg          string
	}{
		{"hetzner", "apiToken", []string{"badtoken"}, MsgHetznerToken},
		{"vultr", "apiKey", []string{"lmu3hmca4nbz6nq3h6hyrj7l6z2xftqs87gz"}, MsgVultrKey},
		{"do", "accessToken", []string{"dop_v1_xyz"}, MsgDOToken},
		{"aws", "accessKey", []string{"AKIA", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}, MsgAWSAccessKey},
		{"aws", "secretAccessKey", []string{"AKIAIOSFODNN7EXAMPLE", "court"}, MsgAWSSecretKey},
		{"gce", "serviceAccountKeys", []string{`{"type": "authorized_user"}`}, MsgGCEServiceAccount},
	} {
		sp := SpecFor(Specs(nil), tc.cloud)
		sp.New = func([]string, string) Provider { called = true; return &stubProvider{} }
		_, _, err := svc.SaveCredential(ctx, sp, tc.values)
		var fe *CredentialFormatError
		if !errors.As(err, &fe) || fe.Field != tc.field || fe.Message != tc.msg || !strings.Contains(fe.Message, "for example") {
			t.Errorf("%s %s : %v", tc.cloud, tc.field, err)
		}
	}
	if called {
		t.Fatal("API appelée pour une valeur mal formée")
	}
	// Valeurs bien formées acceptées par le contrôle de forme.
	for cloudName, v := range map[string][]string{"hetzner": {"9crEB30IharQZjZLa7DQEp1ktjysqYKoS24ClVZIxtrtQImooLgQImW5XOgiEmgZ"},
		"vultr": {"LMU3HMCA4NBZ6NQ3H6HYRJ7L6Z2XFTQS87GZ"}, "do": {"dop_v1_" + strings.Repeat("a1", 32)}} {
		sp := SpecFor(Specs(nil), cloudName)
		sp.New = func([]string, string) Provider { return &stubProvider{} }
		if _, _, err := svc.SaveCredential(ctx, sp, v); err != nil {
			t.Errorf("%s : %v", cloudName, err)
		}
	}
}

// testCipher : chiffreur des essais (secret applicatif fixe).
func testCipher() *secret.Cipher {
	c, _ := secret.New([]byte("app-secret"))
	return c
}

// Identifiants secrets chiffrés en base, l'identifiant de clé AWS excepté (il n'est pas secret).
// Secret applicatif changé : réglages lisibles, identifiant à ressaisir, tâche planifiée en échec
// et notifiée. Secret applicatif absent : erreur, rien n'est écrit en clair.
func TestCredentialsSealed(t *testing.T) {
	s, db := serviceFixture(t)
	sp := SpecFor(Specs(func() time.Time { return now }), "aws")
	fake := &stubProvider{}
	sp.New = func([]string, string) Provider { return fake }
	key, value := "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	stored := func(k string) string {
		v, _, err := s.configValue(ctx, k)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	good := s.Cipher
	s.Cipher = nil
	if _, _, err := s.SaveCredential(ctx, sp, []string{key, value}); !errors.Is(err, secret.ErrUnavailable) || stored("aws_access_key") != "" {
		t.Fatalf("sans secret applicatif : %v", err)
	}
	s.Cipher = good
	if _, changed, err := s.SaveCredential(ctx, sp, []string{key, value}); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if stored("aws_access_key") != key || !secret.Sealed(stored("aws_secret_access_key")) {
		t.Fatalf("en base : %q %q", stored("aws_access_key"), stored("aws_secret_access_key"))
	}
	if st, err := s.Load(ctx, sp); err != nil || !st.Configured() || st.Credentials[1] != value {
		t.Fatalf("%+v %v", st, err)
	}
	if err := s.SaveAutomatic(ctx, sp, true, 24, 7); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCloud(ctx, "aws"); err != nil {
		t.Fatal(err)
	}

	s.Cipher, _ = secret.New([]byte("autre secret"))
	st, err := s.Load(ctx, sp)
	if err != nil || !st.Unreadable || st.Configured() || st.Credentials[1] != "" || !st.Automatic {
		t.Fatalf("secret changé : %+v %v", st, err)
	}
	if p, err := s.Provider(ctx, sp); p != nil || !errors.Is(err, ErrCredentialsUnreadable) {
		t.Fatalf("client : %v %v", p, err)
	}
	if err := s.RunAutomatic(ctx, sp, 24); !errors.Is(err, ErrFailed) {
		t.Fatalf("tâche planifiée : %v", err)
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM notification WHERE message = ?`, MsgCredentialsUnreadable).Scan(&n)
	if n != 1 {
		t.Fatalf("%d notification(s)", n)
	}
	if _, changed, err := s.SaveCredential(ctx, sp, []string{key, value}); err != nil || !changed {
		t.Fatalf("ressaisie : %v %v", changed, err)
	}
	if st, err := s.Load(ctx, sp); err != nil || !st.Configured() || st.Credentials[1] != value {
		t.Fatalf("après ressaisie : %+v %v", st, err)
	}
	// Valeur en clair d'une version précédente.
	db.Exec(`UPDATE config SET value = ? WHERE "key" = 'aws_secret_access_key'`, value)
	if st, err := s.Load(ctx, sp); err != nil || st.Credentials[1] != value {
		t.Fatalf("valeur en clair : %+v %v", st, err)
	}
}

// Tout champ masqué à l'affichage est un secret : il doit être chiffré en base.
func TestMaskedCredentialsAreSecret(t *testing.T) {
	for _, sp := range Specs(nil) {
		for _, c := range sp.Creds {
			if (c.Mask != nil) != c.Secret {
				t.Errorf("%s : masqué %v, chiffré %v", c.Key, c.Mask != nil, c.Secret)
			}
		}
	}
}
