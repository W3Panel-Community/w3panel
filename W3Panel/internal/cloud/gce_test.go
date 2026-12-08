package cloud

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	gceKeyOnce sync.Once
	gceKey     *rsa.PrivateKey
)

func testRSAKey(t *testing.T) *rsa.PrivateKey {
	gceKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		gceKey = k
	})
	return gceKey
}

// serviceAccountJSON : clé au format de la console Google.
func serviceAccountJSON(t *testing.T, key *rsa.PrivateKey, tokenURI string) string {
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	b, _ := json.Marshal(map[string]string{"type": "service_account", "project_id": "proj-1", "private_key_id": "kid123",
		"private_key": pemKey, "client_email": "panel@proj-1.iam.gserviceaccount.com", "client_id": "1",
		"auth_uri": "https://accounts.google.com/o/oauth2/auth", "token_uri": tokenURI})
	return string(b)
}

type fakeGCE struct {
	mu        sync.Mutex
	srv       *httptest.Server
	pub       *rsa.PublicKey
	snapshots []map[string]any
	calls     []string // « MÉTHODE chemin corps » des appels modifiants
	tokens    int
}

func newFakeGCE(t *testing.T) *fakeGCE {
	f := &fakeGCE{pub: &testRSAKey(t).PublicKey}
	disk := func(n string) string {
		return "https://www.googleapis.com/compute/v1/projects/proj-1/zones/europe-west3-a/disks/" + n
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.HasPrefix(p, "/meta/"):
			if r.Header.Get("Metadata-Flavor") != "Google" {
				w.WriteHeader(403)
				return
			}
			v, ok := map[string]string{"project/project-id": "proj-1", "instance/zone": "projects/123/zones/europe-west3-a", "instance/name": "web-1"}[strings.TrimPrefix(p, "/meta/")]
			if !ok {
				w.WriteHeader(404)
				return
			}
			io.WriteString(w, v)
			return
		case p == "/token":
			r.ParseForm()
			if !f.validJWT(r.PostForm.Get("assertion")) || r.PostForm.Get("grant_type") != gceJWTGrantType {
				w.WriteHeader(400)
				io.WriteString(w, `{"error":"invalid_grant","error_description":"Invalid JWT Signature."}`)
				return
			}
			f.mu.Lock()
			f.tokens++
			f.mu.Unlock()
			io.WriteString(w, `{"access_token":"gtok","expires_in":3599,"token_type":"Bearer"}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer gtok" {
			w.WriteHeader(401)
			io.WriteString(w, `{"error":{"code":401,"message":"Request had invalid authentication credentials."}}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method != http.MethodGet {
			f.calls = append(f.calls, strings.TrimSpace(r.Method+" "+strings.TrimPrefix(p, "/compute/")+" "+string(body)))
			io.WriteString(w, `{"kind":"compute#operation","status":"PENDING"}`)
			return
		}
		switch p {
		case "/compute/projects/proj-1/zones/europe-west3-a/instances/web-1":
			fmt.Fprintf(w, `{"id":"555","name":"web-1","disks":[{"source":%q},{"source":%q}]}`, disk("web-1"), disk("data-1"))
		case "/compute/projects/proj-1/global/snapshots":
			// Deux pages ; un instantané d'un disque étranger.
			var items []map[string]any
			next := ""
			if r.URL.Query().Get("pageToken") == "" {
				items, next = f.snapshots[:len(f.snapshots)/2], "p2"
			} else {
				items = f.snapshots[len(f.snapshots)/2:]
			}
			b, _ := json.Marshal(map[string]any{"items": items, "nextPageToken": next})
			w.Write(b)
		default:
			w.WriteHeader(404)
			io.WriteString(w, `{"error":{"code":404,"message":"not found"}}`)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// validJWT : signature RS256 par la clé publique attendue et revendications du PHP
// (google/auth) : émetteur, audience, portée cloud-platform.
func (f *fakeGCE) validJWT(jwt string) bool {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(f.pub, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	var hdr map[string]string
	var claims map[string]any
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(h, &hdr) != nil || json.Unmarshal(c, &claims) != nil {
		return false
	}
	return hdr["alg"] == "RS256" && hdr["kid"] == "kid123" && claims["iss"] == "panel@proj-1.iam.gserviceaccount.com" &&
		claims["aud"] == GCETokenURL && claims["scope"] == gceScope && claims["exp"].(float64)-claims["iat"].(float64) == 3600
}

func gceSnap(id, disk, status string, created time.Time, labels map[string]string) map[string]any {
	return map[string]any{"id": id, "name": "snap-" + id, "diskSizeGb": "10", "status": status, "creationTimestamp": created.Format("2006-01-02T15:04:05.000-07:00"),
		"sourceDisk": "https://www.googleapis.com/compute/v1/projects/proj-1/zones/europe-west3-a/disks/" + disk, "labels": labels}
}

func (f *fakeGCE) client(t *testing.T, key *rsa.PrivateKey) *GCE {
	sa, err := ParseServiceAccount(serviceAccountJSON(t, key, GCETokenURL))
	if err != nil {
		t.Fatal(err)
	}
	return &GCE{Key: sa, InstanceUID: testUID, ComputeURL: f.srv.URL + "/compute", TokenURL: f.srv.URL + "/token",
		Metadata: Metadata{BaseURL: f.srv.URL + "/meta", Header: GCEMetadataHeader}, Sleep: func(time.Duration) {}, Now: func() time.Time { return now }}
}

func (f *fakeGCE) modifying() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func TestGCECheck(t *testing.T) {
	f := newFakeGCE(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	if err := f.client(t, other).Check(ctx); !Unauthorized(err) || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("clé refusée non détectée : %v", err)
	}
	g := f.client(t, testRSAKey(t))
	if err := g.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := g.DefaultName(ctx); err != nil || n != "web-1" {
		t.Fatal(n, err)
	}
	// Jeton d'accès réutilisé tant qu'il est valide.
	if f.tokens != 1 {
		t.Fatalf("%d échanges de jeton", f.tokens)
	}
}

func TestGCESnapshots(t *testing.T) {
	f := newFakeGCE(t)
	ours := func(typ string) map[string]string {
		return map[string]string{"created_by": "wpanel", "instance_uid": testUID, "type": typ}
	}
	f.snapshots = []map[string]any{
		gceSnap("101", "web-1", GCEReady, now.AddDate(0, 0, -10), ours(GCETypeAuto)),
		gceSnap("102", "data-1", GCEReady, now.AddDate(0, 0, -1), ours(GCETypeAuto)),
		gceSnap("103", "other-vm", GCEReady, now.AddDate(0, 0, -30), ours(GCETypeAuto)),
		gceSnap("104", "web-1", GCEReady, now.AddDate(0, 0, -20), ours(GCETypeManual)),
		// Fait hors du panneau (sans étiquettes) : jamais purgé (le PHP le purgeait).
		gceSnap("105", "web-1", GCEReady, now.AddDate(0, 0, -25), nil),
		gceSnap("106", "data-1", "CREATING", now.AddDate(0, 0, -9), ours(GCETypeAuto)),
		// Étiquettes partielles (sans created_by) : pas une création du panneau.
		gceSnap("107", "web-1", GCEReady, now.AddDate(0, 0, -12), map[string]string{"instance_uid": testUID, "type": GCETypeAuto}),
	}
	g := f.client(t, testRSAKey(t))
	list, err := g.Snapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range list {
		ids = append(ids, s.ID)
	}
	// Deux pages lues, disques de la VM seulement, plus récent d'abord.
	if strings.Join(ids, ",") != "102,106,101,107,104,105" || list[0].Size != "10" || list[0].Name != "snap-102" {
		t.Fatalf("%v %+v", ids, list)
	}

	// Création : un instantané par disque, noms distincts, étiquettes du panneau.
	n, err := g.Create(ctx, "Avant Mise à jour!", false)
	unix := now.Unix()
	if err != nil || n != fmt.Sprintf("avant-mise-jour-%d-1", unix) {
		t.Fatal(n, err)
	}
	want := []string{
		fmt.Sprintf(`POST projects/proj-1/zones/europe-west3-a/disks/web-1/createSnapshot {"labels":{"created_by":"wpanel","instance_uid":"%s","type":"manual"},"name":"avant-mise-jour-%d-1"}`, testUID, unix),
		fmt.Sprintf(`POST projects/proj-1/zones/europe-west3-a/disks/data-1/createSnapshot {"labels":{"created_by":"wpanel","instance_uid":"%s","type":"manual"},"name":"avant-mise-jour-%d-2"}`, testUID, unix),
	}
	if got := f.modifying(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("\n%s\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	f.calls = nil
	if n, err := g.Create(ctx, "", true); err != nil || n != fmt.Sprintf("web-1-%d-1", unix) || !strings.Contains(f.modifying()[0], `"type":"automated"`) {
		t.Fatal(n, err, f.modifying())
	}

	// Suppression : instantané d'un autre disque ou identifiant non numérique ignorés.
	f.calls = nil
	for _, id := range []string{"103", "999", "../x", ""} {
		if s, err := g.Delete(ctx, id); s != nil || err != nil {
			t.Fatalf("%s : %v %v", id, s, err)
		}
	}
	if s, err := g.Delete(ctx, "104"); err != nil || s == nil || s.Name != "snap-104" {
		t.Fatal(s, err)
	}
	if got := strings.Join(f.modifying(), " | "); got != "DELETE projects/proj-1/global/snapshots/snap-104" {
		t.Fatal(got)
	}

	// Rotation : automatiques du panneau, prêts, plus anciens que la limite.
	f.calls = nil
	if err := g.Clean(ctx, now.AddDate(0, 0, -7)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.modifying(), " | "); got != "DELETE projects/proj-1/global/snapshots/snap-101" {
		t.Fatal(got)
	}
}

func TestGCESnapshotName(t *testing.T) {
	ts := fmt.Sprint(now.Unix())
	for _, c := range []struct {
		base        string
		disk, disks int
		want        string
	}{
		{"web-1", 0, 1, "web-1-" + ts},
		{"Web 1", 1, 2, "web-1-" + ts + "-2"},
		{"123abc", 0, 1, "snapshot-123abc-" + ts},
		{"", 0, 1, "snapshot-" + ts},
		{"--", 0, 1, "snapshot-" + ts},
		// Base raccourcie : l'horodatage reste entier, 63 caractères au plus.
		{strings.Repeat("a", 80), 0, 1, strings.Repeat("a", 52) + "-" + ts},
		{strings.Repeat("ab-", 30), 0, 3, strings.Repeat("ab-", 16) + "ab-" + ts + "-1"},
	} {
		got := GCESnapshotName(c.base, now.Unix(), c.disk, c.disks)
		if got != c.want || len(got) > 63 || !gceNameRe.MatchString(got) {
			t.Errorf("%q : %q (%d), attendu %q", c.base, got, len(got), c.want)
		}
	}
}

var gceNameRe = regexp.MustCompile(`^[a-z]([-a-z0-9]*[a-z0-9])?$`)

func TestParseServiceAccount(t *testing.T) {
	key := testRSAKey(t)
	good := serviceAccountJSON(t, key, GCETokenURL)
	sa, err := ParseServiceAccount(good)
	if err != nil || sa.Email != "panel@proj-1.iam.gserviceaccount.com" || sa.KeyID != "kid123" {
		t.Fatal(sa, err)
	}
	// Clé PKCS#1 acceptée aussi.
	var m map[string]string
	json.Unmarshal([]byte(good), &m)
	m["private_key"] = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	b, _ := json.Marshal(m)
	if _, err := ParseServiceAccount(string(b)); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"JSON":      "{",
		"type":      strings.Replace(good, `"service_account"`, `"authorized_user"`, 1),
		"PEM":       strings.Replace(good, "-----BEGIN PRIVATE KEY-----", "x", 1),
		"token_uri": serviceAccountJSON(t, key, "https://evil.example.com/token"),
	} {
		if _, err := ParseServiceAccount(raw); err == nil {
			t.Errorf("%s : clé acceptée", name)
		}
	}
	masked := MaskServiceAccount(good)
	if strings.Contains(masked, "PRIVATE KEY") || strings.Contains(masked, "kid123") || !strings.Contains(masked, `"client_email": "panel@proj-1.iam.gserviceaccount.com"`) {
		t.Fatal(masked)
	}
	// Identifiant de clé assez long : ses 3 derniers caractères seulement.
	long := strings.Replace(good, `"kid123"`, `"079ff00946151a15e54969bee627d4697356c8f2"`, 1)
	if m := MaskServiceAccount(long); !strings.Contains(m, `"private_key_id": "********************8f2"`) || strings.Contains(m, "079ff") {
		t.Fatal(m)
	}
	if MaskServiceAccount("pas du JSON") != "" {
		t.Fatal("masque d'une clé illisible")
	}
}
