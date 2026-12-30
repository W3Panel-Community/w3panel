package panel

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/cloud"
	"w3panel/internal/secret"
	"w3panel/internal/system"
)

type panelStubCloud struct {
	checkErr error
	created  []string
	deleted  []string
	snaps    []cloud.Snapshot
}

func (s *panelStubCloud) Check(context.Context) error                 { return s.checkErr }
func (s *panelStubCloud) DefaultName(context.Context) (string, error) { return "web1", nil }
func (s *panelStubCloud) Snapshots(context.Context) ([]cloud.Snapshot, error) {
	return s.snaps, nil
}
func (s *panelStubCloud) Create(_ context.Context, name string, _ bool) (string, error) {
	s.created = append(s.created, name)
	return name, nil
}
func (s *panelStubCloud) Delete(_ context.Context, id string) (*cloud.Snapshot, error) {
	for _, sn := range s.snaps {
		if sn.ID == id {
			s.deleted = append(s.deleted, id)
			return &sn, nil
		}
	}
	return nil, nil
}
func (s *panelStubCloud) Clean(context.Context, time.Time) error { return nil }

func cloudEnv(t *testing.T) (*env, *panelStubCloud) {
	t.Helper()
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	e.login(t, "admin", "admin123!")
	stub := &panelStubCloud{snaps: []cloud.Snapshot{{ID: "11", Name: "web1-snap", CreatedAt: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC), Size: "2.5", Status: cloud.HetznerAvailable}}}
	specs := cloud.Specs(nil)
	for _, sp := range specs {
		sp.New = func([]string, string) cloud.Provider { return stub }
		if sp.Local() {
			sp.Dataset = func() (string, bool) { return "rpool/home", true }
			sp.NewLocal = func(system.Runner, func() time.Time) cloud.Provider { return stub }
		}
	}
	e.p.Cloud = &cloud.Service{DB: e.p.DB, Now: time.Now, Run: &system.Fake{}, Cipher: testCipher()}
	e.p.CloudSpecs = specs
	return e, stub
}

func (e *env) xhr(t *testing.T, path string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	resp, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func TestCloudPagesGuardAndSettings(t *testing.T) {
	e, stub := cloudEnv(t)
	// Fournisseur différent de celui de la machine : retour à Cloud Snapshots, où l'hébergeur se
	// choisit, y compris pour la liste chargée en arrière-plan (sans garde dans le PHP).
	for _, path := range []string{"/admin/hetzner/settings", "/admin/hetzner/snapshots", "/admin/hetzner/snapshots/load", "/admin/hetzner/snapshot/create"} {
		if resp, _ := e.get(t, path); resp.Header.Get("Location") != "/admin/cloud-snapshots" {
			t.Fatalf("%s sans garde", path)
		}
	}
	e.p.DB.Exec(`INSERT INTO config ("key", value) VALUES ('cloud', 'hetzner')`)
	if resp, _ := e.get(t, "/admin/vultr/settings"); resp.Header.Get("Location") != "/admin/cloud-snapshots" {
		t.Fatal("page Vultr ouverte sur une machine Hetzner")
	}
	_, body := e.get(t, "/admin/hetzner/settings")
	if !strings.Contains(body, `id="admin_hetzner_api_token_apiToken"`) || !strings.Contains(body, `<option value="12" selected="selected">Every Twelve Hours</option>`) {
		t.Fatal("formulaires")
	}
	post := func(body string, v url.Values) (*http.Response, string) {
		return e.postForm(t, "/admin/hetzner/settings", v)
	}
	token := "Zq81LmP0aaRT55kdLmQpWe7tYuIoPa12XcVbNm34KlJhGfDsAa98QwErTyUiEmgZ"
	stub.checkErr = errors.New("401")
	resp, out := post(body, url.Values{"admin_hetzner_api_token[_token]": {formToken(t, body, "admin_hetzner_api_token")}, "admin_hetzner_api_token[apiToken]": {token}})
	if resp.StatusCode != 200 || !strings.Contains(out, "Api Token is not valid.") {
		t.Fatal("jeton refusé non signalé")
	}
	stub.checkErr = nil
	resp, _ = post(out, url.Values{"admin_hetzner_api_token[_token]": {formToken(t, out, "admin_hetzner_api_token")}, "admin_hetzner_api_token[apiToken]": {token}})
	if resp.Header.Get("Location") != "/admin/hetzner/settings" || eventCount(e, "HETZNER_API_TOKEN_UPDATE") != 1 {
		t.Fatal("jeton non enregistré")
	}
	var data string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'HETZNER_API_TOKEN_UPDATE'`).Scan(&data)
	if strings.Contains(data, token[:10]) || !strings.Contains(data, "****EmgZ") {
		t.Fatalf("jeton dans le journal d'audit : %s", data)
	}
	_, body = e.get(t, "/admin/hetzner/settings")
	if strings.Contains(body, token[:10]) || !strings.Contains(body, `value="********************mgZ"`) {
		t.Fatal("jeton réaffiché")
	}
	// Renvoi du masque : jeton conservé, aucun nouvel événement.
	e.postForm(t, "/admin/hetzner/settings", url.Values{"admin_hetzner_api_token[_token]": {formToken(t, body, "admin_hetzner_api_token")}, "admin_hetzner_api_token[apiToken]": {"********************mgZ"}})
	if st, _ := e.p.Cloud.Load(context.Background(), cloud.SpecFor(e.p.CloudSpecs, "hetzner")); st.Credentials[0] != token || eventCount(e, "HETZNER_API_TOKEN_UPDATE") != 1 {
		t.Fatal("masque enregistré comme jeton")
	}
	_, body = e.get(t, "/admin/hetzner/settings")
	settings := func(freq string) (*http.Response, string) {
		return e.postForm(t, "/admin/hetzner/settings", url.Values{"admin_hetzner_snapshots_settings[_token]": {formToken(t, body, "admin_hetzner_snapshots_settings")},
			"admin_hetzner_snapshots_settings[automaticSnapshots]": {"1"}, "admin_hetzner_snapshots_settings[frequency]": {freq},
			"admin_hetzner_snapshots_settings[retentionPeriod]": {"3"}})
	}
	if resp, out := settings("5"); resp.StatusCode != 200 || !strings.Contains(out, "The selected choice is invalid.") {
		t.Fatal("fréquence invalide acceptée")
	}
	if resp, _ := settings("6"); resp.Header.Get("Location") != "/admin/hetzner/settings" || eventCount(e, "HETZNER_SNAPSHOTS_SETTINGS_UPDATE") != 1 {
		t.Fatal("réglages")
	}
	if st, _ := e.p.Cloud.Load(context.Background(), cloud.SpecFor(e.p.CloudSpecs, "hetzner")); !st.Automatic || st.Frequency != 6 || st.Retention != 3 {
		t.Fatalf("%+v", st)
	}
}

func TestCloudSnapshotsListCreateDelete(t *testing.T) {
	e, stub := cloudEnv(t)
	e.p.DB.Exec(`INSERT INTO config ("key", value) VALUES ('cloud', 'hetzner'), ('hetzner_api_token', 'tok')`)
	if _, body := e.get(t, "/admin/hetzner/snapshots/load"); strings.TrimSpace(body) != "[]" {
		t.Fatalf("réponse hors XMLHttpRequest : %q", body)
	}
	var data map[string]string
	if err := json.Unmarshal([]byte(e.xhr(t, "/admin/hetzner/snapshots/load")), &data); err != nil || !strings.Contains(data["snapshotsHtml"], "web1-snap") {
		t.Fatalf("liste : %v %v", data, err)
	}
	delURL, delTok := actionForm(data["snapshotsHtml"], "/admin/hetzner/snapshot/delete/11")
	if delURL == "" || delTok == "" {
		t.Fatal("bouton de suppression sans jeton")
	}
	if resp, _ := e.action(t, "/admin/hetzner/snapshot/delete/11", ""); resp.StatusCode != 403 || len(stub.deleted) != 0 {
		t.Fatal("suppression sans jeton")
	}
	e.action(t, delURL, delTok)
	if strings.Join(stub.deleted, ",") != "11" || eventCount(e, "HETZNER_SNAPSHOT_DELETE") != 1 {
		t.Fatalf("suppression : %v", stub.deleted)
	}

	_, body := e.get(t, "/admin/hetzner/snapshot/create")
	if !strings.Contains(body, `value="web1"`) {
		t.Fatal("nom proposé absent")
	}
	if _, out := e.postForm(t, "/admin/hetzner/snapshot/create", url.Values{"admin_hetzner_snapshot[_token]": {formToken(t, body, "admin_hetzner_snapshot")}, "admin_hetzner_snapshot[name]": {""}}); !strings.Contains(out, "This value should not be blank.") {
		t.Fatal("nom vide accepté")
	}
	resp, _ := e.postForm(t, "/admin/hetzner/snapshot/create", url.Values{"admin_hetzner_snapshot[_token]": {formToken(t, body, "admin_hetzner_snapshot")}, "admin_hetzner_snapshot[name]": {"before-upgrade"}})
	if resp.Header.Get("Location") != "/admin/hetzner/snapshots" || strings.Join(stub.created, ",") != "before-upgrade" || eventCount(e, "HETZNER_SNAPSHOT_CREATE") != 1 {
		t.Fatalf("création : %v", stub.created)
	}

	// Sans identifiant : retour aux réglages.
	e.p.DB.Exec(`DELETE FROM config WHERE "key" = 'hetzner_api_token'`)
	if resp, _ := e.get(t, "/admin/hetzner/snapshot/create"); resp.Header.Get("Location") != "/admin/hetzner/settings" {
		t.Fatal("création sans identifiant")
	}
}

func TestCloudProviderPagesRender(t *testing.T) {
	e, _ := cloudEnv(t)
	for _, sp := range e.p.CloudSpecs {
		e.p.DB.Exec(`DELETE FROM config WHERE "key" = 'cloud'`)
		e.p.DB.Exec(`INSERT INTO config ("key", value) VALUES ('cloud', ?)`, sp.Cloud)
		for _, path := range []string{"settings", strings.ToLower(sp.Plural())} {
			if resp, body := e.get(t, "/admin/"+sp.Cloud+"/"+path); resp.StatusCode != 200 || !strings.Contains(body, "/admin/"+sp.Cloud+"/") {
				t.Fatalf("%s %s : %d", sp.Cloud, path, resp.StatusCode)
			}
		}
		_, body := e.get(t, "/admin/"+sp.Cloud+"/settings")
		hasHour := strings.Contains(body, ">Every Hour<")
		if hasHour != (sp.Cloud != "vultr") {
			t.Fatalf("%s : fréquences", sp.Cloud)
		}
		for _, c := range sp.Creds {
			if !strings.Contains(body, `id="admin_`+sp.Cloud+`_`+snake(strings.TrimSuffix(sp.CredForm, "Form"))+`_`+c.Name+`"`) {
				t.Fatalf("%s : champ %s absent", sp.Cloud, c.Name)
			}
		}
	}
}

// AWS : vocabulaire « image » (chemins, champs, événements, clé JSON), deux champs
// d'identifiant ; GCE : clé JSON dans une zone de texte.
func TestCloudAWSAndGCEPages(t *testing.T) {
	e, stub := cloudEnv(t)
	stub.snaps[0].ID = "ami-0123456789abcdef0"
	e.p.DB.Exec(`INSERT INTO config ("key", value) VALUES ('cloud', 'aws')`)
	_, body := e.get(t, "/admin/aws/settings")
	for _, want := range []string{`id="admin_aws_access_keys_accessKey"`, `id="admin_aws_access_keys_secretAccessKey"`, `name="admin_aws_images_settings[automaticImages]"`, "Enable Automatic Images"} {
		if !strings.Contains(body, want) {
			t.Fatalf("réglages AWS : %s absent", want)
		}
	}
	secret := "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	resp, _ := e.postForm(t, "/admin/aws/settings", url.Values{"admin_aws_access_keys[_token]": {formToken(t, body, "admin_aws_access_keys")},
		"admin_aws_access_keys[accessKey]": {"AKIAEXAMPLE12345"}, "admin_aws_access_keys[secretAccessKey]": {secret}})
	if resp.Header.Get("Location") != "/admin/aws/settings" || eventCount(e, "AWS_ACCESS_KEYS_UPDATE") != 1 {
		t.Fatal("clés AWS non enregistrées")
	}
	var data string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'AWS_ACCESS_KEYS_UPDATE'`).Scan(&data)
	if strings.Contains(data, secret[:10]) || !strings.Contains(data, `"secretAccessKey":"****EKEY"`) || !strings.Contains(data, `"accessKey":"****2345"`) {
		t.Fatalf("journal d'audit : %s", data)
	}
	_, body = e.get(t, "/admin/aws/settings")
	if strings.Contains(body, secret[:10]) || !strings.Contains(body, `value="AKIAEXAMPLE12345"`) {
		t.Fatal("secret réaffiché ou clé d'accès absente")
	}
	resp, _ = e.postForm(t, "/admin/aws/settings", url.Values{"admin_aws_images_settings[_token]": {formToken(t, body, "admin_aws_images_settings")},
		"admin_aws_images_settings[automaticImages]": {"1"}, "admin_aws_images_settings[frequency]": {"24"}, "admin_aws_images_settings[retentionPeriod]": {"14"}})
	if resp.Header.Get("Location") != "/admin/aws/settings" || eventCount(e, "AWS_IMAGES_SETTINGS_UPDATE") != 1 {
		t.Fatal("réglages des images")
	}
	if st, _ := e.p.Cloud.Load(context.Background(), cloud.SpecFor(e.p.CloudSpecs, "aws")); !st.Automatic || st.Frequency != 24 || st.Retention != 14 {
		t.Fatalf("%+v", st)
	}

	var list map[string]string
	if err := json.Unmarshal([]byte(e.xhr(t, "/admin/aws/images/load")), &list); err != nil || !strings.Contains(list["imagesHtml"], "web1-snap") || !strings.Contains(list["imagesHtml"], "Available") {
		t.Fatalf("liste des images : %v %v", list, err)
	}
	delURL, delTok := actionForm(list["imagesHtml"], "/admin/aws/image/delete/ami-0123456789abcdef0")
	if delURL == "" || delTok == "" {
		t.Fatal("bouton de suppression sans jeton")
	}
	if resp, _ := e.action(t, "/admin/aws/image/delete/ami-0123456789abcdef0", ""); resp.StatusCode != 403 {
		t.Fatal("suppression sans jeton")
	}
	if resp, _ := e.action(t, delURL, delTok); resp.Header.Get("Location") != "/admin/aws/images" || eventCount(e, "AWS_IMAGE_DELETE") != 1 {
		t.Fatal("suppression")
	}
	_, body = e.get(t, "/admin/aws/image/create")
	if !strings.Contains(body, "Image Name") {
		t.Fatal("formulaire de création")
	}
	resp, _ = e.postForm(t, "/admin/aws/image/create", url.Values{"admin_aws_image[_token]": {formToken(t, body, "admin_aws_image")}, "admin_aws_image[name]": {"before-upgrade"}})
	if resp.Header.Get("Location") != "/admin/aws/images" || eventCount(e, "AWS_IMAGE_CREATE") != 1 {
		t.Fatal("création d'image")
	}
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'AWS_IMAGE_CREATE'`).Scan(&data)
	if data != `{"imageName":"before-upgrade"}` {
		t.Fatal(data)
	}

	// GCE : zone de texte, aucun contenu de clé dans le journal d'audit.
	e.p.DB.Exec(`UPDATE config SET value = 'gce' WHERE "key" = 'cloud'`)
	_, body = e.get(t, "/admin/gce/settings")
	if !strings.Contains(body, `<textarea id="admin_gce_service_account_keys_serviceAccountKeys"`) {
		t.Fatal("zone de texte de la clé GCE")
	}
	key := testServiceAccount(t)
	resp, _ = e.postForm(t, "/admin/gce/settings", url.Values{"admin_gce_service_account_keys[_token]": {formToken(t, body, "admin_gce_service_account_keys")},
		"admin_gce_service_account_keys[serviceAccountKeys]": {key}})
	if resp.Header.Get("Location") != "/admin/gce/settings" || eventCount(e, "GCE_SERVICE_ACCOUNTS_UPDATE") != 1 {
		t.Fatal("clé GCE non enregistrée")
	}
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'GCE_SERVICE_ACCOUNTS_UPDATE'`).Scan(&data)
	if strings.Contains(data, "client_email") {
		t.Fatal(data)
	}
	if err := json.Unmarshal([]byte(e.xhr(t, "/admin/gce/snapshots/load")), &list); err != nil || !strings.Contains(list["snapshotsHtml"], "2.5 GB") {
		t.Fatalf("liste GCE : %v %v", list, err)
	}
}

// ZFS Snapshot : entrée de menu active si /home est sur ZFS, grisée sinon (ext4) ; pages
// inaccessibles sans ZFS ; un instantané qui n'est pas « w3panel-… » n'est pas supprimé.
func TestZFSSnapshotMenuAndPages(t *testing.T) {
	e, stub := cloudEnv(t)
	sp := cloud.SpecFor(e.p.CloudSpecs, cloud.ZFSCloud)
	available := false
	sp.Dataset = func() (string, bool) { return "rpool/home", available }
	e.p.View.ZFSAvailable = func() bool { return available }

	// G-234 : plus d'entrée ZFS dans le menu ; carte de la page Snapshots cloud, grisée sans ZFS.
	if _, body := e.get(t, "/admin/users"); strings.Contains(body, "ZFS Snapshot") || strings.Contains(body, `href="/admin/zfs/settings"`) {
		t.Fatal("entrée ZFS encore dans le menu")
	}
	_, body := e.get(t, "/admin/cloud-snapshots")
	if !strings.Contains(body, `data-zfs-card="off" aria-disabled="true" title="ZFS is not available`) || strings.Contains(body, `href="/admin/zfs/settings"`) {
		t.Fatal("carte ZFS : grisée attendue sans ZFS")
	}
	for _, path := range []string{"/admin/zfs/settings", "/admin/zfs/snapshots", "/admin/zfs/snapshots/load", "/admin/zfs/snapshot/create"} {
		if resp, _ := e.get(t, path); resp.Header.Get("Location") != "/admin/cloud-snapshots" {
			t.Fatalf("%s accessible sans ZFS", path)
		}
	}

	available = true
	_, body = e.get(t, "/admin/cloud-snapshots")
	if !strings.Contains(body, `data-zfs-card="on"`) || !strings.Contains(body, `href="/admin/zfs/settings"`) || !strings.Contains(body, "alongside the provider") {
		t.Fatal("carte ZFS : lien attendu avec ZFS")
	}
	if resp, body := e.get(t, "/admin/zfs/settings"); resp.StatusCode != 200 || !strings.Contains(body, "<code>rpool/home</code>") || strings.Contains(body, "Api Token") ||
		!strings.Contains(body, "data-cloud-tabs") || !strings.Contains(body, "Local, on this server") || strings.Contains(body, "Provider:") {
		t.Fatalf("réglages ZFS : %d", resp.StatusCode)
	}
	stub.snaps = []cloud.Snapshot{{ID: "zfs-auto-snap_daily", Name: "zfs-auto-snap_daily", CreatedAt: time.Now(), Size: "5 GB", DeleteProtected: true},
		{ID: "w3panel-manuel", Name: "w3panel-manuel", CreatedAt: time.Now(), Size: "0 B"}}
	list := e.xhr(t, "/admin/zfs/snapshots/load")
	var zfs map[string]string
	json.Unmarshal([]byte(list), &zfs)
	if zfsURL, zfsTok := actionForm(zfs["snapshotsHtml"], "/admin/zfs/snapshot/delete/w3panel-manuel"); strings.Count(list, "/admin/zfs/snapshot/delete/") != 1 || zfsURL == "" || zfsTok == "" {
		t.Fatalf("liste ZFS : %s", list)
	}
}

// testServiceAccount : fichier JSON d'un compte de service Google bien formé (clé RSA réelle).
func testServiceAccount(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(map[string]string{"type": "service_account", "project_id": "essai", "private_key_id": "k1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "client_email": "a@essai.iam.gserviceaccount.com",
		"token_uri": "https://oauth2.googleapis.com/token"}, "", "  ")
	return string(b)
}

// Jeton chiffré en base. Secret applicatif changé : la page s'ouvre, demande de le ressaisir et
// l'enregistre de nouveau ; l'onglet Cloud Snapshots le dit non configuré.
func TestCloudCredentialUnreadable(t *testing.T) {
	e, _ := cloudEnv(t)
	token := strings.Repeat("Zq81LmP0", 8)
	send := func(body string) *http.Response {
		resp, _ := e.postForm(t, "/admin/hetzner/settings", url.Values{"admin_hetzner_api_token[_token]": {formToken(t, body, "admin_hetzner_api_token")}, "admin_hetzner_api_token[apiToken]": {token}})
		return resp
	}
	stored := func() (v string) {
		e.p.DB.QueryRow(`SELECT value FROM config WHERE "key" = 'hetzner_api_token'`).Scan(&v)
		return v
	}
	e.p.DB.Exec(`INSERT INTO config ("key", value) VALUES ('cloud', 'hetzner')`)
	_, body := e.get(t, "/admin/hetzner/settings")
	if resp := send(body); resp.Header.Get("Location") != "/admin/hetzner/settings" || !secret.Sealed(stored()) {
		t.Fatalf("jeton en base : %q", stored())
	}
	if _, body = e.get(t, "/admin/hetzner/settings"); strings.Contains(body, cloud.MsgCredentialsUnreadable) {
		t.Fatal("jeton lisible annoncé illisible")
	}
	before := stored()
	e.p.Cloud.Cipher, _ = secret.New([]byte("autre secret"))
	resp, body := e.get(t, "/admin/hetzner/settings")
	if resp.StatusCode != 200 || !strings.Contains(body, cloud.MsgCredentialsUnreadable) {
		t.Fatalf("page des réglages : %d", resp.StatusCode)
	}
	if out := e.xhr(t, "/admin/hetzner/snapshots/load"); !strings.Contains(out, "can no longer be read") {
		t.Fatalf("liste : %s", out)
	}
	if resp, _ := e.get(t, "/admin/hetzner/snapshot/create"); resp.StatusCode != 302 || resp.Header.Get("Location") != "/admin/hetzner/settings" {
		t.Fatalf("création d'un instantané : %d vers %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp := send(body); resp.Header.Get("Location") != "/admin/hetzner/settings" || stored() == before {
		t.Fatal("jeton non ressaisi")
	}
	if _, body = e.get(t, "/admin/hetzner/settings"); strings.Contains(body, cloud.MsgCredentialsUnreadable) {
		t.Fatal("toujours illisible après la ressaisie")
	}
}
