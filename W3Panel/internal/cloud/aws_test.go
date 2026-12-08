package cloud

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const testUID = "0123456789abcdef"

// fakeEC2 : métadonnées IMDSv2 et API EC2. Les requêtes sont re-signées avec la clé connue :
// une signature différente (mauvaise clé secrète) est refusée comme par AWS.
type fakeEC2 struct {
	mu      sync.Mutex
	srv     *httptest.Server
	region  string
	calls   []url.Values // actions modifiantes
	images  []string     // <item> de DescribeImages
	pages   int          // DescribeImages coupé en pages de cette taille (0 : une page)
	noToken bool         // IMDSv1 seulement : jeton refusé
}

func ec2Img(id, uid, typ, state string, created time.Time, snaps ...string) string {
	var bdm strings.Builder
	for _, s := range snaps {
		fmt.Fprintf(&bdm, `<item><deviceName>/dev/xvda</deviceName><ebs><snapshotId>%s</snapshotId></ebs></item>`, s)
	}
	tags := ""
	if uid != "" {
		tags = fmt.Sprintf(`<item><key>InstanceUid</key><value>%s</value></item><item><key>Type</key><value>%s</value></item>`, uid, typ)
	}
	return fmt.Sprintf(`<item><imageId>%s</imageId><imageState>%s</imageState><name>name-%s</name><description/><creationDate>%s</creationDate><blockDeviceMapping>%s</blockDeviceMapping><tagSet>%s</tagSet></item>`,
		id, state, id, created.Format("2006-01-02T15:04:05.000Z"), bdm.String(), tags)
}

func newFakeEC2(t *testing.T) *fakeEC2 {
	f := &fakeEC2{region: "eu-west-3"}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/meta/latest/api/token":
			if r.Method != http.MethodPut || r.Header.Get("X-Aws-Ec2-Metadata-Token-Ttl-Seconds") != "21600" || f.noToken {
				w.WriteHeader(403)
				return
			}
			io.WriteString(w, "imds-token")
			return
		case r.URL.Path == "/meta/latest/dynamic/instance-identity/document":
			if r.Header.Get("X-Aws-Ec2-Metadata-Token") != "imds-token" {
				w.WriteHeader(401)
				return
			}
			fmt.Fprintf(w, `{"instanceId":"i-0abc12345def67890","region":%q,"instanceType":"t3.small"}`, f.region)
			return
		}
		body, _ := io.ReadAll(r.Body)
		// Signature recalculée avec la bonne clé et la date reçue.
		date, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
		chk, _ := http.NewRequest(r.Method, f.srv.URL+r.URL.Path, strings.NewReader(string(body)))
		chk.Header.Set("Content-Type", r.Header.Get("Content-Type"))
		SignV4(chk, body, exampleAccessKey, exampleSecretKey, f.region, "ec2", date)
		if chk.Header.Get("Authorization") != r.Header.Get("Authorization") {
			w.WriteHeader(401)
			io.WriteString(w, `<?xml version="1.0"?><Response><Errors><Error><Code>AuthFailure</Code><Message>AWS was not able to validate the provided access credentials</Message></Error></Errors><RequestID>x</RequestID></Response>`)
			return
		}
		q, _ := url.ParseQuery(string(body))
		if q.Get("Version") != ec2APIVersion {
			w.WriteHeader(400)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch q.Get("Action") {
		case "DescribeInstances":
			if q.Get("InstanceId.1") != "i-0abc12345def67890" {
				w.WriteHeader(400)
				return
			}
			io.WriteString(w, `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-0abc12345def67890</instanceId><tagSet><item><key>env</key><value>prod</value></item><item><key>Name</key><value>Web-1</value></item></tagSet></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`)
		case "DescribeImages":
			if q.Get("Owner.1") != "self" {
				w.WriteHeader(400)
				return
			}
			items := f.images
			if id := q.Get("ImageId.1"); id != "" {
				items = nil
				for _, it := range f.images {
					if strings.Contains(it, "<imageId>"+id+"<") {
						items = append(items, it)
					}
				}
				if items == nil {
					w.WriteHeader(400)
					io.WriteString(w, `<Response><Errors><Error><Code>InvalidAMIID.NotFound</Code><Message>not found</Message></Error></Errors></Response>`)
					return
				}
			} else if q.Get("Filter.1.Name") != "tag:InstanceUid" || q.Get("Filter.1.Value.1") != testUID {
				w.WriteHeader(400)
				return
			}
			next := ""
			if f.pages > 0 {
				start := 0
				fmt.Sscan(q.Get("NextToken"), &start)
				end := min(start+f.pages, len(items))
				if end < len(items) {
					next = fmt.Sprint(end)
				}
				items = items[start:end]
			}
			fmt.Fprintf(w, `<DescribeImagesResponse><imagesSet>%s</imagesSet><nextToken>%s</nextToken></DescribeImagesResponse>`, strings.Join(items, ""), next)
		case "CreateImage", "DeregisterImage", "DeleteSnapshot":
			f.calls = append(f.calls, q)
			io.WriteString(w, `<Response><imageId>ami-0new00000000000a</imageId><return>true</return></Response>`)
		default:
			w.WriteHeader(400)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeEC2) client(secret string) *AWS {
	return &AWS{AccessKey: exampleAccessKey, SecretKey: secret, InstanceUID: testUID, Endpoint: f.srv.URL + "/",
		Metadata: Metadata{BaseURL: f.srv.URL + "/meta"}, Sleep: func(time.Duration) {}, Now: func() time.Time { return now }}
}

// actions : résumé des appels modifiants (« Action:clé=valeur… » des paramètres utiles).
func (f *fakeEC2) actions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, q := range f.calls {
		var keys []string
		for k := range q {
			if k != "Action" && k != "Version" {
				keys = append(keys, k+"="+q.Get(k))
			}
		}
		sort.Strings(keys)
		out = append(out, q.Get("Action")+":"+strings.Join(keys, ","))
	}
	return out
}

func TestAWSCheckAndDefaultName(t *testing.T) {
	f := newFakeEC2(t)
	if err := f.client("wrong-secret").Check(ctx); !Unauthorized(err) || !strings.Contains(err.Error(), "AuthFailure") {
		t.Fatalf("clé refusée non détectée : %v", err)
	}
	a := f.client(exampleSecretKey)
	if err := a.Check(ctx); err != nil {
		t.Fatal(err)
	}
	// Nom de l'instance en minuscules, horodatage Unix (DescribeInstances + étiquette Name).
	if n, err := a.DefaultName(ctx); err != nil || n != fmt.Sprintf("web-1_wpanel_%d", now.Unix()) {
		t.Fatal(n, err)
	}
	// IMDSv2 obligatoire : sans jeton, aucune requête à EC2.
	f2 := newFakeEC2(t)
	f2.noToken = true
	if err := f2.client(exampleSecretKey).Check(ctx); err == nil {
		t.Fatal("identité lue sans jeton IMDSv2")
	}
}

// Région des métadonnées contrôlée : elle compose l'adresse du point d'accès EC2.
func TestAWSRejectsBadRegion(t *testing.T) {
	f := newFakeEC2(t)
	f.region = "evil.example.com/x"
	a := f.client(exampleSecretKey)
	a.Endpoint = ""
	if err := a.Check(ctx); err == nil || !strings.Contains(err.Error(), "région") {
		t.Fatalf("région acceptée : %v", err)
	}
}

func TestAWSImages(t *testing.T) {
	f := newFakeEC2(t)
	f.images = []string{
		ec2Img("ami-00000000000000001", testUID, AWSTypeAutomated, AWSAvailable, now.AddDate(0, 0, -10), "snap-00000000000000001", "snap-00000000000000002"),
		ec2Img("ami-00000000000000002", testUID, AWSTypeManual, AWSAvailable, now.AddDate(0, 0, -20), "snap-00000000000000003"),
		ec2Img("ami-00000000000000003", testUID, AWSTypeAutomated, AWSPending, now.AddDate(0, 0, -9)),
		ec2Img("ami-00000000000000004", testUID, AWSTypeAutomated, AWSAvailable, now.AddDate(0, 0, -1)),
		// Étiquetée pour un autre panneau : ni listée, ni supprimable, ni purgée.
		ec2Img("ami-00000000000000005", "fedcba9876543210", AWSTypeAutomated, AWSAvailable, now.AddDate(0, 0, -30), "snap-00000000000000005"),
		ec2Img("ami-00000000000000006", testUID, AWSTypeAutomated, AWSFailed, now.AddDate(0, 0, -8)),
	}
	f.pages = 2
	a := f.client(exampleSecretKey)
	list, err := a.Snapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range list {
		ids = append(ids, strings.TrimPrefix(s.ID, "ami-0000000000000000"))
	}
	// Toutes les pages, AMI de ce panneau seulement, plus récente d'abord.
	if strings.Join(ids, ",") != "4,6,3,1,2" || list[0].Status != AWSAvailable || list[0].Name != "name-ami-00000000000000004" {
		t.Fatalf("%v %+v", ids, list)
	}

	// Création : sans redémarrage, étiquettes posées sur l'AMI et ses instantanés.
	if n, err := a.Create(ctx, "before-upgrade", false); err != nil || n != "before-upgrade" {
		t.Fatal(n, err)
	}
	want := "CreateImage:InstanceId=i-0abc12345def67890,Name=before-upgrade,NoReboot=true," +
		"TagSpecification.1.ResourceType=image,TagSpecification.1.Tag.1.Key=InstanceUid,TagSpecification.1.Tag.1.Value=" + testUID +
		",TagSpecification.1.Tag.2.Key=Type,TagSpecification.1.Tag.2.Value=manual,TagSpecification.1.Tag.3.Key=CreatedBy,TagSpecification.1.Tag.3.Value=wpanel," +
		"TagSpecification.2.ResourceType=snapshot,TagSpecification.2.Tag.1.Key=InstanceUid,TagSpecification.2.Tag.1.Value=" + testUID +
		",TagSpecification.2.Tag.2.Key=Type,TagSpecification.2.Tag.2.Value=manual,TagSpecification.2.Tag.3.Key=CreatedBy,TagSpecification.2.Tag.3.Value=wpanel"
	if got := f.actions(); len(got) != 1 || got[0] != want {
		t.Fatalf("\n%v\n%s", got, want)
	}
	f.calls = nil
	if n, err := a.Create(ctx, "ignored", true); err != nil || n != fmt.Sprintf("web-1_wpanel_%d", now.Unix()) || !strings.Contains(f.actions()[0], "Tag.2.Value=automated") {
		t.Fatal(n, err, f.actions())
	}

	// Suppression : AMI d'un autre panneau ou identifiant malformé ignorés.
	f.calls = nil
	for _, id := range []string{"ami-00000000000000005", "ami-00000000000000099", "../x", "ami-1"} {
		if s, err := a.Delete(ctx, id); s != nil || err != nil {
			t.Fatalf("%s : %v %v", id, s, err)
		}
	}
	if len(f.actions()) != 0 {
		t.Fatalf("suppression hors périmètre : %v", f.actions())
	}
	s, err := a.Delete(ctx, "ami-00000000000000001")
	if err != nil || s == nil || s.Name != "name-ami-00000000000000001" {
		t.Fatal(s, err)
	}
	if got := strings.Join(f.actions(), " "); got != "DeregisterImage:ImageId=ami-00000000000000001 DeleteSnapshot:SnapshotId=snap-00000000000000001 DeleteSnapshot:SnapshotId=snap-00000000000000002" {
		t.Fatal(got)
	}

	// Rotation : automatiques disponibles ou en échec, plus anciennes que la limite.
	f.calls = nil
	if err := a.Clean(ctx, now.AddDate(0, 0, -7)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.actions(), " "); got != "DeregisterImage:ImageId=ami-00000000000000001 DeleteSnapshot:SnapshotId=snap-00000000000000001 DeleteSnapshot:SnapshotId=snap-00000000000000002 DeregisterImage:ImageId=ami-00000000000000006" {
		t.Fatal(got)
	}
}

func TestAWSRetryOnServerError(t *testing.T) {
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/meta/latest/api/token":
			io.WriteString(w, "t")
		case "/meta/latest/dynamic/instance-identity/document":
			io.WriteString(w, `{"instanceId":"i-0abc12345def67890","region":"us-east-1"}`)
		default:
			n++
			if n == 1 {
				w.WriteHeader(503)
				io.WriteString(w, `<Response><Errors><Error><Code>RequestLimitExceeded</Code></Error></Errors></Response>`)
				return
			}
			io.WriteString(w, `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-0abc12345def67890</instanceId></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`)
		}
	}))
	defer srv.Close()
	a := &AWS{AccessKey: "k", SecretKey: "s", Endpoint: srv.URL + "/", Metadata: Metadata{BaseURL: srv.URL + "/meta"}, Sleep: func(time.Duration) {}}
	if n, err := a.DefaultName(ctx); err != nil || !strings.HasPrefix(n, "i-0abc12345def67890_wpanel_") {
		t.Fatal(n, err)
	}
}
