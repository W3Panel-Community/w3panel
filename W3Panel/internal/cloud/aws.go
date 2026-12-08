package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// AWS : images (AMI) de l'instance EC2. API EC2 « Query » signée SigV4, réponses XML ;
// identité de l'instance par IMDSv2 (http://169.254.169.254).
//
// Les images du panneau portent les étiquettes InstanceUid, Type (manual|automated) et
// CreatedBy=wpanel, posées à la création même (TagSpecification) : le PHP les ajoutait par
// un second appel, et une AMI créée sans elles n'apparaissait plus dans la liste.
type AWS struct {
	AccessKey, SecretKey string
	InstanceUID          string
	// Endpoint : point d'accès EC2 (vide : https://ec2.<région>.amazonaws.com/).
	Endpoint string
	Metadata Metadata
	HTTP     *http.Client
	Sleep    func(time.Duration)
	Now      func() time.Time

	once       sync.Once
	instanceID string
	region     string
	idErr      error
}

// Points d'accès et constantes d'EC2.
const (
	AWSMetadata   = "http://169.254.169.254"
	ec2APIVersion = "2016-11-15"
	// AWSTypeManual, AWSTypeAutomated : valeurs de l'étiquette « Type ».
	AWSTypeManual    = "manual"
	AWSTypeAutomated = "automated"
	// États d'une AMI (imageState d'EC2).
	AWSAvailable = "available"
	AWSPending   = "pending"
	AWSFailed    = "failed"
)

var (
	awsRegionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)
	awsAMIRe    = regexp.MustCompile(`^ami-[0-9a-f]{8,17}$`)
	awsSnapRe   = regexp.MustCompile(`^snap-[0-9a-f]{8,17}$`)
	awsInstRe   = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)
)

// identity : document d'identité de l'instance (IMDSv2 : jeton par PUT, puis lecture).
func (a *AWS) identity(ctx context.Context) (string, string, error) {
	a.once.Do(func() {
		tok, err := a.Metadata.Fetch(ctx, http.MethodPut, "latest/api/token", http.Header{"X-Aws-Ec2-Metadata-Token-Ttl-Seconds": {"21600"}})
		if err != nil {
			a.idErr = err
			return
		}
		doc, err := a.Metadata.Fetch(ctx, http.MethodGet, "latest/dynamic/instance-identity/document", http.Header{"X-Aws-Ec2-Metadata-Token": {tok}})
		if err != nil {
			a.idErr = err
			return
		}
		var d struct {
			InstanceID string `json:"instanceId"`
			Region     string `json:"region"`
		}
		if err := json.Unmarshal([]byte(doc), &d); err != nil {
			a.idErr = fmt.Errorf("métadonnées de l'instance : document illisible : %w", err)
			return
		}
		if !awsInstRe.MatchString(d.InstanceID) || !awsRegionRe.MatchString(d.Region) {
			a.idErr = fmt.Errorf("métadonnées de l'instance : identifiant %q ou région %q invalide", d.InstanceID, d.Region)
			return
		}
		a.instanceID, a.region = d.InstanceID, d.Region
	})
	return a.instanceID, a.region, a.idErr
}

// ec2Error est la réponse d'erreur XML de l'API EC2.
type ec2Error struct {
	Errors []struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	} `xml:"Errors>Error"`
}

// ec2Message extrait le message lisible d'une réponse d'erreur EC2.
func ec2Message(data []byte) string {
	var e ec2Error
	msg := ""
	if xml.Unmarshal(data, &e) == nil && len(e.Errors) > 0 {
		msg = e.Errors[0].Code
		if e.Errors[0].Message != "" {
			msg += ": " + e.Errors[0].Message
		}
	}
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return msg
}

// call : action EC2 (POST signé), une reprise après 3 s sur panne réseau, 5xx ou 429.
func (a *AWS) call(ctx context.Context, action string, params url.Values, out any) error {
	_, region, err := a.identity(ctx)
	if err != nil {
		return err
	}
	endpoint := a.Endpoint
	if endpoint == "" {
		endpoint = "https://ec2." + region + ".amazonaws.com/"
	}
	if params == nil {
		params = url.Values{}
	}
	params.Set("Action", action)
	params.Set("Version", ec2APIVersion)
	body := []byte(canonicalQuery(params))
	client := a.HTTP
	if client == nil {
		client = &http.Client{Timeout: DefaultTimeout}
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			sleep := a.Sleep
			if sleep == nil {
				sleep = time.Sleep
			}
			sleep(3 * time.Second)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		SignV4(req, body, a.AccessKey, a.SecretKey, region, "ec2", clockOrNow(a.Now)())
		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return err
			}
			lastErr = err
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			lastErr = &APIError{Status: resp.StatusCode, Message: ec2Message(data)}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return &APIError{Status: resp.StatusCode, Message: ec2Message(data)}
		}
		if out != nil {
			if err := xml.Unmarshal(data, out); err != nil {
				return fmt.Errorf("réponse illisible : %w", err)
			}
		}
		return nil
	}
	return lastErr
}

// ec2Tag est une étiquette EC2 (clé, valeur).
type ec2Tag struct {
	Key   string `xml:"key"`
	Value string `xml:"value"`
}

// tagValue renvoie la valeur de l'étiquette demandée (vide si absente).
func tagValue(tags []ec2Tag, key string) string {
	for _, t := range tags {
		if t.Key == key {
			return t.Value
		}
	}
	return ""
}

// instanceName : identifiant et étiquette « Name » de l'instance (nom vide si absente).
func (a *AWS) instanceName(ctx context.Context) (string, string, error) {
	id, _, err := a.identity(ctx)
	if err != nil {
		return "", "", err
	}
	var out struct {
		Instances []struct {
			InstanceID string   `xml:"instanceId"`
			Tags       []ec2Tag `xml:"tagSet>item"`
		} `xml:"reservationSet>item>instancesSet>item"`
	}
	if err := a.call(ctx, "DescribeInstances", url.Values{"InstanceId.1": {id}}, &out); err != nil {
		return "", "", err
	}
	if len(out.Instances) == 0 || out.Instances[0].InstanceID != id {
		return "", "", fmt.Errorf("instance %s introuvable", id)
	}
	return id, tagValue(out.Instances[0].Tags, "Name"), nil
}

// Check : l'instance doit être lisible avec ces clés (le PHP appelait
// DescribeSecurityGroups, sans rapport avec les droits utiles ensuite).
func (a *AWS) Check(ctx context.Context) error {
	_, _, err := a.instanceName(ctx)
	return err
}

// DefaultName : « <nom en minuscules|ID d'instance>_wpanel_<horodatage Unix> ».
func (a *AWS) DefaultName(ctx context.Context) (string, error) {
	id, name, err := a.instanceName(ctx)
	if err != nil {
		return "", err
	}
	if name == "" {
		name = id
	}
	return fmt.Sprintf("%s_wpanel_%d", strings.ToLower(name), clockOrNow(a.Now)().Unix()), nil
}

// ec2Image est une image (AMI) décrite par EC2.
type ec2Image struct {
	ImageID      string   `xml:"imageId"`
	State        string   `xml:"imageState"`
	Name         string   `xml:"name"`
	Description  string   `xml:"description"`
	CreationDate string   `xml:"creationDate"`
	Snapshots    []string `xml:"blockDeviceMapping>item>ebs>snapshotId"`
	Tags         []ec2Tag `xml:"tagSet>item"`
}

// snapshot convertit une image EC2 en instantané du panneau.
func (img *ec2Image) snapshot() Snapshot {
	t, err := time.Parse(time.RFC3339, img.CreationDate)
	if err != nil {
		t = time.Time{}
	}
	return Snapshot{ID: img.ImageID, Name: img.Name, CreatedAt: t.UTC(), Status: img.State}
}

// ownsImage indique si l'image a été créée pour cette instance (étiquette InstanceUid).
func (a *AWS) ownsImage(img *ec2Image) bool {
	return a.InstanceUID != "" && tagValue(img.Tags, "InstanceUid") == a.InstanceUID
}

// images : AMI du compte (Owner=self) répondant aux filtres, toutes pages lues.
func (a *AWS) images(ctx context.Context, params url.Values) ([]ec2Image, error) {
	var all []ec2Image
	token := ""
	for {
		p := url.Values{"Owner.1": {"self"}}
		for k, v := range params {
			p[k] = v
		}
		if _, ok := params["ImageId.1"]; !ok {
			p.Set("MaxResults", "1000")
		}
		if token != "" {
			p.Set("NextToken", token)
		}
		var out struct {
			Images    []ec2Image `xml:"imagesSet>item"`
			NextToken string     `xml:"nextToken"`
		}
		if err := a.call(ctx, "DescribeImages", p, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Images...)
		if out.NextToken == "" || out.NextToken == token || len(out.Images) == 0 {
			return all, nil
		}
		token = out.NextToken
	}
}

// instanceUIDFilter construit le filtre EC2 des images de l'instance (étiquette InstanceUid).
func instanceUIDFilter(uid string) url.Values {
	return url.Values{"Filter.1.Name": {"tag:InstanceUid"}, "Filter.1.Value.1": {uid}}
}

// Snapshots : AMI portant l'étiquette InstanceUid de ce panneau, plus récente d'abord (le
// tri du PHP rendait un booléen, sans effet fiable).
func (a *AWS) Snapshots(ctx context.Context) ([]Snapshot, error) {
	if a.InstanceUID == "" {
		return nil, fmt.Errorf("identifiant d'instance du panneau absent")
	}
	imgs, err := a.images(ctx, instanceUIDFilter(a.InstanceUID))
	if err != nil {
		return nil, err
	}
	var out []Snapshot
	for i := range imgs {
		if a.ownsImage(&imgs[i]) {
			out = append(out, imgs[i].snapshot())
		}
	}
	sortNewest(out)
	return out, nil
}

// Create : CreateImage sans redémarrage, étiquettes posées sur l'AMI et ses instantanés EBS.
// Tâche planifiée : nom donné par DefaultName.
func (a *AWS) Create(ctx context.Context, name string, automatic bool) (string, error) {
	if a.InstanceUID == "" {
		return "", fmt.Errorf("identifiant d'instance du panneau absent")
	}
	id, _, err := a.identity(ctx)
	if err != nil {
		return "", err
	}
	typ := AWSTypeManual
	if automatic {
		typ = AWSTypeAutomated
		if name, err = a.DefaultName(ctx); err != nil {
			return "", err
		}
	}
	p := url.Values{"InstanceId": {id}, "Name": {name}, "NoReboot": {"true"}}
	for i, rt := range []string{"image", "snapshot"} {
		pre := "TagSpecification." + strconv.Itoa(i+1) + "."
		p.Set(pre+"ResourceType", rt)
		for j, kv := range [][2]string{{"InstanceUid", a.InstanceUID}, {"Type", typ}, {"CreatedBy", "wpanel"}} {
			p.Set(pre+"Tag."+strconv.Itoa(j+1)+".Key", kv[0])
			p.Set(pre+"Tag."+strconv.Itoa(j+1)+".Value", kv[1])
		}
	}
	var out struct {
		ImageID string `xml:"imageId"`
	}
	if err := a.call(ctx, "CreateImage", p, &out); err != nil {
		return "", err
	}
	return name, nil
}

// remove : DeregisterImage puis suppression des instantanés EBS de l'AMI.
func (a *AWS) remove(ctx context.Context, img *ec2Image) error {
	if err := a.call(ctx, "DeregisterImage", url.Values{"ImageId": {img.ImageID}}, nil); err != nil {
		return err
	}
	for _, s := range img.Snapshots {
		if !awsSnapRe.MatchString(s) {
			continue
		}
		if err := a.call(ctx, "DeleteSnapshot", url.Values{"SnapshotId": {s}}, nil); err != nil {
			return err
		}
	}
	return nil
}

// Delete : AMI de ce panneau seulement, instantanés EBS compris (le PHP supprimait toute AMI
// du compte et de la région par son identifiant).
func (a *AWS) Delete(ctx context.Context, imageID string) (*Snapshot, error) {
	if !awsAMIRe.MatchString(imageID) {
		return nil, nil
	}
	imgs, err := a.images(ctx, url.Values{"ImageId.1": {imageID}})
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && strings.HasPrefix(ae.Message, "InvalidAMIID") {
			return nil, nil
		}
		return nil, err
	}
	for i := range imgs {
		if imgs[i].ImageID == imageID && a.ownsImage(&imgs[i]) {
			s := imgs[i].snapshot()
			return &s, a.remove(ctx, &imgs[i])
		}
	}
	return nil, nil
}

// Clean : AMI automatiques de ce panneau, disponibles ou en échec, créées avant before + 5 min.
func (a *AWS) Clean(ctx context.Context, before time.Time) error {
	if a.InstanceUID == "" {
		return fmt.Errorf("identifiant d'instance du panneau absent")
	}
	p := instanceUIDFilter(a.InstanceUID)
	p.Set("Filter.2.Name", "tag:Type")
	p.Set("Filter.2.Value.1", AWSTypeAutomated)
	p.Set("Filter.3.Name", "state")
	p.Set("Filter.3.Value.1", AWSAvailable)
	p.Set("Filter.3.Value.2", AWSFailed)
	imgs, err := a.images(ctx, p)
	if err != nil {
		return err
	}
	limit := before.Add(5 * time.Minute)
	for i := range imgs {
		img := &imgs[i]
		s := img.snapshot()
		if !a.ownsImage(img) || tagValue(img.Tags, "Type") != AWSTypeAutomated || (img.State != AWSAvailable && img.State != AWSFailed) {
			continue
		}
		if s.CreatedAt.IsZero() || !s.CreatedAt.Before(limit) {
			continue
		}
		if err := a.remove(ctx, img); err != nil {
			return err
		}
	}
	return nil
}
