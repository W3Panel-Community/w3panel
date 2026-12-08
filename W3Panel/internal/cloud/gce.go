package cloud

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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

// GCE : instantanés des disques de la VM Google Compute Engine. Authentification OAuth2
// « compte de service » (JWT RS256 échangé contre un jeton d'accès), API REST Compute v1,
// métadonnées http://metadata.google.internal (en-tête Metadata-Flavor: Google).
type GCE struct {
	Key         *ServiceAccount
	InstanceUID string
	ComputeURL  string // vide : GCEComputeAPI
	// TokenURL : remplace le point d'échange du jeton (tests). Sinon token_uri de la clé,
	// restreint aux adresses de Google.
	TokenURL string
	Metadata Metadata
	HTTP     *http.Client
	Sleep    func(time.Duration)
	Now      func() time.Time

	mu       sync.Mutex
	token    string
	tokenExp time.Time

	metaOnce sync.Once
	project  string
	zone     string
	name     string
	metaErr  error
}

// Points d'accès réels et constantes de Compute Engine.
const (
	GCEComputeAPI   = "https://compute.googleapis.com/compute/v1"
	GCEMetadata     = "http://metadata.google.internal/computeMetadata/v1"
	GCETokenURL     = "https://oauth2.googleapis.com/token"
	gceScope        = "https://www.googleapis.com/auth/cloud-platform"
	GCEReady        = "READY"
	GCETypeManual   = "manual"
	GCETypeAuto     = "automated"
	gceMaxNameLen   = 63
	gceJWTGrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer"
)

// GCEMetadataHeader : en-tête exigé par le service de métadonnées.
var GCEMetadataHeader = http.Header{"Metadata-Flavor": {"Google"}}

var gceTokenURLs = map[string]bool{GCETokenURL: true, "https://accounts.google.com/o/oauth2/token": true, "https://www.googleapis.com/oauth2/v4/token": true}

// ServiceAccount : clé JSON d'un compte de service.
type ServiceAccount struct {
	Email     string
	KeyID     string
	TokenURI  string
	ProjectID string
	key       *rsa.PrivateKey
}

// ErrServiceAccount : clé de compte de service illisible.
var ErrServiceAccount = errors.New("clé de compte de service invalide")

// ParseServiceAccount lit la clé JSON téléchargée depuis la console Google.
func ParseServiceAccount(raw string) (*ServiceAccount, error) {
	var k struct {
		Type         string `json:"type"`
		ProjectID    string `json:"project_id"`
		PrivateKeyID string `json:"private_key_id"`
		PrivateKey   string `json:"private_key"`
		ClientEmail  string `json:"client_email"`
		TokenURI     string `json:"token_uri"`
	}
	if err := json.Unmarshal([]byte(raw), &k); err != nil {
		return nil, fmt.Errorf("%w : JSON illisible", ErrServiceAccount)
	}
	if k.Type != "service_account" || k.ClientEmail == "" || k.PrivateKey == "" {
		return nil, fmt.Errorf("%w : type, client_email ou private_key absent", ErrServiceAccount)
	}
	block, _ := pem.Decode([]byte(k.PrivateKey))
	if block == nil {
		return nil, fmt.Errorf("%w : private_key n'est pas un bloc PEM", ErrServiceAccount)
	}
	var rk *rsa.PrivateKey
	if pk, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		r, ok := pk.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w : clé privée non RSA", ErrServiceAccount)
		}
		rk = r
	} else if r, err2 := x509.ParsePKCS1PrivateKey(block.Bytes); err2 == nil {
		rk = r
	} else {
		return nil, fmt.Errorf("%w : clé privée illisible", ErrServiceAccount)
	}
	tu := k.TokenURI
	if tu == "" {
		tu = GCETokenURL
	}
	if !gceTokenURLs[tu] {
		return nil, fmt.Errorf("%w : token_uri %q n'est pas une adresse de Google", ErrServiceAccount, tu)
	}
	return &ServiceAccount{Email: k.ClientEmail, KeyID: k.PrivateKeyID, TokenURI: tu, ProjectID: k.ProjectID, key: rk}, nil
}

// MaskServiceAccount : clé réaffichée dans le formulaire, private_key et private_key_id
// remplacés (le PHP réaffichait la clé privée en clair). Vide si la clé est illisible.
func MaskServiceAccount(raw string) string {
	var m map[string]any
	if raw == "" || json.Unmarshal([]byte(raw), &m) != nil {
		return ""
	}
	if _, ok := m["private_key"]; ok {
		m["private_key"] = strings.Repeat("*", 20)
	}
	// Identifiant de la clé : rappel de ses 3 derniers caractères (fin d'une clé PEM sans intérêt).
	if id, ok := m["private_key_id"]; ok {
		s, _ := id.(string)
		m["private_key_id"] = Mask(s)
		if s == "" {
			m["private_key_id"] = strings.Repeat("*", 20)
		}
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return ""
	}
	return string(b)
}

// base64URL encode en base64 « URL » sans remplissage (jetons JWT).
func base64URL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// assertion : JWT RS256 signé par la clé du compte de service.
func (k *ServiceAccount) assertion(aud string, now time.Time) (string, error) {
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": k.KeyID})
	claims, _ := json.Marshal(map[string]any{"iss": k.Email, "scope": gceScope, "aud": aud, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	input := base64URL(hdr) + "." + base64URL(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + base64URL(sig), nil
}

// httpClient renvoie le client HTTP (celui du test si fourni, avec délai sinon).
func (g *GCE) httpClient() *http.Client {
	if g.HTTP != nil {
		return g.HTTP
	}
	return &http.Client{Timeout: DefaultTimeout}
}

// accessToken : jeton OAuth2, gardé jusqu'à une minute avant son expiration. Un refus du
// point d'échange est une *APIError 401 (clé refusée), une panne 5xx garde son code ; pas de
// reprise.
func (g *GCE) accessToken(ctx context.Context) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := clockOrNow(g.Now)()
	if g.token != "" && now.Before(g.tokenExp) {
		return g.token, nil
	}
	if g.Key == nil {
		return "", &APIError{Status: http.StatusUnauthorized, Message: "clé de compte de service absente"}
	}
	tu := g.TokenURL
	if tu == "" {
		tu = g.Key.TokenURI
	}
	jwt, err := g.Key.assertion(g.Key.TokenURI, now)
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {gceJWTGrantType}, "assertion": {jwt}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tu, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := g.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("jeton Google : %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(data, &out)
	if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		msg := strings.TrimSpace(out.Error + " " + out.Description)
		if resp.StatusCode >= 500 {
			return "", &APIError{Status: resp.StatusCode, Message: msg}
		}
		return "", &APIError{Status: http.StatusUnauthorized, Message: msg}
	}
	if out.ExpiresIn <= 0 {
		out.ExpiresIn = 3600
	}
	g.token, g.tokenExp = out.AccessToken, now.Add(time.Duration(out.ExpiresIn)*time.Second-time.Minute)
	return g.token, nil
}

// callAPI appelle l'API Compute Engine (JSON en entrée et en sortie) avec un jeton d'accès.
func (g *GCE) callAPI(ctx context.Context, method, path string, in, out any) error {
	tok, err := g.accessToken(ctx)
	if err != nil {
		return err
	}
	base := g.ComputeURL
	if base == "" {
		base = GCEComputeAPI
	}
	api := API{BaseURL: base, Token: tok, HTTP: g.HTTP, Sleep: g.Sleep}
	return api.Do(ctx, method, path, in, out)
}

// lastSegment renvoie le dernier segment d'une adresse de ressource Google.
func lastSegment(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 {
		return s[i+1:]
	}
	return s
}

var gceIdentRe = regexp.MustCompile(`^[a-z0-9][-a-z0-9.:]{0,99}$`)

// meta : projet, zone et nom de la VM (le PHP passait l'identifiant numérique à
// instances.get, qui attend le nom).
func (g *GCE) meta(ctx context.Context) (project, zone, name string, err error) {
	g.metaOnce.Do(func() {
		for _, v := range []struct {
			dst  *string
			path string
		}{{&g.project, "project/project-id"}, {&g.zone, "instance/zone"}, {&g.name, "instance/name"}} {
			val, err := g.Metadata.Get(ctx, v.path)
			if err != nil {
				g.metaErr = err
				return
			}
			val = lastSegment(val)
			if !gceIdentRe.MatchString(val) {
				g.metaErr = fmt.Errorf("métadonnées de l'instance : %s invalide (%q)", v.path, val)
				return
			}
			*v.dst = val
		}
	})
	return g.project, g.zone, g.name, g.metaErr
}

// gceInstance est une instance décrite par Compute Engine.
type gceInstance struct {
	Name  string `json:"name"`
	Disks []struct {
		Source string `json:"source"`
	} `json:"disks"`
}

// instance charge la description de l'instance courante.
func (g *GCE) instance(ctx context.Context) (*gceInstance, error) {
	p, z, n, err := g.meta(ctx)
	if err != nil {
		return nil, err
	}
	var out gceInstance
	if err := g.callAPI(ctx, http.MethodGet, "projects/"+url.PathEscape(p)+"/zones/"+url.PathEscape(z)+"/instances/"+url.PathEscape(n), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// diskPath : chemin « projects/…/disks/<nom> » d'une adresse de disque (comparaison
// indépendante de l'hôte de l'adresse).
func diskPath(source string) string {
	if i := strings.Index(source, "/projects/"); i >= 0 {
		return source[i+1:]
	}
	return ""
}

// Check : la VM doit être lisible avec cette clé.
func (g *GCE) Check(ctx context.Context) error {
	_, err := g.instance(ctx)
	return err
}

// DefaultName : nom de la VM.
func (g *GCE) DefaultName(ctx context.Context) (string, error) {
	in, err := g.instance(ctx)
	if err != nil {
		return "", err
	}
	return in.Name, nil
}

// flexString : nombre que l'API rend parfois entre guillemets (int64 en JSON).
type flexString string

// UnmarshalJSON accepte une chaîne ou un nombre JSON.
func (f *flexString) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*f = flexString(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*f = flexString(n.String())
	return nil
}

// gceSnapshot est un instantané décrit par Compute Engine.
type gceSnapshot struct {
	ID         flexString        `json:"id"`
	Name       string            `json:"name"`
	SourceDisk string            `json:"sourceDisk"`
	DiskSizeGb flexString        `json:"diskSizeGb"`
	Status     string            `json:"status"`
	Created    string            `json:"creationTimestamp"`
	Labels     map[string]string `json:"labels"`
}

// snapshot convertit un instantané Compute Engine en instantané du panneau.
func (s *gceSnapshot) snapshot() Snapshot {
	t, _ := time.Parse(time.RFC3339, s.Created)
	return Snapshot{ID: string(s.ID), Name: s.Name, CreatedAt: t.UTC(), Size: string(s.DiskSizeGb), Status: s.Status}
}

// list : instantanés du projet pris sur les disques de la VM, toutes pages lues (la
// pagination du PHP ne lisait que la première page).
func (g *GCE) list(ctx context.Context) ([]gceSnapshot, error) {
	in, err := g.instance(ctx)
	if err != nil {
		return nil, err
	}
	disks := map[string]bool{}
	for _, d := range in.Disks {
		if p := diskPath(d.Source); p != "" {
			disks[p] = true
		}
	}
	p, _, _, _ := g.meta(ctx)
	var out []gceSnapshot
	token := ""
	for {
		q := url.Values{"maxResults": {"500"}}
		if token != "" {
			q.Set("pageToken", token)
		}
		var resp struct {
			Items         []gceSnapshot `json:"items"`
			NextPageToken string        `json:"nextPageToken"`
		}
		if err := g.callAPI(ctx, http.MethodGet, "projects/"+url.PathEscape(p)+"/global/snapshots?"+q.Encode(), nil, &resp); err != nil {
			return nil, err
		}
		for _, s := range resp.Items {
			if disks[diskPath(s.SourceDisk)] {
				out = append(out, s)
			}
		}
		if resp.NextPageToken == "" || resp.NextPageToken == token {
			return out, nil
		}
		token = resp.NextPageToken
	}
}

// Snapshots : instantanés des disques de la VM, plus récent d'abord.
func (g *GCE) Snapshots(ctx context.Context) ([]Snapshot, error) {
	list, err := g.list(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Snapshot, 0, len(list))
	for i := range list {
		out = append(out, list[i].snapshot())
	}
	sortNewest(out)
	return out, nil
}

var gceBadChars = regexp.MustCompile(`[^a-z0-9-]+`)

// GCESnapshotName : nom accepté par Compute Engine ([a-z]([-a-z0-9]*[a-z0-9])?, 63 au plus)
// « <base>-<horodatage>[-<n° de disque>] ». Le PHP coupait à 60 caractères après
// l'horodatage (qui pouvait disparaître) et donnait le même nom à tous les disques.
func GCESnapshotName(base string, unix int64, disk, disks int) string {
	b := strings.Trim(gceBadChars.ReplaceAllString(strings.ToLower(base), "-"), "-")
	switch {
	case b == "":
		b = "snapshot"
	case b[0] < 'a' || b[0] > 'z':
		b = "snapshot-" + b
	}
	suffix := "-" + strconv.FormatInt(unix, 10)
	if disks > 1 {
		suffix += "-" + strconv.Itoa(disk+1)
	}
	if len(b) > gceMaxNameLen-len(suffix) {
		b = strings.TrimRight(b[:gceMaxNameLen-len(suffix)], "-")
	}
	return b + suffix
}

// Create : un instantané par disque de la VM, étiqueté created_by, instance_uid et type. Le
// nom rendu est celui du premier disque.
func (g *GCE) Create(ctx context.Context, name string, automatic bool) (string, error) {
	if g.InstanceUID == "" {
		return "", fmt.Errorf("identifiant d'instance du panneau absent")
	}
	in, err := g.instance(ctx)
	if err != nil {
		return "", err
	}
	typ := GCETypeManual
	if automatic {
		typ, name = GCETypeAuto, in.Name
	}
	unix := clockOrNow(g.Now)().Unix()
	first := ""
	for i, d := range in.Disks {
		dp := diskPath(d.Source)
		if dp == "" {
			continue
		}
		n := GCESnapshotName(name, unix, i, len(in.Disks))
		body := map[string]any{"name": n, "labels": map[string]string{"created_by": "wpanel", "instance_uid": g.InstanceUID, "type": typ}}
		if err := g.callAPI(ctx, http.MethodPost, dp+"/createSnapshot", body, nil); err != nil {
			return first, err
		}
		if first == "" {
			first = n
		}
	}
	if first == "" {
		return "", fmt.Errorf("aucun disque sur l'instance %s", in.Name)
	}
	return first, nil
}

// remove supprime un instantané Compute Engine.
func (g *GCE) remove(ctx context.Context, s *gceSnapshot) error {
	p, _, _, err := g.meta(ctx)
	if err != nil {
		return err
	}
	return g.callAPI(ctx, http.MethodDelete, "projects/"+url.PathEscape(p)+"/global/snapshots/"+url.PathEscape(s.Name), nil, nil)
}

// Delete : instantané d'un disque de cette VM seulement (le PHP supprimait tout instantané
// du projet).
func (g *GCE) Delete(ctx context.Context, id string) (*Snapshot, error) {
	if !isNumericID(id) {
		return nil, nil
	}
	list, err := g.list(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if string(list[i].ID) == id {
			s := list[i].snapshot()
			return &s, g.remove(ctx, &list[i])
		}
	}
	return nil, nil
}

// Clean : instantanés READY créés par ce panneau en tâche planifiée (étiquettes created_by,
// instance_uid, type=automated), plus anciens que before + 5 min. Le PHP traitait comme
// automatique tout instantané sans étiquette « manual », y compris ceux faits hors du
// panneau.
func (g *GCE) Clean(ctx context.Context, before time.Time) error {
	if g.InstanceUID == "" {
		return fmt.Errorf("identifiant d'instance du panneau absent")
	}
	list, err := g.list(ctx)
	if err != nil {
		return err
	}
	limit := before.Add(5 * time.Minute)
	for i := range list {
		s := &list[i]
		l := s.Labels
		if s.Status != GCEReady || l["created_by"] != "wpanel" || l["instance_uid"] != g.InstanceUID || l["type"] != GCETypeAuto {
			continue
		}
		snap := s.snapshot()
		if snap.CreatedAt.IsZero() || !snap.CreatedAt.Before(limit) {
			continue
		}
		if err := g.remove(ctx, s); err != nil {
			return err
		}
	}
	return nil
}
