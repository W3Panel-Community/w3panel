// Package cloud : instantanés et images des fournisseurs cloud (Hetzner, Vultr, DigitalOcean,
// AWS, Google Compute Engine) et instantanés ZFS locaux, avec leurs réglages et leur tâche
// planifiée.
//
// Chaque fournisseur cloud expose les mêmes opérations sur l'instance courante, identifiée par
// le service de métadonnées de la machine. Les appels aux API vérifient TLS, ont un délai,
// et sont retentés une fois après 3 s en cas de panne réseau ou de réponse 5xx/429.
package cloud

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/secret"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/taskstate"
)

// Snapshot : instantané ou image d'une instance, prêt pour l'affichage.
type Snapshot struct {
	ID        string
	Name      string
	CreatedAt time.Time
	// Size : taille affichée, comme le PHP (sans unité pour Hetzner, DigitalOcean et GCE,
	// « 3 GB » pour Vultr) ; « 12 MB »… pour ZFS ; vide pour AWS.
	Size            string
	Status          string
	DeleteProtected bool
}

// clockOrNow renvoie l'horloge fournie, ou time.Now à défaut.
func clockOrNow(now func() time.Time) func() time.Time {
	if now == nil {
		return time.Now
	}
	return now
}

// Provider : API d'un fournisseur pour l'instance courante.
type Provider interface {
	// Check vérifie l'identifiant en lisant l'instance (ZFS : la liste des instantanés).
	Check(ctx context.Context) error
	// DefaultName : nom proposé au formulaire de création.
	DefaultName(ctx context.Context) (string, error)
	// Snapshots : instantanés de l'instance, du plus récent au plus ancien.
	Snapshots(ctx context.Context) ([]Snapshot, error)
	// Create crée un instantané sous le nom saisi (automatic : name est ignoré, le nom est
	// construit par le fournisseur) et rend le nom effectivement demandé, suffixes compris.
	Create(ctx context.Context, name string, automatic bool) (string, error)
	// Delete supprime un instantané de l'instance et le rend (nil, nil s'il est inconnu, d'une
	// autre instance ou protégé).
	Delete(ctx context.Context, id string) (*Snapshot, error)
	// Clean supprime les instantanés plus anciens que before, à 5 min près selon le
	// fournisseur (rotation de la tâche planifiée).
	Clean(ctx context.Context, before time.Time) error
}

// APIError : réponse hors 2xx d'une API (401 ou 403 : identifiant refusé, voir Unauthorized).
type APIError struct {
	Status  int
	Message string
}

// Error décrit l'erreur de l'API du fournisseur (code HTTP et message).
func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

// Unauthorized indique un identifiant refusé (*APIError 401 ou 403).
func Unauthorized(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && (ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden)
}

// API : client JSON avec jeton Bearer, délai, une reprise après 3 s.
type API struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
	Sleep   func(time.Duration)
}

// DefaultTimeout : délai d'un appel (10 s dans le PHP, 30 s pour Vultr).
const DefaultTimeout = 30 * time.Second

// httpClient renvoie le client HTTP (celui du test si fourni, avec délai sinon).
func (a *API) httpClient() *http.Client {
	if a.HTTP != nil {
		return a.HTTP
	}
	return &http.Client{Timeout: DefaultTimeout}
}

// Do envoie la requête ; path est relatif à BaseURL (ou une adresse http(s) complète), in
// (s'il n'est pas nil) est encodé en JSON, la réponse décodée dans out. Toute réponse hors 2xx
// est une *APIError ; pannes réseau, 5xx et 429 sont retentés une fois.
func (a *API) Do(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = b
	}
	url := path
	if !strings.HasPrefix(path, "http://") && !strings.HasPrefix(path, "https://") {
		url = strings.TrimRight(a.BaseURL, "/") + "/" + strings.TrimLeft(path, "/")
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
		req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		if a.Token != "" {
			req.Header.Set("Authorization", "Bearer "+a.Token)
		}
		resp, err := a.httpClient().Do(req)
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
			lastErr = &APIError{Status: resp.StatusCode, Message: apiMessage(data)}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return &APIError{Status: resp.StatusCode, Message: apiMessage(data)}
		}
		if out != nil && len(bytes.TrimSpace(data)) > 0 {
			if err := json.Unmarshal(data, out); err != nil {
				return fmt.Errorf("réponse illisible : %w", err)
			}
		}
		return nil
	}
	return lastErr
}

// apiMessage : message d'erreur des API (« error » ou « error.message », à défaut
// « message »), sur une ligne et borné à 300 octets.
func apiMessage(data []byte) string {
	var v struct {
		Message string `json:"message"`
		Error   any    `json:"error"`
	}
	msg := ""
	if json.Unmarshal(data, &v) == nil {
		switch e := v.Error.(type) {
		case string:
			msg = e
		case map[string]any:
			if m, ok := e["message"].(string); ok {
				msg = m
			}
		}
		if msg == "" {
			msg = v.Message
		}
	}
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return msg
}

// Metadata : service de métadonnées de l'instance (lien local, HTTP).
type Metadata struct {
	BaseURL string
	HTTP    *http.Client
	// Header : en-têtes ajoutés à chaque requête (Metadata-Flavor de Google).
	Header http.Header
}

// Get lit une valeur (texte, espaces retirés) ; erreur si le service ne répond pas 200 ou
// rend une valeur vide.
func (m *Metadata) Get(ctx context.Context, path string) (string, error) {
	return m.Fetch(ctx, http.MethodGet, path, nil)
}

// Fetch : comme Get, avec méthode et en-têtes supplémentaires (jeton IMDSv2 d'AWS).
func (m *Metadata) Fetch(ctx context.Context, method, path string, header http.Header) (string, error) {
	c := m.HTTP
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(m.BaseURL, "/")+"/"+strings.TrimLeft(path, "/"), nil)
	if err != nil {
		return "", err
	}
	for _, h := range []http.Header{m.Header, header} {
		for k, v := range h {
			req.Header[k] = v
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("métadonnées de l'instance : %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("métadonnées de l'instance : %s : HTTP %d", path, resp.StatusCode)
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("métadonnées de l'instance : %s vide", path)
	}
	return v, nil
}

// --- Réglages ----------------------------------------------------------------------------------

// Choice : libellé et valeur d'une liste.
type Choice struct {
	Label string
	Value int
}

// CredField : un champ de l'identifiant d'un fournisseur (jeton, clé d'accès, clé de compte
// de service).
type CredField struct {
	Name        string // champ du formulaire (apiToken, accessKey…)
	Key         string // clé de la table config
	Label       string
	Placeholder string
	Textarea    bool
	// Secret : valeur chiffrée en base par le secret applicatif (secret.Seal).
	Secret bool
	// Mask : valeur réaffichée (nil : telle quelle). Renvoyer le masque inchangé conserve la
	// valeur enregistrée.
	Mask func(string) string
	// Audit : valeur écrite dans le journal d'audit (nil : champ absent du journal).
	Audit func(string) string
	// Format : forme attendue de la valeur, contrôlée avant l'appel à l'API (nil : aucune) ;
	// FormatMessage : message du refus, avec un exemple (24 nov. 2026).
	Format        func(string) bool
	FormatMessage string
}

// CredentialFormatError : valeur d'accès mal formée (refusée avant l'appel à l'API).
type CredentialFormatError struct{ Field, Message string }

// Error renvoie le message du champ (anglais, traduit par le panneau).
func (e *CredentialFormatError) Error() string { return e.Message }

// display : valeur réaffichée par Mask (telle quelle sans Mask ou si elle est vide).
func (c *CredField) display(v string) string {
	if c.Mask == nil || v == "" {
		return v
	}
	return c.Mask(v)
}

// Spec décrit un fournisseur : clés de configuration, vocabulaire de l'interface, fabrique.
type Spec struct {
	Cloud string // valeur de la clé config « cloud » (hetzner, vultr, do, aws, gce ; zfs)
	Label string // titre des pages
	Dir   string // dossier des gabarits (Admin/<Dir>/…)
	// Noun : « Snapshot » ou « Image » (AWS) ; donne chemins, gabarits, champs, messages et
	// événements (snapshots/images, automaticSnapshots/automaticImages…).
	Noun string
	// Clés de la table config.
	AutoKey, FreqKey, RetKey string
	// Identifiant : champs, variable du gabarit (apiTokenForm…), événement d'audit, messages.
	Creds                  []CredField
	CredForm               string
	CredEvent              string
	CredSaved, CredInvalid string
	EventPrefix            string // HETZNER, VULTR, DO, AWS, GCE, ZFS
	Frequencies            []Choice
	// CLI : nom de la commande planifiée et sujets des notifications d'échec (vides : sujets
	// génériques de RunAutomatic).
	Command                   string
	CreateFailed, CleanFailed string
	// New : client de l'API pour un identifiant (une valeur par champ de Creds) et
	// l'identifiant d'instance du panneau (étiquettes des images).
	New func(cred []string, instanceUID string) Provider
	// Fournisseur local, sans identifiant (ZFS) : Dataset dit s'il est disponible sur la
	// machine (au lieu de la clé config « cloud ») et ce qu'il photographie ; NewLocal
	// construit le client avec l'exécuteur des commandes système.
	Dataset  func() (string, bool)
	NewLocal func(run system.Runner, now func() time.Time) Provider
}

// Local : fournisseur de la machine elle-même (ZFS), disponible selon Dataset.
func (sp *Spec) Local() bool { return sp.NewLocal != nil }

// Available : fournisseur local disponible sur cette machine (dataset trouvé).
func (sp *Spec) Available() bool {
	if sp.Dataset == nil {
		return false
	}
	_, ok := sp.Dataset()
	return ok
}

// Plural : « Snapshots » ou « Images ».
func (sp *Spec) Plural() string { return sp.Noun + "s" }

// Retentions : durées de conservation proposées (jours).
var Retentions = []Choice{{"1", 1}, {"3", 3}, {"7", 7}, {"14", 14}, {"21", 21}, {"30", 30}}

// Frequencies : fréquences proposées, en heures (Every Hour … Once per Day).
var Frequencies = []Choice{{"Every Hour", 1}, {"Every Three Hours", 3}, {"Every Six Hours", 6}, {"Every Twelve Hours", 12}, {"Once per Day", 24}}

// Settings : réglages enregistrés.
type Settings struct {
	Credentials []string // une valeur par champ de Spec.Creds
	// Unreadable : champ enregistré que le secret applicatif actuel ne déchiffre pas (il a
	// changé) ; sa valeur est vide dans Credentials, elle est à ressaisir.
	Unreadable bool
	Automatic  bool
	Frequency  int
	Retention  int
}

// Configured : identifiant présent (premier champ non vide, comme le PHP) et lisible.
// Un fournisseur sans identifiant (ZFS) est toujours configuré.
func (st Settings) Configured() bool {
	return len(st.Credentials) == 0 || (st.Credentials[0] != "" && !st.Unreadable)
}

// ErrCredentialsUnreadable : identifiant enregistré, mais illisible (Settings.Unreadable).
var ErrCredentialsUnreadable = errors.New(MsgCredentialsUnreadable)

// Service : réglages et tâches d'un fournisseur.
type Service struct {
	DB  *store.DB
	Now func() time.Time
	Log *slog.Logger
	// Run : exécuteur des commandes système, pour les fournisseurs locaux (ZFS).
	Run system.Runner
	// Cipher : identifiants secrets chiffrés en base (CredField.Secret).
	Cipher *secret.Cipher
}

// configValue lit une valeur de la table config (ok : présente).
func (s *Service) configValue(ctx context.Context, key string) (string, bool, error) {
	var v sql.NullString
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v.String, err == nil, err
}

// setConfigValue enregistre (ou remplace) une valeur de la table config.
func (s *Service) setConfigValue(ctx context.Context, key, value string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// SetCloud enregistre l'hébergeur de la machine (clé config « cloud », G-208) : identifiant
// d'un fournisseur de Specs, ou vide (aucun).
func (s *Service) SetCloud(ctx context.Context, cloud string) error {
	return s.setConfigValue(ctx, "cloud", cloud)
}

// Cloud : fournisseur de la machine (clé config « cloud »).
func (s *Service) Cloud(ctx context.Context) (string, error) {
	v, _, err := s.configValue(ctx, "cloud")
	return v, err
}

var uidRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// InstanceUID : identifiant du panneau (clé config « instance_uid », 16 caractères
// hexadécimaux) qui marque ses images et instantanés. Créé au premier besoin s'il manque ;
// une valeur existante est gardée telle quelle pour retrouver les images déjà faites.
func (s *Service) InstanceUID(ctx context.Context) (string, error) {
	v, ok, err := s.configValue(ctx, "instance_uid")
	if err != nil {
		return "", err
	}
	if ok && v != "" {
		return v, nil
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES ('instance_uid', ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value WHERE config.value IS NULL OR config.value = ''`, hex.EncodeToString(b)); err != nil {
		return "", err
	}
	v, _, err = s.configValue(ctx, "instance_uid")
	return v, err
}

// Load lit les réglages (fréquence 12 h et 7 jours par défaut, comme le PHP).
func (s *Service) Load(ctx context.Context, sp *Spec) (Settings, error) {
	st := Settings{Frequency: 12, Retention: 7}
	for _, c := range sp.Creds {
		v, _, err := s.configValue(ctx, c.Key)
		if err != nil {
			return st, err
		}
		if c.Secret {
			switch v, err = secret.Open(s.Cipher, v); {
			case errors.Is(err, secret.ErrInvalid):
				// Pas une erreur : la page des réglages doit s'ouvrir pour ressaisir la valeur.
				v, st.Unreadable = "", true
			case err != nil:
				return st, fmt.Errorf("%s : %w", c.Key, err)
			}
		}
		st.Credentials = append(st.Credentials, v)
	}
	auto, _, err := s.configValue(ctx, sp.AutoKey)
	if err != nil {
		return st, err
	}
	st.Automatic = auto != "" && auto != "0"
	if v, ok, err := s.configValue(ctx, sp.FreqKey); err != nil {
		return st, err
	} else if ok {
		st.Frequency, _ = strconv.Atoi(v)
	}
	if v, ok, err := s.configValue(ctx, sp.RetKey); err != nil {
		return st, err
	} else if ok {
		st.Retention, _ = strconv.Atoi(v)
	}
	return st, nil
}

// Display : valeurs réaffichées dans le formulaire de l'identifiant.
func (sp *Spec) Display(st Settings) []string {
	out := make([]string, len(sp.Creds))
	for i := range sp.Creds {
		if i < len(st.Credentials) {
			out[i] = sp.Creds[i].display(st.Credentials[i])
		}
	}
	return out
}

// Mask : identifiant réaffiché dans le formulaire : 20 astérisques, suivis des 3 derniers
// caractères si l'identifiant en compte au moins secret.HintMinLength (rappel commun aux champs
// secrets du panneau ; le PHP en montrait bien davantage).
func Mask(credential string) string {
	if credential == "" {
		return ""
	}
	return strings.Repeat("*", 20) + secret.Tail(credential)
}

// AuditMask : identifiant dans le journal d'audit : « **** » suivi des 4 derniers caractères,
// « **** » seul jusqu'à 8 caractères (le PHP y écrivait tout sauf les 4 derniers).
func AuditMask(credential string) string {
	if len(credential) <= 8 {
		return "****"
	}
	return "****" + credential[len(credential)-4:]
}

// ErrInvalidCredential : identifiant refusé par l'API.
var ErrInvalidCredential = errors.New("invalid credential")

// invalidCredentialValue refuse une valeur d'accès vide ou contenant des caractères de contrôle.
func invalidCredentialValue(v string, multiline bool) bool {
	return v == "" || strings.ContainsFunc(v, func(r rune) bool {
		if multiline && (r == '\n' || r == '\r' || r == '\t') {
			return false
		}
		return r < 0x20 || r == 0x7f
	})
}

// SaveCredential vérifie l'identifiant auprès de l'API puis l'enregistre (une valeur par
// champ). Un champ égal au masque affiché garde sa valeur enregistrée ; rien n'est écrit si
// aucun champ ne change (changed = false). saved : valeurs effectivement retenues.
func (s *Service) SaveCredential(ctx context.Context, sp *Spec, values []string) (saved []string, changed bool, err error) {
	if len(values) != len(sp.Creds) {
		return nil, false, ErrInvalidCredential
	}
	cur, err := s.Load(ctx, sp)
	if err != nil {
		return nil, false, err
	}
	saved = make([]string, len(values))
	for i, c := range sp.Creds {
		v := strings.TrimSpace(values[i])
		old := cur.Credentials[i]
		if old != "" && c.Mask != nil && v == c.display(old) {
			v = old
		}
		if v != old {
			changed = true
		}
		if invalidCredentialValue(v, c.Textarea) {
			return nil, false, ErrInvalidCredential
		}
		if v != old && c.Format != nil && !c.Format(v) {
			return nil, false, &CredentialFormatError{Field: c.Name, Message: c.FormatMessage}
		}
		saved[i] = v
	}
	if !changed {
		return saved, false, nil
	}
	uid, err := s.InstanceUID(ctx)
	if err != nil {
		return nil, false, err
	}
	if err := sp.New(saved, uid).Check(ctx); err != nil {
		if s.Log != nil {
			s.Log.Warn("identifiant cloud refusé", "fournisseur", sp.Cloud, "erreur", err)
		}
		return nil, false, ErrInvalidCredential
	}
	stored := make([]string, len(saved))
	for i, c := range sp.Creds { // tout est chiffré avant la première écriture
		if stored[i] = saved[i]; c.Secret {
			if stored[i], err = secret.Seal(s.Cipher, saved[i]); err != nil {
				return nil, false, err
			}
		}
	}
	for i, c := range sp.Creds {
		if err := s.setConfigValue(ctx, c.Key, stored[i]); err != nil {
			return nil, false, err
		}
	}
	return saved, true, nil
}

// SaveAutomatic : réglages de la tâche planifiée (valeurs contrôlées par l'appelant).
func (s *Service) SaveAutomatic(ctx context.Context, sp *Spec, automatic bool, frequency, retention int) error {
	auto := "0"
	if automatic {
		auto = "1"
	}
	for _, kv := range [][2]string{{sp.AutoKey, auto}, {sp.FreqKey, strconv.Itoa(frequency)}, {sp.RetKey, strconv.Itoa(retention)}} {
		if err := s.setConfigValue(ctx, kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

// ValidChoice indique si v figure dans la liste.
func ValidChoice(v int, list []Choice) bool {
	for _, c := range list {
		if c.Value == v {
			return true
		}
	}
	return false
}

// Provider : client avec l'identifiant enregistré ; nil, nil sans identifiant, ou pour un
// fournisseur local indisponible ou sans exécuteur (Run) ; ErrCredentialsUnreadable si
// l'identifiant ne se déchiffre plus.
func (s *Service) Provider(ctx context.Context, sp *Spec) (Provider, error) {
	if sp.Local() {
		if !sp.Available() || s.Run == nil {
			return nil, nil
		}
		return sp.NewLocal(s.Run, s.Now), nil
	}
	st, err := s.Load(ctx, sp)
	if err == nil && st.Unreadable {
		err = ErrCredentialsUnreadable
	}
	if err != nil || !st.Configured() {
		return nil, err
	}
	uid, err := s.InstanceUID(ctx)
	if err != nil {
		return nil, err
	}
	return sp.New(st.Credentials, uid), nil
}

// notify crée une notification critique (échec d'une opération automatique).
func (s *Service) notify(ctx context.Context, subject string, err error) {
	if _, nerr := notify.Add(ctx, s.DB, notify.SeverityCritical, subject, err.Error(), s.Now()); nerr != nil && s.Log != nil {
		s.Log.Error("notification", "err", nerr)
	}
}

// ErrFailed : la tâche planifiée a échoué (détails dans les notifications).
var ErrFailed = errors.New("snapshot task failed, see notifications")

// RunAutomatic : <fournisseur>:snapshot:create --frequency=N (aws:image:create). Rien sauf si
// le fournisseur est celui de la machine (ZFS : dataset disponible), la création automatique
// activée, l'identifiant présent et la fréquence égale à celle configurée ; création puis, si
// elle a réussi, rotation. Les échecs sont notifiés (gravité critique) et rendent ErrFailed.
func (s *Service) RunAutomatic(ctx context.Context, sp *Spec, frequency int) error {
	cloud, err := s.Cloud(ctx)
	if err != nil {
		return err
	}
	createFailed, cleanFailed := sp.CreateFailed, sp.CleanFailed
	if createFailed == "" {
		createFailed = "Creating a Snapshot failed"
	}
	if cleanFailed == "" {
		cleanFailed = "Cleaning Snapshots failed"
	}
	here := cloud == sp.Cloud
	if sp.Local() {
		here = sp.Available()
	}
	st, err := s.Load(ctx, sp)
	if err != nil {
		// Réglages illisibles (LP-AUDIT-202) : notifié, comme un échec de création.
		if here {
			s.notify(ctx, createFailed, err)
		}
		return err
	}
	if here && !st.Automatic {
		// Création automatique désactivée : plus d'alerte de fraîcheur (LP-AUDIT-202).
		_ = taskstate.Forget(ctx, s.DB, taskstate.CloudSnapshots)
	}
	if !here || !st.Automatic || (!st.Configured() && !st.Unreadable) || st.Frequency != frequency {
		return nil
	}
	p, err := s.Provider(ctx, sp)
	if err != nil {
		// Fournisseur injoignable ou identifiants illisibles (déchiffrement) : notifié
		// (LP-AUDIT-202 ; avant, seule la création et la rotation l'étaient).
		s.notify(ctx, createFailed, err)
		return ErrFailed
	}
	if _, err := p.Create(ctx, "", true); err != nil {
		s.notify(ctx, createFailed, err)
		return ErrFailed
	}
	// Fraîcheur (LP-AUDIT-202) : création réussie, quelle que soit la rotation.
	if err := taskstate.Succeeded(ctx, s.DB, taskstate.CloudSnapshots, s.Now()); err != nil && s.Log != nil {
		s.Log.Error("dernier instantané automatique non enregistré", "err", err)
	}
	before := s.Now().UTC().AddDate(0, 0, -st.Retention)
	if err := p.Clean(ctx, before); err != nil {
		s.notify(ctx, cleanFailed, err)
		return ErrFailed
	}
	return nil
}
