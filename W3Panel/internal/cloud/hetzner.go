package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Hetzner : instantanés du serveur Hetzner Cloud courant (API https://api.hetzner.cloud/v1,
// métadonnées http://169.254.169.254/hetzner/v1/metadata).
type Hetzner struct {
	API      API
	Metadata Metadata
	Now      func() time.Time
	once     sync.Once
	id       string
	idErr    error
}

// Points d'accès réels.
const (
	HetznerAPI      = "https://api.hetzner.cloud/v1"
	HetznerMetadata = "http://169.254.169.254/hetzner/v1/metadata"
)

// Statuts d'une image Hetzner.
const (
	HetznerAvailable = "available"
	HetznerCreating  = "creating"
)

// instanceID lit l'identifiant du serveur courant (service de métadonnées).
func (h *Hetzner) instanceID(ctx context.Context) (string, error) {
	h.once.Do(func() { h.id, h.idErr = h.Metadata.Get(ctx, "instance-id") })
	return h.id, h.idErr
}

// hetznerServer est un serveur décrit par l'API Hetzner.
type hetznerServer struct {
	Name string `json:"name"`
}

// server charge la description du serveur courant.
func (h *Hetzner) server(ctx context.Context) (*hetznerServer, error) {
	id, err := h.instanceID(ctx)
	if err != nil {
		return nil, err
	}
	var out struct {
		Server *hetznerServer `json:"server"`
	}
	if err := h.API.Do(ctx, http.MethodGet, "servers/"+id, nil, &out); err != nil {
		return nil, err
	}
	if out.Server == nil {
		return nil, fmt.Errorf("serveur %s introuvable", id)
	}
	return out.Server, nil
}

// Check : le serveur de la machine doit être lisible avec ce jeton.
func (h *Hetzner) Check(ctx context.Context) error {
	_, err := h.server(ctx)
	return err
}

// DefaultName : nom du serveur.
func (h *Hetzner) DefaultName(ctx context.Context) (string, error) {
	s, err := h.server(ctx)
	if err != nil {
		return "", err
	}
	return s.Name, nil
}

// hetznerImage est une image (instantané) décrite par l'API Hetzner.
type hetznerImage struct {
	ID          json.Number `json:"id"`
	Type        string      `json:"type"`
	Status      string      `json:"status"`
	Description string      `json:"description"`
	ImageSize   *float64    `json:"image_size"`
	Created     time.Time   `json:"created"`
	Protection  struct {
		Delete bool `json:"delete"`
	} `json:"protection"`
	CreatedFrom *struct {
		ID json.Number `json:"id"`
	} `json:"created_from"`
}

// numberFormat1 : number_format($n, 1) de PHP (séparateur de milliers « , »).
func numberFormat1(f float64) string {
	s := strconv.FormatFloat(f, 'f', 1, 64)
	intPart, dec := s[:len(s)-2], s[len(s)-2:]
	neg := ""
	if intPart != "" && intPart[0] == '-' {
		neg, intPart = "-", intPart[1:]
	}
	for i := len(intPart) - 3; i > 0; i -= 3 {
		intPart = intPart[:i] + "," + intPart[i:]
	}
	return neg + intPart + dec
}

// snapshot convertit une image Hetzner en instantané du panneau.
func (img *hetznerImage) snapshot() Snapshot {
	s := Snapshot{ID: img.ID.String(), Name: img.Description, CreatedAt: img.Created, Status: img.Status, DeleteProtected: img.Protection.Delete}
	if img.ImageSize != nil {
		if img.Status == HetznerAvailable {
			s.Size = numberFormat1(*img.ImageSize)
		} else {
			s.Size = strconv.FormatFloat(*img.ImageSize, 'f', -1, 64)
		}
	}
	return s
}

// createdFrom indique si l'image a été créée à partir du serveur donné.
func (img *hetznerImage) createdFrom(id string) bool {
	return img.CreatedFrom != nil && img.CreatedFrom.ID.String() == id
}

// Snapshots : images « snapshot » créées depuis ce serveur, toutes pages lues (le PHP ne
// lisait que la première page de 25 images du compte).
func (h *Hetzner) Snapshots(ctx context.Context) ([]Snapshot, error) {
	id, err := h.instanceID(ctx)
	if err != nil {
		return nil, err
	}
	var out []Snapshot
	for page := 1; page > 0; {
		var resp struct {
			Images []hetznerImage `json:"images"`
			Meta   struct {
				Pagination struct {
					NextPage *int `json:"next_page"`
				} `json:"pagination"`
			} `json:"meta"`
		}
		if err := h.API.Do(ctx, http.MethodGet, fmt.Sprintf("images?type=snapshot&per_page=50&page=%d", page), nil, &resp); err != nil {
			return nil, err
		}
		for i := range resp.Images {
			if resp.Images[i].createdFrom(id) {
				out = append(out, resp.Images[i].snapshot())
			}
		}
		page = 0
		if n := resp.Meta.Pagination.NextPage; n != nil && *n > 0 && len(resp.Images) > 0 {
			page = *n
		}
	}
	sortNewest(out)
	return out, nil
}

// sortNewest trie les instantanés du plus récent au plus ancien.
func sortNewest(s []Snapshot) {
	sort.SliceStable(s, func(i, j int) bool { return s[i].CreatedAt.After(s[j].CreatedAt) })
}

// Create : actions/create_image (description = nom). Tâche planifiée : « <serveur>-<date ISO
// 8601 UTC> ».
func (h *Hetzner) Create(ctx context.Context, name string, automatic bool) (string, error) {
	id, err := h.instanceID(ctx)
	if err != nil {
		return "", err
	}
	if automatic {
		srv, err := h.server(ctx)
		if err != nil {
			return "", err
		}
		name = srv.Name
		if name != "" {
			name += "-" + clockOrNow(h.Now)().UTC().Format("2006-01-02T15:04:05-07:00")
		}
	}
	err = h.API.Do(ctx, http.MethodPost, "servers/"+id+"/actions/create_image", map[string]string{"description": name, "type": "snapshot"}, nil)
	return name, err
}

// image charge une image Hetzner par son identifiant (nil, nil si l'API répond 404).
func (h *Hetzner) image(ctx context.Context, imageID string) (*hetznerImage, error) {
	var out struct {
		Image *hetznerImage `json:"image"`
	}
	err := h.API.Do(ctx, http.MethodGet, "images/"+imageID, nil, &out)
	if ae, ok := err.(*APIError); ok && ae.Status == http.StatusNotFound {
		return nil, nil
	}
	return out.Image, err
}

// Delete : image de ce serveur seulement (le PHP supprimait toute image du compte).
func (h *Hetzner) Delete(ctx context.Context, imageID string) (*Snapshot, error) {
	if !isNumericID(imageID) {
		return nil, nil
	}
	id, err := h.instanceID(ctx)
	if err != nil {
		return nil, err
	}
	img, err := h.image(ctx, imageID)
	if err != nil || img == nil || !img.createdFrom(id) || img.Type != "snapshot" {
		return nil, err
	}
	s := img.snapshot()
	return &s, h.API.Do(ctx, http.MethodDelete, "images/"+imageID, nil, nil)
}

// Clean : images disponibles, non protégées, créées avant before + 5 min (marge du PHP).
func (h *Hetzner) Clean(ctx context.Context, before time.Time) error {
	list, err := h.Snapshots(ctx)
	if err != nil {
		return err
	}
	limit := before.Add(5 * time.Minute)
	for _, s := range list {
		if s.Status == HetznerAvailable && s.CreatedAt.Before(limit) && !s.DeleteProtected {
			if err := h.API.Do(ctx, http.MethodDelete, "images/"+s.ID, nil, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// isNumericID indique si la chaîne est un identifiant numérique (20 chiffres au plus).
func isNumericID(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
