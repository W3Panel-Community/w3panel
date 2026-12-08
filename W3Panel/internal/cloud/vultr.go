package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Vultr : instantanés de l'instance Vultr courante (API https://api.vultr.com/v2 ; l'instance
// est retrouvée par son identifiant v2 lu dans les métadonnées, à défaut par son IPv4 publique).
type Vultr struct {
	API      API
	Metadata Metadata
	once     sync.Once
	inst     *vultrInstance
	instErr  error
}

// Points d'accès réels.
const (
	VultrAPI      = "https://api.vultr.com/v2"
	VultrMetadata = "http://169.254.169.254"
)

// Statuts d'un instantané Vultr.
const (
	VultrComplete = "complete"
	VultrPending  = "pending"
)

// vultrInstance est une instance décrite par l'API Vultr.
type vultrInstance struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// instance charge la description de l'instance courante : par son identifiant v2 lu dans les
// métadonnées (instance-v2-id, L112) ; sinon par son IPv4 publique, en refusant une adresse
// qui désignerait plusieurs instances du compte.
func (v *Vultr) instance(ctx context.Context) (*vultrInstance, error) {
	v.once.Do(func() { v.inst, v.instErr = v.loadInstance(ctx) })
	return v.inst, v.instErr
}

// loadInstance interroge les métadonnées puis l'API (voir instance).
func (v *Vultr) loadInstance(ctx context.Context) (*vultrInstance, error) {
	if id, err := v.Metadata.Get(ctx, "latest/meta-data/instance-v2-id"); err == nil {
		if !safeID(id) {
			return nil, fmt.Errorf("identifiant d'instance invalide dans les métadonnées : %q", id)
		}
		var out struct {
			Instance vultrInstance `json:"instance"`
		}
		if err := v.API.Do(ctx, http.MethodGet, "instances/"+id, nil, &out); err != nil {
			return nil, err
		}
		if out.Instance.ID != id {
			return nil, fmt.Errorf("instance %s introuvable", id)
		}
		return &out.Instance, nil
	}
	ip, err := v.Metadata.Get(ctx, "latest/meta-data/public-ipv4")
	if err != nil {
		return nil, err
	}
	var out struct {
		Instances []vultrInstance `json:"instances"`
	}
	if err := v.API.Do(ctx, http.MethodGet, "instances?main_ip="+url.QueryEscape(ip), nil, &out); err != nil {
		return nil, err
	}
	switch {
	case len(out.Instances) == 0 || out.Instances[0].ID == "":
		return nil, fmt.Errorf("instance %s introuvable", ip)
	case len(out.Instances) > 1:
		return nil, fmt.Errorf("plusieurs instances ont l'adresse %s : instance non déterminée", ip)
	}
	return &out.Instances[0], nil
}

// Check : l'instance de la machine doit être lisible avec cette clé.
func (v *Vultr) Check(ctx context.Context) error {
	_, err := v.instance(ctx)
	return err
}

// DefaultName : libellé de l'instance.
func (v *Vultr) DefaultName(ctx context.Context) (string, error) {
	in, err := v.instance(ctx)
	if err != nil {
		return "", err
	}
	return in.Label, nil
}

// vultrSnapshot est un instantané décrit par l'API Vultr.
type vultrSnapshot struct {
	ID             string      `json:"id"`
	DateCreated    time.Time   `json:"date_created"`
	Description    string      `json:"description"`
	CompressedSize json.Number `json:"compressed_size"`
	Status         string      `json:"status"`
}

// snapshot convertit un instantané Vultr en instantané du panneau.
func (s *vultrSnapshot) snapshot() Snapshot {
	out := Snapshot{ID: s.ID, Name: s.Description, CreatedAt: s.DateCreated, Status: s.Status, Size: s.CompressedSize.String()}
	if out.Size == "" {
		out.Size = "0"
	}
	if s.Status == VultrComplete {
		bytes, _ := s.CompressedSize.Float64()
		out.Size = fmt.Sprintf("%.0f GB", math.Max(bytes, 0)/math.Pow(1024, 3))
	}
	return out
}

// Snapshots : instantanés dont la description contient l'identifiant de l'instance (règle
// du PHP), toutes pages lues, plus récent d'abord.
func (v *Vultr) Snapshots(ctx context.Context) ([]Snapshot, error) {
	in, err := v.instance(ctx)
	if err != nil {
		return nil, err
	}
	var out []Snapshot
	cursor := ""
	for page := 0; page < 1000; page++ {
		path := "snapshots?per_page=500"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		var resp struct {
			Snapshots []vultrSnapshot `json:"snapshots"`
			Meta      struct {
				Links struct {
					Next string `json:"next"`
				} `json:"links"`
			} `json:"meta"`
		}
		if err := v.API.Do(ctx, http.MethodGet, path, nil, &resp); err != nil {
			return nil, err
		}
		for i := range resp.Snapshots {
			if strings.Contains(resp.Snapshots[i].Description, in.ID) {
				out = append(out, resp.Snapshots[i].snapshot())
			}
		}
		if cursor = resp.Meta.Links.Next; cursor == "" || len(resp.Snapshots) == 0 {
			break
		}
	}
	sortNewest(out)
	return out, nil
}

// Create : description « <nom>-<id de l'instance> » (saisie) ou « <libellé>-<id> »
// (tâche planifiée).
func (v *Vultr) Create(ctx context.Context, name string, automatic bool) (string, error) {
	in, err := v.instance(ctx)
	if err != nil {
		return "", err
	}
	if automatic {
		name = in.Label
	}
	name = fmt.Sprintf("%s-%s", name, in.ID)
	return name, v.API.Do(ctx, http.MethodPost, "snapshots", map[string]string{"instance_id": in.ID, "description": name}, nil)
}

// Delete : instantané de cette instance seulement (le PHP supprimait tout instantané du
// compte).
func (v *Vultr) Delete(ctx context.Context, id string) (*Snapshot, error) {
	if !safeID(id) {
		return nil, nil
	}
	in, err := v.instance(ctx)
	if err != nil {
		return nil, err
	}
	var out struct {
		Snapshot *vultrSnapshot `json:"snapshot"`
	}
	err = v.API.Do(ctx, http.MethodGet, "snapshots/"+id, nil, &out)
	if ae, ok := err.(*APIError); ok && ae.Status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil || out.Snapshot == nil || !strings.Contains(out.Snapshot.Description, in.ID) {
		return nil, err
	}
	s := out.Snapshot.snapshot()
	return &s, v.API.Do(ctx, http.MethodDelete, "snapshots/"+id, nil, nil)
}

// Clean : instantanés terminés créés avant before.
func (v *Vultr) Clean(ctx context.Context, before time.Time) error {
	list, err := v.Snapshots(ctx)
	if err != nil {
		return err
	}
	for _, s := range list {
		if s.Status == VultrComplete && s.CreatedAt.Before(before) {
			if err := v.API.Do(ctx, http.MethodDelete, "snapshots/"+s.ID, nil, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// safeID : identifiant utilisable dans un chemin d'API (UUID, nombre).
func safeID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-') {
			return false
		}
	}
	return true
}
