package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DigitalOcean : instantanés du droplet courant et de ses volumes (API
// https://api.digitalocean.com/v2, métadonnées http://169.254.169.254/metadata/v1). Seuls les
// instantanés dont le nom finit par « -wpanel » sont gérés (règle de suffixe du PHP).
type DigitalOcean struct {
	API      API
	Metadata Metadata
	Now      func() time.Time
	once     sync.Once
	id       string
	idErr    error
}

// Points d'accès réels.
const (
	DigitalOceanAPI      = "https://api.digitalocean.com/v2"
	DigitalOceanMetadata = "http://169.254.169.254/metadata/v1"
)

const doSuffix = "-wpanel"

// dropletID lit l'identifiant du droplet courant (service de métadonnées).
func (d *DigitalOcean) dropletID(ctx context.Context) (string, error) {
	d.once.Do(func() { d.id, d.idErr = d.Metadata.Get(ctx, "id") })
	return d.id, d.idErr
}

// doDroplet est un droplet décrit par l'API DigitalOcean.
type doDroplet struct {
	ID        json.Number `json:"id"`
	Name      string      `json:"name"`
	VolumeIDs []string    `json:"volume_ids"`
}

// droplet charge la description du droplet courant.
func (d *DigitalOcean) droplet(ctx context.Context) (*doDroplet, error) {
	id, err := d.dropletID(ctx)
	if err != nil {
		return nil, err
	}
	var out struct {
		Droplet *doDroplet `json:"droplet"`
	}
	if err := d.API.Do(ctx, http.MethodGet, "droplets/"+id, nil, &out); err != nil {
		return nil, err
	}
	if out.Droplet == nil {
		return nil, fmt.Errorf("droplet %s introuvable", id)
	}
	return out.Droplet, nil
}

// Check : le droplet de la machine doit être lisible avec ce jeton.
func (d *DigitalOcean) Check(ctx context.Context) error {
	_, err := d.droplet(ctx)
	return err
}

// DefaultName : « <droplet>-<horodatage> » (identifiant si le droplet n'a pas de nom).
func (d *DigitalOcean) DefaultName(ctx context.Context) (string, error) {
	dr, err := d.droplet(ctx)
	if err != nil {
		return "", err
	}
	name := dr.Name
	if name == "" {
		name = dr.ID.String()
	}
	return fmt.Sprintf("%s-%d", name, clockOrNow(d.Now)().Unix()), nil
}

// doSnapshot est un instantané décrit par l'API DigitalOcean.
type doSnapshot struct {
	ID         json.Number `json:"id"`
	Name       string      `json:"name"`
	CreatedAt  time.Time   `json:"created_at"`
	ResourceID json.Number `json:"resource_id"`
	SizeGB     float64     `json:"size_gigabytes"`
}

// snapshot convertit un instantané DigitalOcean en instantané du panneau.
func (s *doSnapshot) snapshot() Snapshot {
	return Snapshot{ID: s.ID.String(), Name: s.Name, CreatedAt: s.CreatedAt, Size: strconv.FormatFloat(s.SizeGB, 'f', -1, 64)}
}

// list lit toutes les pages d'une liste d'instantanés (links.pages.next, même hôte que
// l'API seulement) et ne garde que ceux qui finissent par « -wpanel ».
func (d *DigitalOcean) list(ctx context.Context, path string) ([]doSnapshot, error) {
	var out []doSnapshot
	for page := 0; path != "" && page < 1000; page++ {
		var resp struct {
			Snapshots []doSnapshot `json:"snapshots"`
			Links     struct {
				Pages struct {
					Next string `json:"next"`
				} `json:"pages"`
			} `json:"links"`
		}
		if err := d.API.Do(ctx, http.MethodGet, path, nil, &resp); err != nil {
			return nil, err
		}
		for _, s := range resp.Snapshots {
			if strings.HasSuffix(s.Name, doSuffix) {
				out = append(out, s)
			}
		}
		path = ""
		if next := resp.Links.Pages.Next; next != "" && len(resp.Snapshots) > 0 {
			if !strings.HasPrefix(next, strings.TrimRight(d.API.BaseURL, "/")+"/") {
				return nil, errors.New("pagination DigitalOcean : lien inattendu")
			}
			path = next
		}
	}
	return out, nil
}

// dropletSnapshots liste les instantanés du droplet courant.
func (d *DigitalOcean) dropletSnapshots(ctx context.Context) ([]Snapshot, error) {
	id, err := d.dropletID(ctx)
	if err != nil {
		return nil, err
	}
	all, err := d.list(ctx, "snapshots?page=1&per_page=200&resource_type=droplet")
	if err != nil {
		return nil, err
	}
	var out []Snapshot
	for i := range all {
		if all[i].ResourceID.String() == id {
			out = append(out, all[i].snapshot())
		}
	}
	return out, nil
}

// Snapshots : instantanés « -wpanel » du droplet (pas ceux des volumes), plus récent d'abord.
func (d *DigitalOcean) Snapshots(ctx context.Context) ([]Snapshot, error) {
	out, err := d.dropletSnapshots(ctx)
	if err != nil {
		return nil, err
	}
	sortNewest(out)
	return out, nil
}

// Create : instantané du droplet (suffixe « -wpanel » ajouté s'il manque) puis de chacun de ses
// volumes (« <volume>-<AAAA-MM-JJ>-<horodatage>-wpanel »). Tâche planifiée : « <droplet>-
// <horodatage>-wpanel ».
func (d *DigitalOcean) Create(ctx context.Context, name string, automatic bool) (string, error) {
	dr, err := d.droplet(ctx)
	if err != nil {
		return "", err
	}
	now := clockOrNow(d.Now)()
	if automatic {
		name = fmt.Sprintf("%s-%d%s", dr.Name, now.Unix(), doSuffix)
	}
	if !strings.HasSuffix(name, doSuffix) {
		name += doSuffix
	}
	if err := d.API.Do(ctx, http.MethodPost, "droplets/"+dr.ID.String()+"/actions", map[string]string{"name": name, "type": "snapshot"}, nil); err != nil {
		return "", err
	}
	for _, vid := range dr.VolumeIDs {
		if !safeID(vid) {
			continue
		}
		var vol struct {
			Volume *struct {
				Name string `json:"name"`
			} `json:"volume"`
		}
		if err := d.API.Do(ctx, http.MethodGet, "volumes/"+vid, nil, &vol); err != nil {
			return name, fmt.Errorf("volume %s : %w", vid, err)
		}
		if vol.Volume == nil {
			continue
		}
		vname := fmt.Sprintf("%s-%s-%d%s", vol.Volume.Name, now.Format("2006-01-02"), now.Unix(), doSuffix)
		if err := d.API.Do(ctx, http.MethodPost, "volumes/"+vid+"/snapshots", map[string]string{"name": vname}, nil); err != nil {
			return name, fmt.Errorf("volume %s : %w", vid, err)
		}
	}
	return name, nil
}

// Delete : instantané « -wpanel » de ce droplet seulement (le PHP acceptait celui de tout
// droplet du compte).
func (d *DigitalOcean) Delete(ctx context.Context, id string) (*Snapshot, error) {
	if !isNumericID(id) {
		return nil, nil
	}
	list, err := d.dropletSnapshots(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range list {
		if s.ID == id {
			return &s, d.API.Do(ctx, http.MethodDelete, "snapshots/"+id, nil, nil)
		}
	}
	return nil, nil
}

// Clean : instantanés du droplet créés avant before, puis ceux des volumes créés avant
// before + 5 min (marges du PHP).
func (d *DigitalOcean) Clean(ctx context.Context, before time.Time) error {
	list, err := d.dropletSnapshots(ctx)
	if err != nil {
		return err
	}
	for _, s := range list {
		if s.CreatedAt.Before(before) {
			if err := d.API.Do(ctx, http.MethodDelete, "snapshots/"+s.ID, nil, nil); err != nil {
				return err
			}
		}
	}
	dr, err := d.droplet(ctx)
	if err != nil {
		return err
	}
	limit := before.Add(5 * time.Minute)
	for _, vid := range dr.VolumeIDs {
		if !safeID(vid) {
			continue
		}
		snaps, err := d.list(ctx, "volumes/"+vid+"/snapshots?page=1&per_page=200")
		if err != nil {
			return fmt.Errorf("volume %s : %w", vid, err)
		}
		for _, s := range snaps {
			if s.CreatedAt.Before(limit) {
				if err := d.API.Do(ctx, http.MethodDelete, "snapshots/"+s.ID.String(), nil, nil); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
