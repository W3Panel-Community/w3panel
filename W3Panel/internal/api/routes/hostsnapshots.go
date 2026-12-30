package routes

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/cloud"
	"w3panel/internal/system"
)

// Instantanés et types de sauvegarde du serveur (docs/doc_api.md ; G-168).
// Instantanés : ZFS quand /home est sur ZFS, et ceux de l'hébergeur réglé dans le panneau
// (Hetzner, Vultr, DigitalOcean, image AWS, Google Compute Engine), par les services du panneau.
// Rien de nouveau en root (w3panel-zfs tel quel). Pas de retour en arrière ni de restauration
// d'un site depuis un instantané.

// Snapshot : instantané de la machine.
type Snapshot struct {
	ID        string    `json:"id" doc:"<fournisseur>:<identifiant chez lui>, à utiliser dans les chemins"`
	Provider  string    `json:"provider" enum:"zfs,hetzner,vultr,do,aws,gce"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
	Size      string    `json:"size,omitempty" doc:"taille telle que la donne le fournisseur (absente pour AWS)"`
	Status    string    `json:"status,omitempty"`
	Automatic *bool     `json:"automatic,omitempty" doc:"zfs : créé par la tâche planifiée"`
	Deletable bool      `json:"deletable" doc:"faux : instantané que W3Panel n'a pas créé, ou protégé chez l'hébergeur"`
}

// NewSnapshot : POST /host/snapshots.
type NewSnapshot struct {
	Provider string `json:"provider,omitempty" doc:"facultatif quand la machine n'a qu'un fournisseur"`
	Name     string `json:"name,omitempty" doc:"défaut : nom daté proposé par le fournisseur ; zfs : préfixé par w3panel-"`
}

// SnapshotCreated : résultat de la tâche snapshot.create (instantané demandé à l'hébergeur).
type SnapshotCreated struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
}

// SnapshotSchedule : instantanés automatiques d'un fournisseur.
type SnapshotSchedule struct {
	Provider       string `json:"provider"`
	Automatic      bool   `json:"automatic"`
	FrequencyHours int    `json:"frequencyHours"`
	RetentionDays  int    `json:"retentionDays" doc:"les instantanés automatiques plus anciens sont supprimés"`
	Frequencies    []int  `json:"frequencies" doc:"fréquences permises, en heures"`
	Retentions     []int  `json:"retentions" doc:"durées de conservation permises, en jours"`
}

// SnapshotScheduleInput : PUT /host/snapshot-schedule.
type SnapshotScheduleInput struct {
	Provider       string `json:"provider,omitempty" doc:"facultatif quand la machine n'a qu'un fournisseur"`
	Automatic      *bool  `json:"automatic"`
	FrequencyHours *int   `json:"frequencyHours"`
	RetentionDays  *int   `json:"retentionDays"`
}

// BackupType : type de sauvegarde de ce serveur et ce qui le gère.
type BackupType struct {
	Type           string `json:"type" enum:"remote,databases,panel,zfs,cloud"`
	Available      bool   `json:"available" doc:"utilisable sur ce serveur (configuré, ou possible sur cette machine)"`
	Enabled        bool   `json:"enabled"`
	Schedule       string `json:"schedule,omitempty" doc:"expression cron de la tâche, ou fréquence réglée dans le panneau"`
	FrequencyHours int    `json:"frequencyHours,omitempty" doc:"zfs, cloud"`
	RetentionDays  int    `json:"retentionDays,omitempty"`
	Keep           int    `json:"keep,omitempty" doc:"panel : nombre de copies gardées"`
	Destination    string `json:"destination,omitempty" doc:"nom du stockage ou de l'hébergeur, jamais un identifiant"`
	Encrypted      *bool  `json:"encrypted,omitempty" doc:"remote : archives chiffrées par age"`
	Resource       string `json:"resource,omitempty" doc:"adresse de l'API qui le gère ; absente : information seulement"`
}

// snapshotSource : fournisseur d'instantanés de cette machine ; prov nil : hébergeur dont
// l'identifiant n'est pas saisi dans le panneau.
type snapshotSource struct {
	spec *cloud.Spec
	prov cloud.Provider
}

// snapshotSources : ZFS si /home est sur ZFS, puis l'hébergeur réglé dans le panneau.
func (d *Deps) snapshotSources(ctx context.Context) ([]snapshotSource, error) {
	hoster, err := d.Services.Cloud.Cloud(ctx)
	if err != nil {
		return nil, err
	}
	var out []snapshotSource
	for _, sp := range d.Services.CloudSpecs {
		if (sp.Local() && !sp.Available()) || (!sp.Local() && sp.Cloud != hoster) {
			continue
		}
		p, err := d.Services.Cloud.Provider(ctx, sp)
		if errors.Is(err, cloud.ErrCredentialsUnreadable) {
			p, err = nil, nil // à ressaisir dans le panneau : comme un hébergeur sans identifiant
		}
		if err != nil {
			return nil, err
		}
		out = append(out, snapshotSource{sp, p})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].spec.Local() && !out[j].spec.Local() })
	return out, nil
}

// errNoSnapshots : ni ZFS ni hébergeur configuré sur cette machine.
var errNoSnapshots = api.Conflict("SNAPSHOTS_UNAVAILABLE", "aucun fournisseur d'instantanés sur ce serveur : /home n'est pas sur ZFS et aucun hébergeur n'est configuré dans le panneau")

// pickSource choisit le fournisseur demandé (name), ou le seul de la machine ; configured :
// seulement parmi ceux qui ont un identifiant.
func pickSource(sources []snapshotSource, name string, configured bool) (*snapshotSource, error) {
	var list []snapshotSource
	for _, s := range sources {
		if !configured || s.prov != nil {
			list = append(list, s)
		}
	}
	if len(list) == 0 {
		return nil, errNoSnapshots
	}
	if name == "" {
		if len(list) == 1 {
			return &list[0], nil
		}
		var names []string
		for _, s := range list {
			names = append(names, s.spec.Cloud)
		}
		return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"provider": {"plusieurs fournisseurs sur ce serveur : " + strings.Join(names, ", ")}})
	}
	for i := range list {
		if list[i].spec.Cloud == name {
			return &list[i], nil
		}
	}
	return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"provider": {"fournisseur absent de ce serveur ou sans identifiant : " + name}})
}

// providerError : erreur d'un fournisseur traduite en erreur de l'API ; le détail va au journal.
func (d *Deps) providerError(sp *cloud.Spec, err error) error {
	var apiErr *cloud.APIError
	switch {
	case cloud.Unauthorized(err):
		return api.Conflict("PROVIDER_CREDENTIAL_INVALID", "l'hébergeur refuse l'identifiant enregistré : le ressaisir dans le panneau")
	case errors.Is(err, system.ErrNotAllowed):
		return api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"name": {"lettres, chiffres, point, tiret et soulignement seulement"}})
	case errors.As(err, &apiErr):
		d.Log.Warn("api : hébergeur", "fournisseur", sp.Cloud, "erreur", err)
		return &api.Error{Status: http.StatusBadGateway, Code: "PROVIDER_ERROR", Message: "l'hébergeur a refusé la demande ou ne répond pas"}
	}
	return err
}

// snapshotView : instantané en objet de l'API.
func snapshotView(sp *cloud.Spec, s cloud.Snapshot) Snapshot {
	out := Snapshot{ID: sp.Cloud + ":" + s.ID, Provider: sp.Cloud, Name: s.Name, CreatedAt: s.CreatedAt, Size: s.Size, Status: s.Status, Deletable: !s.DeleteProtected}
	if sp.Local() {
		auto := strings.HasPrefix(s.Name, cloud.ZFSAutoPrefix)
		out.Automatic = &auto
	}
	return out
}

// findSnapshot : fournisseur et instantané désignés par « <fournisseur>:<identifiant> » ; 404
// SNAPSHOT_NOT_FOUND sinon.
func (d *Deps) findSnapshot(ctx context.Context, param string) (*snapshotSource, *cloud.Snapshot, error) {
	notFound := api.NotFound("SNAPSHOT_NOT_FOUND", "instantané inconnu : "+param)
	name, id, ok := strings.Cut(param, ":")
	if !ok || id == "" {
		return nil, nil, notFound
	}
	sources, err := d.snapshotSources(ctx)
	if err != nil {
		return nil, nil, err
	}
	for i := range sources {
		src := &sources[i]
		if src.spec.Cloud != name || src.prov == nil {
			continue
		}
		list, err := src.prov.Snapshots(ctx)
		if err != nil {
			return nil, nil, d.providerError(src.spec, err)
		}
		for j := range list {
			if list[j].ID == id {
				return src, &list[j], nil
			}
		}
	}
	return nil, nil, notFound
}

// snapshotEvent : événement d'audit du panneau pour ce fournisseur (« ZFS_SNAPSHOT_CREATE »,
// « AWS_IMAGE_DELETE »…).
func snapshotEvent(sp *cloud.Spec, action string) string {
	return sp.EventPrefix + "_" + strings.ToUpper(sp.Noun) + "_" + action
}

// choiceValues : valeurs d'une liste de choix.
func choiceValues(list []cloud.Choice) []int {
	out := make([]int, 0, len(list))
	for _, c := range list {
		out = append(out, c.Value)
	}
	return out
}

// schedules : instantanés automatiques de chaque fournisseur de la machine.
func (d *Deps) schedules(ctx context.Context, sources []snapshotSource) ([]SnapshotSchedule, error) {
	out := []SnapshotSchedule{}
	for _, src := range sources {
		st, err := d.Services.Cloud.Load(ctx, src.spec)
		if err != nil {
			return nil, err
		}
		out = append(out, SnapshotSchedule{Provider: src.spec.Cloud, Automatic: st.Automatic, FrequencyHours: st.Frequency, RetentionDays: st.Retention,
			Frequencies: choiceValues(src.spec.Frequencies), Retentions: choiceValues(cloud.Retentions)})
	}
	return out, nil
}

// Tâches planifiées du paquet (packaging/cron/w3panel) : exports locaux de toutes les bases
// et copies de la base du panneau.
const (
	databasesBackupSchedule  = "15 3 * * *"
	databasesBackupRetention = 7
	panelBackupSchedule      = "15 4 * * *"
	panelBackupKeep          = 3
)

// registerSnapshots déclare les routes des instantanés et des types de sauvegarde.
func registerSnapshots(s *api.Server, d *Deps) {
	const tag = "Instantanés et sauvegardes du serveur"
	s.Add(
		api.Route{Method: "GET", Path: "/host/backup-types", Paginated: true, Tag: tag, Summary: "Types de sauvegarde de ce serveur", Scope: apikey.ScopeHostRead, Response: []BackupType{},
			Description: "Ce qui sauvegarde ce serveur, et l'adresse de l'API qui gère chaque type : sauvegarde distante des sites (`remote`), exports locaux de toutes " +
				"les bases (`databases`) et copies de la base du panneau (`panel`), faits chaque nuit par cron, instantanés ZFS de /home (`zfs`) et instantanés de la " +
				"machine chez l'hébergeur (`cloud`). Jamais d'identifiant.",
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				out := []BackupType{}
				remote := BackupType{Type: "remote", Resource: api.Prefix + "/host/backups"}
				st, err := d.Services.RemoteBackup.Load(ctx)
				if err != nil {
					return nil, err
				}
				if st != nil {
					enc := st.AgeRecipient != ""
					remote.Available, remote.Enabled, remote.Schedule, remote.RetentionDays, remote.Destination, remote.Encrypted = true, st.Enabled, st.Frequency, st.Retention, st.Provider, &enc
				}
				out = append(out, remote,
					BackupType{Type: "databases", Available: true, Enabled: true, Schedule: databasesBackupSchedule, RetentionDays: databasesBackupRetention},
					BackupType{Type: "panel", Available: true, Enabled: true, Schedule: panelBackupSchedule, Keep: panelBackupKeep})
				sources, err := d.snapshotSources(ctx)
				if err != nil {
					return nil, err
				}
				zfs, hoster := BackupType{Type: "zfs", Resource: api.Prefix + "/host/snapshots"}, BackupType{Type: "cloud", Resource: api.Prefix + "/host/snapshots"}
				for _, src := range sources {
					set, err := d.Services.Cloud.Load(ctx, src.spec)
					if err != nil {
						return nil, err
					}
					bt := &hoster
					if src.spec.Local() {
						bt = &zfs
					} else {
						bt.Destination = src.spec.Cloud
					}
					bt.Available = src.prov != nil
					bt.Enabled, bt.FrequencyHours, bt.RetentionDays = bt.Available && set.Automatic, set.Frequency, set.Retention
				}
				return append(out, zfs, hoster), nil
			}},
		api.Route{Method: "GET", Path: "/host/snapshots", Paginated: true, Tag: tag, Summary: "Instantanés de la machine", Scope: apikey.ScopeHostRead, Response: []Snapshot{},
			Description: "Instantanés ZFS du dataset de /home et instantanés de la machine chez l'hébergeur, du plus récent au plus ancien. " +
				"L'hébergeur est interrogé à chaque appel (quelques secondes).",
			Query:  []api.Param{{Name: "provider", Description: "un ou plusieurs fournisseurs : zfs, hetzner, vultr, do, aws, gce"}},
			Errors: []string{"SNAPSHOTS_UNAVAILABLE", "PROVIDER_CREDENTIAL_INVALID", "PROVIDER_ERROR"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				providers, _ := api.FilterValues(c.R, "provider")
				sources, err := d.snapshotSources(ctx)
				if err != nil {
					return nil, err
				}
				if _, err := pickSource(sources, "", true); errors.Is(err, errNoSnapshots) {
					return nil, err
				}
				out := []Snapshot{}
				for _, src := range sources {
					if src.prov == nil || (providers != nil && !slices.Contains(providers, src.spec.Cloud)) {
						continue
					}
					list, err := src.prov.Snapshots(ctx)
					if err != nil {
						return nil, d.providerError(src.spec, err)
					}
					for _, sn := range list {
						out = append(out, snapshotView(src.spec, sn))
					}
				}
				sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
				return out, nil
			}},
		api.Route{Method: "POST", Path: "/host/snapshots", Tag: tag, Summary: "Créer un instantané", Scope: apikey.ScopeHostWrite,
			Description: "ZFS : instantané récursif du dataset de /home, immédiat (201 avec l'instantané). Hébergeur : demande envoyée en tâche (202) ; " +
				"l'instantané apparaît dans la liste quand l'hébergeur l'a fini. `provider` est facultatif quand la machine n'en a qu'un.",
			Request: NewSnapshot{}, Response: Snapshot{}, Status: 201, Alt: []api.Alt{{Status: 202, Response: Job{}, Description: "instantané chez l'hébergeur (tâche)"}},
			Errors: []string{"SNAPSHOTS_UNAVAILABLE", "VALIDATION_FAILED", "PROVIDER_CREDENTIAL_INVALID", "PROVIDER_ERROR", "JOB_ALREADY_RUNNING"},
			Handle: func(c *api.Ctx) (any, error) {
				var in NewSnapshot
				if c.R.ContentLength != 0 {
					if err := c.Decode(&in); err != nil {
						return nil, err
					}
				}
				ctx := c.R.Context()
				sources, err := d.snapshotSources(ctx)
				if err != nil {
					return nil, err
				}
				src, err := pickSource(sources, strings.TrimSpace(in.Provider), true)
				if err != nil {
					return nil, err
				}
				name := strings.TrimSpace(in.Name)
				if name == "" {
					if name, err = src.prov.DefaultName(ctx); err != nil {
						return nil, d.providerError(src.spec, err)
					}
				}
				if len(name) > 255 || strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", map[string][]string{"name": {"255 caractères au plus, sur une ligne"}})
				}
				noun := strings.ToLower(src.spec.Noun)
				if !src.spec.Local() {
					sp, prov := src.spec, src.prov
					return d.submit(c, "snapshot.create", sp.Cloud, func(ctx context.Context, logf func(string, ...any)) (any, error) {
						logf("demande d'un instantané à %s : %s", sp.Label, name)
						created, err := prov.Create(ctx, name, false)
						if err != nil {
							var ae *api.Error
							if errors.As(d.providerError(sp, err), &ae) {
								return nil, &jobs.Error{Code: ae.Code, Message: ae.Message}
							}
							return nil, err
						}
						d.audit(ctx, c, snapshotEvent(sp, "CREATE"), map[string]any{noun + "Name": created})
						return SnapshotCreated{Provider: sp.Cloud, Name: created}, nil
					})
				}
				created, err := src.prov.Create(ctx, name, false)
				if err != nil {
					return nil, d.providerError(src.spec, err)
				}
				d.audit(ctx, c, snapshotEvent(src.spec, "CREATE"), map[string]any{noun + "Name": created})
				list, err := src.prov.Snapshots(ctx)
				if err != nil {
					return nil, d.providerError(src.spec, err)
				}
				out := Snapshot{ID: src.spec.Cloud + ":" + created, Provider: src.spec.Cloud, Name: created, CreatedAt: d.Now().UTC().Truncate(time.Second), Deletable: true}
				for _, sn := range list {
					if sn.ID == created {
						out = snapshotView(src.spec, sn)
					}
				}
				c.W.Header().Set("Location", api.Prefix+"/host/snapshots/"+out.ID)
				return out, nil
			}},
		api.Route{Method: "GET", Path: "/host/snapshots/{snapshot}", Tag: tag, Summary: "Fiche d'un instantané", Scope: apikey.ScopeHostRead, Response: Snapshot{},
			Errors: []string{"SNAPSHOT_NOT_FOUND", "PROVIDER_CREDENTIAL_INVALID", "PROVIDER_ERROR"},
			Handle: func(c *api.Ctx) (any, error) {
				src, sn, err := d.findSnapshot(c.R.Context(), c.Param("snapshot"))
				if err != nil {
					return nil, err
				}
				return snapshotView(src.spec, *sn), nil
			}},
		api.Route{Method: "DELETE", Path: "/host/snapshots/{snapshot}", Tag: tag, Summary: "Supprimer un instantané", Scope: apikey.ScopeSnapshotsWrite, Confirm: "snapshot",
			Description: "Irréversible. Refusé (409) pour un instantané que W3Panel n'a pas créé (ZFS : nom sans le préfixe w3panel-) ou protégé chez l'hébergeur. " +
				"Portée à part, jamais comprise dans host:write. Réponse 204, sans corps.",
			Status: 204, Errors: []string{"SNAPSHOT_NOT_FOUND", "SNAPSHOT_PROTECTED", "PROVIDER_CREDENTIAL_INVALID", "PROVIDER_ERROR"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				src, sn, err := d.findSnapshot(ctx, c.Param("snapshot"))
				if err != nil {
					return nil, err
				}
				if sn.DeleteProtected {
					return nil, api.Conflict("SNAPSHOT_PROTECTED", "instantané protégé : W3Panel ne l'a pas créé, ou l'hébergeur en interdit la suppression")
				}
				deleted, err := src.prov.Delete(ctx, sn.ID)
				if err != nil {
					return nil, d.providerError(src.spec, err)
				}
				if deleted == nil {
					return nil, api.NotFound("SNAPSHOT_NOT_FOUND", "instantané inconnu : "+c.Param("snapshot"))
				}
				noun := strings.ToLower(src.spec.Noun)
				d.audit(ctx, c, snapshotEvent(src.spec, "DELETE"), map[string]any{noun + "Id": deleted.ID, noun + "Name": deleted.Name})
				return nil, nil
			}},
		api.Route{Method: "GET", Path: "/host/snapshot-schedule", Tag: tag, Summary: "Instantanés automatiques", Scope: apikey.ScopeHostRead, Response: []SnapshotSchedule{},
			Description: "Par fournisseur de la machine : actif ou non, fréquence, conservation, et les valeurs permises.", Errors: []string{"SNAPSHOTS_UNAVAILABLE"},
			Handle: func(c *api.Ctx) (any, error) {
				sources, err := d.snapshotSources(c.R.Context())
				if err != nil {
					return nil, err
				}
				if len(sources) == 0 {
					return nil, errNoSnapshots
				}
				return d.schedules(c.R.Context(), sources)
			}},
		api.Route{Method: "PUT", Path: "/host/snapshot-schedule", Tag: tag, Summary: "Régler les instantanés automatiques d'un fournisseur", Scope: apikey.ScopeHostWrite,
			Description: "`automatic`, `frequencyHours` et `retentionDays` tous les trois ; valeurs parmi celles de GET. La tâche planifiée crée l'instantané puis " +
				"supprime les instantanés automatiques plus anciens que la durée de conservation. Réduire la conservation demande aussi `snapshots:write`. Rend la liste de GET.",
			Request: SnapshotScheduleInput{}, Response: []SnapshotSchedule{}, Errors: []string{"SNAPSHOTS_UNAVAILABLE", "VALIDATION_FAILED"},
			Handle: func(c *api.Ctx) (any, error) {
				var in SnapshotScheduleInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				sources, err := d.snapshotSources(ctx)
				if err != nil {
					return nil, err
				}
				src, err := pickSource(sources, strings.TrimSpace(in.Provider), false)
				if err != nil {
					return nil, err
				}
				bad := map[string][]string{}
				if in.Automatic == nil {
					bad["automatic"] = []string{"true ou false attendu"}
				}
				allowed := func(list []cloud.Choice) string {
					var s []string
					for _, v := range choiceValues(list) {
						s = append(s, strconv.Itoa(v))
					}
					return "une valeur parmi : " + strings.Join(s, ", ")
				}
				if in.FrequencyHours == nil || !cloud.ValidChoice(*in.FrequencyHours, src.spec.Frequencies) {
					bad["frequencyHours"] = []string{allowed(src.spec.Frequencies)}
				}
				if in.RetentionDays == nil || !cloud.ValidChoice(*in.RetentionDays, cloud.Retentions) {
					bad["retentionDays"] = []string{allowed(cloud.Retentions)}
				}
				if len(bad) > 0 {
					return nil, api.Unprocessable("VALIDATION_FAILED", "données refusées", bad)
				}
				// Réduire la conservation fait supprimer des instantanés par la tâche planifiée :
				// il faut aussi la portée qui permet de les supprimer (AX-19, audit du 22 nov. 2026).
				cur, err := d.Services.Cloud.Load(ctx, src.spec)
				if err != nil {
					return nil, err
				}
				if *in.Automatic && *in.RetentionDays < cur.Retention && !c.Key.Allows(apikey.ScopeSnapshotsWrite) {
					return nil, &api.Error{Status: http.StatusForbidden, Code: "INSUFFICIENT_SCOPE",
						Message: "portée requise : " + apikey.ScopeSnapshotsWrite + " (réduire la conservation supprime des instantanés)"}
				}
				if err := d.Services.Cloud.SaveAutomatic(ctx, src.spec, *in.Automatic, *in.FrequencyHours, *in.RetentionDays); err != nil {
					return nil, err
				}
				plural := strings.ToLower(src.spec.Plural())
				auto := map[bool]int{true: 1, false: 0}[*in.Automatic]
				d.audit(ctx, c, src.spec.EventPrefix+"_"+strings.ToUpper(plural)+"_SETTINGS_UPDATE",
					map[string]any{"automatic" + src.spec.Plural(): auto, "frequency": *in.FrequencyHours, "retentionPeriod": *in.RetentionDays})
				return d.schedules(ctx, sources)
			}},
	)
}
