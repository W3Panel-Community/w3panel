package routes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/remotebackup"
	"w3panel/internal/system"
)

// Sauvegardes des sites (G-154, docs/doc_api.md) : sauvegarde d'un seul site, liste,
// fiche, téléchargement (…/archive), restauration (/sites/{site}/restores) et suppression d'une
// archive de la sauvegarde distante. Portées du site (sites:read, sites:write), sauf le
// téléchargement et la restauration, qui gardent chacun la leur. La
// page Backups du panneau ne change pas : elle sauvegarde toujours tous les sites. Le client
// ne donne qu'un domaine (site existant) et une sauvegarde (AAAA-MM-JJTHH.MM) : l'archive est
// retrouvée dans le catalogue relu, root contrôle de nouveau son chemin.

// BackupArchive : archive d'un site dans une sauvegarde.
type BackupArchive struct {
	Backup    string `json:"backup" doc:"sauvegarde : AAAA-MM-JJTHH.MM (heure du serveur)"`
	Domain    string `json:"site" doc:"site actuel de l'utilisateur ; vide : site supprimé depuis"`
	User      string `json:"user"`
	Encrypted bool   `json:"encrypted" doc:"archive chiffrée par age (backup.tar.age)"`
	Size      int64  `json:"size" doc:"octets"`
}

// BackupSet : une sauvegarde et ses archives.
type BackupSet struct {
	Backup   string          `json:"backup" doc:"AAAA-MM-JJTHH.MM"`
	Archives []BackupArchive `json:"archives"`
}

// SiteBackupDone : sauvegarde d'un site terminée (résultat de la tâche).
type SiteBackupDone struct {
	Domain         string `json:"site"`
	Backup         string `json:"backup" doc:"AAAA-MM-JJTHH.MM"`
	Encrypted      bool   `json:"encrypted"`
	DatabasesError string `json:"databasesError,omitempty" doc:"échec de la sauvegarde des bases : archive envoyée avec les dumps précédents"`
}

// RestoreInput : POST /sites/{site}/restores. Clé privée age pour une archive chiffrée seulement.
type RestoreInput struct {
	Backup   string `json:"backup" doc:"sauvegarde à restaurer : AAAA-MM-JJTHH.MM"`
	Identity string `json:"identity,omitempty" doc:"clé privée age (AGE-SECRET-KEY-1…), archive chiffrée seulement ; jamais enregistrée ni journalisée"`
}

// RestoreDone : compte rendu d'une restauration réussie (résultat de la tâche).
type RestoreDone struct {
	Domain    string   `json:"site"`
	Backup    string   `json:"backup"`
	Encrypted bool     `json:"encrypted"`
	Replaced  []string `json:"replaced" doc:"entrées du dossier du site remplacées"`
	Kept      []string `json:"kept" doc:"entrées protégées gardées"`
	Databases []string `json:"databases" doc:"bases rechargées, ou motif"`
	Notes     []string `json:"notes"`
	Vhost     string   `json:"vhost,omitempty" doc:"vhost archivé, non appliqué"`
	Settings  string   `json:"settings,omitempty" doc:"réglages archivés, non appliqués"`
}

// BackupDeleted : archives supprimées.
type BackupDeleted struct {
	Domain   string   `json:"site"`
	Backup   string   `json:"backup"`
	Archives []string `json:"archives" doc:"backup.tar, backup.tar.age"`
}

// backupIDRe : identifiant d'une sauvegarde (dossiers AAAA-MM-JJ/HH.MM du stockage).
var backupIDRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})T(\d{2}\.\d{2})$`)

// backupID : identifiant d'une sauvegarde à partir de ses dossiers.
func backupID(date, hour string) string { return date + "T" + hour }

// parseBackupID : date et heure d'un identifiant, 400 s'il est mal formé.
func parseBackupID(id string) (string, string, error) {
	m := backupIDRe.FindStringSubmatch(id)
	if m == nil {
		return "", "", api.Unprocessable("INVALID_BACKUP", "données refusées", map[string][]string{"backup": {"AAAA-MM-JJTHH.MM attendu"}})
	}
	return m[1], m[2], nil
}

// maxBackupDownloads : téléchargements d'archives en même temps (chacun lit le stockage et
// occupe le réseau du serveur).
const maxBackupDownloads = 2

// backupDownloads : places de téléchargement libres.
var backupDownloads = make(chan struct{}, maxBackupDownloads)

// backupAPIError : erreurs du service traduites en erreurs de l'API ; les autres sont rendues
// telles quelles (500).
func backupAPIError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, remotebackup.ErrNotConfigured):
		return api.Conflict("BACKUP_NOT_CONFIGURED", "sauvegarde distante non configurée")
	case errors.Is(err, remotebackup.ErrDisabled):
		return api.Conflict("BACKUP_DISABLED", "sauvegarde distante désactivée")
	case errors.Is(err, remotebackup.ErrDropboxRelay):
		return api.Conflict("PROVIDER_UNSUPPORTED", "Dropbox n'est pas pris en charge")
	case errors.Is(err, remotebackup.ErrSiteNotFound):
		return api.NotFound("SITE_NOT_FOUND", "site inconnu")
	case errors.Is(err, remotebackup.ErrArchiveNotFound):
		return api.NotFound("BACKUP_NOT_FOUND", "aucune archive de ce site dans cette sauvegarde")
	case errors.Is(err, remotebackup.ErrSiteExcluded):
		return api.Conflict("SITE_EXCLUDED", "site exclu de la sauvegarde distante")
	case errors.Is(err, remotebackup.ErrBusy), errors.Is(err, remotebackup.ErrRestoreBusy):
		return api.Conflict("BACKUP_BUSY", "une sauvegarde ou une restauration est déjà en cours")
	case errors.Is(err, remotebackup.ErrRestorePending):
		return api.Conflict("RESTORE_PENDING", "restauration précédente du site non réglée (wpanelctl site:restore:rollback ou site:restore:discard)")
	case errors.Is(err, remotebackup.ErrIdentityRequired):
		return api.Unprocessable("IDENTITY_REQUIRED", "archive chiffrée : clé privée age requise", map[string][]string{"identity": {"requise"}})
	case errors.Is(err, remotebackup.ErrIdentityInvalid):
		return api.Unprocessable("IDENTITY_INVALID", "clé privée age invalide", map[string][]string{"identity": {"AGE-SECRET-KEY-1… attendu"}})
	}
	return err
}

// jobBackupError : même traduction dans une tâche (code stable de l'erreur de la tâche).
func jobBackupError(err error) error {
	var ae *api.Error
	if errors.As(backupAPIError(err), &ae) {
		return &jobs.Error{Code: ae.Code, Message: ae.Message}
	}
	return err
}

func archivesView(list []remotebackup.Archive) []BackupArchive {
	out := make([]BackupArchive, 0, len(list))
	for _, a := range list {
		out = append(out, BackupArchive{Backup: backupID(a.Date, a.Time), Domain: a.Domain, User: a.User, Encrypted: a.Encrypted, Size: a.Size})
	}
	return out
}

func registerBackups(s *api.Server, d *Deps) {
	rb := func() *remotebackup.Service { return d.Services.RemoteBackup }
	const tag = "Sauvegardes"
	s.Add(
		api.Route{Method: "GET", Path: "/host/backups", Paginated: true, Tag: tag, Summary: "Sauvegardes présentes sur le stockage distant", Scope: apikey.ScopeHostRead,
			Description: "Page Backups du panneau : de la plus récente à la plus ancienne, archives de chaque site. Une archive dont le site a été supprimé a `domain` vide. " +
				"Lecture du stockage (quelques secondes).",
			// Plus de ?site= (AX-41) : doublon de GET /sites/{site}/backups.
			Response: []BackupSet{}, Errors: []string{"BACKUP_NOT_CONFIGURED", "PROVIDER_UNSUPPORTED"},
			Handle: func(c *api.Ctx) (any, error) {
				ctx := c.R.Context()
				catalogueDeadline(c)
				sets, err := rb().Catalogue(ctx)
				if err != nil {
					return nil, backupAPIError(err)
				}
				out := make([]BackupSet, 0, len(sets))
				for _, set := range sets {
					out = append(out, BackupSet{Backup: backupID(set.Date, set.Time), Archives: archivesView(set.Archives)})
				}
				return out, nil
			}},
		api.Route{Method: "POST", Path: "/host/backups", Tag: tag, Summary: "Sauvegarder tous les sites (tâche)", Scope: apikey.ScopeHostWrite,
			Description: "Équivalent de `wpanelctl remote-backup:create` et du bouton de la page Backups : sauvegarde distante de tous les sites, avec la rotation " +
				"réglée dans le panneau. Sans corps. Un seul site : POST /sites/{site}/backups. Une base : POST /databases/{database}/exports.",
			Response: Job{}, Status: 202, Errors: []string{"JOB_ALREADY_RUNNING"},
			Handle: func(c *api.Ctx) (any, error) {
				return d.submit(c, "backup.remote", "all", func(ctx context.Context, logf func(string, ...any)) (any, error) {
					err := rb().Run(ctx)
					if errors.Is(err, remotebackup.ErrBusy) {
						return nil, &jobs.Error{Code: "BACKUP_BUSY", Message: err.Error()}
					}
					return nil, err
				})
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/backups", Paginated: true, Tag: tag, Summary: "Sauvegardes d'un site", Scope: apikey.ScopeSitesRead,
			Description: "Archives du site sur le stockage distant, de la plus récente à la plus ancienne.",
			Response:    []BackupArchive{}, Errors: []string{"BACKUP_NOT_CONFIGURED", "PROVIDER_UNSUPPORTED", "SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				catalogueDeadline(c)
				list, err := rb().SiteArchives(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, backupAPIError(err)
				}
				return archivesView(list), nil
			}},
		api.Route{Method: "POST", Path: "/sites/{site}/backups", Tag: tag, Summary: "Sauvegarder un seul site (tâche)", Scope: apikey.ScopeSitesWrite,
			Description: "Bases du site, puis archive de son dossier vers le stockage distant, dans une nouvelle sauvegarde (heure du serveur). " +
				"Aucune rotation. La sauvegarde de tous les sites est `POST /host/backups`.",
			Response: Job{}, Status: 202,
			Errors: []string{"SITE_NOT_FOUND", "BACKUP_NOT_CONFIGURED", "BACKUP_DISABLED", "PROVIDER_UNSUPPORTED", "SITE_EXCLUDED", "BACKUP_BUSY", "JOB_ALREADY_RUNNING"},
			Handle: func(c *api.Ctx) (any, error) {
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				return d.submitLocked(c, "backup.site", st.DomainName, []jobs.Lock{siteLock(st.DomainName, false)}, func(ctx context.Context, logf func(string, ...any)) (any, error) {
					logf("sauvegarde de %s", st.DomainName)
					ctx, cancel := context.WithTimeout(ctx, remotebackup.RunTimeout)
					defer cancel()
					res, err := rb().BackupSite(withBackupSteps(ctx), st.DomainName)
					if err != nil {
						return nil, jobBackupError(err)
					}
					if res.DatabasesError != "" {
						logf("bases : %s", res.DatabasesError)
					}
					d.audit(ctx, c, "API_BACKUP_CREATE", map[string]any{"site": res.Domain, "backup": backupID(res.Date, res.Time), "encrypted": res.Encrypted})
					logf("sauvegarde %s envoyée", backupID(res.Date, res.Time))
					return SiteBackupDone{Domain: res.Domain, Backup: backupID(res.Date, res.Time), Encrypted: res.Encrypted, DatabasesError: res.DatabasesError}, nil
				})
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/backups/{backup}", Tag: tag, Summary: "Fiche d'une sauvegarde d'un site", Scope: apikey.ScopeSitesRead,
			Description: "Archive du site dans cette sauvegarde (la forme chiffrée si les deux existent). Lecture du stockage (quelques secondes).",
			Response:    BackupArchive{}, Errors: []string{"INVALID_BACKUP", "SITE_NOT_FOUND", "BACKUP_NOT_FOUND", "BACKUP_NOT_CONFIGURED", "PROVIDER_UNSUPPORTED"},
			Handle: func(c *api.Ctx) (any, error) {
				date, hour, err := parseBackupID(c.Param("backup"))
				if err != nil {
					return nil, err
				}
				catalogueDeadline(c)
				_, a, err := rb().FindArchive(c.R.Context(), c.Param("site"), date, hour)
				if err != nil {
					return nil, backupAPIError(err)
				}
				return archivesView([]remotebackup.Archive{*a})[0], nil
			}},
		api.Route{Method: "GET", Path: "/sites/{site}/backups/{backup}/archive", Tag: tag, Summary: "Télécharger l'archive d'un site", Scope: apikey.ScopeBackupsDownload,
			Description: "Archive tar envoyée telle qu'elle est sur le stockage : chiffrée par age (`.tar.age`) si elle l'est, à déchiffrer chez soi " +
				"(`age -d -i clé.txt`). Elle contient tous les fichiers du site et les dumps de ses bases. Deux téléchargements au plus en même temps.",
			Raw: true, RawType: "application/octet-stream",
			Errors: []string{"INVALID_BACKUP", "SITE_NOT_FOUND", "BACKUP_NOT_FOUND", "BACKUP_NOT_CONFIGURED", "PROVIDER_UNSUPPORTED", "TOO_MANY_DOWNLOADS"},
			Handle: func(c *api.Ctx) (any, error) {
				date, hour, err := parseBackupID(c.Param("backup"))
				if err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				catalogueDeadline(c)
				si, a, err := rb().FindArchive(ctx, c.Param("site"), date, hour)
				if err != nil {
					return nil, backupAPIError(err)
				}
				select {
				case backupDownloads <- struct{}{}:
					defer func() { <-backupDownloads }()
				default:
					c.W.Header().Set("Retry-After", "60")
					return nil, &api.Error{Status: http.StatusTooManyRequests, Code: "TOO_MANY_DOWNLOADS", Message: "deux téléchargements sont déjà en cours"}
				}
				// La limite d'écriture du serveur (request_timeout_secs) couperait une grosse archive.
				_ = http.NewResponseController(c.W).SetWriteDeadline(time.Now().Add(system.RcloneDownloadTimeout))
				name := fmt.Sprintf("%s-%s.tar", si.DomainName, backupID(date, hour))
				if a.Encrypted {
					name += ".age"
				}
				d.audit(ctx, c, "API_BACKUP_DOWNLOAD", map[string]any{"site": si.DomainName, "backup": backupID(date, hour), "encrypted": a.Encrypted, "size": a.Size})
				h := c.W.Header()
				h.Set("Content-Type", "application/octet-stream")
				h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
				h.Set("Cache-Control", "no-store")
				if a.Size > 0 {
					h.Set("Content-Length", strconv.FormatInt(a.Size, 10))
				}
				c.Streamed = true
				c.W.WriteHeader(http.StatusOK)
				return nil, rb().Download(ctx, si, a, c.W)
			}},
		api.Route{Method: "POST", Path: "/sites/{site}/restores", Tag: tag, Summary: "Restaurer un site depuis une sauvegarde (tâche)", Scope: apikey.ScopeBackupsRestore,
			Confirm: "site",
			Description: "Comme la page Backups du panneau : les fichiers du dossier du site sont remplacés par ceux de l'archive (entrées protégées gardées), " +
				"puis chaque base actuelle du site est rechargée depuis son dump le plus récent. Le vhost et les réglages archivés ne sont jamais appliqués. " +
				"`backup` : la sauvegarde à restaurer. Archive chiffrée : clé privée age dans `identity`, jamais enregistrée.",
			Request: RestoreInput{}, Response: Job{}, Status: 202,
			Errors: []string{"INVALID_BACKUP", "SITE_NOT_FOUND", "BACKUP_NOT_FOUND", "BACKUP_NOT_CONFIGURED", "PROVIDER_UNSUPPORTED", "IDENTITY_REQUIRED", "IDENTITY_INVALID",
				"BACKUP_BUSY", "RESTORE_PENDING", "JOB_ALREADY_RUNNING", "RESTORE_FAILED"},
			Handle: func(c *api.Ctx) (any, error) {
				var in RestoreInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				date, hour, err := parseBackupID(strings.TrimSpace(in.Backup))
				if err != nil {
					in.Identity = ""
					return nil, api.Unprocessable("INVALID_BACKUP", "données refusées", map[string][]string{"backup": {"AAAA-MM-JJTHH.MM attendu"}})
				}
				ctx := c.R.Context()
				// Contrôles immédiats (site, archive, clé) : une erreur de saisie ne devient pas une tâche.
				catalogueDeadline(c)
				si, a, err := rb().FindArchive(ctx, c.Param("site"), date, hour)
				if err != nil {
					in.Identity = ""
					return nil, backupAPIError(err)
				}
				// Restauration précédente non réglée (OPS-04, G-374) : refus immédiat.
				if pending, err := rb().RestorePending(ctx, si.User); err != nil || pending {
					in.Identity = ""
					if err == nil {
						err = remotebackup.ErrRestorePending
					}
					return nil, backupAPIError(err)
				}
				identity := []byte(strings.TrimSpace(in.Identity))
				in.Identity = ""
				if a.Encrypted {
					checked, err := remotebackup.ParseIdentity(identity)
					wipe(checked)
					if err != nil {
						// Une clé donnée mais mal formée est invalide, pas absente.
						if len(identity) > 0 {
							err = remotebackup.ErrIdentityInvalid
						}
						wipe(identity)
						return nil, backupAPIError(err)
					}
				}
				domain := c.Param("site")
				job, err := d.submitLocked(c, "backup.restore", domain, []jobs.Lock{siteLock(domain, true)}, func(ctx context.Context, logf func(string, ...any)) (any, error) {
					logf("restauration de %s depuis %s", domain, backupID(date, hour))
					ctx, cancel := context.WithTimeout(ctx, remotebackup.RunTimeout)
					defer cancel()
					job, err := rb().Restore(withBackupSteps(ctx), remotebackup.RestoreRequest{Domain: domain, Date: date, Time: hour, Identity: identity})
					if err != nil {
						return nil, jobBackupError(err)
					}
					d.audit(ctx, c, "API_BACKUP_RESTORE", map[string]any{"site": job.Domain, "backup": backupID(job.Date, job.Time), "encrypted": job.Encrypted, "status": job.Status})
					for _, n := range job.Notes {
						logf("%s", n)
					}
					if job.Status != "success" {
						return nil, &jobs.Error{Code: "RESTORE_FAILED", Message: job.Message}
					}
					return RestoreDone{Domain: job.Domain, Backup: backupID(job.Date, job.Time), Encrypted: job.Encrypted, Replaced: nonNil(job.Replaced),
						Kept: nonNil(job.Kept), Databases: nonNil(job.Databases), Notes: nonNil(job.Notes), Vhost: job.Vhost, Settings: job.Settings}, nil
				})
				if err != nil {
					wipe(identity) // tâche pas lancée : la clé ne servira pas
				}
				return job, err
			}},
		// Portée sensible des sauvegardes et confirmation par la sauvegarde visée (AX-18, audit
		// du 22 nov. 2026) : sites:write suffisait pour effacer un site puis ses archives.
		api.Route{Method: "DELETE", Path: "/sites/{site}/backups/{backup}", Tag: tag, Summary: "Supprimer l'archive d'un site", Scope: apikey.ScopeBackupsRestore,
			Confirm:     "backup",
			Description: "Supprime l'archive du site dans cette sauvegarde (les deux formes, en clair et chiffrée, si elles existent). Les archives des autres sites ne changent pas. `?confirm=` : l'identifiant de la sauvegarde.",
			Response:    BackupDeleted{},
			Errors:      []string{"INVALID_BACKUP", "SITE_NOT_FOUND", "BACKUP_NOT_FOUND", "BACKUP_NOT_CONFIGURED", "PROVIDER_UNSUPPORTED", "BACKUP_BUSY"},
			Handle: func(c *api.Ctx) (any, error) {
				date, hour, err := parseBackupID(c.Param("backup"))
				if err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				catalogueDeadline(c)
				deleted, err := rb().DeleteArchives(ctx, c.Param("site"), date, hour)
				names := []string{}
				for _, a := range deleted {
					names = append(names, archiveName(a))
				}
				if len(deleted) > 0 {
					d.audit(ctx, c, "API_BACKUP_DELETE", map[string]any{"site": c.Param("site"), "backup": backupID(date, hour), "archives": names})
				}
				if err != nil {
					return nil, backupAPIError(err)
				}
				return BackupDeleted{Domain: c.Param("site"), Backup: backupID(date, hour), Archives: names}, nil
			}},
	)
}

// backupProgress : avancement annoncé à chaque étape d'une sauvegarde ou d'une restauration
// (repères, pas une mesure : l'envoi et la lecture d'une archive n'ont pas de durée connue).
var backupProgress = map[string]int{"databases": 10, "upload": 40, "download": 10, "files": 50, "cleanup": 95}

// withBackupSteps : les étapes du service deviennent l'étape et la progression de la tâche.
// « databases » vaut 10 dans une sauvegarde et 75 dans une restauration, où elle suit « files ».
func withBackupSteps(ctx context.Context) context.Context {
	afterFiles := false
	return remotebackup.WithSteps(ctx, func(step string) {
		percent := backupProgress[step]
		if step == "files" {
			afterFiles = true
		}
		if step == "databases" && afterFiles {
			percent = 75
		}
		jobs.Report(ctx, step, percent)
	})
}

// archiveName : nom du fichier d'une archive.
func archiveName(a remotebackup.Archive) string {
	if a.Encrypted {
		return "backup.tar.age"
	}
	return "backup.tar"
}

// nonNil : liste vide plutôt que null dans le JSON.
func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// wipe efface une copie de la clé privée.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// catalogueDeadline prolonge le délai d'écriture de la réponse avant une lecture du stockage
// distant (AX-7, audit du 22 nov. 2026) : un catalogue lent (jusqu'à RcloneCatalogTimeout)
// faisait couper la réponse à la durée des requêtes ordinaires, en HTTP/2 avec l'annulation de
// la lecture, en HTTP/1.1 avec une réponse perdue.
func catalogueDeadline(c *api.Ctx) {
	_ = http.NewResponseController(c.W).SetWriteDeadline(time.Now().Add(system.RcloneCatalogTimeout + 30*time.Second))
}
