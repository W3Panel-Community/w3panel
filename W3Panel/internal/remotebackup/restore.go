package remotebackup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/restorefiles"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/system"
	"w3panel/internal/webaccess"
)

// Catalogue et restauration d'un site existant depuis la sauvegarde distante (décision G-067).
//
// Étapes de la restauration, en tâche de fond dans le processus du panneau (verrou commun avec
// la sauvegarde) :
//  1. download : w3panel-rclone fetch lit l'archive (rclone cat), la déchiffre par age si
//     besoin (clé privée par l'entrée standard) et l'extrait sous l'identité du site dans
//     ~/.w3panel-restore/files (w3panel-restore-files extract) ;
//  2. files : w3panel-restore-files swap, sous l'identité du site, remplace les entrées de
//     premier niveau du dossier personnel par celles de l'archive (restorefiles.Protected
//     gardées) ;
//  2. safety-copy (OPS-04, G-374) : chaque base qui sera rechargée est d'abord copiée dans
//     ~/.w3panel-restore/pre-db, par les scripts d'export ; une copie impossible arrête la
//     restauration avant toute modification. La restauration est ensuite notée en base
//     (remote_restore_leftovers) avant de toucher au site : une coupure la laisse visible ;
//  3. files : échange des fichiers (ci-dessus) ;
//  4. databases : chaque base actuelle du site est rechargée depuis son dump le plus récent de
//     l'archive (backups/databases/<base>/…), par les scripts d'import du paquet ;
//  5. cleanup : ~/.w3panel-restore est supprimé.
//
// Échec après le début de l'échange (décision A1 de l'utilisateur, 4 déc. 2026) : retour arrière
// automatique (rollback) : fichiers d'origine remis (w3panel-restore-files rollback), bases
// déjà rechargées remises depuis leur copie. Retour arrière en échec ou interrompu : anciens
// fichiers et copies gardés, toute nouvelle restauration du site refusée jusqu'à
// « wpanelctl site:restore:rollback » ou « site:restore:discard ».
//
// Le vhost et les réglages archivés ne sont jamais appliqués : ils sont rendus dans le compte
// rendu de la restauration.

// EventRestore : restauration d'un site lancée depuis le panneau (journal d'audit).
const EventRestore = "REMOTE_BACKUP_RESTORE"

// Erreurs de la restauration, affichées telles quelles.
var (
	ErrNotConfigured    = errors.New("Remote backup is not configured.")
	ErrRestoreBusy      = errors.New("A remote backup or restore is already running.")
	ErrSiteNotFound     = errors.New("This site does not exist.")
	ErrArchiveNotFound  = errors.New("This backup does not exist on the remote storage.")
	ErrIdentityRequired = errors.New("This backup is encrypted: paste the age private key.")
	ErrIdentityInvalid  = errors.New("The age private key is not valid (AGE-SECRET-KEY-1…).")
	// ErrRestorePending : une restauration précédente du site n'est pas réglée (OPS-04, G-374).
	ErrRestorePending = errors.New("A previous restore of this site is not settled (its old files are kept): run wpanelctl site:restore:rollback or site:restore:discard first.")
	// ErrNoLeftover : rien à défaire ni à abandonner pour ce site.
	ErrNoLeftover = errors.New("There is no unsettled restore for this site.")
)

// PreDBName : dossier des copies des bases, sous le dossier de travail de la restauration.
const PreDBName = "pre-db"

// leftoversKey : restaurations non réglées, par compte (clé config).
const leftoversKey = "remote_restore_leftovers"

// Leftover : restauration d'un site commencée (échange des fichiers lancé) et pas réglée :
// notée avant l'échange, retirée à la fin d'une restauration réussie ou d'un retour arrière
// réussi. Databases : bases copiées dans pre-db avant la restauration.
type Leftover struct {
	Domain    string       `json:"domain"`
	Date      string       `json:"date"`
	Time      string       `json:"time"`
	Since     string       `json:"since"`
	Databases []LeftoverDB `json:"databases"`
}

// LeftoverDB : base copiée avant la restauration.
type LeftoverDB struct {
	Name     string `json:"name"`
	ServerID int64  `json:"server_id"`
}

// Archive : sauvegarde d'un site sur le stockage distant.
type Archive struct {
	Date, Time string // AAAA-MM-JJ, HH.MM (dossiers de la sauvegarde)
	User       string // utilisateur du site sauvegardé
	Domain     string // site actuel de cet utilisateur (vide : aucun site)
	Encrypted  bool   // backup.tar.age
	Size       int64
	Path       string // chemin distant complet (dossier de stockage compris)
}

// BackupSet : une sauvegarde (date et heure) et ses archives.
type BackupSet struct {
	Date, Time string
	Archives   []Archive
}

// archivePathRe : archive d'un site sous le dossier de stockage.
var archivePathRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})/(\d{2}\.\d{2})/home/([a-z_][a-z0-9_-]{0,31})/backup\.tar(\.age)?$`)

// storageRoot : dossier de stockage sur le distant (seau ou espace compris), comme Destination.
func storageRoot(st *Settings) string {
	r := fmt.Sprintf("%s/%s/", base(st), strings.Trim(st.StorageDirectory, "/"))
	if st.Provider == Dropbox {
		r = strings.TrimLeft(r, "/")
	}
	return r
}

// siteDomains : utilisateur → domaine des sites actuels.
func (s *Service) siteDomains(ctx context.Context) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT user, domain_name FROM site`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var u, d string
		if err := rows.Scan(&u, &d); err != nil {
			return nil, err
		}
		out[u] = d
	}
	return out, rows.Err()
}

// Catalogue : sauvegardes présentes sur le stockage distant, de la plus récente à la plus
// ancienne (w3panel-rclone catalog). Lecture seule. ErrNotConfigured sans réglages,
// ErrDropboxRelay pour Dropbox.
func (s *Service) Catalogue(ctx context.Context) ([]BackupSet, error) {
	st, err := s.Load(ctx)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, ErrNotConfigured
	}
	if st.Provider == Dropbox {
		return nil, ErrDropboxRelay
	}
	root := storageRoot(st)
	res, err := s.commandRunner(ctx)(system.RcloneCatalog(root, st.Account()))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(res.Stdout)) == "" {
		return nil, nil // simulation (system.dry_run)
	}
	var entries []struct {
		Path  string
		Size  int64
		IsDir bool
	}
	if err := json.Unmarshal(res.Stdout, &entries); err != nil {
		return nil, fmt.Errorf("rclone lsjson: %w", err)
	}
	domains, err := s.siteDomains(ctx)
	if err != nil {
		return nil, err
	}
	sets := map[string]*BackupSet{}
	for _, e := range entries {
		m := archivePathRe.FindStringSubmatch(e.Path)
		if m == nil || e.IsDir {
			continue
		}
		key := m[1] + "/" + m[2]
		set := sets[key]
		if set == nil {
			set = &BackupSet{Date: m[1], Time: m[2]}
			sets[key] = set
		}
		set.Archives = append(set.Archives, Archive{Date: m[1], Time: m[2], User: m[3], Domain: domains[m[3]], Encrypted: m[4] != "",
			Size: e.Size, Path: strings.TrimSuffix(root, "/") + "/" + e.Path})
	}
	out := make([]BackupSet, 0, len(sets))
	for _, set := range sets {
		sort.Slice(set.Archives, func(i, j int) bool {
			a, b := set.Archives[i], set.Archives[j]
			if a.Domain != b.Domain {
				return a.Domain < b.Domain
			}
			if a.User != b.User {
				return a.User < b.User
			}
			return !a.Encrypted && b.Encrypted
		})
		out = append(out, *set)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Date+out[i].Time > out[j].Date+out[j].Time })
	return out, nil
}

// RestoreJob : état de la dernière restauration (clé config remote_restore_job), affiché par
// la page des sauvegardes. Ne contient jamais la clé privée.
type RestoreJob struct {
	Domain    string   `json:"domain"`
	User      string   `json:"user"`
	Date      string   `json:"date"`
	Time      string   `json:"time"`
	Encrypted bool     `json:"encrypted"`
	Status    string   `json:"status"` // running, success, failed ; interrupted à la lecture
	Step      string   `json:"step"`   // download, files, databases, cleanup
	Started   string   `json:"started"`
	Finished  string   `json:"finished,omitempty"`
	Message   string   `json:"message,omitempty"`
	Replaced  []string `json:"replaced,omitempty"` // entrées remplacées dans le dossier personnel
	Kept      []string `json:"kept,omitempty"`     // entrées protégées gardées
	// Excluded : chemins exclus de la sauvegarde remis en place depuis l'ancien arbre (G-267).
	Excluded  []string `json:"excluded,omitempty"`
	Databases []string `json:"databases,omitempty"` // « <base> : restored » ou motif
	Notes     []string `json:"notes,omitempty"`     // membres ignorés ou refusés
	Vhost     string   `json:"vhost,omitempty"`     // vhost archivé (non appliqué)
	Settings  string   `json:"settings,omitempty"`  // réglages archivés (non appliqués)
}

// Running : la restauration est en cours.
func (j RestoreJob) Running() bool { return j.Status == "running" }

// restoreJobKey : clé de la table config où l'état de la dernière restauration est gardé.
const restoreJobKey = "remote_restore_job"

// restoreState : restauration en cours dans ce processus (un état « running » enregistré sans
// restauration en cours vient d'un panneau arrêté pendant la restauration).
type restoreState struct {
	mu      sync.Mutex
	running bool
}

// set note le début ou la fin d'une restauration.
func (r *restoreState) set(v bool) {
	r.mu.Lock()
	r.running = v
	r.mu.Unlock()
}

// active : une restauration tourne dans ce processus.
func (r *restoreState) active() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running
}

// saveJob enregistre l'état de la restauration.
func (s *Service) saveJob(ctx context.Context, job RestoreJob) error {
	b, err := json.Marshal(job)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT ("key") DO UPDATE SET value = excluded.value`, restoreJobKey, string(b))
	return err
}

// RestoreStatus : état de la dernière restauration (vide si aucune).
func (s *Service) RestoreStatus(ctx context.Context) (RestoreJob, error) {
	var job RestoreJob
	raw, err := s.configValue(ctx, restoreJobKey)
	if err != nil || raw == "" {
		return job, err
	}
	if err := json.Unmarshal([]byte(raw), &job); err != nil {
		return RestoreJob{}, err
	}
	// Une restauration lancée par un autre processus (API, G-154) n'est pas dans s.restore : le
	// verrou de la sauvegarde distante, qu'elle tient jusqu'à la fin, dit si elle tourne encore
	// (G-267, LP-AUDIT-173). Libre : elle a été interrompue.
	if job.Running() && !s.restore.active() && !s.lockHeldElsewhere() {
		job.Status = "interrupted"
	}
	return job, nil
}

// lockHeldElsewhere : le verrou de la sauvegarde distante est tenu par un autre processus (ou
// une autre ouverture) ; sans fichier de verrou : faux.
func (s *Service) lockHeldElsewhere() bool {
	if s.LockFile == "" {
		return false
	}
	unlock, err := s.lock()
	if err != nil {
		return errors.Is(err, ErrBusy)
	}
	unlock()
	return false
}

// identityRe : clé privée age dans un texte collé (lignes de commentaire du fichier comprises).
var identityRe = regexp.MustCompile(`AGE-SECRET-KEY-1[0-9A-Z]+`)

// ParseIdentity : clé privée age trouvée dans le texte collé par l'administrateur
// (ErrIdentityRequired si aucune, ErrIdentityInvalid si mal formée). La copie rendue est à
// effacer par l'appelant (zero).
func ParseIdentity(pasted []byte) ([]byte, error) {
	m := identityRe.Find(pasted)
	if m == nil {
		return nil, ErrIdentityRequired
	}
	if !system.AgeIdentityRe.Match(m) {
		return nil, ErrIdentityInvalid
	}
	return append([]byte(nil), m...), nil
}

// zero efface une copie de la clé privée.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// RestoreRequest : demande de restauration d'un site existant. Identity : texte collé contenant
// la clé privée age (archive chiffrée seulement), effacé par StartRestore.
type RestoreRequest struct {
	Domain, Date, Time string
	Identity           []byte
}

// FindArchive : archive du site domain dans la sauvegarde date/heure (catalogue relu) ;
// ErrSiteNotFound ou ErrArchiveNotFound sinon.
func (s *Service) FindArchive(ctx context.Context, domain, date, hour string) (*site.Site, *Archive, error) {
	si, err := site.Repo{DB: s.DB}.ByDomain(ctx, domain)
	if err != nil {
		return nil, nil, err
	}
	if si == nil {
		return nil, nil, ErrSiteNotFound
	}
	sets, err := s.Catalogue(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, set := range sets {
		if set.Date != date || set.Time != hour {
			continue
		}
		var found *Archive
		for i := range set.Archives {
			a := set.Archives[i]
			// Les deux formes peuvent exister (chiffrement activé dans la journée) : la chiffrée,
			// écrite en dernier, l'emporte.
			if a.User == si.User && (found == nil || a.Encrypted) {
				found = &a
			}
		}
		if found != nil {
			return si, found, nil
		}
	}
	return nil, nil, ErrArchiveNotFound
}

// StartRestore contrôle la demande (site, archive, clé privée), prend le verrou de la
// sauvegarde distante (ErrRestoreBusy s'il est pris) et lance la restauration en tâche de
// fond. Renvoie l'état initial ; onEnd (facultatif) reçoit l'état final.
func (s *Service) StartRestore(ctx context.Context, req RestoreRequest, onEnd func(RestoreJob)) (RestoreJob, error) {
	r, err := s.prepareRestore(ctx, req)
	if err != nil {
		return RestoreJob{}, err
	}
	s.spawn(func(ctx context.Context) {
		runCtx, cancel := context.WithTimeout(ctx, RunTimeout)
		defer cancel()
		final := r.run(runCtx)
		if onEnd != nil {
			onEnd(final)
		}
	})
	return r.job, nil
}

// Restore : comme StartRestore, mais la restauration tourne dans l'appel, jusqu'à sa fin (tâche
// de l'API des sauvegardes, qui a sa propre durée maximale) ; rend l'état final. Une
// restauration terminée en échec est rendue avec Status « failed », sans erreur.
func (s *Service) Restore(ctx context.Context, req RestoreRequest) (RestoreJob, error) {
	r, err := s.prepareRestore(ctx, req)
	if err != nil {
		return RestoreJob{}, err
	}
	return r.run(ctx), nil
}

// pendingRestore : restauration contrôlée, verrou pris, prête à tourner.
type pendingRestore struct {
	s        *Service
	job      RestoreJob
	st       *Settings
	si       *site.Site
	archive  *Archive
	identity []byte
	unlock   func()
}

// run : restauration complète, puis verrou libéré.
func (r *pendingRestore) run(ctx context.Context) RestoreJob {
	defer r.unlock()
	defer r.s.restore.set(false)
	// Verrou du site pris par prepareRestore et tenu jusqu'ici (G-258) : la pose des ACL de
	// nginx (webaccess.Reapply) ne le reprend pas, sinon elle attendrait la restauration.
	ctx = sitelock.Held(ctx, r.si.User)
	return r.s.runRestore(ctx, r.job, r.st, r.si, r.archive, r.identity)
}

// prepareRestore : contrôles de StartRestore et de Restore, verrou pris, état initial
// enregistré. La clé privée collée est effacée ; seule sa forme contrôlée est gardée pour run.
func (s *Service) prepareRestore(ctx context.Context, req RestoreRequest) (*pendingRestore, error) {
	defer zero(req.Identity)
	st, err := s.Load(ctx)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, ErrNotConfigured
	}
	si, archive, err := s.FindArchive(ctx, req.Domain, req.Date, req.Time)
	if err != nil {
		return nil, err
	}
	if lo, err := s.leftover(ctx, si.User); err != nil {
		return nil, err
	} else if lo != nil {
		return nil, ErrRestorePending
	}
	var identity []byte
	if archive.Encrypted {
		if identity, err = ParseIdentity(req.Identity); err != nil {
			return nil, err
		}
	}
	unlock, err := s.lock()
	if errors.Is(err, ErrBusy) {
		zero(identity)
		return nil, ErrRestoreBusy
	}
	if err != nil {
		zero(identity)
		return nil, err
	}
	// Verrou du site (G-204, AG-26) : pas de restauration pendant la suppression du site ou
	// l'émission de son certificat ; tenu jusqu'à la fin de la restauration.
	unlockSite, err := sitelock.Lock(ctx, si.User, sitelock.Wait)
	if err != nil {
		unlock()
		zero(identity)
		return nil, err
	}
	unlockAll := func() { unlockSite(); unlock() }
	job := RestoreJob{Domain: si.DomainName, User: si.User, Date: archive.Date, Time: archive.Time, Encrypted: archive.Encrypted,
		Status: "running", Step: "download", Started: s.Now().UTC().Format(time.RFC3339)}
	s.restore.set(true)
	if err := s.saveJob(ctx, job); err != nil {
		s.restore.set(false)
		unlockAll()
		zero(identity)
		return nil, err
	}
	return &pendingRestore{s: s, job: job, st: st, si: si, archive: archive, identity: identity, unlock: unlockAll}, nil
}

// runRestore enchaîne les étapes ; l'état est enregistré à chaque étape et à la fin. La clé
// privée est effacée dès la fin du téléchargement.
func (s *Service) runRestore(ctx context.Context, job RestoreJob, st *Settings, si *site.Site, archive *Archive, identity []byte) RestoreJob {
	home := "/home/" + si.User
	staging := restorefiles.StagingDir(home)
	announce(ctx, job.Step) // première étape (download), posée par prepareRestore
	step := func(name string) {
		announce(ctx, name)
		job.Step = name
		if err := s.saveJob(ctx, job); err != nil && s.Log != nil {
			s.Log.Error("restauration : état", "err", err)
		}
	}
	// end : fin de la restauration ; keep : dossier de travail gardé (anciennes entrées et
	// copies des bases d'une restauration non réglée), sinon supprimé.
	end := func(err error, keep bool) RestoreJob {
		if !keep {
			if rerr := s.removeStaging(context.WithoutCancel(ctx), si.User); rerr != nil && err == nil {
				err = rerr
			}
		}
		job.Finished = s.Now().UTC().Format(time.RFC3339)
		subject, severity := "Restore completed: "+job.Domain, notify.SeverityInfo
		if err != nil {
			job.Status, job.Message = "failed", err.Error()
			subject, severity = "Restore failed: "+job.Domain, notify.SeverityCritical
		} else {
			job.Status = "success"
		}
		if serr := s.saveJob(context.WithoutCancel(ctx), job); serr != nil && s.Log != nil {
			s.Log.Error("restauration : état", "err", serr)
		}
		msg := job.Message
		if msg == "" {
			msg = fmt.Sprintf("Backup %s %s restored.", job.Date, job.Time)
		}
		if _, nerr := notify.Add(context.WithoutCancel(ctx), s.DB, severity, subject, msg, s.Now()); nerr != nil && s.Log != nil {
			s.Log.Error("notification", "err", nerr)
		}
		return job
	}
	finish := func(err error) RestoreJob { return end(err, false) }

	// 1. Lecture, déchiffrement et extraction.
	cmd, err := system.RcloneFetch(si.User, archive.Path, st.Account(), identity)
	zero(identity)
	if err != nil {
		return finish(err)
	}
	res, err := s.System.Run(ctx, cmd)
	zero(cmd.Stdin)
	if err != nil {
		return finish(fmt.Errorf("download or extraction failed: %w", err))
	}
	var rep restorefiles.Report
	if err := json.Unmarshal(res.Stdout, &rep); err != nil {
		return finish(fmt.Errorf("extraction report: %w", err))
	}
	job.Vhost, job.Settings = rep.Vhost, rep.Settings
	for _, n := range rep.Ignored {
		job.Notes = append(job.Notes, "Not restored (outside the site home): "+n)
	}
	for _, n := range rep.Refused {
		job.Notes = append(job.Notes, "Refused: "+n)
	}
	if rep.Omitted > 0 {
		job.Notes = append(job.Notes, fmt.Sprintf("%d more entries not listed.", rep.Omitted))
	}

	// 2. Copie des bases qui seront rechargées (OPS-04, G-374), avant toute modification.
	step("safety-copy")
	dbs, err := s.siteDatabases(ctx, si.ID)
	if err != nil {
		return finish(err)
	}
	latest := LatestDumps(rep.Dumps)
	var copies []LeftoverDB
	for _, d := range dbs {
		if _, ok := latest[d.name]; ok {
			copies = append(copies, LeftoverDB{Name: d.name, ServerID: d.serverID})
		}
	}
	if len(copies) > 0 {
		if s.ExportDump == nil || s.ImportDump == nil {
			return finish(errors.New("database service unavailable: nothing was changed"))
		}
		if _, err := s.commandRunner(ctx)(system.Mkdir(path.Join(staging, PreDBName), "700", "", "", si.User)); err != nil {
			return finish(fmt.Errorf("copy of the current databases: %w; nothing was changed", err))
		}
		for _, c := range copies {
			if err := s.ExportDump(ctx, c.Name, c.ServerID, si.User, preDBFile(staging, c.Name)); err != nil {
				return finish(fmt.Errorf("copy of the current database %s failed (disk space or quota?): %w; nothing was changed", c.Name, err))
			}
		}
	}
	// Restauration notée avant de toucher au site : une coupure la laisse visible, et la suivante
	// est refusée tant qu'elle n'est pas réglée.
	lo := Leftover{Domain: si.DomainName, Date: job.Date, Time: job.Time, Since: s.Now().UTC().Format(time.RFC3339), Databases: copies}
	if err := s.setLeftover(ctx, si.User, &lo); err != nil {
		return finish(err)
	}
	var imported []LeftoverDB // bases déjà rechargées : remises par le retour arrière
	undo := func(cause error) RestoreJob {
		step("rollback")
		uctx := context.WithoutCancel(ctx)
		if err := s.rollback(uctx, si.User, staging, imported); err != nil {
			return end(fmt.Errorf("%w; automatic rollback failed (%v): the old files are kept in ~/%s/%s and the copies of the databases in ~/%s/%s; run wpanelctl site:restore:rollback --domainName=%s, or site:restore:discard to keep the site as it is",
				cause, err, restorefiles.StagingName, restorefiles.PreviousName, restorefiles.StagingName, PreDBName, si.DomainName), true)
		}
		if err := s.setLeftover(uctx, si.User, nil); err != nil {
			return end(fmt.Errorf("%w; site put back as it was, but the restore is still marked as unsettled: %v", cause, err), true)
		}
		return finish(fmt.Errorf("%w; the site was put back as it was before the restore", cause))
	}

	// 3. Remplacement des fichiers.
	step("files")
	// Chemins exclus de la sauvegarde : remis en place depuis l'ancien arbre (G-267, LP-AUDIT-147).
	_, excluded := SiteExcludes(st.Excludes, si.User)
	res, err = s.commandRunner(ctx)(system.RestoreFilesSwap(si.User, excluded...))
	if err != nil {
		return undo(fmt.Errorf("files not replaced: %w", err))
	}
	var swap restorefiles.SwapReport
	if err := json.Unmarshal(res.Stdout, &swap); err != nil {
		return undo(fmt.Errorf("replacement report: %w", err))
	}
	job.Replaced, job.Kept, job.Excluded = swap.Replaced, swap.Kept, swap.Excluded
	// Accès de nginx par ACL (internal/webaccess) : les fichiers remis ont été extraits dans un
	// dossier de travail du site, hors de la racine web, puis mis en place par renommage : ils
	// n'ont pas l'entrée de nginx, qui répondrait 404. Elle est reposée ; sans effet sur un site
	// que nginx lit par son groupe.
	if err := (&webaccess.Service{DB: s.DB, Run: s.System}).Reapply(ctx, si); err != nil {
		return undo(fmt.Errorf("files replaced, but nginx access not applied: %w", err))
	}

	// 4. Bases du site rechargées depuis les dumps de l'archive.
	step("databases")
	if err := s.restoreDatabases(ctx, &job, si, dbs, latest, staging, func(d siteDatabase) {
		imported = append(imported, LeftoverDB{Name: d.name, ServerID: d.serverID})
	}); err != nil {
		return undo(err)
	}
	if err := s.setLeftover(ctx, si.User, nil); err != nil {
		return end(err, true)
	}
	step("cleanup")
	return finish(nil)
}

// preDBFile : copie d'une base avant la restauration.
func preDBFile(staging, name string) string { return path.Join(staging, PreDBName, name+".sql.gz") }

// removeStaging supprime le dossier de travail de la restauration, sous l'identité du site.
func (s *Service) removeStaging(ctx context.Context, user string) error {
	staging := restorefiles.StagingDir("/home/" + user)
	c, err := system.Remove(staging, true, user)
	if err != nil {
		return err
	}
	c.Timeout = time.Hour
	if _, err := s.System.Run(ctx, c); err != nil {
		return fmt.Errorf("cleanup of %s: %w", staging, err)
	}
	return nil
}

// rollback défait une restauration : échange des fichiers défait (w3panel-restore-files
// rollback, rejouable), puis chaque base de dbs rechargée depuis sa copie de pre-db. Les
// erreurs sont réunies ; le dossier de travail reste.
func (s *Service) rollback(ctx context.Context, user, staging string, dbs []LeftoverDB) error {
	var errs []error
	if _, err := s.commandRunner(ctx)(system.RestoreFilesRollback(user)); err != nil {
		errs = append(errs, fmt.Errorf("files: %w", err))
	}
	for _, d := range dbs {
		if s.ImportDump == nil {
			errs = append(errs, fmt.Errorf("database %s: database service unavailable", d.Name))
			continue
		}
		if err := s.ImportDump(ctx, d.Name, d.ServerID, user, preDBFile(staging, d.Name)); err != nil {
			errs = append(errs, fmt.Errorf("database %s: %w", d.Name, err))
		}
	}
	return errors.Join(errs...)
}

// leftovers : restaurations non réglées, par compte.
func (s *Service) leftovers(ctx context.Context) (map[string]*Leftover, error) {
	out := map[string]*Leftover{}
	raw, err := s.configValue(ctx, leftoversKey)
	if err != nil || raw == "" {
		return out, err
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("%s: %w", leftoversKey, err)
	}
	return out, nil
}

// leftover : restauration non réglée du compte user (nil : aucune).
func (s *Service) leftover(ctx context.Context, user string) (*Leftover, error) {
	all, err := s.leftovers(ctx)
	if err != nil {
		return nil, err
	}
	return all[user], nil
}

// RestorePending : une restauration du compte user n'est pas réglée (OPS-04, G-374).
func (s *Service) RestorePending(ctx context.Context, user string) (bool, error) {
	lo, err := s.leftover(ctx, user)
	return lo != nil, err
}

// setLeftover note (lo non nil) ou retire la restauration non réglée du compte user.
func (s *Service) setLeftover(ctx context.Context, user string, lo *Leftover) error {
	all, err := s.leftovers(ctx)
	if err != nil {
		return err
	}
	if lo == nil {
		delete(all, user)
	} else {
		all[user] = lo
	}
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT ("key") DO UPDATE SET value = excluded.value`, leftoversKey, string(b))
	return err
}

// settle : restauration non réglée du site domain, verrous pris ; f la règle, puis elle est
// retirée si f réussit.
func (s *Service) settle(ctx context.Context, domain string, f func(si *site.Site, lo *Leftover) error) error {
	si, err := site.Repo{DB: s.DB}.ByDomain(ctx, domain)
	if err != nil {
		return err
	}
	if si == nil {
		return ErrSiteNotFound
	}
	unlock, err := s.lock()
	if errors.Is(err, ErrBusy) {
		return ErrRestoreBusy
	}
	if err != nil {
		return err
	}
	defer unlock()
	unlockSite, err := sitelock.Lock(ctx, si.User, sitelock.Wait)
	if err != nil {
		return err
	}
	defer unlockSite()
	lo, err := s.leftover(ctx, si.User)
	if err != nil {
		return err
	}
	if lo == nil {
		return ErrNoLeftover
	}
	if err := f(si, lo); err != nil {
		return err
	}
	return s.setLeftover(ctx, si.User, nil)
}

// RollbackLeftover défait la restauration non réglée du site domain (wpanelctl
// site:restore:rollback) : fichiers d'origine remis, toutes les bases copiées rechargées depuis
// leur copie, puis dossier de travail supprimé. Rejouable.
func (s *Service) RollbackLeftover(ctx context.Context, domain string) error {
	return s.settle(ctx, domain, func(si *site.Site, lo *Leftover) error {
		staging := restorefiles.StagingDir("/home/" + si.User)
		if err := s.rollback(ctx, si.User, staging, lo.Databases); err != nil {
			return err
		}
		return s.removeStaging(ctx, si.User)
	})
}

// DiscardLeftover abandonne la restauration non réglée du site domain (wpanelctl
// site:restore:discard) : le site reste tel qu'il est, anciens fichiers et copies des bases
// supprimés.
func (s *Service) DiscardLeftover(ctx context.Context, domain string) error {
	return s.settle(ctx, domain, func(si *site.Site, _ *Leftover) error {
		return s.removeStaging(ctx, si.User)
	})
}

// siteDatabase : base actuelle d'un site.
type siteDatabase struct {
	name     string
	serverID int64
}

// siteDatabases : bases actuelles du site.
func (s *Service) siteDatabases(ctx context.Context, siteID int64) ([]siteDatabase, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT name, COALESCE(database_server_id, 0) FROM "database" WHERE site_id = ? ORDER BY name`, siteID)
	if err != nil {
		return nil, err
	}
	var dbs []siteDatabase
	for rows.Next() {
		var d siteDatabase
		if err := rows.Scan(&d.name, &d.serverID); err != nil {
			rows.Close()
			return nil, err
		}
		dbs = append(dbs, d)
	}
	rows.Close()
	return dbs, rows.Err()
}

// restoreDatabases recharge chaque base actuelle du site (dbs) depuis son dump le plus récent de
// l'archive (latest) ; une base sans dump est signalée ; started est appelé avant chaque
// rechargement (base à remettre par le retour arrière). Erreur : au moins un rechargement en
// échec (les autres bases sont rechargées quand même).
func (s *Service) restoreDatabases(ctx context.Context, job *RestoreJob, si *site.Site, dbs []siteDatabase, latest map[string]string, staging string, started func(siteDatabase)) error {
	known := map[string]bool{}
	var failed []string
	for _, d := range dbs {
		known[d.name] = true
		dump, ok := latest[d.name]
		switch {
		case !ok:
			job.Databases = append(job.Databases, d.name+": no dump in this backup, not changed")
		case s.ImportDump == nil:
			job.Databases = append(job.Databases, d.name+": not restored (database service unavailable)")
			failed = append(failed, d.name)
		default:
			file := path.Join(staging, restorefiles.FilesName, dump)
			started(d)
			if err := s.ImportDump(ctx, d.name, d.serverID, si.User, file); err != nil {
				job.Databases = append(job.Databases, d.name+": failed: "+err.Error())
				failed = append(failed, d.name)
			} else {
				job.Databases = append(job.Databases, d.name+": restored from "+path.Base(dump))
			}
		}
	}
	names := make([]string, 0, len(latest))
	for n := range latest {
		if !known[n] {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		job.Databases = append(job.Databases, n+": dump in the backup, but the database no longer exists (not restored)")
	}
	if len(failed) > 0 {
		return fmt.Errorf("database restore failed: %s", strings.Join(failed, ", "))
	}
	return nil
}

// dumpNameRe : backups/databases/<base>/<AAAA-MM-JJ>/<base>_<horodatage>.sql[.gz].
var dumpNameRe = regexp.MustCompile(`^backups/databases/([^/]+)/(\d{4}-\d{2}-\d{2})/[^/]*?(?:_(\d+))?\.sql(?:\.gz)?$`)

// LatestDumps : dump le plus récent de chaque base (date du dossier, puis horodatage du nom).
func LatestDumps(dumps []string) map[string]string {
	type cand struct {
		date string
		ts   int64
		path string
	}
	best := map[string]cand{}
	for _, d := range dumps {
		m := dumpNameRe.FindStringSubmatch(d)
		if m == nil {
			continue
		}
		ts, _ := strconv.ParseInt(m[3], 10, 64)
		c := cand{m[2], ts, d}
		b, ok := best[m[1]]
		if !ok || c.date > b.date || c.date == b.date && (c.ts > b.ts || c.ts == b.ts && c.path > b.path) {
			best[m[1]] = c
		}
	}
	out := make(map[string]string, len(best))
	for n, c := range best {
		out[n] = c.path
	}
	return out
}
