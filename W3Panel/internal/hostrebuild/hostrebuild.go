// Package hostrebuild : reconstruction des sites après la perte du serveur (LP-AUDIT-181).
//
// Reprise documentée (doc_installation.md) : installer W3Panel sur une machine neuve,
// remettre l'archive système (/etc/w3panel, bases du panneau et de l'API, certificats,
// ACME-DNS), relancer w3panel-setup, puis lancer « w3panel-rebuild » en root, qui
// réenregistre le compte MariaDB du panneau et appelle « wpanelctl host:rebuild ». Jusqu'ici, le
// panneau connaissait les sites mais aucun n'existait sur la machine, et la restauration depuis
// la page des sauvegardes échouait (compte absent).
//
// Décisions de l'utilisateur du 29 nov. 2026 :
//  1. compte MariaDB : un mot de passe neuf est posé et réenregistré (w3panel-rebuild) ;
//  2. compte de chaque site recréé sous le nom enregistré, même d'avant G-310 ;
//  3. tout est recréé (compte, dossiers, PHP-FPM ou application, certificats remis depuis la
//     base, vhost, ACL de nginx, connexion du compte, bases et utilisateurs SQL, tâches cron,
//     authentification de base, Redis, pare-feu applicatif, comptes FTPS), puis la dernière
//     archive de chaque site est restaurée (fichiers et dumps).
//
// Reprise et repli (OPS-03, G-372, décisions de l'utilisateur du 3 déc. 2026) :
//   - un journal en base (clé config host_rebuild_journal, lié à /etc/machine-id) garde l'état
//     de chaque site : commencé, recréé, restauré. Une relance reprend là où le passage
//     précédent s'est arrêté. Compte absent : site recréé ; commencé : reprise (compte gardé,
//     autres étapes refaites) puis restauration ; recréé : restauration seule ; restauré : rien.
//     Un site présent que le journal ne connaît pas est sauté (StatusPresent). Le journal est
//     retiré quand tous les sites sont restaurés ;
//   - avant de recréer quoi que ce soit (sauf --no-restore), rclone.conf et known_hosts sont
//     réécrits depuis les réglages enregistrés et le catalogue du stockage distant est lu ;
//     illisible : arrêt, rien n'est recréé ;
//   - une restauration en échec se replie sur l'archive précédente du site, MaxArchives au plus ;
//   - la tâche cron de la sauvegarde distante n'est réécrite qu'à la fin, si tout a réussi :
//     une sauvegarde lancée avant les restaurations enregistrerait des sites vides, qui
//     pousseraient les bonnes archives hors de la durée de conservation.
package hostrebuild

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"w3panel/internal/cronjobs"
	"w3panel/internal/databases"
	"w3panel/internal/remotebackup"
	"w3panel/internal/site"
	"w3panel/internal/siteredis"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/siteusers"
	"w3panel/internal/store"
	"w3panel/internal/waf"
)

// Statuts d'un site.
const (
	StatusRebuilt = "rebuilt" // recréé
	StatusResumed = "resumed" // reconstruction interrompue reprise (compte gardé)
	StatusPending = "pending" // recréé par un passage précédent : restauration seule
	StatusDone    = "done"    // recréé et restauré par un passage précédent : rien
	StatusPresent = "present" // compte déjà présent, inconnu du journal : sauté
	StatusFailed  = "failed"  // recréé en partie : voir Err
)

// MaxArchives : archives essayées au plus par site (la plus récente, puis les précédentes).
const MaxArchives = 3

// JournalKey : clé config du journal de reconstruction.
const JournalKey = "host_rebuild_journal"

// MachineIDFile : identifiant de la machine, qui lie le journal à la machine reconstruite.
const MachineIDFile = "/etc/machine-id"

// SiteRebuilder : partie système de la reconstruction d'un site (sitecreate.Creator).
type SiteRebuilder interface {
	AccountExists(user string) bool
	RebuildSite(ctx context.Context, s *site.Site, resume bool) error
}

// Restorer : fichiers, catalogue, restauration et planification de la sauvegarde distante
// (remotebackup.Service).
type Restorer interface {
	RestoreConfigFiles(ctx context.Context) error
	Catalogue(ctx context.Context) ([]remotebackup.BackupSet, error)
	Restore(ctx context.Context, req remotebackup.RestoreRequest) (remotebackup.RestoreJob, error)
	RestoreSchedule(ctx context.Context) error
}

// Rebuilder : services utilisés (nil : étape sautée, sauf Sites).
type Rebuilder struct {
	DB        *store.DB
	Sites     SiteRebuilder
	Databases *databases.Service
	Cron      *cronjobs.Service
	Security  *sitesecurity.Service
	Redis     *siteredis.Service
	WAF       *waf.Service
	Users     *siteusers.Service
	Backup    Restorer
	// MachineIDFile : MachineIDFile si vide (essais).
	MachineIDFile string
}

// Options : Restore : archives des sites recréés restaurées ; Identity : clé privée age des
// archives chiffrées.
type Options struct {
	Restore  bool
	Identity []byte
}

// SiteResult : résultat d'un site.
type SiteResult struct {
	Domain, User string
	Status       string
	Err          error
	// Restored : sauvegarde restaurée (« AAAA-MM-JJ HH.MM ») ; vide : aucune.
	Restored string
	// Skipped : archives plus récentes essayées en vain avant Restored (« AAAA-MM-JJ HH.MM : motif »).
	Skipped    []string
	RestoreErr error
}

// Report : résultat d'un passage.
type Report struct {
	Sites []SiteResult
	// Schedule : tâche cron de la sauvegarde distante réécrite ; sinon ScheduleNote dit pourquoi
	// (vide : sauvegarde distante indisponible).
	Schedule     bool
	ScheduleNote string
}

// msgCatalogue : arrêt avant toute reconstruction (stockage distant illisible).
const msgCatalogue = "le stockage distant ne peut pas être lu, rien n'a été recréé : %w. " +
	"Vérifier les réglages de la sauvegarde distante (Admin > Backups) ; Custom Rclone : remettre " +
	"/root/.config/rclone/rclone.conf ; SFTP par clé : remettre le fichier de clé ; Dropbox : non " +
	"pris en charge. Ou relancer avec --no-restore (sites recréés vides)"

// Run recrée chaque site de la base, dans l'ordre de création, puis (Options.Restore) restaure
// leur archive. Un site en échec n'arrête pas les autres ; l'erreur rendue résume les échecs.
// Stockage distant illisible (Options.Restore) : erreur, rien n'est fait.
func (r *Rebuilder) Run(ctx context.Context, opt Options) (Report, error) {
	var rep Report
	sites, err := r.sites(ctx)
	if err != nil {
		return rep, err
	}
	var sets []remotebackup.BackupSet
	if opt.Restore {
		if r.Backup == nil {
			return rep, errors.New("sauvegarde distante indisponible : relancer avec --no-restore")
		}
		if err := r.Backup.RestoreConfigFiles(ctx); err != nil {
			return rep, fmt.Errorf(msgCatalogue, err)
		}
		if sets, err = r.Backup.Catalogue(ctx); err != nil {
			return rep, fmt.Errorf(msgCatalogue, err)
		}
	}
	j, err := r.loadJournal(ctx, sites)
	if err != nil {
		return rep, err
	}
	failures := 0
	for _, s := range sites {
		if err := ctx.Err(); err != nil {
			return rep, interrupted(err)
		}
		res := SiteResult{Domain: s.DomainName, User: s.User}
		e := j.Sites[s.User]
		switch {
		case !r.Sites.AccountExists(s.User):
			res.Status = StatusRebuilt
		case e == nil:
			res.Status = StatusPresent
		case e.State == stateStarted:
			res.Status = StatusResumed
		case e.State == stateRebuilt:
			res.Status = StatusPending
		default:
			res.Status, res.Restored = StatusDone, e.Archive
		}
		if res.Status == StatusRebuilt || res.Status == StatusResumed {
			if err := r.mark(ctx, j, s.User, stateStarted, ""); err != nil {
				return rep, err
			}
			if err := r.rebuild(ctx, s, res.Status == StatusResumed); err != nil {
				res.Status, res.Err = StatusFailed, err
				failures++
			} else if err := r.mark(ctx, j, s.User, stateRebuilt, ""); err != nil {
				return rep, err
			}
		}
		rep.Sites = append(rep.Sites, res)
	}
	// Fichier des comptes FTPS de ProFTPD, une fois pour tous les sites.
	if r.Users != nil {
		if err := r.Users.SyncFTPUsers(ctx); err != nil {
			failures++
			rep.Sites = append(rep.Sites, SiteResult{Domain: "(comptes FTPS)", Status: StatusFailed, Err: err})
		}
	}
	if err := ctx.Err(); err != nil {
		return rep, interrupted(err)
	}
	if opt.Restore {
		n, err := r.restore(ctx, j, rep.Sites, sets, opt.Identity)
		if err != nil {
			return rep, err
		}
		failures += n
	}
	if err := ctx.Err(); err != nil {
		return rep, interrupted(err)
	}
	// Planification de la sauvegarde distante : seulement après un passage complet.
	switch {
	case r.Backup == nil:
	case !opt.Restore:
		rep.ScheduleNote = "sauvegarde distante non replanifiée (--no-restore) : relancer host:rebuild sans --no-restore, ou enregistrer ses réglages dans Admin > Backups"
	case failures > 0:
		rep.ScheduleNote = "sauvegarde distante non replanifiée (échecs) : corriger, puis relancer w3panel-rebuild"
	default:
		if err := r.Backup.RestoreSchedule(ctx); err != nil {
			failures++
			rep.ScheduleNote = "sauvegarde distante non replanifiée : " + err.Error()
		} else {
			rep.Schedule = true
		}
	}
	// Journal retiré quand tout est fini : une relance ne touche plus aucun site présent.
	if failures == 0 && j.finished() {
		if _, err := r.DB.ExecContext(ctx, `DELETE FROM config WHERE "key" = ?`, JournalKey); err != nil {
			return rep, err
		}
	}
	if failures > 0 {
		return rep, fmt.Errorf("reconstruction : %d échec(s)", failures)
	}
	return rep, nil
}

// interrupted : passage arrêté par une annulation (Ctrl-C, SIGTERM : G-371).
func interrupted(err error) error {
	return fmt.Errorf("reconstruction interrompue (%w) : relancer w3panel-rebuild pour la reprendre", err)
}

// sites : sites de la base, dans l'ordre de création.
func (r *Rebuilder) sites(ctx context.Context) ([]*site.Site, error) {
	rows, err := r.DB.QueryContext(ctx, `SELECT domain_name FROM site ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var domains []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return nil, err
		}
		domains = append(domains, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []*site.Site
	for _, d := range domains {
		s, err := site.Repo{DB: r.DB}.ByDomain(ctx, d)
		if err != nil {
			return nil, err
		}
		if s != nil {
			out = append(out, s)
		}
	}
	return out, nil
}

// rebuild : un site. Pare-feu applicatif, partie système (sitecreate ; resume : reprise, compte
// gardé), puis bases, cron, protections et Redis ; les erreurs de ces dernières étapes sont
// réunies. Chaque étape peut être rejouée (reprise).
func (r *Rebuilder) rebuild(ctx context.Context, s *site.Site, resume bool) error {
	// Verrou du site (ARC2-043), porté par ctx : waf.Apply reçoit une copie du site sous le nom du
	// compte et ne doit ni reprendre le verrou ni la recharger.
	ctx, unlock, err := site.Repo{DB: r.DB}.Lock(ctx, s)
	if err != nil {
		return err
	}
	defer unlock()
	// Pare-feu applicatif d'abord (G-384, essai de reprise du 4 déc. 2026) : le vhost enregistré
	// d'un site analysé inclut /etc/nginx/modsecurity/active/<compte>.conf, que nginx -t exige
	// avant que RebuildSite n'écrive le vhost. Apply, avec un mode déjà enregistré, écrit ce
	// fichier et charge les règles sans toucher au vhost. Compte présent hors reprise : rien.
	if r.WAF != nil && (resume || !r.Sites.AccountExists(s.User)) {
		st, err := r.WAF.Get(ctx, s.ID)
		if err != nil {
			return fmt.Errorf("pare-feu applicatif : %w", err)
		}
		if st.Mode != waf.ModeOff {
			// Fichier sous le nom du compte : RebuildSite recrée tout sous ces noms (G-358),
			// y compris l'inclusion du vhost.
			named := *s
			named.NamesByAccount, named.FPMByAccount = true, true
			if err := r.WAF.Apply(ctx, &named, st); err != nil {
				return fmt.Errorf("pare-feu applicatif : %w", err)
			}
		}
	}
	if err := r.Sites.RebuildSite(ctx, s, resume); err != nil {
		return err
	}
	var errs []error
	if r.Databases != nil {
		if _, err := r.Databases.RecreateSiteDatabases(ctx, s.ID); err != nil {
			errs = append(errs, fmt.Errorf("bases SQL : %w", err))
		}
	}
	if r.Cron != nil {
		if err := r.Cron.Rewrite(ctx, s); err != nil {
			errs = append(errs, fmt.Errorf("tâches cron : %w", err))
		}
	}
	if r.Security != nil {
		if err := r.Security.RewriteBasicAuth(ctx, s); err != nil {
			errs = append(errs, fmt.Errorf("authentification de base : %w", err))
		}
	}
	if r.Redis != nil {
		if st, err := r.Redis.Get(ctx, s.ID); err != nil {
			errs = append(errs, fmt.Errorf("Redis : %w", err))
		} else if st.Enabled {
			if err := r.Redis.Enable(ctx, s); err != nil {
				errs = append(errs, fmt.Errorf("Redis : %w", err))
			}
		}
	}
	return errors.Join(errs...)
}

// restore : archives des sites recréés, repris ou en attente de restauration. Les sauvegardes
// du catalogue (de la plus récente à la plus ancienne) qui contiennent une archive du compte
// sont essayées dans l'ordre, MaxArchives au plus. Rend le nombre d'échecs ; l'erreur : panne
// du journal.
func (r *Rebuilder) restore(ctx context.Context, j *journal, results []SiteResult, sets []remotebackup.BackupSet, identity []byte) (int, error) {
	failures := 0
	for i := range results {
		if err := ctx.Err(); err != nil {
			return failures, interrupted(err)
		}
		res := &results[i]
		if res.Err != nil || (res.Status != StatusRebuilt && res.Status != StatusResumed && res.Status != StatusPending) {
			continue
		}
		var candidates []remotebackup.BackupSet
		for _, set := range sets {
			for _, a := range set.Archives {
				if a.User == res.User {
					candidates = append(candidates, set)
					break
				}
			}
			if len(candidates) == MaxArchives {
				break
			}
		}
		var errs []error
		for _, set := range candidates {
			// Copie de la clé à chaque essai : Restore efface celle qu'il reçoit (avant G-372,
			// seul le premier site chiffré recevait la clé).
			job, err := r.Backup.Restore(ctx, remotebackup.RestoreRequest{Domain: res.Domain, Date: set.Date, Time: set.Time, Identity: bytes.Clone(identity)})
			if err == nil && job.Status != "success" {
				err = fmt.Errorf("%s : %s", job.Status, job.Message)
			}
			name := set.Date + " " + set.Time
			if err == nil {
				res.Restored = name
				break
			}
			errs = append(errs, fmt.Errorf("%s : %w", name, err))
			// Clé absente ou invalide, autre opération en cours, restauration précédente non
			// réglée (retour arrière en échec, G-374) : une archive plus ancienne échouerait de même.
			if errors.Is(err, remotebackup.ErrIdentityRequired) || errors.Is(err, remotebackup.ErrIdentityInvalid) || errors.Is(err, remotebackup.ErrRestoreBusy) ||
				errors.Is(err, remotebackup.ErrRestorePending) {
				break
			}
		}
		if res.Restored == "" && len(errs) > 0 {
			res.RestoreErr = errors.Join(errs...)
			failures++
			continue
		}
		for _, e := range errs {
			res.Skipped = append(res.Skipped, e.Error())
		}
		// Restauré, ou aucune archive (site recréé vide) : fini.
		if err := r.mark(ctx, j, res.User, stateRestored, res.Restored); err != nil {
			return failures, err
		}
	}
	return failures, nil
}

// --- Journal -------------------------------------------------------------------------------

// États d'un site dans le journal.
const (
	stateStarted  = "started"  // reconstruction commencée (compte créé ou en cours)
	stateRebuilt  = "rebuilt"  // reconstruction finie, restauration à faire
	stateRestored = "restored" // archive restaurée (ou aucune archive) : fini
)

type journalEntry struct {
	State   string `json:"state"`
	Archive string `json:"archive,omitempty"`
}

// journal : état de chaque site (par compte), lié à la machine : un journal venu d'une autre
// machine (archive système d'un serveur qui avait lui-même été reconstruit) est ignoré.
type journal struct {
	Machine string                   `json:"machine"`
	Sites   map[string]*journalEntry `json:"sites"`
}

// finished : tous les sites du journal sont restaurés.
func (j *journal) finished() bool {
	for _, e := range j.Sites {
		if e.State != stateRestored {
			return false
		}
	}
	return true
}

func (r *Rebuilder) machineID() string {
	f := r.MachineIDFile
	if f == "" {
		f = MachineIDFile
	}
	b, _ := os.ReadFile(f)
	return strings.TrimSpace(string(b))
}

// loadJournal lit le journal. Les comptes qui ne sont plus dans la base (site supprimé depuis)
// en sont retirés : ils empêcheraient le journal d'être jamais fini.
func (r *Rebuilder) loadJournal(ctx context.Context, sites []*site.Site) (*journal, error) {
	j := &journal{Machine: r.machineID(), Sites: map[string]*journalEntry{}}
	raw, err := store.ConfigValue(ctx, r.DB, JournalKey)
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return j, nil
	}
	var old journal
	if err := json.Unmarshal([]byte(raw), &old); err != nil {
		return nil, fmt.Errorf("journal de reconstruction illisible (clé %s) : %w", JournalKey, err)
	}
	if old.Machine != j.Machine {
		return j, nil
	}
	for _, s := range sites {
		if e := old.Sites[s.User]; e != nil {
			j.Sites[s.User] = e
		}
	}
	return j, nil
}

// mark enregistre l'état d'un site (journal entier réécrit).
func (r *Rebuilder) mark(ctx context.Context, j *journal, user, state, archive string) error {
	j.Sites[user] = &journalEntry{State: state, Archive: archive}
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if _, err := r.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT ("key") DO UPDATE SET value = excluded.value`, JournalKey, string(b)); err != nil {
		return fmt.Errorf("journal de reconstruction : %w", err)
	}
	return nil
}
