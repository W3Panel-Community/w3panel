package remotebackup

import (
	"context"
	"errors"
	"fmt"
	"io"

	"w3panel/internal/site"
	"w3panel/internal/system"
)

// Opérations sur un seul site pour l'API des sauvegardes (G-154, docs/doc_api.md) :
// sauvegarde d'un site, téléchargement et suppression d'une archive. La page Backups du
// panneau ne change pas : elle sauvegarde toujours tous les sites (décision de l'utilisateur,
// 21 nov. 2026). Le client ne donne jamais de chemin : un domaine (site existant) et une
// sauvegarde (date et heure) ; l'archive est retrouvée dans le catalogue relu, et root
// contrôle de nouveau son chemin (w3panel-rclone download et delete).

// Erreurs propres à ces opérations, affichées telles quelles par l'API.
var (
	ErrDisabled     = errors.New("Remote backup is disabled.")
	ErrSiteExcluded = errors.New("This site is excluded from the remote backup.")
)

// stepKey : clé de contexte de la fonction qui reçoit les étapes d'une opération.
type stepKey struct{}

// WithSteps : contexte dont les opérations longues (BackupSite, Restore) annoncent leurs étapes
// à fn (tâche de l'API : étape et progression). Étapes de BackupSite : databases, upload ; de
// Restore : download, files, databases, cleanup.
func WithSteps(ctx context.Context, fn func(step string)) context.Context {
	return context.WithValue(ctx, stepKey{}, fn)
}

// announce transmet une étape à la fonction de WithSteps, s'il y en a une.
func announce(ctx context.Context, step string) {
	if fn, ok := ctx.Value(stepKey{}).(func(string)); ok {
		fn(step)
	}
}

// SiteBackup : sauvegarde d'un site terminée.
type SiteBackup struct {
	Domain, User string
	Date, Time   string // dossiers de la sauvegarde (AAAA-MM-JJ, HH.MM)
	Encrypted    bool
	// DatabasesError : échec de la sauvegarde des bases (archive envoyée quand même, avec
	// les dumps précédents du site, comme une sauvegarde de tous les sites) ; vide sinon.
	DatabasesError string
}

// settingsForSite : réglages utilisables pour une opération sur un site.
func (s *Service) settingsForSite(ctx context.Context) (*Settings, error) {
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
	return st, nil
}

// BackupSite sauvegarde un seul site : ses bases (db:backup du site), puis son archive, dans
// un dossier AAAA-MM-JJ/HH.MM de l'heure du serveur, comme une sauvegarde de tous les sites.
// Sans rotation : une sauvegarde isolée ne supprime rien. Verrou commun (ErrBusy). Erreurs :
// ErrNotConfigured, ErrDisabled, ErrDropboxRelay, ErrSiteNotFound, ErrSiteExcluded, ou
// l'échec de l'envoi (alerte critique, comme une sauvegarde de tous les sites).
func (s *Service) BackupSite(ctx context.Context, domain string) (SiteBackup, error) {
	st, err := s.settingsForSite(ctx)
	if err != nil {
		return SiteBackup{}, err
	}
	if !st.Enabled {
		return SiteBackup{}, ErrDisabled
	}
	si, err := site.Repo{DB: s.DB}.ByDomain(ctx, domain)
	if err != nil {
		return SiteBackup{}, err
	}
	if si == nil {
		return SiteBackup{}, ErrSiteNotFound
	}
	if excluded, _ := SiteExcludes(st.Excludes, si.User); excluded {
		return SiteBackup{}, ErrSiteExcluded
	}
	unlock, err := s.lock()
	if err != nil {
		return SiteBackup{}, err
	}
	defer unlock()
	out := SiteBackup{Domain: si.DomainName, User: si.User, Encrypted: st.AgeRecipient != ""}
	announce(ctx, "databases")
	if s.SiteDBBackup != nil {
		if err := s.SiteDBBackup(ctx, si.User); err != nil {
			out.DatabasesError = err.Error()
			s.notifyFailure(ctx, "Remote Backup: database backup failed: "+si.DomainName, err)
		}
	}
	when, err := s.serverTime(ctx)
	if err != nil {
		return out, err
	}
	out.Date, out.Time = when.Format("2006-01-02"), when.Format("15.04")
	announce(ctx, "upload")
	if err := s.backupSite(ctx, st, si, when); err != nil {
		s.notifyFailure(ctx, fmt.Sprintf("Remote Backup failed: %s", si.DomainName), err)
		return out, err
	}
	return out, nil
}

// SiteArchives : sauvegardes d'un site existant (catalogue relu), de la plus récente à la plus
// ancienne. ErrSiteNotFound si le site n'existe pas.
func (s *Service) SiteArchives(ctx context.Context, domain string) ([]Archive, error) {
	si, err := site.Repo{DB: s.DB}.ByDomain(ctx, domain)
	if err != nil {
		return nil, err
	}
	if si == nil {
		return nil, ErrSiteNotFound
	}
	sets, err := s.Catalogue(ctx)
	if err != nil {
		return nil, err
	}
	var out []Archive
	for _, set := range sets {
		for _, a := range set.Archives {
			if a.User == si.User {
				out = append(out, a)
			}
		}
	}
	return out, nil
}

// Download écrit dans w l'archive trouvée par FindArchive, telle qu'elle est sur le stockage
// (chiffrée si elle l'est). Lecture seule, sans verrou : une archive supprimée pendant
// l'envoi fait échouer la commande, et le client reçoit une réponse incomplète.
func (s *Service) Download(ctx context.Context, si *site.Site, a *Archive, w io.Writer) error {
	st, err := s.settingsForSite(ctx)
	if err != nil {
		return err
	}
	cmd, err := system.RcloneDownload(si.User, a.Path, st.Account(), w)
	if err != nil {
		return err
	}
	_, err = s.System.Run(ctx, cmd)
	return err
}

// DeleteArchives supprime l'archive d'un site dans une sauvegarde : les deux formes si elles
// existent (chiffrement activé dans la journée). Sous le verrou commun (ErrRestoreBusy s'il
// est pris : sauvegarde ou restauration en cours). Rend les archives supprimées ;
// ErrSiteNotFound ou ErrArchiveNotFound sinon.
func (s *Service) DeleteArchives(ctx context.Context, domain, date, hour string) ([]Archive, error) {
	st, err := s.settingsForSite(ctx)
	if err != nil {
		return nil, err
	}
	unlock, err := s.lock()
	if errors.Is(err, ErrBusy) {
		return nil, ErrRestoreBusy
	}
	if err != nil {
		return nil, err
	}
	defer unlock()
	si, err := site.Repo{DB: s.DB}.ByDomain(ctx, domain)
	if err != nil {
		return nil, err
	}
	if si == nil {
		return nil, ErrSiteNotFound
	}
	all, err := s.SiteArchives(ctx, domain)
	if err != nil {
		return nil, err
	}
	var deleted []Archive
	for _, a := range all {
		if a.Date != date || a.Time != hour {
			continue
		}
		if _, err := s.commandRunner(ctx)(system.RcloneDelete(si.User, a.Path, st.Account())); err != nil {
			return deleted, err
		}
		deleted = append(deleted, a)
	}
	if len(deleted) == 0 {
		return nil, ErrArchiveNotFound
	}
	return deleted, nil
}
