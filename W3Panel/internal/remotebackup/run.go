package remotebackup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/phpjson"
	"w3panel/internal/site"
	"w3panel/internal/system"
	"w3panel/internal/taskstate"
	"w3panel/internal/waf"
)

// ErrBusy : une sauvegarde est déjà en cours (le PHP pouvait en lancer plusieurs à la fois).
var ErrBusy = errors.New("A remote backup is already running.")

// RunTimeout : durée maximale d'une sauvegarde lancée depuis le panneau.
const RunTimeout = 24 * time.Hour

// lock prend le verrou exclusif sans attendre ; la fonction rendue le libère.
func (s *Service) lock() (func(), error) {
	if s.LockFile == "" {
		return func() {}, nil
	}
	f, err := os.OpenFile(s.LockFile, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// Start : bouton « Create Backup » (RemoteBackupController::create). La sauvegarde tourne
// dans le processus du panneau, verrou pris avant de rendre la main (ErrBusy si une
// sauvegarde est déjà en cours) ; le PHP lançait wpanelctl en arrière-plan par un shell. La
// demande vaut même si la planification (« Enable Remote Backup ») est coupée ; sans
// configuration, rien n'est fait.
func (s *Service) Start(onError func(error)) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	s.spawn(func(ctx context.Context) {
		defer unlock()
		ctx, cancel := context.WithTimeout(ctx, RunTimeout)
		defer cancel()
		if err := s.run(ctx, true); err != nil && onError != nil {
			onError(err)
		}
	})
	return nil
}

// spawn lance f en arrière-plan par Spawn, ou dans une goroutine simple.
func (s *Service) spawn(f func(ctx context.Context)) {
	if s.Spawn != nil {
		s.Spawn(f)
		return
	}
	go f(context.Background())
}

// Run : RemoteBackupCreateCommand. Rien si la sauvegarde est désactivée ou sans fournisseur.
// S'il y a des sites : bases (db:backup), puis chaque site non exclu ; ensuite rotation
// distante. Un échec est notifié (gravité critique) sans arrêter les sites suivants. Erreur
// rendue : ErrBusy si une sauvegarde ou une restauration tourne déjà, erreur de lecture des
// réglages ou des sites, ou au moins un échec (le PHP rendait 0).
func (s *Service) Run(ctx context.Context) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	return s.run(ctx, false)
}

// notifyFailure crée une notification critique après l'échec d'une sauvegarde.
func (s *Service) notifyFailure(ctx context.Context, subject string, err error) {
	if _, nerr := notify.Add(ctx, s.DB, notify.SeverityCritical, subject, err.Error(), s.Now()); nerr != nil && s.Log != nil {
		s.Log.Error("notification", "err", nerr)
	}
	if s.Log != nil {
		s.Log.Error(subject, "err", err)
	}
}

// run : corps de Run et de Start, verrou déjà pris. manual : demandée par le bouton, faite même
// planification coupée. Le bouton annonçait un lancement qui n'avait jamais lieu (ARC2-074).
func (s *Service) run(ctx context.Context, manual bool) error {
	st, err := s.Load(ctx)
	if err != nil {
		return err
	}
	if st == nil || (!st.Enabled && !manual) {
		return nil
	}
	sites, err := s.sites(ctx)
	if err != nil {
		return err
	}
	failures := 0
	when, err := s.serverTime(ctx)
	if err != nil {
		return err
	}
	// Sauvegarde système (G-267, LP-AUDIT-008) : avant les sites, rotation après seulement si
	// elle réussit aussi.
	if done, err := s.backupSystem(ctx, st, when); err != nil {
		failures++
		s.notifyFailure(ctx, SystemBackupFailedSubject, err)
	} else if done {
		// LP-AUDIT-205 : fraîcheur propre à l'archive système (sans clé age, jamais faite).
		if err := taskstate.Succeeded(ctx, s.DB, taskstate.SystemBackup, s.Now()); err != nil && s.Log != nil {
			s.Log.Error("dernière sauvegarde système non enregistrée", "err", err)
		}
	}
	if len(sites) > 0 {
		if s.DBBackup != nil {
			if err := s.DBBackup(ctx); err != nil {
				failures++
				s.notifyFailure(ctx, "Remote Backup: database backup failed", err)
			}
		}
		if st.Provider == Dropbox {
			// Le PHP rafraîchissait ici le jeton par le relais de l'éditeur, désactivé.
			failures++
			s.notifyFailure(ctx, "Refreshing Dropbox Access Token Failed", ErrDropboxRelay)
		}
		for _, si := range sites {
			if err := s.backupSite(ctx, st, si, when); err != nil {
				failures++
				s.notifyFailure(ctx, fmt.Sprintf("Remote Backup failed: %s", si.DomainName), err)
			}
		}
	}
	// Rotation seulement après une passe entièrement réussie : sinon les dossiers anciens
	// partaient aussi, et un site dont la sauvegarde échouait chaque jour perdait sa dernière
	// bonne archive au bout de la durée de conservation (revue du 17 nov. 2026, L234). Comme la
	// rotation des instantanés cloud, qui n'a lieu qu'après réussite.
	if failures > 0 {
		s.notifyFailure(ctx, "Remote Backup cleanup skipped.",
			fmt.Errorf("%d site backup(s) failed: old backups are kept until a complete backup succeeds", failures))
	} else if !st.Enabled {
		// Planification coupée : une sauvegarde faite à la main s'ajoute, elle n'efface rien. Les
		// archives anciennes ne seraient pas remplacées par les passes suivantes.
	} else if err := s.clean(ctx, st); err != nil {
		failures++
		s.notifyFailure(ctx, "Remote Backup cleanup failed.", err)
	}
	if failures > 0 {
		return fmt.Errorf("remote backup: %d failure(s), see notifications", failures)
	}
	// Dernière réussite (G-267, LP-AUDIT-148) : alerte de fraîcheur si elle vieillit.
	if err := taskstate.Succeeded(ctx, s.DB, taskstate.RemoteBackup, s.Now()); err != nil && s.Log != nil {
		s.Log.Error("dernière sauvegarde réussie non enregistrée", "err", err)
	}
	return nil
}

// sites liste les sites à sauvegarder.
func (s *Service) sites(ctx context.Context) ([]*site.Site, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT domain_name FROM site ORDER BY id`)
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
		si, err := site.Repo{DB: s.DB}.ByDomain(ctx, d)
		if err != nil {
			return nil, err
		}
		if si != nil {
			out = append(out, si)
		}
	}
	return out, nil
}

// serverTime : heure de la machine dans le fuseau configuré (clé timezone), lue une fois par
// sauvegarde : tous les sites vont dans le même dossier AAAA-MM-JJ/HH.MM.
func (s *Service) serverTime(ctx context.Context) (time.Time, error) {
	now := s.Now().UTC()
	tz, err := s.configValue(ctx, "timezone")
	if err != nil {
		return now, err
	}
	if tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			now = now.In(loc)
		}
	}
	return now, nil
}

// base : seau ou espace (S3, Wasabi, DigitalOcean), vide pour les autres.
func base(st *Settings) string {
	switch st.Provider {
	case AmazonS3, Wasabi:
		return st.Bucket
	case DigitalOceanSpaces:
		return st.Space
	}
	return ""
}

// StorageRoot : dossier de stockage sur le distant (début de Destination), où le test de
// l'enregistrement écrit un fichier témoin.
func StorageRoot(st *Settings) string {
	d := fmt.Sprintf("%s/%s", base(st), strings.Trim(st.StorageDirectory, "/"))
	if st.Provider == Dropbox {
		d = strings.TrimLeft(d, "/")
	}
	return d
}

// Destination : getDestination (« <seau>/<dossier>/<AAAA-MM-JJ>/<HH.MM>/home/<u>/ », sans
// « / » initial pour Dropbox).
func Destination(st *Settings, when time.Time, user string) string {
	d := fmt.Sprintf("%s/%s/%s/%s/home/%s/", base(st), strings.Trim(st.StorageDirectory, "/"), when.Format("2006-01-02"), when.Format("15.04"), user)
	if st.Provider == Dropbox {
		d = strings.TrimLeft(d, "/")
	}
	return d
}

// SystemDestination : dossier distant de la sauvegarde système d'une passe (à côté des sites,
// même date et même heure ; supprimé avec eux par la rotation).
func SystemDestination(st *Settings, when time.Time) string {
	d := fmt.Sprintf("%s/%s/%s/%s/system/", base(st), strings.Trim(st.StorageDirectory, "/"), when.Format("2006-01-02"), when.Format("15.04"))
	if st.Provider == Dropbox {
		d = strings.TrimLeft(d, "/")
	}
	return d
}

// Sujets des notifications de la sauvegarde système (G-267).
const (
	SystemBackupSkippedSubject = "Remote Backup: system backup not made"
	SystemBackupFailedSubject  = "Remote Backup: system backup failed"
)

// backupSystem envoie la sauvegarde système (décision 5 de l'utilisateur : même stockage que les
// sites, chiffrée par la même clé age). Sans clé age : rien n'est envoyé, une notification le
// dit (le secret du panneau ne part jamais en clair) ; ce n'est pas un échec de la passe.
// done : archive envoyée (faux sans clé age).
func (s *Service) backupSystem(ctx context.Context, st *Settings, when time.Time) (done bool, err error) {
	if st.AgeRecipient == "" {
		if _, err := notify.Add(ctx, s.DB, notify.SeverityWarning, SystemBackupSkippedSubject,
			"Set an age public key in the remote backup settings: the system backup (secret and configuration of the panel, panel and API databases, certificates, ACME-DNS) is only sent encrypted.", s.Now()); err != nil && s.Log != nil {
			s.Log.Error("notification", "err", err)
		}
		return false, nil
	}
	if _, err := s.commandRunner(ctx)(system.RcloneSystem(SystemDestination(st, when), st.Account(), st.AgeRecipient)); err != nil {
		return false, err
	}
	return true, nil
}

// SiteExcludes : isSiteExcluded et getSiteExcludes. Exclusions relatives au dossier du site.
func SiteExcludes(excludes []string, user string) (excluded bool, rel []string) {
	home := "/home/" + user
	for _, e := range excludes {
		if strings.TrimRight(e, "/") == home {
			return true, nil
		}
		if strings.HasPrefix(e, home+"/") {
			if r := strings.Trim(strings.TrimPrefix(e, home), "/"); r != "" {
				rel = append(rel, r)
			}
		}
	}
	return false, rel
}

// siteSettingsJSON : createSiteSettingsFile (json_encode JSON_PRETTY_PRINT).
func (s *Service) siteSettingsJSON(ctx context.Context, si *site.Site) (string, error) {
	repo := site.Repo{DB: s.DB}
	var o phpjson.Object
	o.SetValue("type", si.Type)
	o.SetValue("domainName", si.DomainName)
	o.SetValue("rootDirectory", si.RootDirectory)
	o.SetValue("siteUser", si.User)
	o.SetValue("pageSpeed", nil) // PageSpeed retiré (G-039) : clé gardée pour le format du fichier
	sub := func(key string, set func(*phpjson.Object)) error {
		var n phpjson.Object
		set(&n)
		raw, err := n.Encode(false)
		if err != nil {
			return err
		}
		o.Set(key, json.RawMessage(raw))
		return nil
	}
	var err error
	switch si.Type {
	case site.TypeNodejs, site.TypePython:
		get, key := repo.NodejsSettingsOf, "nodejsSettings"
		if si.Type == site.TypePython {
			get, key = repo.PythonSettingsOf, "pythonSettings"
		}
		a, e := get(ctx, si.ID)
		if e != nil {
			return "", e
		}
		if a != nil {
			err = sub(key, func(n *phpjson.Object) { n.SetValue("version", a.Version); n.SetValue("port", a.Port) })
		}
	case site.TypePHP:
		p, e := repo.PHPSettingsOf(ctx, si.ID)
		if e != nil {
			return "", e
		}
		if p != nil {
			err = sub("phpSettings", func(n *phpjson.Object) {
				n.SetValue("version", p.PHPVersion)
				n.SetValue("memoryLimit", p.MemoryLimit)
				n.SetValue("maxExecutionTime", p.MaxExecutionTime)
				n.SetValue("maxInputTime", p.MaxInputTime)
				n.SetValue("maxInputVars", p.MaxInputVars)
				n.SetValue("postMaxSize", p.PostMaxSize)
				n.SetValue("uploadMaxFileSize", p.UploadMaxFileSize)
				n.SetValue("additionalConfiguration", p.AdditionalConfiguration)
			})
		}
	case site.TypeReverseProxy:
		// Routage, répartition et cache (G-490) : document enregistré, seulement si le site en a un.
		// Comme les autres réglages archivés, il est affiché par la restauration, jamais appliqué ;
		// « wpanelctl site:reverse-proxy:apply » le remet.
		var doc string
		if e := s.DB.QueryRowContext(ctx, `SELECT document FROM w3panel_site_proxy WHERE site_id = ?`, si.ID).Scan(&doc); e != nil && !errors.Is(e, sql.ErrNoRows) {
			return "", e
		}
		err = sub("reverseProxySettings", func(n *phpjson.Object) {
			n.SetValue("url", si.ReverseProxyURL)
			if doc != "" {
				n.Set("configuration", json.RawMessage(doc))
			}
		})
	}
	if err != nil {
		return "", err
	}
	// Pare-feu applicatif (G-102) : mode, profil et exclusions, seulement si le site en a ; comme
	// les autres réglages archivés, affichés par la restauration, jamais appliqués.
	ws, err := (&waf.Service{DB: s.DB}).Get(ctx, si.ID)
	if err != nil {
		return "", err
	}
	if ws.Mode != waf.ModeOff || ws.Profile != waf.ProfileNone || len(ws.Exclusions) > 0 {
		exclusions := []any{}
		for _, e := range ws.Exclusions {
			exclusions = append(exclusions, map[string]any{"ruleId": e.RuleID, "path": e.Path, "note": e.Note})
		}
		if err := sub("wafSettings", func(n *phpjson.Object) {
			n.SetValue("mode", string(ws.Mode))
			n.SetValue("profile", string(ws.Profile))
			n.SetValue("exclusions", exclusions)
		}); err != nil {
			return "", err
		}
	}
	return o.Encode(true)
}

// backupSite : archive du site envoyée directement au stockage, avec site-settings.json et
// site-vhost passés au script sur son entrée standard (LP-AUDIT-186 : ils étaient écrits dans
// le dossier du client, qui pouvait faire échouer leur écriture, donc la passe, donc la
// rotation de tous les sites).
func (s *Service) backupSite(ctx context.Context, st *Settings, si *site.Site, when time.Time) error {
	excluded, rel := SiteExcludes(st.Excludes, si.User)
	if excluded {
		return nil
	}
	settings, err := s.siteSettingsJSON(ctx, si)
	if err != nil {
		return err
	}
	_, err = s.commandRunner(ctx)(system.RcloneSite(si.User, si.DomainName, Destination(st, when, si.User), st.Account(), st.AgeRecipient, rel, []byte(settings), []byte(si.VhostTemplate)))
	return err
}

var dateDirRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// clean : cleanBackups. Rien sans durée de conservation ni dossier de stockage. Seuls les
// dossiers nommés AAAA-MM-JJ sont examinés (le PHP acceptait tout nom lisible par DateTime :
// un dossier « last month » ou « @0 » était supprimé) ; suppression de ceux datés au plus
// tard de « aujourd'hui − N jours » à minuit UTC.
func (s *Service) clean(ctx context.Context, st *Settings) error {
	if st.Retention <= 0 || strings.Trim(st.StorageDirectory, "/") == "" {
		return nil
	}
	remote := storageRoot(st)
	res, err := s.commandRunner(ctx)(system.RcloneList(remote, st.Account()))
	if err != nil {
		return err
	}
	var entries []struct {
		Name  string
		IsDir bool
	}
	if out := strings.TrimSpace(string(res.Stdout)); out == "" {
		return nil // rclone écrit au moins « [] » ; sortie vide : simulation (system.dry_run)
	}
	if err := json.Unmarshal(res.Stdout, &entries); err != nil {
		return fmt.Errorf("rclone lsjson: %w", err)
	}
	limit := s.Now().UTC().AddDate(0, 0, -st.Retention)
	limit = time.Date(limit.Year(), limit.Month(), limit.Day(), 0, 0, 0, 0, time.UTC)
	var errs []error
	for _, e := range entries {
		if !dateDirRe.MatchString(e.Name) {
			continue
		}
		d, err := time.Parse("2006-01-02", e.Name)
		if err != nil || d.After(limit) {
			continue
		}
		p := strings.Trim(remote, "/") + "/" + e.Name + "/"
		switch st.Provider {
		case Dropbox:
			p = strings.TrimLeft(p, "/")
		case SFTP:
			p = "/" + strings.TrimLeft(p, "/")
		}
		if _, err := s.commandRunner(ctx)(system.RclonePurge(p, st.Account())); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Name, err))
		}
	}
	return errors.Join(errs...)
}
