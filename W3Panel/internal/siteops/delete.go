package siteops

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"w3panel/internal/backupexcludes"
	"w3panel/internal/phpfpm"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/siteredis"
	"w3panel/internal/sitesqlite"
	"w3panel/internal/siteusers"
	"w3panel/internal/system"
)

// DeleteTimeout : durée maximale de la suppression d'un site, indépendante de la requête.
const DeleteTimeout = 15 * time.Minute

// DeleteSite : Site\Deleter (et Deleter\PhpSite) dans le même ordre. Chaque étape est
// rejouable (fichiers absents, comptes déjà supprimés et bases inexistantes acceptés) :
// après un échec, un nouvel essai termine la suppression. dropDatabases supprime les bases
// du site sur leurs serveurs, avant le compte Linux (ARC2-038) : c'est la seule étape qui
// dépend d'un service extérieur, et un serveur SQL injoignable arrête ainsi la suppression
// tant que le compte existe encore. L'enregistrement du site n'est supprimé qu'à la fin.
// pkill et userdel sont attendus (le PHP les lançait en arrière-plan).
//
// Rejeu après un échec survenu après userdel (ARC2-038) : le compte n'existe plus, et
// w3panel-root refuse alors les retraits nommés par ce compte (vhost, certificat, pare-feu
// applicatif, seuil de disque), faits au premier passage. Ces refus sont tenus pour « déjà
// fait » (replayRunner), seulement quand le compte était déjà absent au début de l'appel.
// Vhost encore en place alors que le compte n'existe plus : rien n'est fait, VhostLeftError.
func (o *Ops) DeleteSite(ctx context.Context, s *site.Site, dropDatabases func(context.Context) error) error {
	// AM-23 : une suppression commencée va au bout même si le client se déconnecte ou si son
	// délai expire (elle était coupée entre deux étapes, site à moitié supprimé) ; elle reste
	// bornée dans le temps.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), DeleteTimeout)
	defer cancel()
	// Verrou du site (G-204, AG-26) : pas de suppression pendant une restauration ou l'émission
	// d'un certificat lancées par un autre processus.
	// LockCtx : la suppression de rattrapage d'une création WordPress tient déjà le verrou (G-376).
	ctx, unlockSite, err := sitelock.LockCtx(ctx, s.User, sitelock.Wait)
	if err != nil {
		return err
	}
	defer unlockSite()
	if o.accountGone(s.User) {
		if err := o.vhostLeft(s); err != nil {
			return err
		}
		slog.Warn("suppression rejouée : compte du site déjà absent, refus de w3panel-root tenus pour « déjà fait »", "site", s.DomainName, "compte", s.User)
		replay := *o
		replay.Run = replayRunner{o.Run}
		o = &replay
	}
	// Comptes FTPS du site révoqués en premier (LP-AUDIT-144, LP-AUDIT-156) : effacés de la base,
	// retirés du fichier de ProFTPD, sessions coupées, avant toute autre étape. Un échec arrête
	// la suppression avant toute destruction ; rejouable.
	if err := (&siteusers.Service{DB: o.DB, Run: o.Run, Now: o.Now}).RevokeSiteFTP(ctx, s); err != nil {
		return err
	}
	run := func(c system.Cmd, err error) error {
		if err != nil {
			return err
		}
		_, err = o.Run.Run(ctx, c)
		return err
	}
	rm := func(path string) error { return run(system.Remove(path, false, system.AsRoot)) }
	reload := func(unit string) error { return run(system.ServiceReload(unit)) }

	// Pool du site : celui de sa version, puis tout autre resté dans une autre version (G-202,
	// AG-25 : après un changement de version interrompu, le pool de l'ancienne version restait ;
	// le compte supprimé, le rechargement suivant de cette version échouait pour tous ses sites).
	var versions []string
	if s.Type == site.TypePHP {
		p, err := site.Repo{DB: o.DB}.PHPSettingsOf(ctx, s.ID)
		if err != nil {
			return err
		}
		if p != nil {
			versions = append(versions, p.PHPVersion)
		}
	}
	// Noms des fichiers du site : compte et domaine, quel que soit l'état de la migration
	// (G-358) ; un reste de l'autre forme est retiré aussi.
	fileKeys := uniqueKeys(s.FileKey(), s.DomainName, s.User)
	fpmKeys := uniqueKeys(s.FPMKey(), s.DomainName, s.User)
	for _, v := range phpVersions(o.fpmDir()) {
		for _, k := range fpmKeys {
			if _, err := os.Stat(o.PoolPath(v, k)); err == nil && !slices.Contains(versions, v) {
				versions = append(versions, v)
			}
		}
	}
	// Service PHP-FPM du site de chaque version arrêté et retiré du démarrage, pool supprimé
	// (G-268), sous chacun de ses noms.
	for _, v := range versions {
		for _, k := range fpmKeys {
			if k != s.FPMKey() {
				if _, err := os.Stat(o.PoolPath(v, k)); err != nil {
					continue
				}
			}
			if err := o.RemovePool(ctx, k, v); err != nil {
				return err
			}
		}
	}
	// Pool resté à l'ancien emplacement (avant G-268, mise à jour pas encore passée) : retiré,
	// PHP-FPM de la distribution rechargé.
	for _, v := range phpVersions(o.PHPRoot) {
		if _, err := os.Stat(phpfpm.LegacyPoolFile(o.PHPRoot, v, s.DomainName)); err != nil {
			continue
		}
		if err := rm(phpfpm.LegacyPoolFile(o.PHPRoot, v, s.DomainName)); err != nil {
			return err
		}
		if err := reload(PHPFPMUnit(v)); err != nil {
			return err
		}
	}
	steps := []func() error{
		// AM-22 : retrait du vhost et rechargement sous le verrou de nginx (le fichier en transit
		// d'un autre site faisait échouer le rechargement) ; rendu avant le script du pare-feu
		// applicatif, qui le prend lui-même.
		func() error {
			lctx, unlock, err := system.LockNginx(ctx)
			if err != nil {
				return err
			}
			defer unlock()
			c, err := system.Remove(o.VhostFile(s.FileKey()), false, system.AsRoot)
			if err != nil {
				return err
			}
			if _, err := o.Run.Run(lctx, c); err != nil {
				return err
			}
			c, err = system.ServiceReload("nginx")
			if err != nil {
				return err
			}
			_, err = o.Run.Run(lctx, c)
			return err
		},
		func() error {
			for _, k := range fileKeys {
				for _, f := range []string{"/etc/nginx/ssl-certificates/" + k + ".crt", "/etc/nginx/ssl-certificates/" + k + ".key", "/etc/nginx/basic-auth/" + k} {
					if err := rm(f); err != nil {
						return err
					}
				}
			}
			return nil
		},
		// Pare-feu applicatif (G-101), après le retrait du vhost qui incluait sa copie :
		// fichiers du site, puis sync (règles déchargées si c'était le dernier site analysé ;
		// sans fichier du site, sync ne fait que réécrire sa copie, retirée ensuite), journal
		// d'audit. Un refus signalé par sync (configuration d'un autre site) ne bloque pas la
		// suppression.
		func() error { return rmEach(rm, fileKeys, system.WAFSiteFile) },
		func() error { _ = run(system.NginxModulesSync(), nil); return nil },
		func() error { return rmEach(rm, fileKeys, system.WAFActiveFile) },
		func() error { return rmEach(rm, fileKeys, system.WAFAuditLog) },
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	repo := site.Repo{DB: o.DB}
	ftp, err := repo.FtpUsers(ctx, s.ID)
	if err != nil {
		return err
	}
	// Sessions FTP et SSH en cours coupées avant la suppression des comptes (G-084) : une
	// session FTP ouverte survivait à la suppression (vu sur la VM de test).
	for _, u := range ftp {
		if err := siteusers.DeleteSystemAccount(ctx, o.Run, siteusers.FTP, u.UserName); err != nil {
			return err
		}
	}
	ssh, err := repo.SshUsers(ctx, s.ID)
	if err != nil {
		return err
	}
	// Comptes SSH : crontab retirée avant le compte (G-202, AG-24).
	for _, u := range ssh {
		if err := siteusers.DeleteSystemAccount(ctx, o.Run, siteusers.SSH, u.UserName); err != nil {
			return err
		}
	}
	// Comptes SFTP (G-130) : sessions coupées, compte retiré (son dossier est celui du site),
	// fichier de clés retiré.
	sftp, err := repo.SftpUsers(ctx, s.ID)
	if err != nil {
		return err
	}
	for _, u := range sftp {
		if err := siteusers.DeleteSystemAccount(ctx, o.Run, siteusers.SFTP, u.UserName); err != nil {
			return err
		}
	}
	// Redis propre au site (G-083) : arrêté et retiré avant la suppression du compte, sous
	// lequel il tourne. La ligne de w3panel_site_redis part avec le site (clé étrangère).
	redis := &siteredis.Service{DB: o.DB, Run: o.Run, Now: o.Now}
	rs, err := redis.Get(ctx, s.ID)
	if err != nil {
		return err
	}
	if rs.Enabled {
		if err := redis.Teardown(ctx, s.User); err != nil {
			return err
		}
	}
	// Adminer SQLite du site (bases SQLite liées) : arrêté et retiré du démarrage avant la
	// suppression du compte, sous lequel il tourne. Les liaisons partent avec le site (clé
	// étrangère) ; les fichiers, avec le dossier du site.
	if n, err := (sitesqlite.Store{DB: o.DB}).Count(ctx, s.ID); err != nil {
		return err
	} else if n > 0 {
		if err := sitesqlite.Stop(ctx, o.Run, s.User); err != nil {
			return err
		}
	}
	// Porte de l'application (G-217) : arrêtée et retirée du démarrage avant la suppression du
	// compte, sous lequel son relais tourne. Rejouable, sans effet si elle n'a jamais été activée.
	if s.Type == site.TypeNodejs || s.Type == site.TypePython {
		if err := o.DisableAppProxy(ctx, s.User); err != nil {
			return err
		}
	}
	// Limites de la tranche utilisateur retirées avant la suppression du compte (LP-AUDIT-184) :
	// fichier persistant nommé par l'UID, repris sinon par le prochain compte de même UID.
	// Compte déjà absent (suppression rejouée) : rien.
	if err := o.ClearUserLimits(ctx, s.User); err != nil {
		return err
	}
	// Seuil de disque remis à zéro avant la suppression du compte (G-301) : un compte recréé
	// plus tard sous le même identifiant n'en hérite pas.
	if sl, err := o.SiteLimits(ctx, s.ID); err != nil {
		return err
	} else if sl.DiskMiB > 0 {
		if err := o.ApplyDiskQuota(ctx, s.User, 0); err != nil {
			return err
		}
	}
	for _, step := range []func() error{
		// Bases avant le compte (ARC2-038) : après userdel, plus rien ne dépend d'un service
		// extérieur.
		func() error { return dropDatabases(ctx) },
		func() error { return run(system.KillUserProcesses(s.User)) },
		func() error { return rm("/etc/cron.d/" + s.User) },
		func() error { return run(system.RemoveCrontab(s.User)) },
		func() error { return run(system.UserDel(s.User, true)) },
		// nginx est membre du groupe du site : userdel le garde (voir system.GroupDel).
		func() error { return run(system.GroupDel(s.User)) },
		// Clés du compte du site (G-241) : un site recréé sous ce nom n'en hérite pas.
		func() error { return rm(siteusers.SiteKeysFile(s.User)) },
		func() error { return rm("/etc/logrotate.d/" + s.User) },
		func() error { return run(system.Remove(system.SiteNginxLogDir(s.User), true, system.AsRoot)) },
	} {
		if err := step(); err != nil {
			return err
		}
	}
	// Ligne du site et exclusions de la sauvegarde distante de son dossier retirées ensemble
	// (AG-23, G-197) : un site recréé sous le même compte est de nouveau sauvegardé.
	if err := o.DB.InTx(ctx, func(tx *sql.Tx) error {
		if err := backupexcludes.ForgetSite(ctx, tx, s.User); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM site WHERE id = ?`, s.ID)
		return err
	}); err != nil {
		return err
	}
	// Nettoyages des modules (G-202) : le site est supprimé ; un échec est rendu à part
	// (CleanupError), pour être signalé sans faire croire que la suppression a échoué.
	var errs []error
	for _, h := range o.OnDelete {
		if err := h(ctx, s); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return &CleanupError{Err: errors.Join(errs...)}
	}
	return nil
}

// accountGone : le compte Linux du site n'existe plus (suppression rejouée après un échec
// survenu après userdel, ARC2-038). Vrai seulement si le fichier des comptes a été lu en
// entier sans y trouver le nom : dans le doute, le compte est tenu pour présent.
func (o *Ops) accountGone(name string) bool {
	file := o.PasswdFile
	if file == "" {
		file = "/etc/passwd"
	}
	data, err := os.ReadFile(file)
	if err != nil || len(data) == 0 || name == "" {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if n, _, ok := strings.Cut(line, ":"); ok && n == name {
			return false
		}
	}
	return true
}

// VhostLeftError : le compte Linux du site a été retiré hors du panneau, et le vhost du site est
// encore là (L396). La suppression s'arrête avant toute étape.
type VhostLeftError struct{ Account, File string }

// Error : message affiché dans le panneau, l'API et wpanelctl.
func (e *VhostLeftError) Error() string {
	return "the Linux account " + e.Account + " no longer exists, but the vhost " + e.File +
		" is still there: nothing has been deleted. Remove this file as root, reload nginx, then delete the site again"
}

// vhostLeft : VhostLeftError si le vhost du site, nommé par son compte disparu, est encore en
// place. La suppression efface toujours le vhost avant le compte : le compte a donc été retiré à
// la main. w3panel-root refuse ce retrait ; le tenir pour « déjà fait » laissait un vhost dont le
// dossier de journaux est effacé ensuite, et nginx ne se rechargeait plus, pour aucun site. Un
// vhost nommé par le domaine reste retiré par w3panel-root : la suppression continue.
func (o *Ops) vhostLeft(s *site.Site) error {
	if s.FileKey() != s.User {
		return nil
	}
	file := o.VhostFile(s.User)
	switch _, err := os.Lstat(file); {
	case err == nil:
		return &VhostLeftError{Account: s.User, File: file}
	case errors.Is(err, fs.ErrNotExist):
		return nil
	default:
		return err // dans le doute, rien n'est supprimé
	}
}

// replayRunner : exécuteur d'une suppression rejouée alors que le compte du site n'existe
// plus (ARC2-038). Un refus de w3panel-root (code 2 : rien n'a été lancé) porte alors sur un
// objet nommé par ce compte, déjà retiré au premier passage : l'étape est sautée. Toute autre
// erreur, et tout refus d'un autre programme, arrête la suppression comme avant.
type replayRunner struct{ system.Runner }

// Run lance c ; refus de w3panel-root : succès sans effet.
func (r replayRunner) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	res, err := r.Runner.Run(ctx, c)
	var se *system.Error
	if c.Program == system.ProgRoot && errors.As(err, &se) && se.Code == system.RootRefusedCode {
		slog.Warn("suppression rejouée : étape refusée par w3panel-root, sautée", "commande", c.Name)
		return res, nil
	}
	return res, err
}

// DeleteHook : nettoyage propre à un module après la suppression d'un site (G-202, AG-64), pour
// ce qui vit hors de la base du panneau (les lignes liées au site partent avec lui : clés
// étrangères ON DELETE CASCADE, TestSiteTablesCascade). Exemple : comptes du serveur ACME-DNS.
type DeleteHook func(ctx context.Context, s *site.Site) error

// CleanupError : le site est supprimé, mais un nettoyage de OnDelete a échoué.
type CleanupError struct{ Err error }

// Error : message affiché à côté du succès de la suppression.
func (e *CleanupError) Error() string {
	return "site deleted, but a cleanup step failed: " + e.Err.Error()
}

// Unwrap donne accès aux erreurs des nettoyages.
func (e *CleanupError) Unwrap() error { return e.Err }

// phpVersions : versions de PHP présentes sous root (dossiers « X.Y »), dans l'ordre.
func phpVersions(root string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && phpVersionRe.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

var phpVersionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)

// uniqueKeys : noms non vides, sans doublon, dans l'ordre.
func uniqueKeys(keys ...string) []string {
	var out []string
	for _, k := range keys {
		if k != "" && !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

// rmEach retire le fichier de chaque nom.
func rmEach(rm func(string) error, keys []string, file func(string) string) error {
	for _, k := range keys {
		if err := rm(file(k)); err != nil {
			return err
		}
	}
	return nil
}
