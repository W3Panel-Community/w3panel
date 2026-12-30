package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"w3panel/internal/backup"
	"w3panel/internal/cloud"
	"w3panel/internal/hostadmin"
	"w3panel/internal/leftovers"
	"w3panel/internal/monitor"
	"w3panel/internal/notify"
	"w3panel/internal/pagecache"
	"w3panel/internal/remotebackup"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/system"
	"w3panel/internal/taskstate"
	"w3panel/internal/validate"
)

var (
	rootAndUser = []string{ProfileRoot, ProfileUser}
	userOnly    = []string{ProfileUser}
)

// maintenanceCommands déclare les commandes de maintenance (suppression des sites, authentification de base…).
func maintenanceCommands() []*Command {
	return []*Command{
		{Name: "site:delete", Description: "wpanelctl site:delete --domainName=www.domain.com", Profiles: rootAndWpanel,
			Options: []Option{{Name: "domainName", Required: true}, {Name: "force", Flag: true}}, Run: siteDelete},
		{Name: "wpanel:delete:sites", Description: "wpanel:delete:sites", Profiles: wpanel, Run: deleteAllSites},
		{Name: "wpanel:enable:basic-auth", Description: "wpanelctl wpanel:enable:basic-auth --userName=john.doe --password='password123'", Profiles: root,
			Options: []Option{{Name: "userName", Required: true}, {Name: "password", Required: true}}, Run: enableBasicAuth},
		{Name: "wpanel:disable:basic-auth", Description: "wpanelctl wpanel:disable:basic-auth", Profiles: root, Run: disableBasicAuth},
		{Name: "db:export", Description: "wpanelctl db:export --databaseName=my-database --file=dump.sql.gz", Profiles: rootAndUser,
			Options: []Option{{Name: "databaseName", Required: true}, {Name: "file", Required: true}}, Run: dbDump(false)},
		{Name: "db:import", Description: "wpanelctl db:import --databaseName=my-database --file=dump.sql.gz", Profiles: rootAndUser,
			Options: []Option{{Name: "databaseName", Required: true}, {Name: "file", Required: true}}, Run: dbDump(true)},
		{Name: "system:permissions:reset", Description: "wpanelctl system:permissions:reset --directories=750 --files=640 --path=htdocs", Profiles: rootAndUser,
			Options: []Option{{Name: "directories", Required: true}, {Name: "files", Required: true}, {Name: "path", Required: true}}, Run: permissionsReset},
		{Name: "remote-backup:create", Description: "wpanelctl remote-backup:create", Profiles: wpanel, Options: []Option{{Name: "delay"}}, Run: remoteBackupCreate},
		{Name: "tasks:check", Description: "wpanelctl tasks:check", Profiles: wpanel, Run: tasksCheck},
		{Name: "monitor:check", Description: "wpanelctl monitor:check", Profiles: wpanel, Run: monitorCheck},
		{Name: "remote-backup:key-file", Description: "wpanelctl remote-backup:key-file --path=/root/.config/rclone/keys/backup", Profiles: root, Options: []Option{{Name: "path", Required: true}}, Run: remoteBackupKeyFile},
		{Name: "site:restore:rollback", Description: "wpanelctl site:restore:rollback --domainName=www.domain.com (défait une restauration non réglée)", Profiles: root,
			Options: []Option{{Name: "domainName", Required: true}}, Run: siteRestoreSettle(true)},
		{Name: "site:restore:discard", Description: "wpanelctl site:restore:discard --domainName=www.domain.com (garde le site tel qu'il est, jette l'ancien état)", Profiles: root,
			Options: []Option{{Name: "domainName", Required: true}}, Run: siteRestoreSettle(false)},
		{Name: "cache:controllers:update", Description: "wpanelctl cache:controllers:update", Profiles: root, Run: cacheControllersUpdate},
		// Ancien nom (Varnish), gardé une version pour les scripts des administrateurs.
		{Name: "varnish-cache:controllers:update", Description: "wpanelctl varnish-cache:controllers:update (ancien nom de cache:controllers:update)", Profiles: root, Run: cacheControllersUpdate},
		{Name: "cache:zones:sync", Description: "wpanelctl cache:zones:sync", Profiles: root, Run: cacheZonesSync},
		{Name: "cache:purge", Description: "wpanelctl cache:purge --purge=all or --purge='https://www.domain.com/site.html'", Profiles: userOnly,
			Options: []Option{{Name: "purge", Required: true}}, Run: cachePurge},
		// Ancien nom (Varnish), gardé une version.
		{Name: "varnish-cache:purge", Description: "wpanelctl varnish-cache:purge (ancien nom de cache:purge)", Profiles: userOnly,
			Options: []Option{{Name: "purge", Required: true}}, Run: cachePurge},
	}
}

// workingDirectory renvoie le dossier de l'appelant (celui du test si fourni) : WPANELCTL_PWD,
// posé par wpanelctlWrapper qui le lit en root puis lance la CLI depuis / (G-062), sinon le
// dossier courant.
func (e *Env) workingDirectory() (string, error) {
	if e.Getwd != nil {
		return e.Getwd()
	}
	if v := os.Getenv("WPANELCTL_PWD"); filepath.IsAbs(v) {
		return filepath.Clean(v), nil
	}
	return os.Getwd()
}

// --- Sites ---------------------------------------------------------------------------------

// siteDelete : SiteDeleteCommand (vhost, pool, comptes, dossier, bases, puis enregistrement).
func siteDelete(ctx context.Context, e *Env, in *Input) int {
	domain := strings.TrimSpace(in.Opt("domainName"))
	if e.Ops == nil {
		return e.Error("Site deletion is not available.")
	}
	s, err := site.Repo{DB: e.DB}.ByDomain(ctx, domain) // suppression : domaine principal seulement (G-361)
	if err != nil {
		return e.Error(err.Error())
	}
	if s == nil {
		return e.Error(fmt.Sprintf("Site \"%s\" does not exist.", domain))
	}
	if !in.Has("force") {
		if !in.Interactive {
			return e.Error(fmt.Sprintf("Site \"%s\" has not been deleted: confirmation required, use --force.", domain))
		}
		if !e.Confirm(fmt.Sprintf("<info>Confirm to delete the site: %s</info> <comment>(yes/no):</comment> ", domain)) {
			return 0
		}
	}
	return e.deleteSite(ctx, s)
}

// deleteSite supprime un site et ses bases ; renvoie le code de sortie.
func (e *Env) deleteSite(ctx context.Context, s *site.Site) int {
	svc, code := e.databasesService()
	if svc == nil {
		return code
	}
	err := e.Ops.DeleteSite(ctx, s, func(ctx context.Context) error { return svc.DeleteSiteDatabases(ctx, s.ID) })
	var cleanup *siteops.CleanupError
	switch {
	case errors.As(err, &cleanup):
		e.Println("<comment>" + err.Error() + "</comment>") // site supprimé, nettoyage incomplet (G-202)
	case err != nil:
		return e.Error(err.Error())
	}
	_ = e.audit(ctx, "SITE_DELETE", map[string]any{"site": s.DomainName, "type": s.Type})
	e.Println(fmt.Sprintf("<info>Site</info> <comment>%s</comment> <info>has been deleted.</info>", s.DomainName))
	return 0
}

// deleteAllSites : DeleteSitesCommand. Chaque site est supprimé sans confirmation
// et un échec n'arrête pas les suivants ; le code vaut 1 si une suppression a échoué (le
// PHP ignorait les erreurs et rendait 0).
func deleteAllSites(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("Site deletion is not available.")
	}
	rows, err := e.DB.QueryContext(ctx, `SELECT domain_name FROM site ORDER BY id`)
	if err != nil {
		return e.Error(err.Error())
	}
	var domains []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return e.Error(err.Error())
		}
		domains = append(domains, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return e.Error(err.Error())
	}
	code := 0
	for _, d := range domains {
		s, err := site.Repo{DB: e.DB}.ByDomain(ctx, d) // suppression : domaine principal seulement (G-361)
		if err != nil || s == nil {
			code = 1
			continue
		}
		if e.deleteSite(ctx, s) != 0 {
			code = 1
		}
	}
	return code
}

// --- Basic auth du panneau -----------------------------------------------------------------

// enableBasicAuth : EnableBasicAuthCommand. L'identifiant ne peut pas contenir
// « : » (il casserait la ligne du fichier).
func enableBasicAuth(ctx context.Context, e *Env, in *Input) int {
	if e.Host == nil {
		return e.Error("Basic Auth is not available.")
	}
	user, password := strings.TrimSpace(in.Opt("userName")), strings.TrimSpace(in.Opt("password"))
	if v := hostadmin.ValidateBasicAuth(user, password); len(v) > 0 {
		for _, f := range []string{"userName", "password"} {
			for _, m := range v[f] {
				e.Println(fmt.Sprintf("%s: %s", f, m))
			}
		}
		return 1
	}
	if err := e.Host.EnableBasicAuth(ctx, user, password); err != nil {
		return e.Error(err.Error())
	}
	_ = e.audit(ctx, "ADMIN_BASIC_AUTH_ENABLE", map[string]any{"userName": user})
	e.Println("<info>Basic Auth has been enabled.</info>")
	return 0
}

// disableBasicAuth : commande wpanel:disable:basic-auth.
func disableBasicAuth(ctx context.Context, e *Env, _ *Input) int {
	if e.Host == nil {
		return e.Error("Basic Auth is not available.")
	}
	if err := e.Host.DisableBasicAuth(ctx); err != nil {
		return e.Error(err.Error())
	}
	_ = e.audit(ctx, "ADMIN_BASIC_AUTH_DISABLE", map[string]any{})
	e.Println("<info>Basic Auth has been disabled.</info>")
	return 0
}

// --- Export et import d'une base -------------------------------------------------------------

// dbDump : DatabaseExportCommand et DatabaseImportCommand. Appelant refusé : code 1 sans
// message, comme le PHP. Le contrôle d'accès précède tout accès au fichier (le PHP testait
// l'existence du fichier en root avant, ce qui révélait l'existence de tout chemin).
func dbDump(isImport bool) func(ctx context.Context, e *Env, in *Input) int {
	return func(ctx context.Context, e *Env, in *Input) int {
		if e.Dumps == nil {
			return e.Error("Database export and import are not available.")
		}
		name := strings.TrimSpace(in.Opt("databaseName"))
		t, err := e.Dumps.Resolve(ctx, e.Caller, name)
		if errors.Is(err, backup.ErrDenied) {
			return 1
		}
		if err != nil {
			return e.Error(err.Error())
		}
		cwd, err := e.workingDirectory()
		if err != nil {
			return e.Error(err.Error())
		}
		file := backup.AbsFile(strings.TrimSpace(in.Opt("file")), cwd)
		if isImport {
			if err := e.Dumps.Import(ctx, t, file); err != nil {
				return e.Error(err.Error())
			}
			_ = e.audit(ctx, "SITE_DATABASE_IMPORT", map[string]any{"database": t.Database})
			e.Println(fmt.Sprintf("<info>Import into database</info> <comment>%s</comment> <info>was successful.</info>", t.Database))
			return 0
		}
		if err := e.Dumps.Export(ctx, t, file); err != nil {
			return e.Error(err.Error())
		}
		e.Println(fmt.Sprintf("<info>Database</info> <comment>%s</comment> <info>has been exported.</info>", t.Database))
		return 0
	}
}

// --- Remise des droits -------------------------------------------------------------------------

// PermissionsTimeout : délai de chown et de chmod (1800 s dans le PHP).
const PermissionsTimeout = siteops.PermissionsTimeout

// callerAccount : identité et dossiers autorisés de l'appelant. Utilisateur de site :
// propriétaire user:user, dossier /home/<user>. Utilisateur SSH : propriétaire
// <ssh>:<utilisateur du site>, dossiers /home/<utilisateur du site> et /home/<ssh>.
func (e *Env) callerAccount(ctx context.Context) (owner, group string, homes []string, err error) {
	if e.Caller == "" || e.Caller == "root" || e.Caller == "wpanel" {
		return "", "", nil, nil
	}
	var u string
	err = e.DB.QueryRowContext(ctx, `SELECT user FROM site WHERE user = ?`, e.Caller).Scan(&u)
	if err == nil {
		return u, u, []string{"/home/" + u}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", nil, err
	}
	err = e.DB.QueryRowContext(ctx, `SELECT s.user FROM ssh_user x JOIN site s ON s.id = x.site_id WHERE x.user_name = ?`, e.Caller).Scan(&u)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil, nil
	}
	if err != nil {
		return "", "", nil, err
	}
	return e.Caller, u, []string{"/home/" + u, "/home/" + e.Caller}, nil
}

// permissionsReset : SystemPermissionsResetCommand. Chemin résolu par realpath sous
// l'identité de l'appelant puis confiné à ses dossiers ; propriétaires posés en root par
// w3panel-chown-tree (liens non suivis) ; chmod par find -P sous l'identité du nouveau
// propriétaire. « .. » est refusé ; les modes doivent être octaux. Hors des dossiers
// autorisés, ou pour un appelant qui n'est ni utilisateur de site ni utilisateur SSH :
// aucune action, aucun message, code 0 (comme le PHP).
func permissionsReset(ctx context.Context, e *Env, in *Input) int {
	path := strings.TrimSpace(in.Opt("path"))
	if path == ".." {
		return e.Error("<error>Not Allowed!</error>")
	}
	modes := map[string]string{"directories": strings.TrimSpace(in.Opt("directories")), "files": strings.TrimSpace(in.Opt("files"))}
	for _, n := range []string{"directories", "files"} {
		if !siteops.ValidMode(modes[n]) {
			return e.Error(fmt.Sprintf("The \"--%s\" option must be an octal mode (e.g. 750), \"%s\" given.", n, modes[n]))
		}
	}
	owner, group, homes, err := e.callerAccount(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	if owner == "" || e.Ops == nil {
		return 0
	}
	cwd, err := e.workingDirectory()
	if err != nil {
		return e.Error(err.Error())
	}
	switch {
	case path == ".":
		path = cwd
	case !strings.HasPrefix(path, "/home/"):
		path = strings.TrimRight(cwd, "/") + "/" + path
	}
	err = e.Ops.ResetPermissions(ctx, siteops.PermissionsRequest{Owner: owner, Group: group, Homes: homes, Path: path,
		DirMode: modes["directories"], FileMode: modes["files"]})
	var nf siteops.ErrPathNotFound
	switch {
	case errors.As(err, &nf):
		return e.Error(nf.Error())
	case errors.Is(err, siteops.ErrOutsideHomes):
		return 0 // hors des dossiers de l'appelant : aucune action, code 0 (comme le PHP)
	case err != nil:
		return e.Error(err.Error())
	}
	e.Println("<info>Permissions have been reset.</info>")
	return 0
}

// --- Cache de pages --------------------------------------------------------------------------------

// cacheControllersUpdate : contrôleur et réglages du cache de pages de chaque site réécrits
// depuis le paquet et la base quand ils diffèrent (LP-AUDIT-197, todo_cache-nginx.md), lancé par
// w3panel-setup à chaque mise à jour.
func cacheControllersUpdate(ctx context.Context, e *Env, _ *Input) int {
	if e.PageCache == nil {
		return e.Error("The sites are not available.")
	}
	updated, err := e.PageCache.UpdateControllers(ctx)
	for _, d := range updated {
		e.Println(fmt.Sprintf("<info>%s: page cache controller updated.</info>", d))
	}
	if err != nil {
		return e.Error(err.Error())
	}
	return 0
}

// cacheZonesSync : zones du cache de pages et jetons de purge réécrits depuis la base
// (w3panel-root cache zones, nginx -t), nginx rechargé ; lancé par w3panel-setup.
func cacheZonesSync(ctx context.Context, e *Env, _ *Input) int {
	if e.PageCache == nil {
		return e.Error("The sites are not available.")
	}
	if err := e.PageCache.SyncZones(ctx); err != nil {
		return e.Error(err.Error())
	}
	return 0
}

// cachePurge : purge du cache de pages du site PHP dont l'appelant est l'utilisateur (pas les
// comptes SSH d'avant G-240, comme avant). « all » : site entier ; sinon adresses du site,
// séparées par des virgules. Site sans cache de pages, cache coupé ou valeur vide : aucune
// action, code 0 (comme l'ancienne commande de Varnish).
func cachePurge(ctx context.Context, e *Env, in *Input) int {
	if e.PageCache == nil || e.Caller == "" {
		return 0
	}
	var domain string
	err := e.DB.QueryRowContext(ctx, `SELECT domain_name FROM site WHERE user = ? AND type = ?`, e.Caller, site.TypePHP).Scan(&domain)
	if errors.Is(err, sql.ErrNoRows) {
		return 0
	}
	if err != nil {
		return e.Error(err.Error())
	}
	s, err := site.Repo{DB: e.DB}.ByName(ctx, domain)
	if err != nil || s == nil {
		return e.Error(fmt.Sprintf("Site \"%s\" does not exist.", domain))
	}
	purge := strings.TrimSpace(in.Opt("purge"))
	if purge == "all" {
		err = e.PageCache.PurgeAll(ctx, s)
	} else {
		var msg string
		_, msg, err = e.PageCache.PurgeURLs(ctx, s, purge)
		if msg != "" {
			if msg == validate.MsgNotBlank {
				return 0
			}
			return e.Error("purge: " + msg)
		}
	}
	if errors.Is(err, pagecache.ErrNoCache) || errors.Is(err, pagecache.ErrDisabled) {
		return 0
	}
	if err != nil {
		return e.Error(err.Error())
	}
	e.Println("<info>Page Cache has been purged.</info>")
	return 0
}

// --- Sauvegarde distante ---------------------------------------------------------------------

// remoteBackupCreate : RemoteBackupCreateCommand. --delay est accepté et sans effet : le PHP
// ne retardait que le rafraîchissement du jeton Dropbox, qui passe par le relais désactivé.
// Code 1 si un site, la rotation ou les bases ont échoué (détails dans les notifications), ou
// si une sauvegarde ou une restauration tourne déjà.
func remoteBackupCreate(ctx context.Context, e *Env, _ *Input) int {
	if e.RemoteBackup == nil {
		return e.Error("Remote backup is not available.")
	}
	if err := e.RemoteBackup.Run(ctx); err != nil {
		// Sauvegarde sautée (une autre sauvegarde ou une restauration tourne) : notifiée
		// (G-267, LP-AUDIT-148), la tâche planifiée écrit vers /dev/null.
		if errors.Is(err, remotebackup.ErrBusy) {
			if _, nerr := notify.Add(ctx, e.DB, notify.SeverityWarning, RemoteBackupSkippedSubject,
				"The scheduled remote backup was skipped: another backup or a restore was running.", e.Now()); nerr != nil {
				fmt.Fprintln(e.Err, "notification: "+nerr.Error())
			}
		}
		return e.Error(err.Error())
	}
	return 0
}

// siteRestoreSettle : site:restore:rollback (rollback vrai) et site:restore:discard (OPS-04,
// G-374) : règlent la restauration d'un site laissée en suspens par un retour arrière en échec
// ou interrompu ; la suivante est refusée jusque-là.
func siteRestoreSettle(rollback bool) func(ctx context.Context, e *Env, in *Input) int {
	return func(ctx context.Context, e *Env, in *Input) int {
		if e.RemoteBackup == nil {
			return e.Error("Remote backup is not available.")
		}
		domain := in.Opt("domainName")
		var err error
		if rollback {
			err = e.RemoteBackup.RollbackLeftover(ctx, domain)
		} else {
			err = e.RemoteBackup.DiscardLeftover(ctx, domain)
		}
		if err != nil {
			return e.Error(err.Error())
		}
		if rollback {
			e.Println("<info>Restore of " + domain + " rolled back: the site is as it was before the restore.</info>")
		} else {
			e.Println("<info>Restore of " + domain + " discarded: the site is kept as it is.</info>")
		}
		return 0
	}
}

// RemoteBackupSkippedSubject : sujet de la notification d'une sauvegarde planifiée sautée.
const RemoteBackupSkippedSubject = "Remote Backup skipped"

// periodicLock : verrou d'une tâche lancée toutes les 5 minutes par cron (PERF-10, G-382), dans
// le dossier de la base (compte wpanel). Passage précédent pas fini (systemd ou base qui ne
// répondent plus) : ok faux, message dans le journal, rien n'est lancé ; les passages ne
// s'empilent plus. Lancée par root (à la main) : pas de verrou, pour ne pas laisser un fichier
// de root que wpanel ne pourrait plus ouvrir.
func periodicLock(ctx context.Context, e *Env, name string) (unlock func(), ok bool, code int) {
	if os.Geteuid() == 0 || e.DB == nil || e.DB.Path == "" {
		return func() {}, true, 0
	}
	unlock, err := system.LockFile(ctx, filepath.Join(filepath.Dir(e.DB.Path), name+".lock"), true, 0)
	if errors.Is(err, system.ErrLockBusy) {
		e.Println("The previous run is still in progress: skipped.")
		return nil, false, 0
	}
	if err != nil {
		return nil, false, e.Error(err.Error())
	}
	return unlock, true, 0
}

// monitorCheck : seuils du serveur (disque, inodes, mémoire) et état des services (G-267,
// LP-AUDIT-014, 015), toutes les 5 minutes : une notification par point en alerte.
func monitorCheck(ctx context.Context, e *Env, _ *Input) int {
	unlock, ok, code := periodicLock(ctx, e, "monitor-check")
	if !ok {
		return code
	}
	defer unlock()
	c := e.Monitor
	if c == nil {
		c = &monitor.Checker{}
	}
	c.DB, c.Now = e.DB, e.Now
	found, err := c.Check(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	panelDown := false
	for _, f := range found {
		e.Println("<comment>" + f.Subject + "</comment>")
		panelDown = panelDown || f.Subject == "Service not running: "+monitor.PanelUnit
	}
	if e.Alerts != nil {
		// Panneau arrêté (LP-AUDIT-188) : il est le seul à envoyer les alertes ; celles en
		// attente, dont celle-ci, partent d'ici (le curseur commun empêche tout double envoi).
		if panelDown {
			if _, err := e.Alerts.Dispatch(ctx); err != nil {
				e.Println("<error>alerts: " + err.Error() + "</error>")
			}
		}
		// Signal de vie vers un service extérieur, s'il est réglé.
		if err := e.Alerts.Heartbeat(ctx); err != nil {
			e.Println("<error>heartbeat: " + err.Error() + "</error>")
		}
	}
	return 0
}

// tasksCheck : alerte de fraîcheur des tâches planifiées importantes (G-267, LP-AUDIT-016),
// lancée chaque jour : une notification par tâche qui n'a pas réussi depuis 2 jours.
func tasksCheck(ctx context.Context, e *Env, _ *Input) int {
	stale, err := taskstate.Check(ctx, e.DB, e.Now())
	if err != nil {
		return e.Error(err.Error())
	}
	for _, s := range stale {
		e.Println("<comment>" + taskstate.Subject(s.Task) + "</comment>")
	}
	// LP-AUDIT-205 : rien hors du serveur (ni sauvegarde distante, ni instantanés automatiques).
	var autoKeys []string
	for _, sp := range cloud.Specs(nil) {
		autoKeys = append(autoKeys, sp.AutoKey)
	}
	if none, err := taskstate.CheckOffServer(ctx, e.DB, e.Now(), autoKeys); err != nil {
		return e.Error(err.Error())
	} else if none {
		e.Println("<comment>" + taskstate.NoOffServerSubject + "</comment>")
	}
	// OPS-01 (G-371) : restes d'une opération de site interrompue (compte, vhost, fichier cron
	// sans site en base). Lecture seule ; une erreur de lecture n'empêche pas le reste.
	if r, err := leftovers.Scan(ctx, e.DB, leftoverPaths(), e.Now()); err != nil {
		e.Println("<error>inventory of leftovers: " + err.Error() + "</error>")
	} else if !r.Empty() {
		msg := "These items have no site in the panel database: an operation was probably interrupted (stop of the panel, lack of memory, power cut).\n" +
			r.String() + "Check them, then remove them by hand (userdel -r, rm), then run nginx -t and reload nginx. A vhost left behind can serve a domain recreated since."
		if _, err := notify.Add(ctx, e.DB, notify.SeverityWarning, LeftoversSubject, msg, e.Now()); err != nil {
			return e.Error(err.Error())
		}
		e.Println("<comment>" + LeftoversSubject + "</comment>")
		e.Println(strings.TrimSuffix(r.String(), "\n"))
	}
	return 0
}

// LeftoversSubject : sujet de la notification de tasks:check sur les restes sans site (G-371).
const LeftoversSubject = "Leftovers of interrupted site operations"

// leftoverPaths : emplacements lus par l'inventaire (remplacés dans les essais).
var leftoverPaths = leftovers.DefaultPaths

// --- Instantanés cloud ---------------------------------------------------------------------

// cloudCommands : une commande par fournisseur de cloud.Specs (<fournisseur>:snapshot:create,
// aws:image:create…) avec --frequency=N (tâches planifiées, profil wpanel).
func cloudCommands() []*Command {
	var out []*Command
	for _, sp := range cloud.Specs(nil) {
		cloudName := sp.Cloud
		out = append(out, &Command{Name: sp.Command, Description: "wpanelctl " + sp.Command + " --frequency=3", Profiles: wpanel,
			Options: []Option{{Name: "frequency", Required: true}}, Run: func(ctx context.Context, e *Env, in *Input) int {
				return cloudSnapshotCreate(ctx, e, in, cloudName)
			}})
	}
	return out
}

// cloudSnapshotCreate : *SnapshotCreateCommand. --frequency doit être un entier (le PHP
// convertissait toute valeur, « abc » devenant 0) ; rien ne se passe si ce n'est pas la
// fréquence configurée. Code 1 si la création ou la rotation a échoué (notifications).
func cloudSnapshotCreate(ctx context.Context, e *Env, in *Input, cloudName string) int {
	freq, err := strconv.Atoi(strings.TrimSpace(in.Opt("frequency")))
	if err != nil {
		return e.Error(fmt.Sprintf("The \"--frequency\" option must be a number of hours, \"%s\" given.", in.Opt("frequency")))
	}
	if e.Cloud == nil {
		return e.Error("Cloud snapshots are not available.")
	}
	sp := cloud.SpecFor(e.CloudSpecs, cloudName)
	if sp == nil {
		return e.Error("Cloud snapshots are not available.")
	}
	if err := e.Cloud.RunAutomatic(ctx, sp, freq); err != nil {
		return e.Error(err.Error())
	}
	return 0
}

// remoteBackupKeyFile change le fichier de clé de la sauvegarde distante SFTP (G-265,
// LP-AUDIT-142), après sa copie dans /root/.config/rclone/keys par w3panel-setup (décision de
// l'utilisateur : copie automatique des clés déjà réglées ailleurs). Le chemin doit être dans ce
// dossier ; sans sauvegarde SFTP par clé, rien n'est changé.
func remoteBackupKeyFile(ctx context.Context, e *Env, in *Input) int {
	path := in.Opt("path")
	if !remotebackup.ValidKeyFile(path) {
		return e.Error(remotebackup.MsgKeyFilePath)
	}
	var provider, method string
	e.DB.QueryRowContext(ctx, `SELECT COALESCE((SELECT value FROM config WHERE "key" = 'remote_backup_storage_provider'), ''),
		COALESCE((SELECT value FROM config WHERE "key" = 'remote_backup_authentication_method'), '')`).Scan(&provider, &method)
	if provider != remotebackup.SFTP || method != "key" {
		e.Println("<comment>No SFTP remote backup with a key: nothing changed.</comment>")
		return 0
	}
	if err := setConfig(ctx, e.DB, "remote_backup_key_file", path); err != nil {
		return e.Error(err.Error())
	}
	_ = e.audit(ctx, "REMOTE_BACKUP_KEY_FILE", map[string]any{"keyFile": path})
	e.Println("<info>Key file of the remote backup: " + path + "</info>")
	return 0
}
