package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"w3panel/internal/cronjobs"
	"w3panel/internal/notify"
	"w3panel/internal/siteredis"
	"w3panel/internal/siteusers"
	"w3panel/internal/system"
	"w3panel/internal/taskstate"
)

// Comptes SFTP des sites (G-130) : le fichier de sshd est réécrit selon le réglage enregistré
// (Paramètres > SSH / FTP). w3panel-setup lance la commande à chaque mise à jour : le fichier
// livré par une version précédente, ou retiré à la main, est remis.

// sftpCommands déclare la commande de réapplication du fichier de sshd.
func sftpCommands() []*Command {
	return []*Command{
		{Name: "sftp:config:apply", Description: "wpanelctl sftp:config:apply", Profiles: root, Run: sftpConfigApply},
		{Name: "ftps:config:apply", Description: "wpanelctl ftps:config:apply", Profiles: root, Run: ftpsConfigApply},
		{Name: "ftps:certificate:refresh", Description: "wpanelctl ftps:certificate:refresh", Profiles: wpanel, Run: ftpsCertificateRefresh},
		{Name: "ftps:users:sync", Description: "wpanelctl ftps:users:sync", Profiles: rootAndWpanel, Run: ftpsUsersSync},
		{Name: "cron:files:sync", Description: "wpanelctl cron:files:sync", Profiles: rootAndWpanel, Run: cronFilesSync},
		{Name: "php:pools:sync", Description: "wpanelctl php:pools:sync", Profiles: root, Run: phpPoolsSync},
		{Name: "config:permissions:apply", Description: "wpanelctl config:permissions:apply", Profiles: root, Run: configPermissionsApply},
		{Name: "site:ssh:deny", Description: "wpanelctl site:ssh:deny", Profiles: root, Run: siteSSHDeny},
		{Name: "site:app:socket:sync", Description: "wpanelctl site:app:socket:sync", Profiles: root, Run: siteAppSocketSync},
		{Name: "site:redis:sync", Description: "wpanelctl site:redis:sync", Profiles: root, Run: siteRedisSync},
		{Name: "site:reverse-proxy:sync", Description: "wpanelctl site:reverse-proxy:sync", Profiles: root, Run: siteReverseProxySync},
		{Name: "nginx:config:check", Description: "wpanelctl nginx:config:check", Profiles: rootAndWpanel, Run: nginxConfigCheck},
	}
}

// NginxInvalidSubject : objet de la notification de nginx:config:check.
const NginxInvalidSubject = "The nginx configuration is invalid"

// nginxConfigCheck contrôle la configuration de nginx (nginx -t) une fois par jour (cron,
// G-218, L26). Une configuration invalide bloque toute modification de vhost, tout
// renouvellement de certificat et le prochain démarrage de nginx, sans que rien ne le dise tant
// que personne ne modifie un site : notification critique avec le message de nginx (alerte
// externe si elle est réglée), code 1. Configuration valide : rien, code 0.
func nginxConfigCheck(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	_, err := e.Ops.Run.Run(ctx, system.NginxTest())
	if err == nil {
		return 0
	}
	detail := err.Error()
	var se *system.Error
	if errors.As(err, &se) && strings.TrimSpace(se.Stderr) != "" {
		detail = strings.TrimSpace(se.Stderr)
	}
	msg := "nginx -t fails: no vhost can be changed, no certificate renewed and nginx will not restart until it is fixed.\n" + detail
	if _, nerr := notify.Add(ctx, e.DB, notify.SeverityCritical, NginxInvalidSubject, msg, e.Now()); nerr != nil {
		return e.Error(nerr.Error())
	}
	return e.Error(msg)
}

// siteReverseProxySync réapplique le vhost des sites en proxy inverse dont le rendu a changé
// (G-218, LP-AUDIT-006 ; lancée par w3panel-setup à chaque mise à jour) : un proxy vers un
// nom d'hôte passe à la forme résolue à chaque requête. Un site refusé par nginx est laissé
// tel quel et signalé (code 1).
func siteReverseProxySync(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	done, err := e.Ops.SyncReverseProxies(ctx)
	for _, d := range done {
		e.Println("Vhost of the reverse proxy applied again: " + d)
	}
	if err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>Reverse proxy sites up to date (%d applied again).</info>", len(done)))
	return 0
}

// siteAppSocketSync passe au socket Unix le vhost des sites Node.js et Python en mode socket qui
// visent encore leur port (G-214, AG-05 ; lancée par w3panel-setup à chaque mise à jour) :
// sites existants lors de la mise à jour, basculés d'office (choix de l'utilisateur). Un site
// refusé par nginx est laissé tel quel et signalé (code 1).
func siteAppSocketSync(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	res, err := e.Ops.SyncAppSockets(ctx)
	for _, d := range res.Converted {
		e.Println("Application of the site now behind its Unix socket: " + d)
	}
	if err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>Node.js and Python sites behind their Unix socket (%d converted).</info>", len(res.Converted)))
	return 0
}

// siteRedisSync écrit l'unité propre au site de chaque Redis activé (todo_sites-autonomes.md) :
// le Redis du site continue de tourner si W3Panel est retiré. Lancée par w3panel-setup.
func siteRedisSync(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	svc := &siteredis.Service{DB: e.DB, Run: e.Ops.Run, Now: e.Now}
	written, err := svc.SyncUnits(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>Redis of the sites: own systemd units in place (%d).</info>", len(written)))
	return 0
}

// sftpConfigApply écrit le fichier de sshd des comptes SFTP (sshd -t, retrait si refusé, puis
// rechargement de sshd).
func sftpConfigApply(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	svc := &siteusers.Service{DB: e.Ops.DB, Run: e.Ops.Run, Now: e.Now}
	if err := svc.ApplySSHD(ctx); err != nil {
		return e.Error(err.Error())
	}
	e.Println("<info>SFTP configuration of sshd applied.</info>")
	return 0
}

// ftpsConfigApply écrit la configuration TLS de ProFTPD selon le réglage enregistré (FTPS
// exigé ou non) et le certificat du panneau (proftpd -t, anciens fichiers remis si refusé, puis
// rechargement) ; sans module TLS de ProFTPD, rien n'est fait.
func ftpsConfigApply(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	svc := &siteusers.Service{DB: e.Ops.DB, Run: e.Ops.Run, Now: e.Now}
	applied, err := svc.ApplyFTPS(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	if !applied {
		e.Println("<comment>TLS module of ProFTPD not installed (proftpd-mod-crypto): FTP stays unencrypted.</comment>")
		return 0
	}
	e.Println("<info>FTPS configuration of ProFTPD applied.</info>")
	return 0
}

// ftpsUsersSync réécrit le fichier des comptes FTPS de ProFTPD depuis la base (passe de nuit,
// LP-AUDIT-145, LP-AUDIT-153) : une révocation dont l'écriture avait échoué (suppression d'un
// site, compte d'un site supprimé hors du panneau) est rattrapée au plus tard le lendemain.
// Les comptes non écrits (dossier refusé, compte du site absent) sont listés ; code 1 si
// l'écriture échoue.
func ftpsUsersSync(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	svc := &siteusers.Service{DB: e.Ops.DB, Run: e.Ops.Run, Now: e.Now}
	skipped, err := svc.SyncFTPUsersReport(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	logins := make([]string, 0, len(skipped))
	for l := range skipped {
		logins = append(logins, l)
	}
	slices.Sort(logins)
	for _, l := range logins {
		e.Println(fmt.Sprintf("<comment>FTPS account %s not written: %s.</comment>", l, skipped[l]))
	}
	e.Println("<info>FTPS accounts of ProFTPD written.</info>")
	_ = taskstate.Succeeded(ctx, e.Ops.DB, taskstate.FTPSUsersSync, e.Now()) // fraîcheur (G-267)
	return 0
}

// cronFilesSync remet chaque /etc/cron.d/<compte> d'accord avec la base (ARCH-3, passe de nuit) :
// rattrape une écriture qui a échoué après l'enregistrement d'une tâche cron.
func cronFilesSync(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	rep, err := (&cronjobs.Service{DB: e.Ops.DB, Run: e.Ops.Run, Now: e.Now}).Sync(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	for _, u := range rep.Written {
		e.Println(fmt.Sprintf("<info>Cron file of %s rewritten.</info>", u))
	}
	users := make([]string, 0, len(rep.Failed))
	for u := range rep.Failed {
		users = append(users, u)
	}
	slices.Sort(users)
	for _, u := range users {
		e.Println(fmt.Sprintf("<error>Cron file of %s not written: %s</error>", u, rep.Failed[u]))
	}
	if len(users) > 0 {
		return 1
	}
	return 0
}

// ftpsCertificateRefresh recopie pour ProFTPD le certificat du panneau s'il a changé
// (renouvellement, import) et recharge ProFTPD (tâche quotidienne du paquet) ; sans module TLS
// ni changement, rien.
func ftpsCertificateRefresh(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	if _, err := e.Ops.Run.Run(ctx, system.ProftpdTLSEnsure()); err != nil {
		return e.Error(err.Error())
	}
	return 0
}

// siteSSHDeny remet la connexion du compte de chaque site dans l'état que la base décrit
// (lancée par w3panel-setup à chaque mise à jour). Nom gardé de G-195, où tous les comptes
// de sites étaient refusés ; depuis G-241 ceux dont la connexion est ouverte le restent (shell
// ou SFTP seul, d'après les accès du site), les autres sont refusés, refus confirmé par
// sshd -T.
func siteSSHDeny(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	svc := &siteusers.Service{DB: e.Ops.DB, Run: e.Ops.Run, Now: e.Now}
	n, err := svc.DenySiteAccountsSSH(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>SSH logins of the site users applied (%d sites): opened ones kept, the others refused.</info>", n))
	return 0
}

// phpPoolsSync remet au modèle les pools PHP-FPM des sites (open_basedir, G-190 ; lancée par
// w3panel-setup à chaque mise à jour) : pools différents réécrits, versions de PHP touchées
// rechargées une fois ; pool absent signalé, pas créé.
// configPermissionsApply : vhosts, pools et tâches cron des sites en 0640 root:wpanel (SEC-07 de l'audit du
// 3 déc. 2026), pour les fichiers écrits en 0644 par une version précédente.
func configPermissionsApply(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	done, err := e.Ops.ApplyConfigModes(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>Permissions of %d vhost, pool and cron file(s) applied (0640 root:wpanel).</info>", len(done)))
	return 0
}

func phpPoolsSync(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	res, err := e.Ops.SyncPools(ctx)
	for _, d := range res.Migrated {
		e.Println("Pool moved to its own PHP-FPM service: " + d)
	}
	for _, d := range res.Rewritten {
		e.Println("Pool rewritten: " + d)
	}
	for _, l := range res.LimitErrors {
		e.Println("<comment>Resource limits of the site account not applied: " + l + "</comment>")
	}
	for _, d := range res.Missing {
		e.Println("<comment>Pool missing, not created: " + d + "</comment>")
	}
	for _, d := range res.Removed {
		e.Println("Orphan pool removed: " + d)
	}
	if err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>PHP-FPM pools in line with the template (%d rewritten).</info>", len(res.Rewritten)))
	return 0
}
