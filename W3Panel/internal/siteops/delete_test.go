package siteops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"w3panel/internal/phpfpm"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/system"
)

func TestDeleteSiteOrderAndIdempotence(t *testing.T) {
	f := setup(t, false)
	f.ops.DB.Exec(`INSERT INTO ftp_user (site_id, created_at, updated_at, user_name, home_directory) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'ftpbob', '/home/example')`, f.site.ID)
	f.ops.DB.Exec(`INSERT INTO ssh_user (site_id, created_at, updated_at, user_name) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'sshalice')`, f.site.ID)
	f.ops.DB.Exec(`INSERT INTO w3panel_sftp_user (site_id, created_at, updated_at, user_name) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'sftpcarol')`, f.site.ID)
	dropped := false
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { dropped = true; return nil }); err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, c := range f.fake.Calls {
		steps = append(steps, c.Name+" "+c.Args[len(c.Args)-1])
	}
	want := []string{
		"comptes FTPS des sites users", // comptes FTPS révoqués en premier (LP-AUDIT-144, 156)
		// Service PHP-FPM du site arrêté, pool retiré (G-268), puis son unité propre et son fichier
		// principal (todo_sites-autonomes.md).
		"systemctl disable --now w3panel-php-fpm@8.3-www.example.com.service", "rm " + f.ops.PoolPath("8.3", "www.example.com"),
		"unité w3panel-php-fpm@8.3-www.example.com.service w3panel-php-fpm@8.3-www.example.com.service",
		"rm " + f.ops.VhostDir + "/www.example.com.conf", "systemctl reload nginx nginx",
		// Fichiers sous le nom du domaine (site non migré), puis sous celui du compte (restes d'une
		// migration interrompue, G-358).
		"rm /etc/nginx/ssl-certificates/www.example.com.crt", "rm /etc/nginx/ssl-certificates/www.example.com.key",
		"rm /etc/nginx/basic-auth/www.example.com",
		"rm /etc/nginx/ssl-certificates/example.crt", "rm /etc/nginx/ssl-certificates/example.key",
		"rm /etc/nginx/basic-auth/example",
		// Pare-feu applicatif (G-101) : fichier du site, sync, copie incluse par le vhost, journal.
		"rm /etc/nginx/modsecurity/sites/www.example.com.conf", "rm /etc/nginx/modsecurity/sites/example.conf", "pare-feu applicatif : sync sync",
		"rm /etc/nginx/modsecurity/active/www.example.com.conf", "rm /etc/nginx/modsecurity/active/example.conf",
		"rm /var/log/w3panel/modsecurity/www.example.com.log", "rm /var/log/w3panel/modsecurity/example.log",
		"pkill ftpbob ftpbob", "userdel ftpbob ftpbob", "pkill sshalice sshalice", "crontab -r sshalice sshalice", "userdel sshalice sshalice", // sessions coupées (G-084), crontab SSH (G-202)
		// Comptes SFTP (G-130) : sessions coupées, compte sans son dossier (celui du site), clés.
		"pkill sftpcarol sftpcarol", "userdel sftpcarol sftpcarol", "rm /etc/ssh/w3panel-keys/sftpcarol",
		"limites retirées de example example", // tranche utilisateur (LP-AUDIT-184)
		"pkill example example", "rm /etc/cron.d/example", "crontab -r example example", "userdel example example", "groupdel example example",
		"rm /etc/ssh/w3panel-keys/example",                                 // clés du compte du site (G-241)
		"rm /etc/logrotate.d/example", "rm /var/log/w3panel/nginx/example", // journaux nginx (AC-1)
	}
	if got := strings.Join(steps, "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("étapes :\n%s\nattendu :\n%s", got, strings.Join(want, "\n"))
	}
	for _, c := range f.fake.Calls {
		if c.As != system.AsRoot {
			t.Fatalf("%s : identité %q", c.Name, c.As)
		}
		// AE-7 : comptes par w3panel-root seulement (compte déjà absent accepté de son côté :
		// rootop, TestAccountDelete).
		for _, p := range []string{"userdel ", "pkill ", "crontab ", "groupdel "} {
			if strings.HasPrefix(c.Name, p) && (c.Program != system.ProgRoot || c.Args[0] != "account") {
				t.Fatalf("%s : %s %v", c.Name, c.Program, c.Args)
			}
		}
	}
	// Appels repérés par leur nom (leur rang change avec les étapes, G-358).
	callArgs := func(name string) []string {
		for _, c := range f.fake.Calls {
			if c.Name == name {
				return c.Args
			}
		}
		t.Fatalf("appel %q absent", name)
		return nil
	}
	if args := callArgs("userdel ftpbob"); args[1] != "delete" { // FTP : dossier conservé
		t.Fatalf("userdel FTP : %v", args)
	}
	if args := callArgs("userdel sshalice"); args[1] != "delete-home" {
		t.Fatalf("userdel SSH : %v", args)
	}
	if args := callArgs("userdel sftpcarol"); args[1] != "delete" || args[2] != "sftpcarol" { // SFTP : dossier du site conservé
		t.Fatalf("userdel SFTP : %v", args)
	}
	if !dropped {
		t.Fatal("bases non supprimées")
	}
	var n int
	f.ops.DB.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&n)
	if n != 0 {
		t.Fatal("site encore enregistré")
	}
}

func TestDeleteSiteStopsAndKeepsRecordOnFailure(t *testing.T) {
	f := setup(t, false)
	f.fake.Responses = map[string]system.FakeResponse{"userdel example": {Err: errors.New("userdel: user example is currently used by process 1")}}
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil }); err == nil {
		t.Fatal("erreur attendue")
	}
	var n int
	f.ops.DB.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&n)
	if n != 1 {
		t.Fatal("l'enregistrement doit rester pour permettre un nouvel essai")
	}
}

// ARC2-038 : les bases sont supprimées avant le compte Linux. Un serveur SQL injoignable
// arrête la suppression tant que le compte existe : ni pkill, ni userdel, site gardé, et le
// second essai va au bout. (Rejeu après userdel, contre les règles de w3panel-root :
// rootop, TestContractDeleteSiteReplayAfterUserdel.)
func TestDeleteSiteDropsDatabasesBeforeAccount(t *testing.T) {
	f := setup(t, false)
	down := true
	drop := func(context.Context) error {
		for _, name := range f.fake.Names() {
			if name == "userdel example" || name == "pkill example" {
				t.Errorf("bases supprimées après %q", name)
			}
		}
		if down {
			return errors.New("serveur SQL injoignable")
		}
		return nil
	}
	if err := f.ops.DeleteSite(ctx, f.site, drop); err == nil {
		t.Fatal("serveur SQL injoignable : erreur attendue")
	}
	for _, name := range f.fake.Names() {
		if name == "userdel example" || name == "pkill example" || name == "groupdel example" {
			t.Fatalf("%q lancé alors que les bases n'ont pas été supprimées", name)
		}
	}
	var n int
	f.ops.DB.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&n)
	if n != 1 {
		t.Fatal("l'enregistrement doit rester pour permettre un nouvel essai")
	}
	down = false
	f.fake.Calls = nil
	if err := f.ops.DeleteSite(ctx, f.site, drop); err != nil {
		t.Fatalf("second essai : %v", err)
	}
	f.ops.DB.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&n)
	if n != 0 {
		t.Fatal("second essai : site encore enregistré")
	}
}

// ARC2-038 : accountGone ne dit « absent » que sur un fichier lu sans y trouver le compte ; un
// fichier illisible ou vide vaut « présent ». Le rejeu ne passe outre qu'un refus de
// w3panel-root (code 2), jamais une autre erreur ni un autre programme.
func TestDeleteSiteReplayGuards(t *testing.T) {
	f := setup(t, false)
	if f.ops.accountGone("example") {
		t.Error("compte présent dans le fichier : tenu pour absent")
	}
	if !f.ops.accountGone("autre") {
		t.Error("compte absent du fichier : tenu pour présent")
	}
	for _, file := range []string{f.ops.PasswdFile + ".absent", emptyFile(t)} {
		o := *f.ops
		o.PasswdFile = file
		if o.accountGone("autre") {
			t.Errorf("%s illisible ou vide : compte tenu pour absent", file)
		}
	}
	refused := &system.Error{Name: "rm", Code: system.RootRefusedCode}
	failed := &system.Error{Name: "rm", Code: 1}
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"refus root": {Err: refused}, "échec root": {Err: failed}, "refus autre": {Err: refused}}}
	r := replayRunner{fake}
	if _, err := r.Run(ctx, system.Cmd{Name: "refus root", Program: system.ProgRoot}); err != nil {
		t.Errorf("refus de w3panel-root au rejeu : %v", err)
	}
	if _, err := r.Run(ctx, system.Cmd{Name: "échec root", Program: system.ProgRoot}); err == nil {
		t.Error("échec de w3panel-root (code 1) masqué au rejeu")
	}
	if _, err := r.Run(ctx, system.Cmd{Name: "refus autre", Program: system.ProgNginxModules}); err == nil {
		t.Error("code 2 d'un autre programme masqué au rejeu")
	}
}

// L396 : compte retiré hors du panneau, vhost à son nom encore là. La suppression s'arrête avant
// toute étape (w3panel-root refuserait ce retrait, et le vhost resté empêchait nginx de se
// recharger, pour tous les sites) ; vhost retiré, le second essai va au bout.
func TestDeleteSiteStopsWhenVhostLeftWithoutAccount(t *testing.T) {
	f := setup(t, false)
	os.WriteFile(f.ops.PasswdFile, []byte("root:x:0:0::/root:/bin/bash\n"), 0o644)
	f.ops.DB.Exec(`UPDATE site SET names_by_account = 1`)
	f.site.NamesByAccount = true
	vhost := f.ops.VhostFile("example")
	os.WriteFile(vhost, []byte("vhost\n"), 0o640)
	dropped := false
	drop := func(context.Context) error { dropped = true; return nil }
	rows := func() (n int) { f.ops.DB.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&n); return }

	err := f.ops.DeleteSite(ctx, f.site, drop)
	var left *VhostLeftError
	if !errors.As(err, &left) || left.File != vhost || !strings.Contains(err.Error(), vhost) {
		t.Fatalf("VhostLeftError attendue : %v", err)
	}
	if len(f.fake.Calls) != 0 || dropped || rows() != 1 {
		t.Fatalf("rien ne devait être fait : %v, bases supprimées %v, sites %d", f.fake.Names(), dropped, rows())
	}
	os.Remove(vhost)
	if err := f.ops.DeleteSite(ctx, f.site, drop); err != nil || !dropped || rows() != 0 {
		t.Fatalf("second essai : %v, bases supprimées %v, sites %d", err, dropped, rows())
	}

	// Compte présent : le vhost est retiré par la suppression, comme toujours.
	g := setup(t, false)
	g.ops.DB.Exec(`UPDATE site SET names_by_account = 1`)
	g.site.NamesByAccount = true
	os.WriteFile(g.ops.VhostFile("example"), []byte("vhost\n"), 0o640)
	if err := g.ops.DeleteSite(ctx, g.site, drop); err != nil {
		t.Fatalf("compte présent : %v", err)
	}
	// Vhost au nom du domaine : w3panel-root le retire même sans compte, rien à arrêter.
	h := setup(t, false)
	os.WriteFile(h.ops.PasswdFile, []byte("root:x:0:0::/root:/bin/bash\n"), 0o644)
	if err := h.ops.DeleteSite(ctx, h.site, drop); err != nil {
		t.Fatalf("vhost au nom du domaine : %v", err)
	}
}

func emptyFile(t *testing.T) string {
	t.Helper()
	p := t.TempDir() + "/passwd"
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// G-083 : le Redis propre au site est arrêté et retiré avant la suppression du compte ; sans
// Redis activé, aucune commande Redis.
func TestDeleteSiteStopsRedis(t *testing.T) {
	f := setup(t, false)
	f.ops.DB.Exec(`INSERT INTO w3panel_site_redis (site_id, created_at, updated_at, max_memory_mb) VALUES (?, '2026-11-17 00:00:00', '2026-11-17 00:00:00', 64)`, f.site.ID)
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, c := range f.fake.Calls {
		steps = append(steps, c.Name+" "+c.Args[len(c.Args)-1])
	}
	stop, conf, user := -1, -1, -1
	for i, s := range steps {
		switch s {
		case "systemctl disable --now w3panel-redis@example":
			stop = i
		case "rm /etc/w3panel/redis/example.conf":
			conf = i
		case "userdel example example":
			user = i
		}
	}
	if stop < 0 || conf < 0 || user < 0 || stop > user || conf > user {
		t.Fatalf("Redis non arrêté avant userdel :\n%s", strings.Join(steps, "\n"))
	}
	var n int
	f.ops.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_site_redis`).Scan(&n)
	if n != 0 {
		t.Fatal("ligne Redis gardée")
	}

	g := setup(t, false)
	if err := g.ops.DeleteSite(ctx, g.site, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, c := range g.fake.Calls {
		if strings.Contains(strings.Join(c.Args, " "), "redis") {
			t.Fatalf("commande Redis sans Redis activé : %s %v", c.Name, c.Args)
		}
	}
}

// Bases SQLite liées : l'Adminer SQLite du site est arrêté avant la suppression du compte, sous
// lequel il tourne ; les liaisons partent avec le site ; sans base liée, rien.
func TestDeleteSiteStopsAdminerSQLite(t *testing.T) {
	f := setup(t, false)
	f.ops.DB.Exec(`INSERT INTO w3panel_site_sqlite (site_id, path, created_at) VALUES (?, 'htdocs/a.db', '2026-12-05 00:00:00')`, f.site.ID)
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	stop, user := -1, -1
	for i, c := range f.fake.Calls {
		switch strings.Join(c.Args, " ") {
		case "service disable-now w3panel-adminer-sqlite@example":
			stop = i
		case "account delete-home example":
			user = i
		}
	}
	if stop < 0 || user < 0 || stop > user {
		t.Fatalf("Adminer SQLite arrêté à l'appel %d, compte supprimé à l'appel %d", stop, user)
	}
	var n int
	f.ops.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_site_sqlite`).Scan(&n)
	if n != 0 {
		t.Fatal("liaison gardée")
	}
	g := setup(t, false)
	if err := g.ops.DeleteSite(ctx, g.site, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, c := range g.fake.Calls {
		if strings.Contains(strings.Join(c.Args, " "), "adminer-sqlite") {
			t.Fatalf("Adminer SQLite arrêté sans base liée : %v", c.Args)
		}
	}
}

// Porte de l'application (G-217) : arrêtée avant la suppression du compte d'un site Node.js ou
// Python, sous lequel son relais tourne ; jamais pour un autre type de site.
func TestDeleteSiteStopsAppDoor(t *testing.T) {
	f := appFixture(t, "python")
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	stop, user := -1, -1
	for i, c := range f.fake.Calls {
		switch strings.Join(c.Args, " ") {
		case "service disable-now w3panel-app@example.socket":
			stop = i
		case "account delete-home example":
			user = i
		}
	}
	if stop < 0 || user < 0 || stop > user {
		t.Fatalf("porte arrêtée à l'appel %d, compte supprimé à l'appel %d", stop, user)
	}
	g := setup(t, false) // site PHP
	if err := g.ops.DeleteSite(ctx, g.site, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, c := range g.fake.Calls {
		if strings.Contains(strings.Join(c.Args, " "), "w3panel-app@") {
			t.Fatalf("porte arrêtée pour un site PHP : %v", c.Args)
		}
	}
}

// Pare-feu applicatif (G-101) : un refus signalé par w3panel-nginx-modules sync (autre site)
// ne bloque pas la suppression ; la copie incluse par l'ancien vhost est quand même retirée.
func TestDeleteSiteIgnoresWAFSyncFailure(t *testing.T) {
	f := setup(t, false)
	f.fake.Responses["pare-feu applicatif : sync"] = system.FakeResponse{Err: errors.New("code 1")}
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.fake.Names(), "|"), "pare-feu applicatif : sync|rm|rm") {
		t.Errorf("commandes : %v", f.fake.Names())
	}
}

// AM-23 : une suppression lancée avec un contexte annulé en cours de route (client déconnecté,
// délai dépassé) va au bout : toutes les étapes sont faites, bases comprises, et
// l'enregistrement du site est retiré.
func TestDeleteSiteSurvivesCancelledRequest(t *testing.T) {
	f := setup(t, false)
	reqCtx, cancel := context.WithCancel(ctx)
	n := 0
	f.fake.OnRun = func(system.Cmd) {
		if n++; n == 2 { // le client part après la deuxième commande
			cancel()
		}
	}
	dropped := false
	err := f.ops.DeleteSite(reqCtx, f.site, func(c context.Context) error { dropped = c.Err() == nil; return c.Err() })
	if err != nil || !dropped || reqCtx.Err() == nil {
		t.Fatalf("suppression coupée : %v, bases supprimées %v", err, dropped)
	}
	var left int
	f.ops.DB.QueryRow(`SELECT COUNT(*) FROM site WHERE id = ?`, f.site.ID).Scan(&left)
	if left != 0 {
		t.Fatal("enregistrement du site gardé")
	}
}

// AG-23 (G-197) : la suppression d'un site retire les exclusions de la sauvegarde distante de
// son dossier (dossier, sous-dossiers, barre finale), dans la transaction qui retire la ligne
// du site ; celles d'un autre compte, même de nom voisin, restent, dans leur ordre. Plus
// aucune exclusion : valeur vide. Exclusions illisibles : laissées. Échec de la suppression
// avant la fin : exclusions inchangées.
func TestDeleteSiteForgetsBackupExcludes(t *testing.T) {
	for _, c := range []struct{ before, after string }{
		{`["\/home\/example","\/home\/other\/tmp","\/home\/example2","\/home\/example\/htdocs\/cache","\/home\/example\/"]`, `["\/home\/other\/tmp","\/home\/example2"]`},
		{`["/home/example/tmp"]`, ``},
		{`["/home/other"]`, `["/home/other"]`},
		{`illisible`, `illisible`},
	} {
		f := setup(t, false)
		f.ops.DB.Exec(`INSERT INTO config ("key", value) VALUES ('remote_backup_excludes', ?)`, c.before)
		if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
		var got string
		f.ops.DB.QueryRow(`SELECT value FROM config WHERE "key" = 'remote_backup_excludes'`).Scan(&got)
		if got != c.after {
			t.Errorf("%s : %q, attendu %q", c.before, got, c.after)
		}
	}
	// Sans clé d'exclusions : suppression normale.
	f := setup(t, false)
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	// Échec avant la fin (bases) : ni site ni exclusions retirés.
	f = setup(t, false)
	f.ops.DB.Exec(`INSERT INTO config ("key", value) VALUES ('remote_backup_excludes', '["/home/example"]')`)
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return errors.New("base") }); err == nil {
		t.Fatal("échec ignoré")
	}
	var got string
	f.ops.DB.QueryRow(`SELECT value FROM config WHERE "key" = 'remote_backup_excludes'`).Scan(&got)
	if got != `["/home/example"]` {
		t.Fatalf("exclusions retirées malgré l'échec : %q", got)
	}
}

// G-202 (AG-25) : le pool du site resté dans une autre version de PHP (changement de version
// interrompu) est retiré avec celui de sa version, chaque version rechargée.
func TestDeleteSiteRemovesPoolsOfEveryVersion(t *testing.T) {
	f := setup(t, false)
	os.WriteFile(f.ops.PoolPath("8.4", "www.example.com"), []byte("[www.example.com]\n"), 0o644)
	// Pool resté à l'ancien emplacement (mise à jour pas encore passée) : retiré aussi, PHP-FPM de
	// la distribution rechargé.
	os.WriteFile(phpfpm.LegacyPoolFile(f.ops.PHPRoot, "8.3", "www.example.com"), []byte("[www.example.com]\n"), 0o644)
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, c := range f.fake.Calls[1:9] { // après la révocation FTPS
		steps = append(steps, c.Name+" "+c.Args[len(c.Args)-1])
	}
	want := "systemctl disable --now w3panel-php-fpm@8.3-www.example.com.service|rm " + f.ops.PoolPath("8.3", "www.example.com") +
		"|unité w3panel-php-fpm@8.3-www.example.com.service w3panel-php-fpm@8.3-www.example.com.service" +
		"|systemctl disable --now w3panel-php-fpm@8.4-www.example.com.service|rm " + f.ops.PoolPath("8.4", "www.example.com") +
		"|unité w3panel-php-fpm@8.4-www.example.com.service w3panel-php-fpm@8.4-www.example.com.service" +
		"|rm " + phpfpm.LegacyPoolFile(f.ops.PHPRoot, "8.3", "www.example.com") + "|systemctl reload php8.3-fpm php8.3-fpm"
	if got := strings.Join(steps, "|"); got != want {
		t.Fatalf("pools :\n%s\nattendu :\n%s", got, want)
	}
}

// G-202 (AG-64, AG-30) : crochets OnDelete lancés après le retrait du site, avec le site ; un
// échec rend une CleanupError, le site restant supprimé ; aucun crochet si la suppression
// échoue avant la fin.
func TestDeleteSiteHooks(t *testing.T) {
	f := setup(t, false)
	var seen []string
	f.ops.OnDelete = []DeleteHook{
		func(ctx context.Context, s *site.Site) error {
			var n int
			f.ops.DB.QueryRow(`SELECT COUNT(*) FROM site WHERE id = ?`, s.ID).Scan(&n)
			seen = append(seen, fmt.Sprintf("%s:%d", s.DomainName, n))
			return nil
		},
		func(context.Context, *site.Site) error { return errors.New("serveur ACME-DNS injoignable") },
	}
	err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil })
	var ce *CleanupError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "injoignable") || strings.Join(seen, ",") != "www.example.com:0" {
		t.Fatalf("crochets : %v %v", err, seen)
	}
	var n int
	f.ops.DB.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&n)
	if n != 0 {
		t.Fatal("site non supprimé")
	}
	f = setup(t, false)
	called := false
	f.ops.OnDelete = []DeleteHook{func(context.Context, *site.Site) error { called = true; return nil }}
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return errors.New("base") }); err == nil || called {
		t.Fatalf("échec avant la fin : %v, crochet lancé %v", err, called)
	}
}

// G-202 (AG-64) : toute table liée à un site part avec lui (clé étrangère ON DELETE CASCADE) :
// une table ajoutée sans elle ferait échouer la suppression ou laisserait des lignes. Ce qui vit
// hors de la base passe par Ops.OnDelete.
func TestSiteTablesCascade(t *testing.T) {
	f := setup(t, false)
	rows, err := f.ops.DB.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	linked := 0
	for _, tb := range tables {
		fk, err := f.ops.DB.Query(`SELECT "table", on_delete FROM pragma_foreign_key_list(?)`, tb)
		if err != nil {
			t.Fatal(err)
		}
		for fk.Next() {
			var ref, onDelete string
			fk.Scan(&ref, &onDelete)
			if ref == "site" {
				linked++
				if onDelete != "CASCADE" {
					t.Errorf("table %s : clé vers site en %q, CASCADE attendu", tb, onDelete)
				}
			}
		}
		fk.Close()
	}
	if linked < 10 {
		t.Fatalf("tables liées à site : %d seulement, lecture du schéma à revoir", linked)
	}
}

// G-204 (AG-26) : verrou du site tenu ailleurs (restauration, certificat, autre processus) : la
// suppression est refusée (ErrBusy) sans rien lancer, le site reste.
func TestDeleteSiteWaitsForSiteLock(t *testing.T) {
	f := setup(t, false)
	old := sitelock.Dir
	t.Cleanup(func() { sitelock.Dir = old })
	sitelock.Dir = t.TempDir()
	unlock, err := sitelock.Lock(ctx, f.site.User, 0) // verrou par le compte (G-358)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil }); !errors.Is(err, sitelock.ErrBusy) || len(f.fake.Calls) != 0 {
		t.Fatalf("suppression pendant le verrou : %v, %d commandes", err, len(f.fake.Calls))
	}
	var n int
	f.ops.DB.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&n)
	if n != 1 {
		t.Fatal("site supprimé")
	}
}

// LP-AUDIT-144, LP-AUDIT-156 : les comptes FTPS du site sont révoqués avant toute autre étape
// (effacés de la base, fichier de ProFTPD réécrit sans eux, sessions coupées). Écriture du
// fichier en échec : suppression arrêtée sans aucune destruction, site gardé, comptes déjà
// effacés de la base (la synchronisation suivante retire les entrées) ; un nouvel essai termine.
func TestDeleteSiteRevokesFTPSFirst(t *testing.T) {
	f := setup(t, false)
	f.ops.DB.Exec(`INSERT INTO w3panel_site_login (site_id, ssh_keys, password_set, ssh_password_hash, ftp_password_hash, updated_at) VALUES (?, '', 0, '', '$2a$04$principal', '2026-11-25 00:00:00')`, f.site.ID)
	f.ops.DB.Exec(`INSERT INTO w3panel_ftp_account (site_id, name, directory, password_hash, created_at, updated_at) VALUES (?, 'photos', 'htdocs/www.example.com/images', '$2a$04$photos', '2026-11-25 00:00:00', '2026-11-25 00:00:00')`, f.site.ID)
	f.fake.Responses = map[string]system.FakeResponse{"comptes FTPS des sites": {Err: errors.New("w3panel-root : échec")}}
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { t.Fatal("bases supprimées"); return nil }); err == nil {
		t.Fatal("échec de la révocation ignoré")
	}
	if len(f.fake.Calls) != 1 || f.fake.Calls[0].Name != "comptes FTPS des sites" {
		t.Fatalf("étapes lancées malgré l'échec de la révocation : %+v", f.fake.Calls)
	}
	var sites, accounts int
	var hash string
	f.ops.DB.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&sites)
	f.ops.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_ftp_account`).Scan(&accounts)
	f.ops.DB.QueryRow(`SELECT ftp_password_hash FROM w3panel_site_login WHERE site_id = ?`, f.site.ID).Scan(&hash)
	if sites != 1 || accounts != 0 || hash != "" {
		t.Fatalf("après l'échec : %d site(s), %d compte(s) FTPS, hachage %q", sites, accounts, hash)
	}
	// Nouvel essai : la liste envoyée ne contient plus le site ; sessions des deux comptes
	// coupées avant la suite (compte du site encore présent).
	f.fake.Responses = nil
	f.fake.Calls = nil
	f.ops.DB.Exec(`INSERT INTO w3panel_ftp_account (site_id, name, directory, password_hash, created_at, updated_at) VALUES (?, 'photos', 'htdocs/www.example.com/images', '$2a$04$photos', '2026-11-25 00:00:00', '2026-11-25 00:00:00')`, f.site.ID)
	f.ops.DB.Exec(`UPDATE w3panel_site_login SET ftp_password_hash = '$2a$04$principal'`)
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, c := range f.fake.Calls[:3] {
		steps = append(steps, c.Name+" "+strings.Join(c.Args, " "))
	}
	want := "comptes FTPS des sites proftpd users|sessions d'un compte FTPS proftpd kick example.ftp|sessions d'un compte FTPS proftpd kick example.photos"
	if got := strings.Join(steps, "|"); got != want {
		t.Fatalf("révocation :\n%s\nattendu :\n%s", got, want)
	}
	if strings.Contains(string(f.fake.Calls[0].Stdin), "example") {
		t.Fatalf("site envoyé à la révocation : %q", f.fake.Calls[0].Stdin)
	}
}
