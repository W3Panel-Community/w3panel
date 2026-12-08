package siteusers

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/system"
)

// ftpStdin : liste envoyée à « w3panel-root proftpd users » au dernier appel.
func ftpStdin(run *system.Fake) string {
	out := ""
	for _, c := range run.Calls {
		if len(c.Args) >= 2 && c.Args[0] == "proftpd" && c.Args[1] == "users" {
			out = string(c.Stdin)
		}
	}
	return out
}

// kicks : comptes dont les sessions ont été coupées.
func kicks(run *system.Fake) []string {
	var out []string
	for _, c := range run.Calls {
		if len(c.Args) == 3 && c.Args[0] == "proftpd" && c.Args[1] == "kick" {
			out = append(out, c.Args[2])
		}
	}
	return out
}

// G-247 : comptes FTPS en plus du compte principal. Ajout avec un dossier de la racine web du
// site (relatif ou complet), liste (principal d'abord), nombre par site, lignes envoyées à
// w3panel-root ; refus de nom, de dossier et de mot de passe.
func TestCreateFTPAccount(t *testing.T) {
	f := setup(t)
	RecordLogin(ctx, f.db, f.site.ID, LoginInput{FTPPassword: "Mot-de-passe-principal-1"}, "2026-11-25 00:00:00")
	if v, err := f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "graphiste", Directory: "medias", Password: "Mot-de-passe-graphiste-2"}); err != nil || len(v) > 0 {
		t.Fatalf("ajout : %v %v", v, err)
	}
	if v, err := f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "photos", Directory: "/home/example/htdocs/www.example.com/images/2026/", Password: "Mot-de-passe-photos-33"}); err != nil || len(v) > 0 {
		t.Fatalf("ajout par chemin complet : %v %v", v, err)
	}
	in := ftpStdin(f.run)
	for _, want := range []string{"example ftp $2", " ftps .\n", "example graphiste $2", " ftps htdocs/www.example.com/medias\n", "example photos $2", " ftps htdocs/www.example.com/images/2026\n"} {
		if !strings.Contains(in, want) {
			t.Errorf("liste sans %q :\n%s", want, in)
		}
	}
	list, err := f.svc.FTPAccounts(ctx, f.site)
	if err != nil || len(list) != 3 || !list[0].Main || list[0].Login != "example.ftp" || list[0].Directory != "." ||
		list[1].Login != "example.graphiste" || list[1].Directory != "htdocs/www.example.com/medias" || list[2].Login != "example.photos" || list[1].CreatedAt.IsZero() {
		t.Fatalf("liste : %+v %v", list, err)
	}
	if n, _ := f.svc.FTPAccountCounts(ctx); n[f.site.ID] != 3 {
		t.Fatalf("nombre : %v", n)
	}
	for name, c := range map[string]struct {
		in    FTPAccountInput
		field string
		msg   string
	}{
		"nom réservé":             {FTPAccountInput{"ftp", "medias", "Un-autre-mot-de-passe-9"}, "name", MsgFTPAccountReserved},
		"nom trop court":          {FTPAccountInput{"a", "medias", "Un-autre-mot-de-passe-9"}, "name", MsgFTPAccountName},
		"nom en majuscules":       {FTPAccountInput{"Graphiste", "medias", "Un-autre-mot-de-passe-9"}, "name", MsgFTPAccountName},
		"nom pris":                {FTPAccountInput{"graphiste", "medias", "Un-autre-mot-de-passe-9"}, "name", MsgFTPAccountTaken},
		"autre site":              {FTPAccountInput{"intrus", "/home/example/htdocs/other.org", "Un-autre-mot-de-passe-9"}, "directory", "Choose a folder inside the web root of the site (htdocs/www.example.com)."},
		"remontée":                {FTPAccountInput{"intrus", "../logs", "Un-autre-mot-de-passe-9"}, "directory", "Choose a folder inside the web root of the site (htdocs/www.example.com)."},
		"journaux":                {FTPAccountInput{"intrus", "/home/example/logs", "Un-autre-mot-de-passe-9"}, "directory", "Choose a folder inside the web root of the site (htdocs/www.example.com)."},
		"dossier caché":           {FTPAccountInput{"intrus", ".git", "Un-autre-mot-de-passe-9"}, "directory", MsgFTPDirectoryChars},
		"espace":                  {FTPAccountInput{"intrus", "mes photos", "Un-autre-mot-de-passe-9"}, "directory", MsgFTPDirectoryChars},
		"mot de passe principal":  {FTPAccountInput{"intrus", "medias", "Mot-de-passe-principal-1"}, "password", MsgFTPPasswordReused},
		"mot de passe d'un autre": {FTPAccountInput{"intrus", "medias", "Mot-de-passe-graphiste-2"}, "password", MsgFTPPasswordReused},
		"mot de passe vide":       {FTPAccountInput{"intrus", "medias", ""}, "password", MsgFTPPasswordRequired},
	} {
		v, err := f.svc.CreateFTPAccount(ctx, f.site, c.in)
		if err != nil || !strings.Contains(strings.Join(v[c.field], "|"), c.msg) {
			t.Errorf("%s : %v %v", name, v, err)
		}
	}
	// La racine web elle-même est permise.
	if v, _ := f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "web", Directory: "", Password: "Mot-de-passe-web-444"}); len(v) > 0 {
		t.Fatalf("racine web : %v", v)
	}
	if list, _ := f.svc.FTPAccounts(ctx, f.site); list[3].Directory != "htdocs/www.example.com" {
		t.Fatalf("racine web : %+v", list[3])
	}
}

// Dossier refusé sur le disque par w3panel-root (« ignoré … ») : l'ajout est annulé, le
// changement de dossier remis ; la raison d'un compte déjà là est gardée pour la page du site.
func TestFTPAccountDirectoryRefusedOnDisk(t *testing.T) {
	f := setup(t)
	RecordLogin(ctx, f.db, f.site.ID, LoginInput{}, "2026-11-25 00:00:00")
	f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "graphiste", Directory: "medias", Password: "Mot-de-passe-graphiste-2"})
	f.run.Responses = map[string]system.FakeResponse{"comptes FTPS des sites": {Result: system.Result{Stdout: []byte("ignoré example.absent : dossier introuvable\n")}}}
	v, err := f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "absent", Directory: "nulle-part", Password: "Mot-de-passe-absent-77"})
	if err != nil || strings.Join(v["directory"], "") != MsgFTPDirMissing {
		t.Fatalf("dossier absent : %v %v", v, err)
	}
	if list, _ := f.svc.FTPAccounts(ctx, f.site); len(list) != 1 {
		t.Fatalf("compte gardé malgré le refus : %+v", list)
	}
	if strings.Contains(ftpStdin(f.run), "absent") {
		t.Fatal("fichier pas réécrit sans le compte refusé")
	}
	f.run.Responses = map[string]system.FakeResponse{"comptes FTPS des sites": {Result: system.Result{Stdout: []byte("ignoré example.graphiste : lien symbolique dans le chemin\n")}}}
	if v, _ := f.svc.SetFTPAccountDirectory(ctx, f.site, "graphiste", "lien"); strings.Join(v["directory"], "") != MsgFTPDirSymlink {
		t.Fatalf("dossier en lien : %v", v)
	}
	list, _ := f.svc.FTPAccounts(ctx, f.site)
	if list[0].Directory != "htdocs/www.example.com/medias" {
		t.Fatalf("ancien dossier pas remis : %+v", list[0])
	}
	// Dossier devenu un lien après coup : signalé dans la liste jusqu'à la prochaine écriture.
	if list[0].Unavailable != MsgFTPDirSymlink {
		t.Fatalf("raison absente : %+v", list[0])
	}
	f.run.Responses = nil
	f.svc.SyncFTPUsers(ctx)
	if list, _ := f.svc.FTPAccounts(ctx, f.site); list[0].Unavailable != "" {
		t.Fatalf("raison gardée : %+v", list[0])
	}
}

// Plafond : 20 comptes par site, principal compris.
func TestFTPAccountLimit(t *testing.T) {
	f := setup(t)
	RecordLogin(ctx, f.db, f.site.ID, LoginInput{FTPPassword: "Mot-de-passe-principal-1"}, "2026-11-25 00:00:00")
	for i := range MaxFTPAccounts - 2 {
		f.db.Exec(`INSERT INTO w3panel_ftp_account (site_id, name, directory, password_hash, created_at, updated_at) VALUES (?, ?, 'htdocs/www.example.com', 'x', '2026-11-25 00:00:00', '2026-11-25 00:00:00')`,
			f.site.ID, "c"+string(rune('a'+i))+"x")
	}
	if v, _ := f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "vingtieme", Password: "Mot-de-passe-vingt-20"}); len(v) > 0 {
		t.Fatalf("20e compte : %v", v)
	}
	if v, _ := f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "vingt-et-un", Password: "Mot-de-passe-vingt-21"}); strings.Join(v["name"], "") != MsgFTPAccountLimit {
		t.Fatalf("21e compte : %v", v)
	}
}

// Changement de mot de passe et de dossier, suppression : sessions du seul compte coupées ;
// compte principal ni supprimé ni déplacé ; compte inconnu ; mots de passe tous différents, y
// compris le SSH/SFTP et le FTPS principal ; FTP fermé : comptes gardés, plus envoyés.
func TestFTPAccountChanges(t *testing.T) {
	f := setup(t)
	f.db.Exec(`UPDATE w3panel_site_access SET password = 1`)
	RecordLogin(ctx, f.db, f.site.ID, LoginInput{FTPPassword: "Mot-de-passe-principal-1"}, "2026-11-25 00:00:00")
	f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "graphiste", Directory: "medias", Password: "Mot-de-passe-graphiste-2"})
	f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "photos", Directory: "images", Password: "Mot-de-passe-photos-33"})
	f.run.Calls = nil
	if v, err := f.svc.SetFTPAccountPassword(ctx, f.site, "graphiste", "Nouveau-mot-de-passe-5"); err != nil || len(v) > 0 {
		t.Fatalf("mot de passe : %v %v", v, err)
	}
	if v, err := f.svc.SetFTPAccountDirectory(ctx, f.site, "graphiste", "htdocs/www.example.com/medias/2026"); err != nil || len(v) > 0 {
		t.Fatalf("dossier : %v %v", v, err)
	}
	if v, err := f.svc.DeleteFTPAccount(ctx, f.site, "photos"); err != nil || len(v) > 0 {
		t.Fatalf("suppression : %v %v", v, err)
	}
	if got := strings.Join(kicks(f.run), ","); got != "example.graphiste,example.graphiste,example.photos" {
		t.Fatalf("sessions coupées : %s", got)
	}
	if strings.Contains(ftpStdin(f.run), "photos") || !strings.Contains(ftpStdin(f.run), " ftps htdocs/www.example.com/medias/2026\n") {
		t.Fatalf("liste :\n%s", ftpStdin(f.run))
	}
	if v, _ := f.svc.DeleteFTPAccount(ctx, f.site, "ftp"); strings.Join(v["name"], "") != MsgFTPAccountMain {
		t.Fatalf("suppression du principal : %v", v)
	}
	if v, _ := f.svc.SetFTPAccountDirectory(ctx, f.site, "ftp", "medias"); strings.Join(v["directory"], "") != MsgFTPAccountMain {
		t.Fatalf("principal déplacé : %v", v)
	}
	for _, op := range []func() (Violations, error){
		func() (Violations, error) { return f.svc.DeleteFTPAccount(ctx, f.site, "inconnu") },
		func() (Violations, error) {
			return f.svc.SetFTPAccountPassword(ctx, f.site, "inconnu", "Mot-de-passe-inconnu-6")
		},
		func() (Violations, error) { return f.svc.SetFTPAccountDirectory(ctx, f.site, "inconnu", "medias") },
	} {
		if v, err := op(); err != nil || strings.Join(v["name"], "") != MsgFTPAccountUnknown {
			t.Errorf("compte inconnu : %v %v", v, err)
		}
	}
	// Mots de passe : un compte ne reprend pas celui du principal ; le principal ne reprend pas
	// celui d'un autre compte ; le SSH/SFTP non plus.
	if v, _ := f.svc.SetFTPAccountPassword(ctx, f.site, "graphiste", "Mot-de-passe-principal-1"); strings.Join(v["password"], "") != MsgFTPPasswordReused {
		t.Fatalf("mot de passe du principal repris : %v", v)
	}
	if v, _ := f.svc.SaveFTPPassword(ctx, f.site, "Nouveau-mot-de-passe-5"); strings.Join(v["ftpPassword"], "") != MsgFTPPasswordReused {
		t.Fatalf("principal avec le mot de passe d'un autre compte : %v", v)
	}
	if v, _ := f.svc.SaveSiteLogin(ctx, f.site, LoginInput{Password: "Nouveau-mot-de-passe-5"}); strings.Join(v["password"], "") != MsgPasswordReused {
		t.Fatalf("SSH/SFTP avec le mot de passe d'un compte FTPS : %v", v)
	}
	f.run.Calls = nil
	if v, err := f.svc.SaveFTPPassword(ctx, f.site, "Autre-principal-ftps-8"); err != nil || len(v) > 0 {
		t.Fatalf("principal : %v %v", v, err)
	}
	if got := strings.Join(kicks(f.run), ","); got != "example.ftp" {
		t.Fatalf("sessions du principal : %s", got)
	}
	// FTP fermé : rien n'est envoyé, les comptes restent en base, et reviennent à la réouverture.
	f.db.Exec(`UPDATE w3panel_site_access SET ftp = 'off' WHERE site_id = ?`, f.site.ID)
	if err := f.svc.ApplySiteLogin(ctx, f.site); err != nil {
		t.Fatal(err)
	}
	f.svc.SyncFTPUsers(ctx)
	if strings.Contains(ftpStdin(f.run), "example ") {
		t.Fatalf("comptes envoyés avec le FTP fermé :\n%s", ftpStdin(f.run))
	}
	if v, _ := f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "ferme", Directory: "medias", Password: "Mot-de-passe-ferme-11"}); strings.Join(v["password"], "") != MsgFTPClosed {
		t.Fatalf("ajout avec le FTP fermé : %v", v)
	}
	f.db.Exec(`UPDATE w3panel_site_access SET ftp = 'ftp' WHERE site_id = ?`, f.site.ID)
	f.svc.SyncFTPUsers(ctx)
	if in := ftpStdin(f.run); !strings.Contains(in, "example ftp $2") || !strings.Contains(in, " ftp htdocs/www.example.com/medias/2026\n") {
		t.Fatalf("comptes pas revenus en FTP en clair :\n%s", in)
	}
}

// LP-AUDIT-145 : suppression d'un compte FTPS, révocation d'abord. Écriture du fichier en
// échec : la ligne reste en base (compte toujours affiché), l'erreur est rendue, aucune session
// coupée ; la suppression refaite réussit. Le fichier est écrit sans le compte avant que la
// ligne parte.
func TestDeleteFTPAccountRevokesFirst(t *testing.T) {
	f := setup(t)
	RecordLogin(ctx, f.db, f.site.ID, LoginInput{FTPPassword: "Mot-de-passe-principal-1"}, "2026-11-25 00:00:00")
	f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "photos", Directory: "images", Password: "Mot-de-passe-photos-33"})
	f.run.Calls = nil
	f.run.Responses = map[string]system.FakeResponse{"comptes FTPS des sites": {Err: errors.New("w3panel-root : échec")}}
	if _, err := f.svc.DeleteFTPAccount(ctx, f.site, "photos"); err == nil {
		t.Fatal("échec de l'écriture non rendu")
	}
	if list, _ := f.svc.FTPAccounts(ctx, f.site); len(list) != 2 || list[1].Name != "photos" {
		t.Fatalf("ligne retirée malgré l'échec : %+v", list)
	}
	if len(kicks(f.run)) != 0 {
		t.Fatalf("sessions coupées malgré l'échec : %v", kicks(f.run))
	}
	// La liste envoyée excluait déjà le compte : seule son écriture a échoué.
	if strings.Contains(ftpStdin(f.run), "photos") {
		t.Fatalf("compte envoyé à la révocation :\n%s", ftpStdin(f.run))
	}
	f.run.Responses = nil
	f.run.OnRun = func(c system.Cmd) {
		if c.Name == "comptes FTPS des sites" {
			if ok, _ := f.svc.ftpAccountExists(ctx, f.site, "photos"); !ok {
				t.Error("ligne retirée avant l'écriture du fichier")
			}
		}
	}
	if v, err := f.svc.DeleteFTPAccount(ctx, f.site, "photos"); err != nil || len(v) > 0 {
		t.Fatalf("suppression refaite : %v %v", v, err)
	}
	if list, _ := f.svc.FTPAccounts(ctx, f.site); len(list) != 1 || !list[0].Main {
		t.Fatalf("compte gardé : %+v", list)
	}
	if got := strings.Join(kicks(f.run), ","); got != "example.photos" {
		t.Fatalf("sessions coupées : %s", got)
	}
}

// LP-AUDIT-153 : une synchronisation lancée pendant une suppression attend le verrou des
// comptes FTPS. Sans lui, elle lisait la base avant le retrait de la ligne et écrivait le
// compte supprimé après la révocation (photo plus ancienne de la base écrite en dernier).
func TestFTPUsersSyncLockedDuringDelete(t *testing.T) {
	f := setup(t)
	lock := filepath.Join(t.TempDir(), "ftp-users.lock")
	os.WriteFile(lock, nil, 0o600)
	old := system.FTPUsersLockFile
	system.FTPUsersLockFile = lock
	defer func() { system.FTPUsersLockFile = old }()
	RecordLogin(ctx, f.db, f.site.ID, LoginInput{FTPPassword: "Mot-de-passe-principal-1"}, "2026-11-25 00:00:00")
	f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "photos", Directory: "images", Password: "Mot-de-passe-photos-33"})
	f.run.Calls = nil
	var mu sync.Mutex
	first := true
	deleted := make(chan struct{})
	done := make(chan error, 1)
	f.run.OnRun = func(c system.Cmd) {
		if c.Name != "comptes FTPS des sites" {
			return
		}
		mu.Lock()
		isFirst := first
		first = false
		mu.Unlock()
		if isFirst {
			// Écriture de la révocation : une autre synchronisation part à ce moment.
			go func() { done <- f.svc.SyncFTPUsers(ctx) }()
			time.Sleep(200 * time.Millisecond)
			return
		}
		// L'autre synchronisation : son écriture n'arrive qu'après la fin de la suppression.
		select {
		case <-deleted:
		case <-time.After(5 * time.Second):
		}
	}
	if v, err := f.svc.DeleteFTPAccount(ctx, f.site, "photos"); err != nil || len(v) > 0 {
		t.Fatalf("suppression : %v %v", v, err)
	}
	close(deleted)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ftpStdin(f.run), "photos") {
		t.Fatalf("compte supprimé réécrit par la synchronisation croisée :\n%s", ftpStdin(f.run))
	}
}

// G-285 (LP-AUDIT-177) : place du compte principal gardée même sans mot de passe : 19 autres
// comptes au plus ; la limite est contrôlée dans l'insertion.
func TestFTPAccountLimitKeepsMainSlot(t *testing.T) {
	f := setup(t)
	RecordLogin(ctx, f.db, f.site.ID, LoginInput{}, "2026-11-25 00:00:00") // connexion ouverte, principal sans mot de passe
	for i := range MaxFTPAccounts - 1 {
		f.db.Exec(`INSERT INTO w3panel_ftp_account (site_id, name, directory, password_hash, created_at, updated_at) VALUES (?, ?, 'htdocs/www.example.com', 'x', '2026-11-25 00:00:00', '2026-11-25 00:00:00')`,
			f.site.ID, "c"+string(rune('a'+i))+"x")
	}
	if v, _ := f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "vingtieme", Password: "Mot-de-passe-vingt-20"}); strings.Join(v["name"], "") != MsgFTPAccountLimit {
		t.Fatalf("20e compte secondaire : %v", v)
	}
}
