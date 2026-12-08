package siteusers

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// Passage d'un site au compte unique (G-242, lot 3 de docs/todo_compte-unique-par-site.md).

// legacyFixture : site d'essai avec trois comptes d'avant G-240 (SSH avec une clé acceptée et
// une clé à option, SFTP avec la même clé et une autre, FTP sans clé) ; crontab du compte SSH,
// fichiers d'autres comptes dans le dossier du site.
func legacyFixture(t *testing.T, gecos string) (*fixture, string, string) {
	t.Helper()
	f := setup(t)
	k1, k3 := publicKey(t, "poste"), publicKey(t, "portable")
	withOption := `from="203.0.113.7" ` + publicKey(t, "serveur")
	for _, c := range []struct {
		kind string
		in   Input
	}{
		{SSH, Input{UserName: "bob-ssh", Password: "password1234", SSHKeys: k1 + "\n" + withOption}},
		{SFTP, Input{UserName: "carol-sftp", SSHKeys: k1 + "\n" + k3}},
		{FTP, Input{UserName: "dave-ftp", Password: "password1234", HomeDirectory: "/home/example/htdocs/www.example.com"}},
	} {
		if v, err := f.svc.Create(ctx, c.kind, f.site, c.in); err != nil || len(v) > 0 {
			t.Fatalf("%s : %v %v", c.in.UserName, v, err)
		}
	}
	// Compte d'un autre site : jamais touché.
	other := *f.site
	other.ID, other.User, other.DomainName = f.site.ID+1, "other", "other.org"
	if v, err := f.svc.Create(ctx, SFTP, &other, Input{UserName: "zoe-sftp", SSHKeys: publicKey(t, "autre")}); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	passwd := filepath.Join(t.TempDir(), "passwd")
	os.WriteFile(passwd, []byte("root:x:0:0:root:/root:/bin/bash\nexample:x:1001:1001:"+gecos+":/home/example:/bin/bash\n"), 0o644)
	f.svc.PasswdFile = passwd
	f.run.Responses = map[string]system.FakeResponse{
		"crontab de bob-ssh":        {Result: system.Result{Stdout: []byte("2\n")}},
		"fichiers d'autres comptes": {Result: system.Result{Stdout: []byte("17\n")}},
	}
	f.run.Calls = nil
	return f, k1, k3
}

// Inventaire : rien n'est changé ; clés reprises sans doublon, clé à option refusée, compte FTP
// sans clé signalé, crontab comptée, FTP à fermer, connexion à ouvrir.
func TestLegacyInventory(t *testing.T) {
	f, k1, k3 := legacyFixture(t, "")
	plan, err := f.svc.LegacyInventory(ctx, f.site)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range plan.Accounts {
		got = append(got, strings.Join([]string{a.Kind, a.UserName}, ":"))
	}
	if strings.Join(got, " ") != "ssh:bob-ssh sftp:carol-sftp ftp:dave-ftp" {
		t.Fatalf("comptes : %v", got)
	}
	bob, carol, dave := plan.Accounts[0], plan.Accounts[1], plan.Accounts[2]
	if bob.Keys != 1 || bob.Rejected != 1 || bob.PasswordOnly || bob.CrontabLines != 2 {
		t.Errorf("bob : %+v", bob)
	}
	if carol.Keys != 2 || carol.Rejected != 0 || carol.CrontabLines != 0 {
		t.Errorf("carol : %+v", carol)
	}
	if !dave.PasswordOnly || dave.Keys != 0 {
		t.Errorf("dave : %+v", dave)
	}
	// G-263 (LP-AUDIT-155) : la clé du compte SSH est reprise ; celle qui n'était que sur le
	// compte SFTP enfermé est seulement proposée (SFTPKeys).
	if strings.Join(plan.NewKeys, "\n") != k1 || strings.Join(plan.SFTPKeys, "\n") != k3 || !plan.OpensLogin || !plan.FTPOpen || plan.FTPPasswordSet || plan.ForeignFiles != 17 || plan.UmaskSet || !plan.HasLegacy() {
		t.Fatalf("plan : %+v", plan)
	}
	// Lectures seulement : crontab sous le compte SSH, fichiers sous le compte du site.
	for _, c := range f.run.Snapshot() {
		if c.Program != system.ProgBash || (c.As != "bob-ssh" && c.As != "example") {
			t.Errorf("commande lancée par l'inventaire : %s %v (%s)", c.Program, c.Args, c.As)
		}
	}
	// Clé déjà sur le compte du site : pas reprise une seconde fois, même avec un autre
	// commentaire.
	if err := RecordLogin(ctx, f.db, f.site.ID, LoginInput{SSHKeys: strings.Replace(k3, "portable", "autre-nom", 1)}, "2026-11-25 00:00:00"); err != nil {
		t.Fatal(err)
	}
	if plan, _ = f.svc.LegacyInventory(ctx, f.site); strings.Join(plan.NewKeys, "\n") != k1 || len(plan.SFTPKeys) != 0 || plan.OpensLogin {
		t.Fatalf("clé déjà présente : %+v", plan)
	}
}

func TestConvertSingleAccount(t *testing.T) {
	f, k1, _ := legacyFixture(t, "")
	plan, err := f.svc.ConvertSingleAccount(ctx, f.site, ConvertOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Accounts) != 3 {
		t.Fatalf("%+v", plan)
	}
	var steps []string
	for _, c := range f.run.Snapshot() {
		line := c.As + " " + c.Program + " " + strings.Join(c.Args, " ")
		switch {
		case c.Program == system.ProgBash && strings.Contains(c.Args[1], "tar -C"):
			line = c.As + " copie " + strings.Join(c.Args[3:], " ")
		case c.Program == system.ProgBash && strings.Contains(c.Args[1], "chmod 770"):
			line = c.As + " prépare " + strings.Join(c.Args[3:], " ")
		case c.Program == system.ProgBash && strings.Contains(c.Args[1], "umask 027"):
			line = c.As + " retouche " + strings.Join(c.Args[3:], " ")
		case c.Program == system.ProgBash:
			continue // lectures de l'inventaire
		case c.Program == system.ProgRoot:
			line = "root " + strings.Join(c.Args, " ")
		case c.Program == system.ProgChownTree:
			line = "chown-tree " + strings.Join(c.Args, " ")
		}
		steps = append(steps, line)
	}
	want := []string{
		// 1. comptes bloqués et arrêtés
		"root account lock bob-ssh", "root account kill bob-ssh", "root account lock carol-sftp", "root account kill carol-sftp",
		"root account lock dave-ftp", "root account kill dave-ftp",
		// 2. dossier SSH et crontab copiés par le compte SSH lui-même
		"example prépare /home/example/w3panel-legacy", "bob-ssh copie /home/bob-ssh /home/example/w3panel-legacy/bob-ssh",
		// 3. clés reprises : connexion du compte du site ouverte
		// (le site a le SSH : shell ; son FTPS est repris par le compte du site, G-243)
		"root account site-shell example bash", "root file write /etc/ssh/w3panel-keys/example", "root account site-ftp example ftps", "root account site-password example no", "root account site-login example shell", "root sshd check-site example shell",
		"root proftpd users",
		// 4. comptes supprimés
		"root account kill bob-ssh", "root account crontab-remove bob-ssh", "root account delete-home bob-ssh",
		"root account kill carol-sftp", "root account delete carol-sftp", "root file remove /etc/ssh/w3panel-keys/carol-sftp",
		"root account kill dave-ftp", "root account delete dave-ftp",
		// 6. fichiers rendus au compte du site ; 7. masque 027, .bashrc, wp-config.php
		"chown-tree example example example .", "root account site-umask example",
		"example retouche /home/example htdocs/www.example.com/wp-config.php",
	}
	if strings.Join(steps, "\n") != strings.Join(want, "\n") {
		t.Fatalf("étapes :\n%s\nattendu :\n%s", strings.Join(steps, "\n"), strings.Join(want, "\n"))
	}
	// Plus aucun compte d'avant pour ce site ; celui de l'autre site reste.
	if list, _ := f.svc.List(ctx, f.site); len(list) != 0 {
		t.Fatalf("comptes restants : %+v", list)
	}
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM w3panel_sftp_user WHERE user_name = 'zoe-sftp'`).Scan(&n)
	if n != 1 {
		t.Fatal("compte d'un autre site supprimé")
	}
	// Sans confirmation, la clé du compte SFTP enfermé n'est pas reprise (G-263).
	if l, _ := f.svc.SiteLogin(ctx, f.site.ID); !l.Enabled || l.SSHKeys != k1 || l.PasswordSet || plan.SFTPKeysKept {
		t.Fatalf("connexion du compte du site : %+v", l)
	}
	// Accès du site gardés : le FTPS est maintenant celui du compte du site.
	if a, _ := f.svc.SiteAccess(ctx, f.site.ID); a != (Access{SSH: true, SFTP: true, FTP: FTPModeFTPS}) {
		t.Fatalf("accès : %+v", a)
	}
	// Relancée : plus rien à retirer ; le reste se refait sans dommage.
	f.run.Calls = nil
	plan, err = f.svc.ConvertSingleAccount(ctx, f.site, ConvertOptions{})
	if err != nil || plan.HasLegacy() || len(plan.NewKeys) != 0 {
		t.Fatalf("relance : %+v %v", plan, err)
	}
	for _, c := range rootCalls(f.run) {
		if strings.Contains(c, "lock") || strings.Contains(c, "delete") || strings.Contains(c, "site-login") {
			t.Errorf("relance : %s", c)
		}
	}
}

// Copie d'un dossier SSH en échec (disque plein…) : rien n'est supprimé, ni clé reprise.
func TestConvertStopsWhenCopyFails(t *testing.T) {
	f, _, _ := legacyFixture(t, "")
	f.run.Responses["copie du dossier de bob-ssh"] = system.FakeResponse{Err: errors.New("No space left on device")}
	_, err := f.svc.ConvertSingleAccount(ctx, f.site, ConvertOptions{})
	if err == nil || !strings.Contains(err.Error(), "rien n'est supprimé") || !strings.Contains(err.Error(), "No space left") {
		t.Fatalf("erreur : %v", err)
	}
	if list, _ := f.svc.List(ctx, f.site); len(list) != 3 {
		t.Fatalf("comptes supprimés malgré l'échec : %+v", list)
	}
	for _, c := range rootCalls(f.run) {
		if strings.Contains(c, "delete") || strings.Contains(c, "site-login") || strings.Contains(c, "w3panel-keys/example") {
			t.Errorf("lancé malgré l'échec : %s", c)
		}
	}
}

// Site sans compte d'avant, masque déjà posé, aucun fichier d'un autre compte : seule la
// retouche de .bashrc et de wp-config.php est lancée.
func TestConvertSiteWithoutLegacy(t *testing.T) {
	f := setup(t)
	passwd := filepath.Join(t.TempDir(), "passwd")
	os.WriteFile(passwd, []byte("example:x:1001:1001:umask=027:/home/example:/bin/bash\n"), 0o644)
	f.svc.PasswdFile = passwd
	f.db.Exec(`UPDATE w3panel_site_access SET ftp = 'off'`)
	f.run.Responses = map[string]system.FakeResponse{"fichiers d'autres comptes": {Result: system.Result{Stdout: []byte("0\n")}}}
	plan, err := f.svc.ConvertSingleAccount(ctx, f.site, ConvertOptions{})
	if err != nil || plan.HasLegacy() || !plan.UmaskSet || plan.ForeignFiles != 0 {
		t.Fatalf("%+v %v", plan, err)
	}
	if got := rootCalls(f.run); len(got) != 0 {
		t.Fatalf("appels root : %v", got)
	}
	for _, c := range f.run.Snapshot() {
		if c.Program == system.ProgChownTree {
			t.Fatal("propriétaires changés sans raison")
		}
	}
}

func TestLegacyStatuses(t *testing.T) {
	f, _, _ := legacyFixture(t, "umask=027")
	list, err := f.svc.LegacyStatuses(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("%+v %v", list, err)
	}
	if r := list[1]; r.Domain != "www.example.com" || r.SSH != 1 || r.SFTP != 1 || r.FTP != 1 || r.LoginOpened || !r.UmaskSet {
		t.Errorf("%+v", r)
	}
	if r := list[0]; r.Domain != "other.org" || r.SFTP != 1 || r.UmaskSet {
		t.Errorf("%+v", r)
	}
}

// G-263 (LP-AUDIT-155) : avec la confirmation de l'administrateur, les clés des anciens comptes
// SFTP enfermés sont reprises aussi.
func TestConvertKeepsSFTPKeysOnConfirmation(t *testing.T) {
	f, k1, k3 := legacyFixture(t, "")
	plan, err := f.svc.ConvertSingleAccount(ctx, f.site, ConvertOptions{KeepSFTPKeys: true})
	if err != nil || !plan.SFTPKeysKept {
		t.Fatalf("%+v %v", plan, err)
	}
	if l, _ := f.svc.SiteLogin(ctx, f.site.ID); !l.Enabled || l.SSHKeys != k1+"\n"+k3 {
		t.Fatalf("connexion du compte du site : %+v", l)
	}
}

// G-263 (LP-AUDIT-155) : la copie du dossier d'un compte SSH retiré (qui appartiendra au compte
// du site) ne contient ni ses clés privées ni son trousseau GnuPG ; le reste est copié.
func TestCopyScriptLeavesPrivateKeys(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar absent")
	}
	src, dst := t.TempDir(), filepath.Join(t.TempDir(), "copie")
	for name, body := range map[string]string{".ssh/id_ed25519": "privée", ".ssh/id_ed25519.pub": "pub", ".ssh/authorized_keys": "clés", ".gnupg/private-keys-v1.d/a.key": "gpg", "notes.txt": "x", "projet/.ssh/id_rsa": "autre"} {
		os.MkdirAll(filepath.Dir(filepath.Join(src, name)), 0o700)
		os.WriteFile(filepath.Join(src, name), []byte(body), 0o600)
	}
	if out, err := exec.Command("bash", "-c", copyScript, "w3panel-legacy", src, dst).CombinedOutput(); err != nil {
		t.Fatalf("copie : %v %s", err, out)
	}
	for name, want := range map[string]bool{".ssh/id_ed25519": false, ".ssh/id_ed25519.pub": false, ".gnupg": false, ".ssh/authorized_keys": true, "notes.txt": true, "projet/.ssh/id_rsa": true} {
		if _, err := os.Stat(filepath.Join(dst, "home", name)); (err == nil) != want {
			t.Errorf("%s : copié %v, attendu %v", name, err == nil, want)
		}
	}
}
