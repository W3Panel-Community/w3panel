package siteusers

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"w3panel/internal/system"
)

func publicKey(t *testing.T, comment string) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " " + comment
}

func TestLoginModes(t *testing.T) {
	for _, c := range []struct {
		a       Access
		enabled bool
		want    string
	}{
		{Access{SSH: true, SFTP: true}, true, system.SiteLoginShell},
		{Access{SSH: true}, true, system.SiteLoginShell},
		// SSH et SFTP ne font qu'un accès (G-245) : l'un des deux suffit, toujours le shell.
		{Access{SFTP: true}, true, system.SiteLoginShell},
		{Access{FTP: FTPModeFTPS}, true, system.SiteLoginOff},
		// Site dont la connexion n'a jamais été ouverte (créé avant G-241) : refusé, quels que
		// soient ses accès, qui ne valaient que pour ses comptes d'avant.
		{Access{SSH: true, SFTP: true}, false, system.SiteLoginOff},
	} {
		if got := LoginMode(c.a, c.enabled); got != c.want {
			t.Errorf("%+v, ouverte %v : %s", c.a, c.enabled, got)
		}
	}
	if FTPMode(Access{FTP: FTPModePlain}, true) != system.SiteFTPPlain || FTPMode(Access{FTP: FTPModeFTPS}, false) != system.SiteFTPOff {
		t.Error("mode FTP")
	}
	// Mot de passe SSH/SFTP : seulement si le site le permet et que SSH ou SFTP est ouvert ;
	// mot de passe FTPS : seulement si le FTP est ouvert.
	for _, c := range []struct {
		a        Access
		ssh, ftp bool
	}{
		{Access{SSH: true, Password: true, FTP: FTPModeOff}, true, false},
		{Access{SSH: true, FTP: FTPModeFTPS}, false, true},
		{Access{Password: true, FTP: FTPModePlain}, false, true},
		{Access{SFTP: true, Password: true, FTP: FTPModeFTPS}, true, true},
	} {
		if PasswordUsable(c.a) != c.ssh || FTPPasswordUsable(c.a) != c.ftp {
			t.Errorf("%+v : SSH %v FTPS %v", c.a, PasswordUsable(c.a), FTPPasswordUsable(c.a))
		}
	}
	if FTPUserName("example") != "example.ftp" {
		t.Error("nom FTPS")
	}
}

func TestValidateLogin(t *testing.T) {
	f := setup(t)
	key := publicKey(t, "david@poste")
	keysOnly := Access{SSH: true, SFTP: true, FTP: FTPModeOff}
	// Clé seule : acceptée, mise en forme (fins de ligne, lignes vides).
	in, v, err := f.svc.ValidateLogin(ctx, LoginInput{SSHKeys: "\r\n  " + key + "  \r\n\r\n"}, keysOnly, SiteLogin{})
	if err != nil || len(v) != 0 || in.SSHKeys != key {
		t.Fatalf("%v %v %q", err, v, in.SSHKeys)
	}
	if _, v, _ := f.svc.ValidateLogin(ctx, LoginInput{}, keysOnly, SiteLogin{}); len(v) != 0 {
		t.Fatalf("sans clé ni mot de passe : %v", v)
	}
	for _, bad := range []string{`command="id" ` + key, "pas une clé", "ssh-rsa AAAA"} {
		if _, v, _ := f.svc.ValidateLogin(ctx, LoginInput{SSHKeys: bad}, keysOnly, SiteLogin{}); len(v["sshKeys"]) == 0 {
			t.Errorf("%q acceptée", bad)
		}
	}
	// msg : premier message du champ ; « * » : un message quelconque.
	msg := func(v Violations, field, want string) bool {
		switch {
		case want == "":
			return len(v[field]) == 0
		case want == "*":
			return len(v[field]) > 0
		}
		return len(v[field]) > 0 && v[field][0] == want
	}
	const pw, pw2 = "Un-mot-de-passe-long", "Un-autre-mot-de-passe"
	for name, c := range map[string]struct {
		in    LoginInput
		a     Access
		field string
		want  string
	}{
		"SSH, mot de passe non permis par le site": {LoginInput{Password: pw}, keysOnly, "password", MsgPasswordNotPermitted},
		"SSH, mot de passe permis":                 {LoginInput{Password: pw}, Access{SSH: true, Password: true, FTP: FTPModeOff}, "password", ""},
		"SSH, trop court":                          {LoginInput{Password: "court-12"}, Access{SSH: true, Password: true, FTP: FTPModeOff}, "password", "*"},
		"FTPS, FTP fermé":                          {LoginInput{FTPPassword: pw}, keysOnly, "ftpPassword", MsgFTPClosed},
		"FTPS, FTP ouvert":                         {LoginInput{FTPPassword: pw}, Access{SSH: true, FTP: FTPModeFTPS}, "ftpPassword", ""},
		"FTPS, FTP en clair":                       {LoginInput{FTPPassword: pw}, Access{FTP: FTPModePlain}, "ftpPassword", ""},
		"FTPS, trop court":                         {LoginInput{FTPPassword: "court-12"}, Access{FTP: FTPModeFTPS}, "ftpPassword", "*"},
		"tout fermé":                               {LoginInput{Password: pw, FTPPassword: pw2}, Access{Password: true, FTP: FTPModeOff}, "password", MsgLoginClosed},
		"deux mots de passe identiques":            {LoginInput{Password: pw, FTPPassword: pw}, Access{SSH: true, Password: true, FTP: FTPModeFTPS}, "ftpPassword", MsgSamePassword},
		"deux mots de passe distincts":             {LoginInput{Password: pw, FTPPassword: pw2}, Access{SSH: true, Password: true, FTP: FTPModeFTPS}, "ftpPassword", ""},
	} {
		_, v, err := f.svc.ValidateLogin(ctx, c.in, c.a, SiteLogin{})
		if err != nil || !msg(v, c.field, c.want) {
			t.Errorf("%s : %v %v", name, v, err)
		}
	}
	// Identiques l'un après l'autre : comparés aux hachages enregistrés.
	if err := RecordLogin(ctx, f.db, f.site.ID, LoginInput{Password: pw, FTPPassword: pw2}, "2026-11-25 00:00:00"); err != nil {
		t.Fatal(err)
	}
	cur, _ := f.svc.SiteLogin(ctx, f.site.ID)
	both := Access{SSH: true, Password: true, FTP: FTPModeFTPS}
	if _, v, _ := f.svc.ValidateLogin(ctx, LoginInput{FTPPassword: pw}, both, cur); !msg(v, "ftpPassword", MsgSamePassword) {
		t.Errorf("FTPS égal au mot de passe SSH enregistré : %v", v)
	}
	if _, v, _ := f.svc.ValidateLogin(ctx, LoginInput{Password: pw2}, both, cur); !msg(v, "password", MsgSamePassword) {
		t.Errorf("SSH égal au mot de passe FTPS enregistré : %v", v)
	}
	if _, v, _ := f.svc.ValidateLogin(ctx, LoginInput{FTPPassword: "Encore-un-autre-mot-de-passe"}, both, cur); len(v) != 0 {
		t.Errorf("FTPS nouveau : %v", v)
	}
}

// Ouverture sur le système : clés écrites par root, FTP (ménage), groupe du mot de passe, mode,
// contrôle par sshd, mot de passe SSH/SFTP en dernier s'il est permis. Rien n'est lu ni écrit en
// base (sert avant l'enregistrement du site) ; le mot de passe FTPS n'est jamais un mot de passe
// Linux.
func TestOpenLogin(t *testing.T) {
	f := setup(t)
	key := publicKey(t, "david@poste")
	const keys = "file write /etc/ssh/w3panel-keys/example|"
	for name, c := range map[string]struct {
		a    Access
		in   LoginInput
		want string
	}{
		"shell, mot de passe permis": {Access{SSH: true, Password: true, FTP: FTPModeOff}, LoginInput{SSHKeys: key, Password: "Un-mot-de-passe-long"},
			keys + "account site-ftp example off|account site-password example yes|account site-login example shell|sshd check-site example shell|account password example"},
		"shell, mot de passe non permis : jamais posé": {Access{SSH: true, FTP: FTPModeOff}, LoginInput{SSHKeys: key, Password: "Un-mot-de-passe-long"},
			keys + "account site-ftp example off|account site-password example no|account site-login example shell|sshd check-site example shell"},
		"SSH/SFTP et FTPS": {Access{SSH: true, SFTP: true, FTP: FTPModeFTPS}, LoginInput{SSHKeys: key, FTPPassword: "Mot-de-passe-FTPS-1"},
			keys + "account site-ftp example ftps|account site-password example no|account site-login example shell|sshd check-site example shell"},
		"FTP seul": {Access{FTP: FTPModeFTPS, Password: true}, LoginInput{SSHKeys: key, Password: "x", FTPPassword: "Mot-de-passe-FTPS-1"},
			"account site-ftp example ftps|account site-password example no|account site-login example off"},
		"tout fermé": {Access{FTP: FTPModeOff}, LoginInput{SSHKeys: key, Password: "x"},
			"account site-ftp example off|account site-password example no|account site-login example off"},
	} {
		f.run.Calls = nil
		if err := f.svc.OpenLogin(ctx, "example", c.a, c.in); err != nil {
			t.Fatalf("%s : %v", name, err)
		}
		if got := strings.Join(rootCalls(f.run), "|"); got != c.want {
			t.Errorf("%s :\n  %s\n  attendu %s", name, got, c.want)
		}
	}
	// sshd n'applique pas les règles (sshd_config sans Include) : le compte est refermé, le mot
	// de passe n'est pas posé, l'erreur est rendue.
	f.run.Calls = nil
	f.run.Responses = map[string]system.FakeResponse{"sshd -T example": {Err: errors.New("sshd n'applique pas")}}
	err := f.svc.OpenLogin(ctx, "example", Access{SSH: true, SFTP: true, Password: true, FTP: FTPModeOff}, LoginInput{SSHKeys: key, Password: "Un-mot-de-passe-long"})
	if err == nil || !strings.Contains(err.Error(), "sshd n'applique pas") {
		t.Fatalf("contrôle en échec : %v", err)
	}
	if got := strings.Join(rootCalls(f.run), "|"); got != keys+"account site-ftp example off|account site-password example yes|account site-login example shell|sshd check-site example shell|account site-login example off" {
		t.Fatalf("contrôle en échec : %s", got)
	}
}

// ftpUsersStdin : liste envoyée au dernier « proftpd users ».
func ftpUsersStdin(run *system.Fake) (string, bool) {
	calls := run.Snapshot()
	for i := len(calls) - 1; i >= 0; i-- {
		if strings.Join(calls[i].Args, " ") == "proftpd users" {
			return string(calls[i].Stdin), true
		}
	}
	return "", false
}

func TestSaveSiteLoginAndAccess(t *testing.T) {
	f := setup(t) // le site d'essai a SSH, SFTP et FTPS ouverts, mot de passe SSH/SFTP non permis
	key := publicKey(t, "david@poste")
	// Saisie refusée : rien de lancé, rien d'enregistré.
	f.run.Calls = nil
	if v, err := f.svc.SaveSiteLogin(ctx, f.site, LoginInput{SSHKeys: "pas une clé"}); err != nil || len(v["sshKeys"]) == 0 || len(rootCalls(f.run)) != 0 {
		t.Fatalf("%v %v %v", v, err, rootCalls(f.run))
	}
	if l, _ := f.svc.SiteLogin(ctx, f.site.ID); l.Enabled {
		t.Fatal("connexion enregistrée malgré le refus")
	}
	// Première ouverture : shell, clés écrites, fichier des comptes FTPS réécrit (vide : pas encore
	// de mot de passe FTPS).
	if v, err := f.svc.SaveSiteLogin(ctx, f.site, LoginInput{SSHKeys: key}); err != nil || len(v) != 0 {
		t.Fatal(v, err)
	}
	if got := strings.Join(rootCalls(f.run), "|"); got != "account site-shell example bash|file write /etc/ssh/w3panel-keys/example|account site-ftp example ftps|account site-password example no|account site-login example shell|sshd check-site example shell|proftpd users" {
		t.Fatalf("enregistrement : %s", got)
	}
	if l, err := f.svc.SiteLogin(ctx, f.site.ID); err != nil || !l.Enabled || l.SSHKeys != key || l.PasswordSet || l.FTPPasswordSet {
		t.Fatalf("%+v %v", l, err)
	}
	// Mot de passe FTPS : permis (FTP ouvert) alors que SSH/SFTP n'accepte que les clés ; écrit
	// dans le fichier de ProFTPD, haché ; jamais posé comme mot de passe Linux.
	f.run.Calls = nil
	if v, err := f.svc.SaveFTPPassword(ctx, f.site, "Mot-de-passe-FTPS-1"); err != nil || len(v) != 0 {
		t.Fatalf("FTPS : %v %v", v, err)
	}
	stdin, ok := ftpUsersStdin(f.run)
	if !ok || !strings.HasPrefix(stdin, "example ftp $2a$") || !strings.HasSuffix(stdin, " ftps .\n") || strings.Contains(stdin, "Mot-de-passe-FTPS") {
		t.Fatalf("fichier FTPS : %q", stdin)
	}
	if strings.Contains(strings.Join(rootCalls(f.run), "|"), "account password") {
		t.Fatal("mot de passe FTPS posé comme mot de passe Linux")
	}
	if l, _ := f.svc.SiteLogin(ctx, f.site.ID); !l.FTPPasswordSet || l.SSHKeys != key {
		t.Fatalf("après FTPS : %+v", l)
	}
	if v, _ := f.svc.SaveFTPPassword(ctx, f.site, ""); len(v["ftpPassword"]) == 0 {
		t.Fatal("mot de passe FTPS vide accepté")
	}
	// Mot de passe SSH/SFTP refusé tant que le site ne le permet pas ; permis : posé, et un mot de
	// passe FTPS identique refusé ensuite.
	if v, _ := f.svc.SaveSiteLogin(ctx, f.site, LoginInput{SSHKeys: key, Password: "Un-mot-de-passe-long"}); len(v["password"]) != 1 || v["password"][0] != MsgPasswordNotPermitted {
		t.Fatalf("mot de passe non permis : %v", v)
	}
	if err := f.svc.SetAccess(ctx, f.site, Access{SSH: true, SFTP: true, FTP: FTPModeFTPS, Password: true}); err != nil {
		t.Fatal(err)
	}
	f.run.Calls = nil
	if v, err := f.svc.SaveSiteLogin(ctx, f.site, LoginInput{SSHKeys: key, Password: "Un-mot-de-passe-long"}); err != nil || len(v) != 0 {
		t.Fatalf("mot de passe permis : %v %v", v, err)
	}
	// Mot de passe changé : les sessions ouvertes avec l'ancien sont coupées (G-263).
	if got := strings.Join(rootCalls(f.run), "|"); !strings.Contains(got, "account site-password example yes") || !strings.HasSuffix(got, "account password example|account site-logout example") {
		t.Fatalf("mot de passe SSH : %s", got)
	}
	if v, _ := f.svc.SaveFTPPassword(ctx, f.site, "Un-mot-de-passe-long"); len(v["ftpPassword"]) != 1 || v["ftpPassword"][0] != MsgSamePassword {
		t.Fatalf("FTPS identique au mot de passe SSH : %v", v)
	}
	// FTP fermé : son mot de passe est oublié, le fichier réécrit sans lui ; SSH/SFTP reste.
	f.run.Calls = nil
	if err := f.svc.SetAccess(ctx, f.site, Access{SSH: true, SFTP: true, FTP: FTPModeOff, Password: true}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rootCalls(f.run), "|"); !strings.Contains(got, "account site-ftp example off|account site-password example yes|account site-login example shell") {
		t.Fatalf("FTP fermé : %s", got)
	}
	if stdin, ok := ftpUsersStdin(f.run); !ok || stdin != "" {
		t.Fatalf("fichier FTPS après fermeture : %q %v", stdin, ok)
	}
	// Mot de passe FTPS gardé en base (G-247 : il revient à la réouverture), mais plus écrit.
	if l, _ := f.svc.SiteLogin(ctx, f.site.ID); !l.FTPPasswordSet || !l.PasswordSet {
		t.Fatalf("après fermeture du FTP : %+v", l)
	}
	// Tout fermé : mot de passe SSH/SFTP désactivé et oublié aussi (même demandé), tout mot de
	// passe refusé ; aucun refus pour compte sans clé, l'accès est fermé volontairement.
	if err := f.svc.SetAccess(ctx, f.site, Access{FTP: FTPModeOff, Password: true}); err != nil {
		t.Fatal(err)
	}
	if a, _ := f.svc.SiteAccess(ctx, f.site.ID); a.Password {
		t.Fatal("mot de passe gardé sans SSH/SFTP")
	}
	if l, _ := f.svc.SiteLogin(ctx, f.site.ID); l.PasswordSet {
		t.Fatal("mot de passe SSH/SFTP gardé alors que tout est fermé")
	}
	if v, _ := f.svc.SaveSiteLogin(ctx, f.site, LoginInput{SSHKeys: key, Password: "Un-mot-de-passe-long"}); len(v["password"]) != 1 || v["password"][0] != MsgLoginClosed {
		t.Fatalf("tout fermé : %v", v)
	}
	// Site dont la connexion n'a jamais été ouverte : ses interrupteurs ne l'ouvrent pas.
	site2 := *f.site
	site2.ID, site2.User = f.site.ID+1, "other"
	f.run.Calls = nil
	f.svc.SetAccess(ctx, &site2, Access{SSH: true, SFTP: true, FTP: FTPModeFTPS})
	if got := strings.Join(rootCalls(f.run), "|"); strings.Contains(got, "site-login other shell") || strings.Contains(got, "proftpd users") {
		t.Errorf("site jamais ouvert : %s", got)
	}
}

// Fichier des comptes FTPS : un nom par site ouvert, FTP ouvert et mot de passe FTPS posé ; les
// sites en FTP en clair sont marqués.
func TestSyncFTPUsers(t *testing.T) {
	f := setup(t)
	RecordLogin(ctx, f.db, f.site.ID, LoginInput{FTPPassword: "Mot-de-passe-FTPS-1"}, "2026-11-25 00:00:00")
	RecordLogin(ctx, f.db, f.site.ID+1, LoginInput{FTPPassword: "Mot-de-passe-FTPS-2"}, "2026-11-25 00:00:00")
	f.db.Exec(`UPDATE w3panel_site_access SET ftp = 'ftp' WHERE site_id = ?`, f.site.ID+1)
	if err := f.svc.SyncFTPUsers(ctx); err != nil {
		t.Fatal(err)
	}
	stdin, _ := ftpUsersStdin(f.run)
	lines := strings.Split(strings.TrimSpace(stdin), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "example ftp $2a$") || !strings.HasSuffix(lines[0], " ftps .") || !strings.HasPrefix(lines[1], "other ftp $2a$") || !strings.HasSuffix(lines[1], " ftp .") {
		t.Fatalf("liste : %q", stdin)
	}
	f.db.Exec(`UPDATE w3panel_site_access SET ftp = 'off' WHERE site_id = ?`, f.site.ID)
	f.svc.SyncFTPUsers(ctx)
	if stdin, _ := ftpUsersStdin(f.run); strings.Contains(stdin, "example ") || !strings.Contains(stdin, "other ") {
		t.Fatalf("FTP fermé pour un site : %q", stdin)
	}
}

// SSH/SFTP désactivé pour un site (demande de l'utilisateur du 25 nov. 2026) : son compte passe en
// /usr/sbin/nologin, même si sa connexion n'a jamais été ouverte ; réactivé : /bin/bash. Changer
// seulement le FTP ou le mot de passe ne touche pas l'interpréteur.
func TestSiteShellFollowsAccess(t *testing.T) {
	f := setup(t)
	shellCalls := func() string {
		var out []string
		for _, c := range rootCalls(f.run) {
			if strings.HasPrefix(c, "account site-shell") {
				out = append(out, c)
			}
		}
		return strings.Join(out, "|")
	}
	f.run.Calls = nil
	if err := f.svc.SetAccess(ctx, f.site, Access{FTP: FTPModeFTPS}); err != nil {
		t.Fatal(err)
	}
	if got := shellCalls(); got != "account site-shell example nologin" {
		t.Fatalf("désactivé : %s", got)
	}
	f.run.Calls = nil
	f.svc.SetAccess(ctx, f.site, Access{FTP: FTPModeOff})
	if got := shellCalls(); got != "" {
		t.Fatalf("FTP seul changé : %s", got)
	}
	f.run.Calls = nil
	f.svc.SetAccess(ctx, f.site, Access{SSH: true, SFTP: true, FTP: FTPModeOff})
	if got := shellCalls(); got != "account site-shell example bash" {
		t.Fatalf("réactivé : %s", got)
	}
}

// API N-02 : mots de passe de 72 octets au plus (tout ce que bcrypt lit), comptés en octets :
// 73 octets refusés sans aucune commande ni écriture ; 72 octets accentués (36 « é ») acceptés.
// Les hachages sont calculés avant toute commande (HashPasswords).
func TestPasswordLimitedTo72Bytes(t *testing.T) {
	f := setup(t)
	RecordLogin(ctx, f.db, f.site.ID, LoginInput{}, "2026-11-25 00:00:00")
	f.run.Calls = nil
	for _, pw := range []string{strings.Repeat("a", 73), strings.Repeat("é", 36) + "a"} {
		if v, err := f.svc.SaveFTPPassword(ctx, f.site, pw); err != nil || len(v["ftpPassword"]) == 0 {
			t.Fatalf("%d octets acceptés : %v %v", len(pw), v, err)
		}
		if v, err := f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "long", Password: pw}); err != nil || len(v["password"]) == 0 {
			t.Fatalf("compte FTPS, %d octets acceptés : %v %v", len(pw), v, err)
		}
	}
	if len(f.run.Calls) != 0 {
		t.Fatalf("commandes lancées pour un mot de passe refusé : %v", rootCalls(f.run))
	}
	if l, _ := f.svc.SiteLogin(ctx, f.site.ID); l.FTPPasswordSet {
		t.Fatal("mot de passe trop long enregistré")
	}
	if v, err := f.svc.SaveFTPPassword(ctx, f.site, strings.Repeat("é", 36)); err != nil || len(v) != 0 {
		t.Fatalf("72 octets refusés : %v %v", v, err)
	}
	if v := ValidatePassword(strings.Repeat("a", 73), true, 8); len(v) != 1 || v[0] != "This value is too long. It should have 72 characters or less." {
		t.Fatalf("message : %v", v)
	}
}

// HashPasswords : hachages calculés une fois, repris par RecordLogin (pas de second calcul) ;
// un mot de passe de plus de 72 octets est refusé par bcrypt avant toute commande.
func TestHashPasswordsBeforeCommands(t *testing.T) {
	in, err := LoginInput{Password: "Mot-de-passe-SSH-1", FTPPassword: "Mot-de-passe-FTPS-2"}.HashPasswords()
	if err != nil || bcrypt.CompareHashAndPassword([]byte(in.sshHash), []byte("Mot-de-passe-SSH-1")) != nil || bcrypt.CompareHashAndPassword([]byte(in.ftpHash), []byte("Mot-de-passe-FTPS-2")) != nil {
		t.Fatalf("%+v %v", in, err)
	}
	again, _ := in.HashPasswords()
	if again.sshHash != in.sshHash || again.ftpHash != in.ftpHash {
		t.Fatal("hachages recalculés")
	}
	if _, err := (LoginInput{FTPPassword: strings.Repeat("a", 73)}).HashPasswords(); err == nil {
		t.Fatal("73 octets hachés")
	}
}

// G-263 (LP-AUDIT-157) : retirer une clé coupe les sessions du compte ; en ajouter une, ou
// réenregistrer les mêmes (commentaire changé), ne coupe rien.
func TestKeyRemovalEndsSessions(t *testing.T) {
	f := setup(t)
	k1, k2 := publicKey(t, "david@poste"), publicKey(t, "prestataire@portable")
	if v, err := f.svc.SaveSiteLogin(ctx, f.site, LoginInput{SSHKeys: k1}); err != nil || len(v) != 0 {
		t.Fatal(v, err)
	}
	logout := func() bool {
		return strings.Contains(strings.Join(rootCalls(f.run), "|"), "account site-logout example")
	}
	f.run.Calls = nil
	f.svc.SaveSiteLogin(ctx, f.site, LoginInput{SSHKeys: k1 + "\n" + k2})
	if logout() {
		t.Fatal("sessions coupées à l'ajout d'une clé")
	}
	f.run.Calls = nil
	f.svc.SaveSiteLogin(ctx, f.site, LoginInput{SSHKeys: strings.Replace(k1, "david@poste", "autre-commentaire", 1) + "\n" + k2})
	if logout() {
		t.Fatal("sessions coupées pour un commentaire changé")
	}
	f.run.Calls = nil
	f.svc.SaveSiteLogin(ctx, f.site, LoginInput{SSHKeys: k1})
	if !logout() {
		t.Fatal("clé retirée sans couper les sessions")
	}
	if keysRemoved("", k1) || !keysRemoved(k1+"\n"+k2, k2) || keysRemoved(k1, "from=\"10.0.0.1\" "+k1) {
		t.Fatal("comparaison des clés")
	}
}
