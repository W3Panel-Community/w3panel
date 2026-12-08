package siteusers

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"w3panel/internal/site"

	"golang.org/x/crypto/ssh"

	"os"
	"path/filepath"
	"w3panel/internal/rootop"
	"w3panel/internal/system"
)

// Comptes SFTP et réglages des comptes des sites (G-130).

// edKey : ligne authorized_keys d'une clé Ed25519 neuve.
func edKey(t *testing.T) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " bob@poste"
}

// setSetting écrit un réglage dans la table config.
func setSetting(t *testing.T, f *fixture, key, value string) {
	t.Helper()
	if _, err := f.db.Exec(`INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, key, value); err != nil {
		t.Fatal(err)
	}
}

// rootCalls : appels de w3panel-root (domaine et arguments), dans l'ordre.
func rootCalls(run *system.Fake) []string {
	var out []string
	for _, c := range run.Snapshot() {
		if c.Program == system.ProgRoot {
			out = append(out, strings.Join(c.Args, " "))
		}
	}
	return out
}

// stdinOf : entrée de l'appel de w3panel-root aux arguments donnés.
func stdinOf(run *system.Fake, args string) (string, bool) {
	for _, c := range run.Snapshot() {
		if c.Program == system.ProgRoot && strings.Join(c.Args, " ") == args {
			return string(c.Stdin), true
		}
	}
	return "", false
}

func TestSettingsDefaultsAndBounds(t *testing.T) {
	f := setup(t)
	st, err := f.svc.Settings(ctx)
	if err != nil || st != (Settings{MinPasswordLength: 12}) {
		t.Fatalf("défauts : %+v %v", st, err)
	}
	// Valeurs hors bornes ou illisibles en base : celles par défaut.
	for _, bad := range []string{"5", "33", "x", "", "-1", "12a"} {
		setSetting(t, f, ConfigMinPasswordLength, bad)
		if st, _ := f.svc.Settings(ctx); st != DefaultSettings() {
			t.Errorf("%q : %+v", bad, st)
		}
	}
	setSetting(t, f, "site_users_min_name_length", "32") // G-272 : plus lu
	setSetting(t, f, ConfigMinPasswordLength, "32")
	if st, _ := f.svc.Settings(ctx); st != (Settings{MinPasswordLength: 32}) {
		t.Errorf("bornes hautes : %+v", st)
	}
	// Formulaire : nombres dans les bornes seulement ; « 03 » vaut 3, « 3.0 » ou « 8 car. » non
	// (L247 : une valeur non numérique ne devient jamais 0).
	if st, v := ParseSettings(" 20 "); len(v) != 0 || st != (Settings{MinPasswordLength: 20}) {
		t.Errorf("valeur valable : %+v %v", st, v)
	}
	for _, tc := range []string{"11", "33", "", "douze", "12.0", "0x10"} {
		if _, v := ParseSettings(tc); len(v) == 0 {
			t.Errorf("%q accepté", tc)
		}
	}
}

// La longueur réglée vaut pour les mots de passe des comptes SSH, SFTP et FTP (création et
// changement) ; maximum du mot de passe : 72.
func TestLengthsFromSettings(t *testing.T) {
	f := setup(t)
	f.run.Responses = map[string]system.FakeResponse{"realpath": {Result: system.Result{Stdout: []byte("/home/example/htdocs\n")}}}
	setSetting(t, f, ConfigMinPasswordLength, "20")
	f.db.Exec(`UPDATE w3panel_site_access SET password = 1`) // mot de passe permis pour le site (G-244)
	key := edKey(t)
	for _, kind := range Kinds {
		in := Input{UserName: "short-nm-" + kind, Password: strings.Repeat("p", 19), HomeDirectory: "/home/example/htdocs", SSHKeys: key}
		v, err := f.svc.Create(ctx, kind, f.site, in)
		if err != nil || len(v["password"]) == 0 {
			t.Errorf("%s : mot de passe de 19 accepté : %v %v", kind, v, err)
		}
		in = Input{UserName: "long-enough-" + kind, Password: strings.Repeat("p", MaxPasswordLength+1), HomeDirectory: "/home/example/htdocs", SSHKeys: key}
		if v, _ := f.svc.Create(ctx, kind, f.site, in); len(v["password"]) == 0 || len(v["userName"]) != 0 {
			t.Errorf("%s : mot de passe de 73 : %v", kind, v)
		}
		in.Password = strings.Repeat("p", MaxPasswordLength) // 72 octets, limite de bcrypt (API N-02)
		if v, err := f.svc.Create(ctx, kind, f.site, in); len(v) != 0 || err != nil {
			t.Errorf("%s : nom de %d et mot de passe de 72 refusés : %v %v", kind, len(in.UserName), v, err)
		}
	}
	// Changement de mot de passe d'un compte existant : même longueur minimale.
	a, err := f.svc.Get(ctx, FTP, f.site, "long-enough-ftp")
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := f.svc.Update(ctx, FTP, f.site, a, Input{Password: strings.Repeat("p", 19), HomeDirectory: "/home/example/htdocs"}); len(v["password"]) == 0 {
		t.Error("changement de mot de passe : 19 caractères acceptés")
	}
}

// Mot de passe SFTP interdit (défaut) : clé exigée, aucun mot de passe posé ; le compte n'est
// créé que si sshd l'enferme, et ses clés sont écrites par w3panel-root.
func TestCreateSFTPKeyOnly(t *testing.T) {
	f := setup(t)
	if v, err := f.svc.Create(ctx, SFTP, f.site, Input{UserName: "bob-sftp", Password: "a-good-password-1"}); err != nil || len(v["sshKeys"]) != 1 || v["sshKeys"][0] != MsgKeyRequired {
		t.Fatalf("sans clé : %v %v", v, err)
	}
	if v, _ := f.svc.Create(ctx, SFTP, f.site, Input{UserName: "bob-sftp", SSHKeys: `command="id" ` + edKey(t)}); len(v["sshKeys"]) == 0 || v["sshKeys"][0] != MsgSSHKeyOptions {
		t.Fatalf("clé avec option : %v", v)
	}
	if len(f.run.Calls) != 0 {
		t.Fatalf("commandes lancées malgré les refus : %v", f.run.Names())
	}
	key := edKey(t)
	v, err := f.svc.Create(ctx, SFTP, f.site, Input{UserName: " Bob-SFTP ", Password: "ignored-password-1", SSHKeys: "\r\n" + key + "\r\n\r\n"})
	if err != nil || len(v) != 0 {
		t.Fatalf("création : %v %v", v, err)
	}
	want := []string{"account add-sftp bob-sftp example", "sshd check bob-sftp", "file write " + rootop.SFTPKeysDir + "/bob-sftp"}
	got := rootCalls(f.run)
	if len(got) < 3 || strings.Join(got[:3], "|") != strings.Join(want, "|") {
		t.Fatalf("appels : %v", got)
	}
	if keys, _ := stdinOf(f.run, "file write "+rootop.SFTPKeysDir+"/bob-sftp"); keys != key+"\n" {
		t.Fatalf("clés écrites : %q", keys)
	}
	if len(rootOps(f.run, "password")) != 0 {
		t.Fatal("mot de passe posé alors qu'il n'est pas permis")
	}
	if err := rootop.CheckAuthorizedKeys([]byte(key + "\n")); err != nil {
		t.Fatalf("clés refusées par w3panel-root : %v", err)
	}
	var keys string
	var pwSet bool
	f.db.QueryRow(`SELECT ssh_keys, password_set FROM w3panel_sftp_user WHERE user_name = 'bob-sftp'`).Scan(&keys, &pwSet)
	if keys != key || pwSet {
		t.Fatalf("base : %q %v", keys, pwSet)
	}
	// Nom déjà pris par un compte SFTP : refusé aussi pour les autres types.
	for _, kind := range Kinds {
		if msgs, _ := f.svc.ValidateUserName(ctx, "bob-sftp"); len(msgs) != 1 || msgs[0] != MsgExists {
			t.Errorf("%s : nom d'un compte SFTP accepté : %v", kind, msgs)
		}
	}
	// Suppression : sessions coupées, compte retiré sans son dossier (celui du site), clés retirées.
	a, err := f.svc.Get(ctx, SFTP, f.site, "bob-sftp")
	if err != nil || a.SSHKeys != key {
		t.Fatalf("lecture : %+v %v", a, err)
	}
	f.run.Calls = nil
	if err := f.svc.Delete(ctx, SFTP, a); err != nil {
		t.Fatal(err)
	}
	if got := rootCalls(f.run); strings.Join(got, "|") != "account kill bob-sftp|account delete bob-sftp|file remove "+rootop.SFTPKeysDir+"/bob-sftp" {
		t.Fatalf("suppression : %v", got)
	}
}

// sshd n'enferme pas le compte (bloc Match non lu) : compte et clés retirés, rien en base.
func TestCreateSFTPRefusedBySSHD(t *testing.T) {
	f := setup(t)
	f.run.Responses = map[string]system.FakeResponse{"sshd -T bob-sftp": {Err: errors.New("refusé : sshd n'applique pas l'enfermement SFTP")}}
	if _, err := f.svc.Create(ctx, SFTP, f.site, Input{UserName: "bob-sftp", SSHKeys: edKey(t)}); err == nil {
		t.Fatal("compte créé sans enfermement")
	}
	got := rootCalls(f.run)
	if strings.Join(got, "|") != "account add-sftp bob-sftp example|sshd check bob-sftp|account delete bob-sftp|file remove "+rootop.SFTPKeysDir+"/bob-sftp" {
		t.Fatalf("appels : %v", got)
	}
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM w3panel_sftp_user`).Scan(&n)
	if n != 0 {
		t.Fatal("compte enregistré")
	}
}

// Mot de passe permis par le site (G-244) : clé ou mot de passe (au moins l'un des deux) ; le
// compte SFTP entre dans le groupe du mot de passe de sshd.
func TestCreateSFTPWithPassword(t *testing.T) {
	f := setup(t)
	f.db.Exec(`UPDATE w3panel_site_access SET password = 1`)
	if v, _ := f.svc.Create(ctx, SFTP, f.site, Input{UserName: "bob-sftp"}); len(v["sshKeys"]) != 1 || v["sshKeys"][0] != MsgKeyOrPassword {
		t.Fatalf("ni clé ni mot de passe : %v", v)
	}
	if v, err := f.svc.Create(ctx, SFTP, f.site, Input{UserName: "bob-sftp", Password: "a-good-password-1"}); err != nil || len(v) != 0 {
		t.Fatalf("mot de passe seul : %v %v", v, err)
	}
	if pw, ok := stdinOf(f.run, "account password bob-sftp"); !ok || pw != "bob-sftp:a-good-password-1\n" {
		t.Fatalf("mot de passe : %q %v", pw, ok)
	}
	if !strings.Contains(strings.Join(rootCalls(f.run), "|"), "account site-password bob-sftp yes") {
		t.Fatalf("groupe du mot de passe : %v", rootCalls(f.run))
	}
	a, _ := f.svc.Get(ctx, SFTP, f.site, "bob-sftp")
	if !a.PasswordSet || a.SSHKeys != "" {
		t.Fatalf("compte : %+v", a)
	}
	// Modification : clés retirées, le mot de passe déjà posé suffit.
	if v, err := f.svc.Update(ctx, SFTP, f.site, a, Input{}); err != nil || len(v) != 0 {
		t.Fatalf("modification sans clé : %v %v", v, err)
	}
	// Le mot de passe redevient interdit pour le site : une clé est exigée à la modification.
	f.db.Exec(`UPDATE w3panel_site_access SET password = 0`)
	if v, _ := f.svc.Update(ctx, SFTP, f.site, a, Input{Password: "another-password-1"}); len(v["sshKeys"]) != 1 || v["sshKeys"][0] != MsgKeyRequired {
		t.Fatalf("mot de passe interdit, sans clé : %v", v)
	}
}

// Réglages (G-244) : longueurs seules ; sshd n'est pas touché.
func TestSaveSettings(t *testing.T) {
	f := setup(t)
	if err := f.svc.SaveSettings(ctx, Settings{MinPasswordLength: 16}); err != nil {
		t.Fatal(err)
	}
	if len(f.run.Calls) != 0 {
		t.Fatalf("commande lancée : %v", f.run.Names())
	}
	if st, _ := f.svc.Settings(ctx); st != (Settings{MinPasswordLength: 16}) {
		t.Fatalf("enregistré : %+v", st)
	}
}

// Mot de passe SSH/SFTP par site (G-244) : le retirer s'applique même si des comptes du site
// n'ont pas de clé (demande de l'utilisateur du 25 nov. 2026 : ils perdent la connexion) ;
// KeylessAccounts les nomme (comptes SFTP d'avant, compte du site). Les comptes SFTP d'avant
// quittent le groupe du mot de passe de sshd, le compte du site aussi.
func TestSitePasswordAccess(t *testing.T) {
	f := setup(t)
	f.db.Exec(`UPDATE w3panel_site_access SET password = 1`)
	f.db.Exec(`INSERT INTO w3panel_sftp_user (site_id, created_at, updated_at, user_name, ssh_keys, password_set) VALUES (?, '2024-01-01', '2024-01-01', 'pw-only', NULL, 1)`, f.site.ID)
	f.db.Exec(`INSERT INTO w3panel_sftp_user (site_id, created_at, updated_at, user_name, ssh_keys, password_set) VALUES (?, '2024-01-01', '2024-01-01', 'blank-keys', '  ', 1)`, f.site.ID)
	f.db.Exec(`INSERT INTO w3panel_sftp_user (site_id, created_at, updated_at, user_name, ssh_keys, password_set) VALUES (?, '2024-01-01', '2024-01-01', 'with-key', ?, 0)`, f.site.ID, edKey(t))
	// Compte d'un autre site sans clé : sans effet sur celui-ci.
	f.db.Exec(`INSERT INTO w3panel_sftp_user (site_id, created_at, updated_at, user_name, ssh_keys, password_set) VALUES (?, '2024-01-01', '2024-01-01', 'other-pw', NULL, 1)`, f.site.ID+1)
	RecordLogin(ctx, f.db, f.site.ID, LoginInput{Password: "Un-mot-de-passe-long"}, "2026-11-25 00:00:00")
	if names, err := f.svc.KeylessAccounts(ctx, f.site.ID); err != nil || strings.Join(names, ",") != "blank-keys,example,pw-only" {
		t.Fatalf("comptes sans clé : %v %v", names, err)
	}
	off := Access{SSH: true, SFTP: true, FTP: FTPModeFTPS}
	f.run.Calls = nil
	if err := f.svc.SetAccess(ctx, f.site, off); err != nil {
		t.Fatalf("retrait avec des comptes sans clé : %v", err)
	}
	if a, _ := f.svc.SiteAccess(ctx, f.site.ID); a.Password {
		t.Fatal("mot de passe encore permis")
	}
	got := strings.Join(rootCalls(f.run), "|")
	for _, want := range []string{"account site-password blank-keys no", "account site-password pw-only no", "account site-password with-key no", "account site-password example no"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q absent : %s", want, got)
		}
	}
	if l, _ := f.svc.SiteLogin(ctx, f.site.ID); l.PasswordSet {
		t.Fatal("mot de passe SSH/SFTP du compte du site gardé alors que le site ne le permet plus")
	}
}

// Fichier de sshd posé par w3panel-root (qui le contrôle par sshd -t et remet l'ancien s'il est
// refusé, G-244) : sshd rechargé seulement s'il est accepté.
func TestApplySSHD(t *testing.T) {
	f := setup(t)
	if err := f.svc.ApplySSHD(ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rootCalls(f.run), "|"); got != "file mkdir "+rootop.SFTPKeysDir+"|sshd config|service try-reload ssh" {
		t.Fatalf("appels : %s", got)
	}
	f.run.Calls = nil
	f.run.Responses = map[string]system.FakeResponse{"configuration SFTP de sshd": {Err: errors.New("configuration refusée par sshd -t")}}
	if err := f.svc.ApplySSHD(ctx); err == nil {
		t.Fatal("refus ignoré")
	}
	if got := strings.Join(rootCalls(f.run), "|"); strings.Contains(got, "try-reload") {
		t.Fatalf("sshd rechargé malgré le refus : %s", got)
	}
}

// FTPS (G-187) et accès par site (G-188) : fermer un type bloque ses comptes, le rouvrir les
// débloque ; FTP en clair : comptes FTP dans le groupe dédié, configuration de ProFTPD mixte tant
// qu'un site l'est, stricte sinon, réécrite seulement si le module TLS est installé ; création
// d'un type fermé refusée avant toute commande ; un site sans réglage n'a que FTPS.
func TestSiteAccess(t *testing.T) {
	f := setup(t)
	root := t.TempDir()
	f.svc.FSRoot = root
	f.db.Exec(`INSERT INTO ssh_user (site_id, created_at, updated_at, user_name) VALUES (?, '2024-01-01', '2024-01-01', 'bob-ssh')`, f.site.ID)
	f.db.Exec(`INSERT INTO ftp_user (site_id, created_at, updated_at, user_name, home_directory) VALUES (?, '2024-01-01', '2024-01-01', 'bob-ftp', '/home/example/htdocs')`, f.site.ID)
	calls := func() string { s := strings.Join(rootCalls(f.run), "|"); f.run.Calls = nil; return s }

	// Valeur refusée : rien de lancé ni d'enregistré.
	if err := f.svc.SetAccess(ctx, f.site, Access{SSH: true, FTP: "sftp"}); err == nil || calls() != "" {
		t.Fatal("mode FTP inconnu accepté")
	}
	// Sans module TLS : SSH fermé et FTP en clair ; compte SSH bloqué puis ses processus arrêtés
	// (sessions ouvertes coupées, AG-02), compte FTP dans le groupe ; ProFTPD pas touché.
	if err := f.svc.SetAccess(ctx, f.site, Access{SFTP: true, FTP: FTPModePlain}); err != nil {
		t.Fatal(err)
	}
	if got := calls(); got != "account lock bob-ssh|account kill bob-ssh|account ftp-plain bob-ftp yes" {
		t.Fatalf("fermeture : %s", got)
	}
	if a, _ := f.svc.SiteAccess(ctx, f.site.ID); a != (Access{SFTP: true, FTP: FTPModePlain}) {
		t.Fatalf("accès : %+v", a)
	}
	// Création d'un compte SSH : refusée avant toute commande ; compte FTP : rejoint le groupe.
	var disabled *ErrTypeDisabled
	if _, err := f.svc.Create(ctx, SSH, f.site, Input{UserName: "new-ssh", Password: "Un-mot-de-passe-long"}); !errors.As(err, &disabled) || disabled.Kind != SSH || calls() != "" {
		t.Fatalf("création SSH fermée : %v", err)
	}
	if v, err := f.svc.Create(ctx, FTP, f.site, Input{UserName: "new-ftp", Password: "Un-mot-de-passe-long", HomeDirectory: "/home/example/htdocs"}); err != nil || len(v) > 0 {
		t.Fatalf("création FTP : %v %v", err, v)
	}
	if got := calls(); !strings.Contains(got, "account ftp-plain new-ftp yes") {
		t.Fatalf("compte FTP créé hors du groupe : %s", got)
	}
	// Module présent : mode mixte tant qu'un site est en clair, strict ensuite.
	os.MkdirAll(filepath.Dir(root+rootop.FTPSModule), 0o755)
	os.WriteFile(root+rootop.FTPSModule, nil, 0o644)
	if _, err := f.svc.ApplyFTPS(ctx); err != nil || calls() != "proftpd tls off" {
		t.Fatal("mode mixte non appliqué")
	}
	if err := f.svc.SetAccess(ctx, f.site, Access{SSH: true, SFTP: true, FTP: FTPModeFTPS}); err != nil {
		t.Fatal(err)
	}
	if got := calls(); got != "account unlock bob-ssh|account ftp-plain bob-ftp no|account ftp-plain new-ftp no|proftpd tls on" {
		t.Fatalf("réouverture : %s", got)
	}
	// FTP fermé : comptes FTP bloqués et leurs sessions coupées, ProFTPD pas touché (ni en clair avant, ni après).
	if err := f.svc.SetAccess(ctx, f.site, Access{SSH: true, SFTP: true, FTP: FTPModeOff}); err != nil {
		t.Fatal(err)
	}
	if got := calls(); got != "account lock bob-ftp|account kill bob-ftp|account lock new-ftp|account kill new-ftp" {
		t.Fatalf("FTP fermé : %s", got)
	}
	// Site sans réglage : SSH et SFTP ouverts, pour le compte du site, FTP fermé (G-241 ; FTPS
	// seulement jusqu'à G-240).
	other, _ := site.Repo{DB: f.db}.ByDomain(ctx, "other.org")
	f.db.Exec(`DELETE FROM w3panel_site_access WHERE site_id = ?`, other.ID)
	if a, _ := f.svc.SiteAccess(ctx, other.ID); a != DefaultAccess() || !a.Allows(SSH) || !a.Allows(SFTP) || a.Allows(FTP) {
		t.Fatalf("défaut : %+v", a)
	}
	// État lu sur la machine : strict, mixte.
	os.MkdirAll(filepath.Dir(root+rootop.FTPSConfigFile), 0o755)
	tpl, err := os.ReadFile("../../resources/etc/proftpd/w3panel-tls.conf")
	if err != nil {
		t.Fatal(err)
	}
	strictConf, _ := rootop.RenderFTPSConfig(tpl, true, false, false)
	mixedConf, _ := rootop.RenderFTPSConfig(tpl, false, false, false)
	os.WriteFile(root+rootop.FTPSConfigFile, strictConf, 0o644)
	if st := ReadFTPSState(root); !st.Module || !st.Configured || !st.Required || st.Mixed {
		t.Fatalf("état strict : %+v", st)
	}
	os.WriteFile(root+rootop.FTPSConfigFile, mixedConf, 0o644)
	if st := ReadFTPSState(root); !st.Configured || st.Required || !st.Mixed {
		t.Fatalf("état mixte : %+v", st)
	}
}

// Accès par défaut des nouveaux sites (demande du 22 nov. 2026) : réglable ; ne vaut que pour
// les sites à venir (ceux qui suivaient l'ancien défaut le gardent, sans commande lancée) ; un
// compte FTP créé sur un site en clair par le défaut fixe le réglage du site et passe ProFTPD en
// mode mixte.
func TestDefaultSiteAccess(t *testing.T) {
	f := setup(t)
	root := t.TempDir()
	f.svc.FSRoot = root
	if a, err := f.svc.DefaultSiteAccess(ctx); err != nil || a != DefaultAccess() {
		t.Fatalf("défaut d'usine : %+v %v", a, err)
	}
	// Le site other.org suit le défaut (pas de réglage propre).
	other, _ := site.Repo{DB: f.db}.ByDomain(ctx, "other.org")
	f.db.Exec(`DELETE FROM w3panel_site_access WHERE site_id = ?`, other.ID)
	if err := f.svc.SaveDefaultSiteAccess(ctx, Access{SSH: true, FTP: "sftp"}); err == nil {
		t.Fatal("mode FTP inconnu accepté")
	}
	if err := f.svc.SaveDefaultSiteAccess(ctx, Access{SFTP: true, FTP: FTPModePlain}); err != nil || len(rootCalls(f.run)) != 0 {
		t.Fatalf("enregistrement : %v %v", err, rootCalls(f.run))
	}
	if a, _ := f.svc.DefaultSiteAccess(ctx); a != (Access{SFTP: true, FTP: FTPModePlain}) {
		t.Fatalf("défaut relu : %+v", a)
	}
	if a, _ := f.svc.SiteAccess(ctx, other.ID); a != DefaultAccess() {
		t.Fatalf("site existant passé au nouveau défaut : %+v", a)
	}
	// Nouveau site : le nouveau défaut ; compte FTP : groupe du clair, réglage fixé, ProFTPD mixte.
	f.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'new.test', 'new.test', 'newsite', 0, 'x', 0, 0)`)
	fresh, _ := site.Repo{DB: f.db}.ByDomain(ctx, "new.test")
	if a, _ := f.svc.SiteAccess(ctx, fresh.ID); a != (Access{SFTP: true, FTP: FTPModePlain}) {
		t.Fatalf("nouveau site : %+v", a)
	}
	rows, _ := f.svc.AccessRows(ctx)
	for _, r := range rows {
		if r.Domain == "new.test" && r.Access != (Access{SFTP: true, FTP: FTPModePlain}) {
			t.Fatalf("tableau : %+v", r.Access)
		}
	}
	os.MkdirAll(filepath.Dir(root+rootop.FTPSModule), 0o755)
	os.WriteFile(root+rootop.FTPSModule, nil, 0o644)
	if v, err := f.svc.Create(ctx, FTP, fresh, Input{UserName: "fresh-ftp", Password: "Un-mot-de-passe-long", HomeDirectory: "/home/newsite/htdocs"}); err != nil || len(v) > 0 {
		t.Fatalf("création : %v %v", err, v)
	}
	if got := strings.Join(rootCalls(f.run), "|"); !strings.Contains(got, "account ftp-plain fresh-ftp yes") || !strings.HasSuffix(got, "proftpd tls off") {
		t.Fatalf("compte FTP sur un site en clair par défaut : %s", got)
	}
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_access WHERE site_id = ? AND ftp = 'ftp'`, fresh.ID).Scan(&n)
	if n != 1 {
		t.Fatal("réglage du site non fixé")
	}
}

// « wpanelctl site:ssh:deny », lancée à chaque mise à jour (G-195, puis G-241) : le compte de
// chaque site est remis dans l'état que la base décrit. Sans ligne de connexion (tous les sites
// créés avant G-241) : refusé, et sshd -T confirme le refus sur le premier. Un échec sur un
// site n'arrête pas les autres, et le contrôle n'est alors pas fait.
func TestDenySiteAccountsSSH(t *testing.T) {
	f := setup(t)
	f.run.Calls = nil
	n, err := f.svc.DenySiteAccountsSSH(ctx)
	got := strings.Join(rootCalls(f.run), "|")
	if err != nil || n != 2 || got != "account site-shell example bash|account site-ftp example off|account site-password example no|account site-login example off|account site-shell other bash|account site-ftp other off|account site-password other no|account site-login other off|sshd check-deny example|proftpd users" {
		t.Fatalf("site:ssh:deny : %d %v %s", n, err, got)
	}
	f.run.Calls = nil
	f.run.Responses = map[string]system.FakeResponse{"site-login example": {Err: errors.New("refusé")}}
	n, err = f.svc.DenySiteAccountsSSH(ctx)
	got = strings.Join(rootCalls(f.run), "|")
	if err == nil || !strings.Contains(err.Error(), "example") || n != 2 || got != "account site-shell example bash|account site-ftp example off|account site-password example no|account site-login example off|account site-shell other bash|account site-ftp other off|account site-password other no|account site-login other off|proftpd users" {
		t.Fatalf("échec d'un site : %d %v %s", n, err, got)
	}
	// Site dont la connexion est ouverte : la mise à jour la remet (clés, mode, contrôle par
	// sshd), et ne la referme pas ; l'autre site reste refusé.
	f.run.Responses = map[string]system.FakeResponse{}
	if _, err := f.db.Exec(`INSERT INTO w3panel_site_login (site_id, ssh_keys, password_set, updated_at) VALUES (?, 'ssh-ed25519 AAAA poste', 0, '2026-11-25 10:00:00')`, f.site.ID); err != nil {
		t.Fatal(err)
	}
	f.run.Calls = nil
	if n, err := f.svc.DenySiteAccountsSSH(ctx); err != nil || n != 2 {
		t.Fatalf("mise à jour : %d %v", n, err)
	}
	if got := strings.Join(rootCalls(f.run), "|"); got != "account site-shell example bash|file write /etc/ssh/w3panel-keys/example|account site-ftp example ftps|account site-password example no|account site-login example shell|sshd check-site example shell|account site-shell other bash|account site-ftp other off|account site-password other no|account site-login other off|sshd check-deny other|proftpd users" {
		t.Fatalf("mise à jour d'un site ouvert : %s", got)
	}
}
