package sitecreate

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/site"
	"w3panel/internal/siteusers"
	"w3panel/internal/system"
)

// Connexion du compte du site dès sa création (G-241, lot 2 de todo_compte-unique-par-site.md).

func testKey(t *testing.T) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " david@poste"
}

// loginCalls : appels de w3panel-root qui touchent la connexion du compte (clés, mode,
// contrôle de sshd, mot de passe), dans l'ordre.
func loginCalls(fake *system.Fake) string {
	var out []string
	for _, c := range fake.Snapshot() {
		if c.Program != system.ProgRoot {
			continue
		}
		line := strings.Join(c.Args, " ")
		if strings.Contains(line, "w3panel-keys") || strings.Contains(line, "site-login") || strings.HasPrefix(line, "sshd ") || strings.HasPrefix(line, "account password") {
			out = append(out, line)
		}
	}
	return strings.Join(out, "|")
}

// allowPasswords : mot de passe SSH/SFTP permis pour les nouveaux sites (G-244 : accès par
// défaut ; le réglage global n'existe plus).
func allowPasswords(t *testing.T, f fixture) {
	t.Helper()
	svc := &siteusers.Service{DB: f.db, Run: f.fake}
	a, err := svc.DefaultSiteAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a.Password = true
	if err := svc.SaveDefaultSiteAccess(ctx, a); err != nil {
		t.Fatal(err)
	}
}

func siteLogin(t *testing.T, f fixture, id int64) siteusers.SiteLogin {
	t.Helper()
	l, err := (&siteusers.Service{DB: f.db, Run: f.fake}).SiteLogin(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestValidateSiteLogin(t *testing.T) {
	f := setup(t)
	key := testKey(t)
	req := func(in siteusers.LoginInput) *Request {
		return &Request{Type: site.TypeStatic, DomainName: "login.dev", SiteUser: "loginsite", Login: in}
	}
	// Clé mise en forme par la validation ; rien : accepté.
	r := req(siteusers.LoginInput{SSHKeys: "\r\n " + key + " \r\n"})
	if v, err := f.c.Validate(ctx, r); err != nil || len(v) != 0 || r.Login.SSHKeys != key {
		t.Fatalf("%v %v %q", v, err, r.Login.SSHKeys)
	}
	if v, _ := f.c.Validate(ctx, req(siteusers.LoginInput{})); len(v) != 0 {
		t.Fatalf("sans clé : %v", v)
	}
	if v, _ := f.c.Validate(ctx, req(siteusers.LoginInput{SSHKeys: "pas une clé"})); len(v["sshKeys"]) == 0 {
		t.Fatal("clé invalide acceptée")
	}
	// Mot de passe SSH/SFTP : seulement si les nouveaux sites le permettent, à la longueur réglée.
	pw := siteusers.LoginInput{Password: "Un-mot-de-passe-long"}
	if v, _ := f.c.Validate(ctx, req(pw)); len(v["password"]) != 1 || v["password"][0] != siteusers.MsgPasswordNotPermitted {
		t.Fatalf("mot de passe non permis : %v", v)
	}
	allowPasswords(t, f)
	if v, _ := f.c.Validate(ctx, req(pw)); len(v) != 0 {
		t.Fatalf("mot de passe permis : %v", v)
	}
	if v, _ := f.c.Validate(ctx, req(siteusers.LoginInput{Password: "court"})); len(v["password"]) == 0 {
		t.Fatal("mot de passe court accepté")
	}
	// Mot de passe FTPS (G-244) : refusé tant que le FTP des nouveaux sites est fermé ; ouvert :
	// accepté, différent du mot de passe SSH/SFTP.
	if v, _ := f.c.Validate(ctx, req(siteusers.LoginInput{FTPPassword: "Mot-de-passe-FTPS-1"})); len(v["ftpPassword"]) != 1 || v["ftpPassword"][0] != siteusers.MsgFTPClosed {
		t.Fatalf("FTPS, FTP fermé : %v", v)
	}
	if err := (&siteusers.Service{DB: f.db, Run: f.fake}).SaveDefaultSiteAccess(ctx, siteusers.Access{SSH: true, SFTP: true, Password: true, FTP: siteusers.FTPModeFTPS}); err != nil {
		t.Fatal(err)
	}
	if v, _ := f.c.Validate(ctx, req(siteusers.LoginInput{Password: "Un-mot-de-passe-long", FTPPassword: "Mot-de-passe-FTPS-1"})); len(v) != 0 {
		t.Fatalf("deux mots de passe : %v", v)
	}
	if v, _ := f.c.Validate(ctx, req(siteusers.LoginInput{Password: "Un-mot-de-passe-long", FTPPassword: "Un-mot-de-passe-long"})); len(v["ftpPassword"]) != 1 || v["ftpPassword"][0] != siteusers.MsgSamePassword {
		t.Fatalf("mots de passe identiques : %v", v)
	}
	// SSH, SFTP et FTP fermés pour les nouveaux sites : le mot de passe ne serait pas posé, refusé ;
	// une clé reste acceptée (elle servira à l'ouverture).
	if err := (&siteusers.Service{DB: f.db, Run: f.fake}).SaveDefaultSiteAccess(ctx, siteusers.Access{FTP: siteusers.FTPModeOff}); err != nil {
		t.Fatal(err)
	}
	if v, _ := f.c.Validate(ctx, req(pw)); len(v["password"]) != 1 || v["password"][0] != siteusers.MsgLoginClosed {
		t.Fatalf("accès fermés : %v", v)
	}
	if v, _ := f.c.Validate(ctx, req(siteusers.LoginInput{SSHKeys: key})); len(v) != 0 {
		t.Fatalf("clé, accès fermés : %v", v)
	}
}

func TestCreateOpensSiteLogin(t *testing.T) {
	key := testKey(t)
	for name, c := range map[string]struct {
		access *siteusers.Access // nil : défaut d'usine (SSH et SFTP)
		in     siteusers.LoginInput
		want   string
	}{
		"défaut, clé et mot de passe": {nil, siteusers.LoginInput{SSHKeys: key, Password: "Un-mot-de-passe-long"},
			"file write /etc/ssh/w3panel-keys/loginsite|account site-login loginsite shell|sshd check-site loginsite shell|account password loginsite"},
		// Sans clé ni mot de passe : le compte est ouvert, son fichier de clés est vide, personne
		// ne s'y connecte tant qu'une clé n'est pas donnée dans la page du site.
		"défaut, rien": {nil, siteusers.LoginInput{},
			"file write /etc/ssh/w3panel-keys/loginsite|account site-login loginsite shell|sshd check-site loginsite shell"},
		// SSH et SFTP ne font qu'un accès (G-245) : SFTP seul ouvre aussi le shell.
		"SFTP seul": {&siteusers.Access{SFTP: true, FTP: siteusers.FTPModeOff}, siteusers.LoginInput{SSHKeys: key},
			"file write /etc/ssh/w3panel-keys/loginsite|account site-login loginsite shell|sshd check-site loginsite shell"},
		// SSH et SFTP fermés pour les nouveaux sites : compte refusé, clés gardées en base.
		"fermé": {&siteusers.Access{FTP: siteusers.FTPModeOff}, siteusers.LoginInput{SSHKeys: key}, "account site-login loginsite off"},
	} {
		f := setup(t)
		allowPasswords(t, f)
		if c.access != nil {
			if err := (&siteusers.Service{DB: f.db, Run: f.fake}).SaveDefaultSiteAccess(ctx, *c.access); err != nil {
				t.Fatal(err)
			}
		}
		r := &Request{Type: site.TypeStatic, DomainName: "login.dev", SiteUser: "loginsite", Login: c.in}
		if v, err := f.c.Validate(ctx, r); err != nil || len(v) > 0 {
			t.Fatalf("%s : %v %v", name, v, err)
		}
		id, err := f.c.Create(ctx, r)
		if err != nil {
			t.Fatalf("%s : %v", name, err)
		}
		if got := loginCalls(f.fake); got != c.want {
			t.Errorf("%s :\n  %s\n  attendu %s", name, got, c.want)
		}
		// Chaque site créé a sa ligne : clés, et mot de passe posé ou non.
		if l := siteLogin(t, f, id); !l.Enabled || l.SSHKeys != c.in.SSHKeys || l.PasswordSet != (c.in.Password != "") {
			t.Errorf("%s : %+v", name, l)
		}
		for _, call := range f.fake.Snapshot() {
			switch strings.Join(call.Args, " ") {
			case "file write /etc/ssh/w3panel-keys/loginsite":
				want := ""
				if c.in.SSHKeys != "" {
					want = c.in.SSHKeys + "\n"
				}
				if string(call.Stdin) != want {
					t.Errorf("%s : clés écrites %q", name, call.Stdin)
				}
			case "account password loginsite":
				if string(call.Stdin) != "loginsite:"+c.in.Password+"\n" {
					t.Errorf("%s : mot de passe %q", name, call.Stdin)
				}
			}
		}
	}
}

// G-244 : mot de passe FTPS donné à la création (FTP ouvert pour les nouveaux sites) : haché en
// base, fichier de ProFTPD réécrit après l'enregistrement, jamais posé comme mot de passe Linux.
func TestCreateWithFTPSPassword(t *testing.T) {
	f := setup(t)
	if err := (&siteusers.Service{DB: f.db, Run: f.fake}).SaveDefaultSiteAccess(ctx, siteusers.Access{SSH: true, SFTP: true, FTP: siteusers.FTPModeFTPS}); err != nil {
		t.Fatal(err)
	}
	r := &Request{Type: site.TypeStatic, DomainName: "login.dev", SiteUser: "loginsite", Login: siteusers.LoginInput{FTPPassword: "Mot-de-passe-FTPS-1"}}
	if v, err := f.c.Validate(ctx, r); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	id, err := f.c.Create(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	var stdin string
	for _, c := range f.fake.Snapshot() {
		switch strings.Join(c.Args, " ") {
		case "proftpd users":
			stdin = string(c.Stdin)
		case "account password loginsite":
			t.Fatal("mot de passe FTPS posé comme mot de passe Linux")
		}
	}
	if !strings.HasPrefix(stdin, "loginsite ftp $2a$") || !strings.HasSuffix(stdin, " ftps .\n") {
		t.Fatalf("fichier FTPS : %q", stdin)
	}
	if l := siteLogin(t, f, id); !l.FTPPasswordSet || l.PasswordSet {
		t.Fatalf("%+v", l)
	}
}

// sshd n'applique pas les règles du mode (sshd_config sans « Include ») : le compte aurait les
// réglages généraux de sshd. La création échoue et se défait : compte refermé, clés retirées,
// compte supprimé, rien en base.
func TestCreateRollsBackWhenSshdDoesNotApply(t *testing.T) {
	f := setup(t)
	f.fake.Responses["sshd -T loginsite"] = system.FakeResponse{Err: errors.New("sshd n'applique pas le bloc")}
	_, err := f.c.Create(ctx, &Request{Type: site.TypeStatic, DomainName: "login.dev", SiteUser: "loginsite", Login: siteusers.LoginInput{SSHKeys: testKey(t)}})
	if err == nil || !strings.Contains(err.Error(), "sshd n'applique pas") {
		t.Fatalf("erreur attendue de sshd : %v", err)
	}
	if got, want := loginCalls(f.fake), "file write /etc/ssh/w3panel-keys/loginsite|account site-login loginsite shell|sshd check-site loginsite shell|account site-login loginsite off|file remove /etc/ssh/w3panel-keys/loginsite"; got != want {
		t.Fatalf("%s\nattendu %s", got, want)
	}
	names := f.fake.Names()
	if n := len(names); names[n-2] != "userdel loginsite" || names[n-1] != "groupdel loginsite" {
		t.Fatalf("compte non supprimé : %v", names)
	}
	var n int
	f.db.QueryRow(`SELECT (SELECT COUNT(*) FROM site) + (SELECT COUNT(*) FROM w3panel_site_login)`).Scan(&n)
	if n != 0 {
		t.Fatal("site ou connexion enregistrés malgré l'échec")
	}
}

// LP-AUDIT-156 : fichier des comptes FTPS réécrit à chaque création, même sans mot de passe
// FTPS : une entrée restée d'un site supprimé (synchronisation finale ratée), qui pointerait vers
// l'UID repris par le nouveau compte, disparaît.
func TestCreateWithoutFTPSPasswordSyncsFTPUsers(t *testing.T) {
	f := setup(t)
	if _, err := f.c.Create(ctx, &Request{Type: site.TypeStatic, DomainName: "login.dev", SiteUser: "loginsite"}); err != nil {
		t.Fatal(err)
	}
	synced := false
	for _, c := range f.fake.Snapshot() {
		if strings.Join(c.Args, " ") == "proftpd users" {
			synced = true
			if strings.Contains(string(c.Stdin), "loginsite") {
				t.Fatalf("compte FTPS écrit sans mot de passe : %q", c.Stdin)
			}
		}
	}
	if !synced {
		t.Fatal("fichier des comptes FTPS pas réécrit à la création")
	}
}

// G-478 : un reverse proxy naît avec le FTP fermé, même si les nouveaux sites l'ouvrent ; SSH/SFTP
// suit le défaut ; un mot de passe FTPS est refusé. Un changement du défaut ne le rouvre pas.
func TestReverseProxyFTPClosed(t *testing.T) {
	f := setup(t)
	svc := &siteusers.Service{DB: f.db, Run: f.fake}
	def := siteusers.Access{SSH: true, SFTP: true, FTP: siteusers.FTPModeFTPS}
	if err := svc.SaveDefaultSiteAccess(ctx, def); err != nil {
		t.Fatal(err)
	}
	req := func(domain, user string) *Request {
		return &Request{Type: site.TypeReverseProxy, DomainName: domain, SiteUser: user, ReverseProxyURL: "http://127.0.0.1:8000"}
	}
	bad := req("bad.example.com", "badsite")
	bad.Login.FTPPassword = "Un-Mot-De-Passe-2027!"
	if v, err := f.c.Validate(ctx, bad); err != nil || len(v["ftpPassword"]) == 0 {
		t.Fatalf("mot de passe FTPS accepté : %v %v", v, err)
	}
	id, err := f.c.Create(ctx, req("rp.example.com", "rpsite"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.c.Create(ctx, &Request{Type: site.TypeStatic, DomainName: "st.example.com", SiteUser: "stsite"})
	if err != nil {
		t.Fatal(err)
	}
	def.FTP = siteusers.FTPModePlain
	if err := svc.SaveDefaultSiteAccess(ctx, def); err != nil {
		t.Fatal(err)
	}
	if a, err := svc.SiteAccess(ctx, id); err != nil || a != (siteusers.Access{SSH: true, SFTP: true, FTP: siteusers.FTPModeOff}) {
		t.Fatalf("reverse proxy : %+v %v", a, err)
	}
	if a, err := svc.SiteAccess(ctx, other); err != nil || a.FTP != siteusers.FTPModeFTPS {
		t.Fatalf("site statique : %+v %v", a, err)
	}
}
