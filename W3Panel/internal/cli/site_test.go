package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/sitecreate"
	"w3panel/internal/siteops"
	"w3panel/internal/siteusers"
	"w3panel/internal/system"
)

func (h *harness) runSites(t *testing.T, c *sitecreate.Creator, args ...string) (int, string) {
	t.Helper()
	var out, errw bytes.Buffer
	e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: "root", Now: func() time.Time { return h.now },
		Registry: Registry(), AppName: "W3Panel CLI", Sites: c}
	return Run(ctx, e, args), out.String() + errw.String()
}

func TestSiteAdd(t *testing.T) {
	h := newHarness(t)
	fake := &system.Fake{}
	res := t.TempDir()
	for p, c := range map[string]string{"nginx/vhost_template/redirect": "server { {{redirect_server_name}} }\n", "etc/logrotate/template": "x"} {
		os.MkdirAll(filepath.Dir(filepath.Join(res, p)), 0o755)
		os.WriteFile(filepath.Join(res, p), []byte(c), 0o644)
	}
	phpRoot := t.TempDir()
	os.MkdirAll(filepath.Join(phpRoot, "8.3", "fpm", "pool.d"), 0o755)
	for _, n := range []string{"Static", "Nodejs"} {
		h.db.Exec(`INSERT INTO vhost_template (created_at, updated_at, name, template, type) VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'server { {{server_name}} }', 1)`, n)
	}
	c := &sitecreate.Creator{Ops: &siteops.Ops{DB: h.db, Run: fake, VhostDir: t.TempDir(), PHPRoot: phpRoot, Now: func() time.Time { return h.now }, Cipher: testCipher()},
		ResourcesDir: res, BinDir: t.TempDir(), KeyBits: 1024, LookupUser: func(n string) bool { return n == "root" || n == "sysuser" }}

	// --siteUser obligatoire, 6 à 12 caractères (G-341, G-357).
	if code, out := h.runSites(t, c, "site:add:static", "--domainName=a.com"); code != 1 || !strings.Contains(out, "siteUser") {
		t.Fatalf("compte absent : %d %q", code, out)
	}
	if code, out := h.runSites(t, c, "site:add:static", "--domainName=a.com", "--siteUser=abcdefghijklm"); code != 1 || out != "user: This value is too long. It should have 12 characters or less.\n" {
		t.Fatalf("compte de 13 caractères : %d %q", code, out)
	}
	if code, out := h.runSites(t, c, "site:add:static", "--domainName=a.com", "--siteUser=abcde"); code != 1 || out != "user: This value is too short. It should have 6 characters or more.\n" {
		t.Fatalf("compte de 5 caractères : %d %q", code, out)
	}
	if code, out := h.runSites(t, c, "site:add:php", "--domainName=a.com", "--phpVersion=8.3", "--vhostTemplate=Nope", "--siteUser=acomsite", "--siteUserPassword=password1"); code != 1 || out != "Vhost Template \"Nope\" does not exist.\n" {
		t.Fatalf("modèle inconnu : %d %q", code, out)
	}
	code, out := h.runSites(t, c, "site:add:nodejs", "--domainName=bad", "--nodejsVersion=99", "--appPort=x", "--siteUser=sysuser", "--siteUserPassword=short")
	// --siteUserPassword accepté et ignoré (G-216) : plus de violation sur ce champ.
	want := "domainName: This value is not valid.\nuser: This value already exists.\nnodejsVersion: This value is not valid.\nport: This value is not valid.\n"
	if code != 1 || out != want {
		t.Fatalf("violations : %d\n%s", code, out)
	}
	if len(fake.Calls) != 0 {
		t.Fatal("commandes lancées malgré les erreurs")
	}
	code, out = h.runSites(t, c, "site:add:static", "--domainName= WWW.Example.COM ", "--siteUser=exmplsite", "--siteUserPassword= password123 ")
	if code != 0 || out != "Site www.example.com has been added.\n" {
		t.Fatalf("création : %d %q", code, out)
	}
	var app string
	h.db.QueryRow(`SELECT application FROM site WHERE domain_name = 'www.example.com'`).Scan(&app)
	if app != "Static" {
		t.Fatalf("application : %q", app)
	}
	for _, call := range fake.Calls {
		if call.Name == "chpasswd" && string(call.Stdin) != "exmplsite:password123\n" {
			t.Fatalf("mot de passe non rogné : %q", call.Stdin)
		}
	}
	if code, out, _ := h.run("wpanel", "", false, "site:add:static"); code != 1 || out != "" {
		t.Fatalf("profil wpanel : %d %q", code, out)
	}
	// Mode d'écoute (G-214, AG-05) : valeur inconnue refusée avant tout ; sans --appPort,
	// socket Unix ; --appPort seul : mode port.
	if code, out := h.runSites(t, c, "site:add:nodejs", "--domainName=n.com", "--siteUser=ncomsite", "--nodejsVersion=22", "--appListen=tcp", "--siteUserPassword=password1"); code != 1 || out != "App Listen \"tcp\" is not valid: socket or port.\n" {
		t.Fatalf("mode inconnu : %d %q", code, out)
	}
	if code, out := h.runSites(t, c, "site:add:nodejs", "--domainName=n.com", "--siteUser=ncomsite", "--nodejsVersion=22", "--siteUserPassword=password1"); code != 0 {
		t.Fatalf("site en socket : %d %q", code, out)
	}
	if code, out := h.runSites(t, c, "site:add:nodejs", "--domainName=m.com", "--siteUser=mcomsite", "--nodejsVersion=22", "--appPort=3555", "--siteUserPassword=password1"); code != 0 {
		t.Fatalf("site en mode port : %d %q", code, out)
	}
	got := map[string]string{}
	rows, _ := h.db.Query(`SELECT s.domain_name, n.app_socket || '/' || n.port FROM site s JOIN nodejs_settings n ON n.site_id = s.id`)
	for rows.Next() {
		var d, v string
		rows.Scan(&d, &v)
		got[d] = v
	}
	rows.Close()
	if got["n.com"] != "1/0" || got["m.com"] != "0/3555" {
		t.Fatalf("modes : %v", got)
	}
	// --sshKey (G-241) : clé publique du compte du site, le seul à se connecter. Invalide :
	// refusée, rien de lancé ; valide : écrite par root, connexion ouverte et enregistrée.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " david@poste"
	fake.Calls = nil
	if code, out := h.runSites(t, c, "site:add:static", "--domainName=k.com", "--siteUser=kcomsite", "--sshKey=pas une clé"); code != 1 || !strings.HasPrefix(out, "sshKeys: ") || len(fake.Calls) != 0 {
		t.Fatalf("clé invalide : %d %q", code, out)
	}
	if code, out := h.runSites(t, c, "site:add:static", "--domainName=k.com", "--siteUser=kcomsite", "--sshKey="+key); code != 0 || out != "Site k.com has been added.\n" {
		t.Fatalf("site avec clé : %d %q", code, out)
	}
	var login []string
	for _, call := range fake.Calls {
		if l := strings.Join(call.Args, " "); call.Program == system.ProgRoot && (strings.Contains(l, "w3panel-keys") || strings.Contains(l, "site-login") || strings.HasPrefix(l, "sshd ")) {
			login = append(login, l)
			if strings.Contains(l, "w3panel-keys") && string(call.Stdin) != key+"\n" {
				t.Fatalf("clé écrite : %q", call.Stdin)
			}
		}
	}
	if got := strings.Join(login, "|"); got != "file write /etc/ssh/w3panel-keys/kcomsite|account site-login kcomsite shell|sshd check-site kcomsite shell" {
		t.Fatalf("connexion : %s", got)
	}
	var keys string
	h.db.QueryRow(`SELECT l.ssh_keys FROM w3panel_site_login l JOIN site s ON s.id = l.site_id WHERE s.domain_name = 'k.com'`).Scan(&keys)
	if keys != key {
		t.Fatalf("clés enregistrées : %q", keys)
	}
	// SSH et SFTP fermés pour les nouveaux sites : la clé est gardée, le compte reste refusé, et
	// la commande le dit (vu sur VM : rien ne l'annonçait).
	if err := (&siteusers.Service{DB: h.db, Run: fake}).SaveDefaultSiteAccess(ctx, siteusers.Access{FTP: siteusers.FTPModeOff}); err != nil {
		t.Fatal(err)
	}
	fake.Calls = nil
	code, out = h.runSites(t, c, "site:add:static", "--domainName=f.com", "--siteUser=fcomsite", "--sshKey="+key)
	if code != 0 || !strings.HasPrefix(out, "Site f.com has been added.\n") || !strings.Contains(out, "SSH and SFTP are closed for new sites") {
		t.Fatalf("site fermé : %d %q", code, out)
	}
	for _, call := range fake.Calls {
		if l := strings.Join(call.Args, " "); strings.Contains(l, "site-login") && l != "account site-login fcomsite off" {
			t.Fatalf("connexion ouverte malgré les accès fermés : %s", l)
		}
	}
}

// Contrôle quotidien de nginx (G-218, L26) : configuration valide, rien ; invalide, une
// notification critique avec le message de nginx (une seule tant qu'elle n'est pas lue) et
// code 1.
func TestNginxConfigCheck(t *testing.T) {
	h := newHarness(t)
	fake := &system.Fake{}
	run := func() (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: "wpanel", Now: func() time.Time { return h.now },
			Registry: Registry(), AppName: "W3Panel CLI", Ops: &siteops.Ops{DB: h.db, Run: fake, Now: func() time.Time { return h.now }}}
		return Run(ctx, e, []string{"nginx:config:check"}), out.String() + errw.String()
	}
	count := func() (n int) {
		h.db.QueryRow(`SELECT COUNT(*) FROM notification WHERE subject = ? AND severity = 3`, NginxInvalidSubject).Scan(&n)
		return n
	}
	if code, out := run(); code != 0 || out != "" || count() != 0 {
		t.Fatalf("configuration valide : %d %q, %d notification(s)", code, out, count())
	}
	fake.Responses = map[string]system.FakeResponse{system.NginxTest().Name: {Err: &system.Error{Name: system.NginxTest().Name, Code: 1,
		Stderr: "nginx: [emerg] host not found in upstream \"app.example.org\" in /etc/nginx/sites-enabled/x.conf:39\n"}}}
	code, out := run()
	var msg string
	h.db.QueryRow(`SELECT message FROM notification WHERE subject = ?`, NginxInvalidSubject).Scan(&msg)
	if code != 1 || count() != 1 || !strings.Contains(msg, "host not found in upstream") || !strings.Contains(out, "nginx -t fails") {
		t.Fatalf("configuration invalide : %d %q, message %q", code, out, msg)
	}
	if run(); count() != 1 {
		t.Fatalf("notification répétée : %d", count())
	}
}

// LP-AUDIT-145, LP-AUDIT-153 : passe de nuit des comptes FTPS. Fichier réécrit depuis la base,
// comptes non écrits listés (code 0) ; écriture en échec : code 1.
func TestFTPSUsersSync(t *testing.T) {
	h := newHarness(t)
	fake := &system.Fake{}
	run := func() (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: "wpanel", Now: func() time.Time { return h.now },
			Registry: Registry(), AppName: "W3Panel CLI", Ops: &siteops.Ops{DB: h.db, Run: fake, Now: func() time.Time { return h.now }}}
		return Run(ctx, e, []string{"ftps:users:sync"}), out.String() + errw.String()
	}
	fake.Responses = map[string]system.FakeResponse{"comptes FTPS des sites": {Result: system.Result{Stdout: []byte("ignoré vieux.ftp : compte du site absent\nignoré a.photos : dossier introuvable\n")}}}
	code, out := run()
	if code != 0 || out != "FTPS account a.photos not written: dossier introuvable.\nFTPS account vieux.ftp not written: compte du site absent.\nFTPS accounts of ProFTPD written.\n" {
		t.Fatalf("synchronisation : %d %q", code, out)
	}
	if n := len(fake.Calls); n != 1 || strings.Join(fake.Calls[0].Args, " ") != "proftpd users" {
		t.Fatalf("commandes : %+v", fake.Calls)
	}
	fake.Responses = map[string]system.FakeResponse{"comptes FTPS des sites": {Err: errors.New("w3panel-root : échec")}}
	if code, out := run(); code != 1 || !strings.Contains(out, "échec") {
		t.Fatalf("écriture en échec : %d %q", code, out)
	}
}
