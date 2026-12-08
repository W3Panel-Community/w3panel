package rootop

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Machine d'essai : root, un compte d'une personne avec sudo (image cloud), nginx, deux sites
// gérés (example et shop), un compte SSH et un compte FTP d'example, et un compte ordinaire
// oublié par la migration (legacy), hors du groupe w3panel-sites.
const testPasswd = `root:x:0:0:root:/root:/bin/bash
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
postgres:x:110:110::/var/lib/postgresql:/bin/bash
wpanel:x:998:998::/home/wpanel:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
example:x:1001:1001::/home/example:/bin/bash
shop:x:1002:1002::/home/shop:/bin/bash
bob-ssh:x:1003:1001::/home/bob-ssh:/bin/bash
bob-ftp:x:1004:1001::/home/example/htdocs:/bin/false
legacy:x:1005:1005::/home/legacy:/bin/bash
`

const testGroup = `root:x:0:
sudo:x:27:ubuntu
ftp-user:x:120:bob-ftp
w3panel-sites:x:121:example,shop,bob-ssh,bob-ftp
w3panel-site-owners:x:123:shop
w3panel-site-shell:x:124:
w3panel-site-sftp:x:125:
w3panel-ftp-plain:x:126:
w3panel-site-password:x:127:
w3panel-ftps:x:128:
w3panel-ftps-plain:x:129:
www-data:x:33:
wpanel:x:999:
ubuntu:x:1000:
example:x:1001:www-data
shop:x:1002:www-data
legacy:x:1005:www-data
team:x:1010:ubuntu
`

// call : programme lancé par le faux lanceur.
type call struct {
	program string
	args    string
	stdin   string
}

// newHost écrit les fichiers d'essai et renvoie un Host dont le lanceur note les appels et
// rend le code voulu.
func newHost(t *testing.T, code int) (*Host, *[]call) {
	t.Helper()
	dir := t.TempDir()
	passwd, group := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	if err := os.WriteFile(passwd, []byte(testPasswd), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(group, []byte(testGroup), 0o644); err != nil {
		t.Fatal(err)
	}
	var calls []call
	return &Host{PasswdFile: passwd, GroupFile: group, Run: func(program string, args []string, stdin []byte) (int, error) {
		calls = append(calls, call{program, strings.Join(args, " "), string(stdin)})
		return code, nil
	}}, &calls
}

// run exécute une opération et renvoie le code, l'erreur et les programmes lancés.
func run(t *testing.T, stdin string, args ...string) (int, []call, error) {
	t.Helper()
	h, calls := newHost(t, 0)
	code, err := h.Account(args, strings.NewReader(stdin))
	return code, *calls, err
}

// allowed attend une opération acceptée : un seul programme, avec ces arguments exacts.
func allowed(t *testing.T, program, wantArgs, stdin string, args ...string) {
	t.Helper()
	code, calls, err := run(t, stdin, args...)
	if err != nil || code != 0 || len(calls) != 1 || calls[0].program != program || calls[0].args != wantArgs {
		t.Fatalf("%v : code %d, erreur %v, appels %+v", args, code, err, calls)
	}
}

// refused attend un refus : code 2, erreur ErrRefused, aucun programme lancé.
func refused(t *testing.T, stdin string, args ...string) {
	t.Helper()
	code, calls, err := run(t, stdin, args...)
	if !errors.Is(err, ErrRefused) || code != CodeRefused || len(calls) != 0 {
		t.Errorf("%v : accepté (code %d, erreur %v, appels %+v)", args, code, err, calls)
	}
}

// AE-7 : création du compte d'un site. Le panneau ne choisit que le nom ; dossier, squelette,
// interpréteur, groupes et mot de passe verrouillé (-p '!', G-216) sont fixes.
func TestAccountAddSite(t *testing.T) {
	allowed(t, progUseradd, "-m -k "+SiteSkel+" -s /bin/bash -d /home/newsite -c umask=027 -p ! -U -G w3panel-sites,w3panel-site-owners -- newsite", "", "add-site", "newsite")
	for _, bad := range []string{
		"root", "wpanel", "nginx", "postgres", "w3panel-sites", "ftp-user", // réservés
		"w3panel", "w3panel-site-owners", "w3panel-ftp-plain", // rôle PostgreSQL du panneau et groupes de W3Panel (G-219)
		"sudo", "admin", "wheel", "docker", "lxd", "adm", "shadow", "disk", // groupe à ce nom = droits root
		"clamav", "w3proc", "vcache", "postfix", "debian-tor", "systemd-resolve", // comptes de service (LP-AUDIT-191)
		"example", "ubuntu", // compte déjà présent
		"team",                                // groupe déjà présent
		"-x", "a b", "A", "", "x/../y", "a:b", // forme
	} {
		refused(t, "", "add-site", bad)
	}
	// Aucun argument de plus (dossier, squelette, option) n'est accepté.
	refused(t, "", "add-site", "newsite", "/root")
	refused(t, "", "add-site")
}

// LP-AUDIT-211 : comptes SSH, FTP et SFTP de l'ancien modèle (avant G-240) : w3panel-root ne
// les crée plus ; un wpanel compromis ne peut plus se donner un shell dans le groupe d'un site.
func TestAccountLegacyAddRemoved(t *testing.T) {
	for _, args := range [][]string{{"add-ssh", "new-ssh", "example"}, {"add-ftp", "new-ftp", "example", "/home/example"}, {"add-sftp", "new-sftp", "example"}} {
		refused(t, "", args...)
	}
}

// AE-7 : mot de passe d'un compte géré seulement, jamais root, wpanel ni le compte d'une
// personne ; une seule ligne, pour le compte donné en argument.
func TestAccountPassword(t *testing.T) {
	for _, name := range []string{"example", "bob-ssh", "bob-ftp"} {
		code, calls, err := run(t, name+":s3cret: pass\n", "password", name)
		if err != nil || code != 0 || len(calls) != 1 || calls[0].program != progChpasswd || calls[0].args != "" || calls[0].stdin != name+":s3cret: pass\n" {
			t.Fatalf("%s : %d %v %+v", name, code, err, calls)
		}
	}
	for _, name := range []string{"root", "wpanel", "ubuntu", "postgres", "nginx", "legacy", "absent"} {
		refused(t, name+":password1\n", "password", name)
	}
	for name, stdin := range map[string]string{
		"autre compte":       "root:password1\n",
		"seconde ligne":      "example:password1\nroot:password2\n",
		"retour chariot":     "example:pass\rword\n",
		"sans fin de ligne":  "example:password1",
		"vide":               "example:\n",
		"rien":               "",
		"préfixe":            "example2:password1\n",
		"trop long":          "example:" + strings.Repeat("a", MaxPassword) + "\n",
		"caractère contrôle": "example:pass\x1bword\n",
	} {
		code, calls, err := run(t, stdin, "password", "example")
		if !errors.Is(err, ErrRefused) || code != CodeRefused || len(calls) != 0 {
			t.Errorf("%s : accepté (%d, %v, %+v)", name, code, err, calls)
		}
	}
}

// AE-7 : suppression d'un compte géré ; compte absent accepté (suppression rejouable) ; le
// dossier personnel n'est supprimé que s'il est /home/<compte>.
func TestAccountDelete(t *testing.T) {
	allowed(t, progUserdel, "-f -- bob-ftp", "", "delete", "bob-ftp")
	allowed(t, progUserdel, "-rf -- bob-ssh", "", "delete-home", "bob-ssh")
	allowed(t, progUserdel, "-rf -- example", "", "delete-home", "example")
	for _, op := range []string{"delete", "delete-home"} {
		if code, calls, err := run(t, "", op, "absent"); err != nil || code != 0 || len(calls) != 0 {
			t.Fatalf("%s d'un compte absent : %d %v %+v", op, code, err, calls)
		}
		for _, name := range []string{"root", "wpanel", "ubuntu", "postgres", "nginx", "nobody", "legacy", "-rf"} {
			refused(t, "", op, name)
		}
	}
	// Compte FTP : son dossier est dans celui du site, jamais supprimé avec lui.
	refused(t, "", "delete-home", "bob-ftp")
	// Compte disparu entre le contrôle et userdel (code 6) : succès.
	h, _ := newHost(t, 6)
	if code, err := h.Account([]string{"delete", "bob-ftp"}, strings.NewReader("")); err != nil || code != 0 {
		t.Fatalf("code 6 : %d %v", code, err)
	}
	// Autre échec de userdel : code rendu tel quel.
	h, _ = newHost(t, 8)
	if code, _ := h.Account([]string{"delete", "bob-ftp"}, strings.NewReader("")); code != 8 {
		t.Fatalf("code de userdel perdu : %d", code)
	}
}

// AE-7 : suppression du groupe d'un site, après son compte.
func TestAccountGroupDelete(t *testing.T) {
	// « legacy » a encore son compte : groupe principal, refusé. On retire le compte du fichier.
	h, calls := newHost(t, 0)
	passwd := strings.Replace(testPasswd, "example:x:1001:1001::/home/example:/bin/bash\n", "", 1)
	passwd = strings.Replace(passwd, "bob-ssh:x:1003:1001::/home/bob-ssh:/bin/bash\n", "", 1)
	passwd = strings.Replace(passwd, "bob-ftp:x:1004:1001::/home/example/htdocs:/bin/false\n", "", 1)
	if err := os.WriteFile(h.PasswdFile, []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, err := h.Account([]string{"group-delete", "example"}, strings.NewReader("")); err != nil || code != 0 || len(*calls) != 1 || (*calls)[0].program != progGroupdel || (*calls)[0].args != "-- example" {
		t.Fatalf("groupe d'un site supprimé : %d %v %+v", code, err, *calls)
	}
	if code, calls, err := run(t, "", "group-delete", "absent"); err != nil || code != 0 || len(calls) != 0 {
		t.Fatalf("groupe absent : %d %v %+v", code, err, calls)
	}
	for _, name := range []string{
		"root", "sudo", "nginx", "ftp-user", "w3panel-sites", // système ou réservé
		"example", "shop", "ubuntu", // groupe principal d'un compte présent
		"team", // un membre (ubuntu) n'est pas un compte géré
	} {
		refused(t, "", "group-delete", name)
	}
}

// G-146 : serveur installé jusqu'à la 0.4.23 (nginx de nginx.org, compte « nginx ») passé de force
// en 0.5.x : « nginx » est resté membre du groupe de chaque site, et la suppression d'un site
// s'arrêtait sur « membre "nginx" hors des comptes gérés » (vu chez un client, 20 nov. 2026).
// Le groupe d'un site se supprime avec « nginx » parmi ses membres, seul ou avec www-data ; un
// autre compte non géré reste refusé, et « nginx » n'ouvre aucun autre droit (jamais un compte
// ni un groupe visé, jamais ajouté à un groupe).
func TestAccountGroupDeleteLegacyNginx(t *testing.T) {
	groups := testGroup + "nginx:x:119:\nancien:x:1011:nginx\nmixte:x:1012:nginx,www-data\nintrus:x:1013:nginx,ubuntu\n"
	for name, want := range map[string]bool{"ancien": true, "mixte": true, "intrus": false} {
		h, calls := newHost(t, 0)
		if err := os.WriteFile(h.GroupFile, []byte(groups), 0o644); err != nil {
			t.Fatal(err)
		}
		code, err := h.Account([]string{"group-delete", name}, strings.NewReader(""))
		if want && (err != nil || code != 0 || len(*calls) != 1 || (*calls)[0].program != progGroupdel || (*calls)[0].args != "-- "+name) {
			t.Errorf("%s : groupe d'un ancien site non supprimé : %d %v %+v", name, code, err, *calls)
		}
		if !want && (!errors.Is(err, ErrRefused) || code != CodeRefused || len(*calls) != 0) {
			t.Errorf("%s : supprimé malgré un membre non géré : %d %v %+v", name, code, err, *calls)
		}
	}
	// « nginx » reste un nom réservé partout ailleurs.
	h, calls := newHost(t, 0)
	if err := os.WriteFile(h.GroupFile, []byte(groups), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"group-delete", "nginx"}, {"delete", "nginx"}, {"delete-home", "nginx"}} {
		if code, err := h.Account(args, strings.NewReader("")); !errors.Is(err, ErrRefused) || code != CodeRefused {
			t.Errorf("%v : accepté (%d, %v)", args, code, err)
		}
	}
	if len(*calls) != 0 {
		t.Errorf("commande lancée sur le compte nginx : %+v", *calls)
	}
}

// AE-7 : arrêt des processus et retrait de la crontab d'un compte géré ; compte absent :
// code 1 (rien à faire), sans rien lancer.
func TestAccountKillAndCrontab(t *testing.T) {
	// G-289 (L345) : sessions fermées, processus arrêtés, état en échec de user@<uid> effacé.
	if code, calls, err := run(t, "", "kill", "example"); err != nil || code != 0 || len(calls) < 3 ||
		calls[0].args != "-u example -x sshd|sshd-session" || calls[len(calls)-2].program != progPkill || calls[len(calls)-2].args != "-9 -u example" ||
		calls[len(calls)-1].program != progSystemctl || !strings.HasPrefix(calls[len(calls)-1].args, "reset-failed -- user@") {
		t.Fatalf("kill : %d %v %+v", code, err, calls)
	}
	allowed(t, progCrontab, "-r -u bob-ssh", "", "crontab-remove", "bob-ssh")
	for _, op := range []string{"kill", "crontab-remove"} {
		if code, calls, err := run(t, "", op, "absent"); err != nil || code != CodeNothing || len(calls) != 0 {
			t.Fatalf("%s d'un compte absent : %d %v %+v", op, code, err, calls)
		}
		for _, name := range []string{"root", "wpanel", "ubuntu", "postgres", "nginx", "legacy"} {
			refused(t, "", op, name)
		}
	}
	// pkill sans processus (code 1) : code rendu au panneau, qui l'accepte.
	h, _ := newHost(t, 1)
	if code, err := h.Account([]string{"kill", "example"}, strings.NewReader("")); err != nil || code != 1 {
		t.Fatalf("%d %v", code, err)
	}
}

// AE-7 : dossier d'un compte FTP seulement, dans le dossier de son site. Changer le dossier
// d'un compte avec shell (compte d'une personne, compte SSH) déplacerait ses clés SSH.
func TestAccountFTPHome(t *testing.T) {
	allowed(t, progUsermod, "-d /home/example/htdocs/sub -- bob-ftp", "", "ftp-home", "bob-ftp", "/home/example/htdocs/sub")
	for _, name := range []string{"root", "ubuntu", "example", "bob-ssh", "legacy", "absent"} {
		refused(t, "", "ftp-home", name, "/home/example/htdocs")
	}
	for _, home := range []string{"/home/shop/htdocs", "/root", "/home/example/../shop", "/home/ubuntu", "/home/example2"} {
		refused(t, "", "ftp-home", "bob-ftp", home)
	}
}

// AE-7 : le compte de nginx (www-data) ne rejoint que le groupe du compte d'un site géré (jamais sudo, ni le groupe
// d'une personne) ; le compte ajouté est toujours celui-là.
func TestAccountWebGroup(t *testing.T) {
	allowed(t, progUsermod, "-a -G example -- www-data", "", "web-group", "example")
	for _, group := range []string{"root", "sudo", "ubuntu", "team", "legacy", "bob-ssh", "w3panel-sites", "absent"} {
		refused(t, "", "web-group", group)
	}
	refused(t, "", "web-group", "example", "ubuntu")
}

// nginx ne quitte, par cette opération, que le groupe du compte d'un site géré ; déjà hors du
// groupe, rien n'est lancé (gpasswd -d échouerait).
func TestAccountWebUngroup(t *testing.T) {
	allowed(t, progGpasswd, "-d www-data example", "", "web-ungroup", "example")
	for _, group := range []string{"root", "sudo", "ubuntu", "team", "legacy", "bob-ssh", "w3panel-sites", "absent"} {
		refused(t, "", "web-ungroup", group)
	}
	refused(t, "", "web-ungroup", "example", "ubuntu")
	refused(t, "", "web-ungroup")
	// G-259 (LP-AUDIT-179 b) : l'ancien compte nginx (G-146), resté membre, est retiré aussi ;
	// seul membre, il est le seul retiré ; aucun des deux : rien n'est lancé.
	h, calls := newHost(t, 0)
	groups := strings.NewReplacer("example:x:1001:www-data\n", "example:x:1001:www-data,nginx\n", "shop:x:1002:www-data\n", "shop:x:1002:nginx\n").Replace(testGroup)
	os.WriteFile(h.GroupFile, []byte(groups), 0o644)
	if code, err := h.Account([]string{"web-ungroup", "example"}, strings.NewReader("")); code != 0 || err != nil {
		t.Fatalf("deux comptes : %d %v", code, err)
	}
	if code, err := h.Account([]string{"web-ungroup", "shop"}, strings.NewReader("")); code != 0 || err != nil {
		t.Fatalf("ancien compte seul : %d %v", code, err)
	}
	var got []string
	for _, c := range *calls {
		got = append(got, c.program+" "+c.args)
	}
	if want := progGpasswd + " -d www-data example|" + progGpasswd + " -d nginx example|" + progGpasswd + " -d nginx shop"; strings.Join(got, "|") != want {
		t.Fatalf("appels :\n%s\nattendu :\n%s", strings.Join(got, "|"), want)
	}
}

// Opérations inconnues, arguments avec fin de ligne ou NUL, fichiers illisibles.
func TestAccountRefusals(t *testing.T) {
	refused(t, "")
	refused(t, "", "shell")
	refused(t, "", "usermod", "-G", "sudo", "wpanel")
	refused(t, "", "add-site", "new\nsite")
	refused(t, "", "kill", "example\x00")
	h, calls := newHost(t, 0)
	h.GroupFile = filepath.Join(t.TempDir(), "absent")
	if code, err := h.Account([]string{"kill", "example"}, strings.NewReader("")); err == nil || code == 0 || len(*calls) != 0 {
		t.Fatalf("fichier des groupes illisible : %d %v", code, err)
	}
	// Sans le groupe des comptes gérés, plus aucun compte existant n'est accepté.
	h, calls = newHost(t, 0)
	if err := os.WriteFile(h.GroupFile, []byte(strings.Replace(testGroup, "w3panel-sites:x:121:example,shop,bob-ssh,bob-ftp\n", "", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, err := h.Account([]string{"password", "example"}, strings.NewReader("example:password1\n")); !errors.Is(err, ErrRefused) || code != CodeRefused || len(*calls) != 0 {
		t.Fatalf("groupe absent : %d %v", code, err)
	}
}

// Une ligne en double dans /etc/passwd ne change pas le compte retenu : la première, comme
// la libc. Un compte du système (svc, UID 110) suivi d'une seconde ligne d'UID ordinaire
// reste un compte du système, même inscrit dans le groupe des comptes gérés.
func TestAccountDuplicateLines(t *testing.T) {
	h, calls := newHost(t, 0)
	if err := os.WriteFile(h.PasswdFile, []byte(testPasswd+"svc:x:110:110::/var/lib/svc:/bin/bash\nsvc:x:1500:1500::/home/svc:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.GroupFile, []byte(strings.Replace(testGroup, "example,shop", "svc,example,shop", 1)+"svc:x:1500:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, err := h.Account([]string{"password", "svc"}, strings.NewReader("svc:password1\n")); !errors.Is(err, ErrRefused) || code != CodeRefused || len(*calls) != 0 {
		t.Fatalf("compte du système accepté par sa seconde ligne : %d %v", code, err)
	}
}

// Le groupe des comptes gérés ne suffit pas : un compte du système (UID < 1000) ou nobody qui
// y serait inscrit reste refusé, comme un compte dont le groupe principal est du système.
func TestAccountSystemIDsRefusedEvenInGroup(t *testing.T) {
	for _, line := range []string{"svc:x:110:1001::/home/svc:/bin/bash", "svc:x:65534:1001::/home/svc:/bin/bash", "svc:x:1500:27::/home/svc:/bin/bash"} {
		h, calls := newHost(t, 0)
		if err := os.WriteFile(h.PasswdFile, []byte(testPasswd+line+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.GroupFile, []byte(strings.Replace(testGroup, "example,shop", "svc,example,shop", 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"password", "svc"}, {"delete", "svc"}, {"kill", "svc"}} {
			if code, err := h.Account(args, strings.NewReader("svc:password1\n")); !errors.Is(err, ErrRefused) || code != CodeRefused || len(*calls) != 0 {
				t.Errorf("%s, %v : accepté (%d, %v)", line, args, code, err)
			}
		}
	}
}

// AE-7, AM-19 : w3panel-chown-tree ne pose que des comptes gérés, dans le dossier de l'un
// d'eux : jamais le dossier d'une personne, ni un propriétaire ou un groupe hors des sites.
func TestTreeOwners(t *testing.T) {
	h, _ := newHost(t, 0)
	for _, ok := range [][3]string{{"example", "example", "example"}, {"bob-ssh", "example", "bob-ssh"}, {"bob-ssh", "example", "example"}, {"bob-ftp", "example", "example"}} {
		uid, gid, err := h.TreeOwners(ok[0], ok[1], ok[2])
		if err != nil || gid != 1001 || uid < 1001 {
			t.Errorf("%v : %d %d %v", ok, uid, gid, err)
		}
	}
	for _, bad := range [][3]string{
		{"ubuntu", "example", "ubuntu"},   // dossier d'une personne ouvert au groupe d'un site
		{"ubuntu", "ubuntu", "ubuntu"},    // comptes hors du groupe des comptes gérés
		{"example", "ubuntu", "example"},  // groupe d'une personne
		{"example", "team", "example"},    // groupe ordinaire qui n'est pas celui d'un site
		{"example", "sudo", "example"},    // groupe du système
		{"legacy", "legacy", "legacy"},    // compte oublié par la migration
		{"root", "example", "example"},    // root propriétaire
		{"example", "example", "shop"},    // dossier d'un autre site
		{"bob-ftp", "example", "bob-ftp"}, // compte FTP : pas de /home/bob-ftp
		{"example", "bob-ssh", "example"}, // groupe : compte SSH, pas un site
		{"absent", "example", "example"},
	} {
		if _, _, err := h.TreeOwners(bad[0], bad[1], bad[2]); !errors.Is(err, ErrRefused) {
			t.Errorf("%v accepté : %v", bad, err)
		}
	}
}

// AG-03 (G-196) : un compte géré (membre de w3panel-sites) mis dans un groupe qui donne root,
// ou dont le groupe principal en est un, n'est plus visé par aucune opération : ni mot de passe,
// ni blocage, ni suppression, ni crontab. Les autres comptes gérés restent acceptés.
func TestAccountManagedRefusesRootGroups(t *testing.T) {
	for _, g := range rootGroups {
		h, calls := newHost(t, 0)
		// Groupe déjà présent (root, sudo) : compte ajouté à sa ligne ; sinon ligne nouvelle.
		group := testGroup + g + ":x:4242:bob-ssh\n"
		if line := regexp.MustCompile(`(?m)^` + g + `:x:\d+:.*$`).FindString(testGroup); line != "" {
			sep := ","
			if strings.HasSuffix(line, ":") {
				sep = ""
			}
			group = strings.Replace(testGroup, line, line+sep+"bob-ssh", 1)
		}
		os.WriteFile(h.GroupFile, []byte(group), 0o644)
		for _, args := range [][]string{{"password", "bob-ssh"}, {"lock", "bob-ssh"}, {"delete", "bob-ssh"}, {"crontab-remove", "bob-ssh"}, {"kill", "bob-ssh"}} {
			stdin := ""
			if args[0] == "password" {
				stdin = "bob-ssh:Un-mot-de-passe-long\n"
			}
			if code, err := h.Account(args, strings.NewReader(stdin)); code != CodeRefused || !errors.Is(err, ErrRefused) || len(*calls) != 0 {
				t.Errorf("groupe %s, %v : accepté (%d %v %+v)", g, args, code, err, *calls)
			}
		}
	}
	// Groupe principal qui donne root (GID 27 : sudo).
	h, calls := newHost(t, 0)
	passwd := strings.Replace(testPasswd, "bob-ssh:x:1003:1001:", "bob-ssh:x:1003:27:", 1)
	os.WriteFile(h.PasswdFile, []byte(passwd), 0o644)
	if code, err := h.Account([]string{"lock", "bob-ssh"}, nil); code != CodeRefused || !errors.Is(err, ErrRefused) || len(*calls) != 0 {
		t.Errorf("groupe principal sudo : accepté (%d %v)", code, err)
	}
	// Témoin : sans ces groupes, les mêmes opérations passent.
	allowed(t, progUsermod, "--expiredate 1 -- bob-ssh", "", "lock", "bob-ssh")
}

// G-195 (AG-02) : le compte d'un site entre dans w3panel-site-owners (refusé par sshd), son
// mot de passe est verrouillé (usermod -L, G-216), puis seuls ses processus sshd sont arrêtés
// (PHP-FPM, cron, applications continuent) ; déjà membre : verrou et arrêt ; aucune session
// (pkill, code 1) : réussite. Jamais un compte SSH, SFTP ou
// FTP d'un site (ils doivent pouvoir se connecter), ni un compte du système ou oublié.
func TestAccountSSHDeny(t *testing.T) {
	const kill = "-u %s -x sshd|sshd-session"
	code, all, err := run(t, "", "ssh-deny", "example")
	// loginctl dépend de la machine d'essai (TestAccountSiteLogin le vérifie dans une racine à
	// part) ; crontab -r vient en dernier (G-263).
	var calls []call
	for _, c := range all {
		if c.program != progLoginctl {
			calls = append(calls, c)
		}
	}
	if code != 0 || err != nil || len(calls) != 4 ||
		calls[0].program != progGpasswd || calls[0].args != "-a example "+SiteOwnersGroup ||
		calls[1].program != progUsermod || calls[1].args != "-L -- example" ||
		calls[2].program != progPkill || calls[2].args != fmt.Sprintf(kill, "example") ||
		calls[3].program != progCrontab || calls[3].args != "-r -u example" {
		t.Fatalf("ssh-deny example : %d %v %+v", code, err, calls)
	}
	// pkillCode : usermod réussit, pkill rend code.
	pkillCode := func(code int) (*Host, *[]call) {
		h, hc := newHost(t, 0)
		h.FSRoot = t.TempDir() // sans loginctl : suite indépendante de la machine
		run := h.Run
		h.Run = func(program string, args []string, stdin []byte) (int, error) {
			c, err := run(program, args, stdin)
			if program == progPkill {
				return code, err
			}
			return c, err
		}
		return h, hc
	}
	// Déjà membre, aucune session ouverte (pkill rend 1) : réussite, sans gpasswd.
	h, hc := pkillCode(1)
	if code, err := h.Account([]string{"ssh-deny", "shop"}, nil); code != 0 || err != nil || len(*hc) != 3 ||
		(*hc)[0].program != progUsermod || (*hc)[0].args != "-L -- shop" ||
		(*hc)[1].program != progPkill || (*hc)[1].args != fmt.Sprintf(kill, "shop") ||
		(*hc)[2].program != progCrontab {
		t.Fatalf("ssh-deny shop : %d %v %+v", code, err, *hc)
	}
	// Autre échec de pkill : rendu tel quel.
	h, _ = pkillCode(2)
	if code, _ := h.Account([]string{"ssh-deny", "shop"}, nil); code != 2 {
		t.Fatalf("échec de pkill caché : %d", code)
	}
	// Échec du verrou : rendu, sessions pas coupées.
	h, hc = newHost(t, 4)
	if code, _ := h.Account([]string{"ssh-deny", "shop"}, nil); code != 4 || len(*hc) != 1 || (*hc)[0].program != progUsermod {
		t.Fatalf("échec de usermod -L caché : %d %+v", code, *hc)
	}
	for _, args := range [][]string{
		{"ssh-deny", "bob-ssh"}, {"ssh-deny", "bob-ftp"}, {"ssh-deny", "root"}, {"ssh-deny", "ubuntu"},
		{"ssh-deny", "legacy"}, {"ssh-deny", "inconnu"}, {"ssh-deny"}, {"ssh-deny", "example", "shop"},
	} {
		refused(t, "", args...)
	}
	// Groupe absent (w3panel-setup pas encore passé) : refus, rien lancé.
	h, hc = newHost(t, 0)
	os.WriteFile(h.GroupFile, []byte(strings.Replace(testGroup, "w3panel-site-owners:x:123:shop\n", "", 1)), 0o644)
	if code, err := h.Account([]string{"ssh-deny", "example"}, nil); code != CodeRefused || !errors.Is(err, ErrRefused) || len(*hc) != 0 {
		t.Fatalf("groupe absent : %d %v %+v", code, err, *hc)
	}
}

// Accès par site (G-188) : blocage et déblocage d'un compte SSH, SFTP ou FTP d'un site par sa date
// d'expiration ; jamais le compte d'un site ni un compte du système ; FTP en clair par le
// groupe FTPPlainGroup, pour un compte FTP seulement.
func TestAccountLockAndFTPPlain(t *testing.T) {
	allowed(t, progUsermod, "--expiredate 1 -- bob-ssh", "", "lock", "bob-ssh")
	allowed(t, progUsermod, "--expiredate  -- bob-ftp", "", "unlock", "bob-ftp")
	allowed(t, progGpasswd, "-a bob-ftp "+FTPPlainGroup, "", "ftp-plain", "bob-ftp", "yes")
	for _, args := range [][]string{
		{"lock", "example"}, {"lock", "root"}, {"lock", "ubuntu"}, {"lock", "inconnu"}, {"lock"}, {"unlock", "shop"},
		{"ftp-plain", "bob-ssh", "yes"}, {"ftp-plain", "example", "yes"}, {"ftp-plain", "bob-ftp", "peut-etre"},
	} {
		refused(t, "", args...)
	}
	// Retrait d'un compte absent du groupe : rien à lancer.
	if code, calls, err := run(t, "", "ftp-plain", "bob-ftp", "no"); code != 0 || err != nil || len(calls) != 0 {
		t.Fatalf("retrait sans appartenance : %d %v %v", code, err, calls)
	}
}

// Connexion du compte d'un site (G-241) : un site n'a qu'un compte, le sien. Il est toujours dans
// le groupe des comptes de sites, et dans celui du shell, celui du SFTP seul ou aucun des deux.
// G-244 : le FTPS passe par un nom distinct (fichier de ProFTPD) ; « site-ftp » ne fait plus que
// retirer le compte du site des groupes de ProFTPD que G-243 lui donnait, et couper ses sessions
// FTP quand le FTP est fermé. Jamais le mot de passe touché ; jamais un autre compte que celui
// d'un site.
func TestAccountSiteFTP(t *testing.T) {
	const kill = "-u example -x proftpd"
	host := func(t *testing.T, in ...string) (*Host, *[]call) {
		h, calls := newHost(t, 0)
		lines := strings.Split(testGroup, "\n")
		for i, l := range lines {
			for _, g := range in {
				if strings.HasPrefix(l, g+":") {
					if strings.HasSuffix(l, ":") {
						lines[i] = l + "example"
					} else {
						lines[i] = l + ",example"
					}
				}
			}
		}
		os.WriteFile(h.GroupFile, []byte(strings.Join(lines, "\n")), 0o644)
		return h, calls
	}
	seq := func(calls []call) string {
		var out []string
		for _, c := range calls {
			out = append(out, filepath.Base(c.program)+" "+c.args)
		}
		return strings.Join(out, " | ")
	}
	for name, c := range map[string]struct {
		in   []string
		mode string
		want string
	}{
		"FTPS, compte hors des groupes":     {nil, SiteFTPS, ""},
		"en clair, compte hors des groupes": {nil, SiteFTPPlain, ""},
		"FTPS, groupes de G-243 retirés":    {[]string{FTPGroup, FTPPlainGroup}, SiteFTPS, "gpasswd -d example " + FTPPlainGroup + " | gpasswd -d example " + FTPGroup},
		"fermé : sessions coupées":          {nil, SiteFTPOff, "pkill " + kill},
		"fermé depuis G-243":                {[]string{FTPGroup}, SiteFTPOff, "gpasswd -d example " + FTPGroup + " | pkill " + kill},
	} {
		h, calls := host(t, c.in...)
		if code, err := h.Account([]string{"site-ftp", "example", c.mode}, nil); code != 0 || err != nil || seq(*calls) != c.want {
			t.Errorf("%s : %d %v\n  %s\n  attendu %s", name, code, err, seq(*calls), c.want)
		}
	}
	for _, args := range [][]string{{"site-ftp", "bob-ftp", "ftps"}, {"site-ftp", "bob-ssh", "ftps"}, {"site-ftp", "ubuntu", "ftps"}, {"site-ftp", "root", "off"},
		{"site-ftp", "example", "sftp"}, {"site-ftp", "example"}, {"site-ftp", "example", "ftps", "x"}} {
		refused(t, "", args...)
	}
	// Fermé à SSH et SFTP : le mot de passe Linux est verrouillé, même si le FTP est ouvert (il a
	// son propre mot de passe depuis G-244).
	h, calls := host(t, SiteOwnersGroup, SiteShellGroup, FTPGroup)
	if code, err := h.Account([]string{"site-login", "example", SiteLoginOff}, nil); code != 0 || err != nil || !strings.Contains(seq(*calls), "usermod -L -- example") {
		t.Fatalf("site-login off : %d %v %s", code, err, seq(*calls))
	}
}

// SSH/SFTP désactivé pour un site : son compte passe en /usr/sbin/nologin ; réactivé : /bin/bash ;
// rien si l'interpréteur est déjà le bon ; jamais un autre compte que celui d'un site.
func TestAccountSiteShell(t *testing.T) {
	allowed(t, progUsermod, "-s /usr/sbin/nologin -- example", "", "site-shell", "example", "nologin")
	if code, calls, err := run(t, "", "site-shell", "example", "bash"); code != 0 || err != nil || len(calls) != 0 {
		t.Fatalf("déjà /bin/bash : %d %v %+v", code, err, calls)
	}
	h, calls := newHost(t, 0)
	os.WriteFile(h.PasswdFile, []byte(strings.Replace(testPasswd, "example:x:1001:1001::/home/example:/bin/bash", "example:x:1001:1001::/home/example:/usr/sbin/nologin", 1)), 0o644)
	if code, err := h.Account([]string{"site-shell", "example", "bash"}, nil); code != 0 || err != nil || len(*calls) != 1 || (*calls)[0].args != "-s /bin/bash -- example" {
		t.Fatalf("retour à bash : %d %v %+v", code, err, *calls)
	}
	for _, args := range [][]string{{"site-shell", "bob-ssh", "nologin"}, {"site-shell", "ubuntu", "nologin"}, {"site-shell", "root", "nologin"},
		{"site-shell", "example", "/bin/sh"}, {"site-shell", "example", "zsh"}, {"site-shell", "example"}} {
		refused(t, "", args...)
	}
}

// G-244 : mot de passe SSH/SFTP permis par site : le compte d'un site, ou un compte SFTP d'avant,
// entre dans SitePasswordGroup ou en sort ; rien pour un autre compte.
func TestAccountSitePassword(t *testing.T) {
	allowed(t, progGpasswd, "-a example "+SitePasswordGroup, "", "site-password", "example", "yes")
	h, calls := newHost(t, 0)
	os.WriteFile(h.GroupFile, []byte(strings.Replace(testGroup, "w3panel-site-password:x:127:", "w3panel-site-password:x:127:example", 1)), 0o644)
	// Retrait : hors du groupe, et mot de passe verrouillé (il ne servirait plus qu'à su).
	if code, err := h.Account([]string{"site-password", "example", "no"}, nil); code != 0 || err != nil || len(*calls) != 2 || (*calls)[0].args != "-d example "+SitePasswordGroup ||
		(*calls)[1].args != "-L -- example" {
		t.Fatalf("retrait : %d %v %+v", code, err, *calls)
	}
	*calls = nil
	if code, err := h.Account([]string{"site-password", "example", "yes"}, nil); code != 0 || err != nil || len(*calls) != 0 {
		t.Fatalf("déjà membre : %d %v %+v", code, err, *calls)
	}
	for _, args := range [][]string{{"site-password", "bob-ssh", "yes"}, {"site-password", "bob-ftp", "yes"}, {"site-password", "ubuntu", "yes"}, {"site-password", "root", "no"},
		{"site-password", "example", "oui"}, {"site-password", "example"}} {
		refused(t, "", args...)
	}
}

// Lot 3 (G-242) : masque 027 posé sur le compte d'un site créé avant G-241, jamais sur un
// autre compte (compte SSH d'un site, compte de la machine, root, compte inconnu).
func TestAccountSiteUmask(t *testing.T) {
	allowed(t, progUsermod, "-c umask=027 -- example", "", "site-umask", "example")
	for _, name := range []string{"bob-ssh", "bob-ftp", "ubuntu", "root", "wpanel", "absent", "legacy"} {
		refused(t, "", "site-umask", name)
	}
	refused(t, "", "site-umask")
	refused(t, "", "site-umask", "example", "shop")
}

func TestAccountSiteLogin(t *testing.T) {
	// Droit retiré (G-263, LP-AUDIT-157) : sessions sshd coupées, puis toutes les sessions de
	// connexion par loginctl (processus détachés compris), puis crontab personnelle retirée.
	const kill = "-u example -x sshd|sshd-session | loginctl terminate-user example | crontab -r -u example"
	// members réécrit le fichier des groupes avec « example » dans les groupes donnés. loginctl
	// présent dans la racine d'essai (indépendant de la machine).
	host := func(t *testing.T, in ...string) (*Host, *[]call) {
		h, calls := newHost(t, 0)
		h.FSRoot = t.TempDir()
		os.MkdirAll(filepath.Join(h.FSRoot, "usr/bin"), 0o755)
		os.WriteFile(filepath.Join(h.FSRoot, progLoginctl), nil, 0o755)
		text := testGroup
		for _, g := range in {
			text = strings.Replace(text, g+":x:", g+":x:", 1)
			lines := strings.Split(text, "\n")
			for i, l := range lines {
				if strings.HasPrefix(l, g+":") {
					if strings.HasSuffix(l, ":") {
						lines[i] = l + "example"
					} else {
						lines[i] = l + ",example"
					}
				}
			}
			text = strings.Join(lines, "\n")
		}
		if err := os.WriteFile(h.GroupFile, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return h, calls
	}
	seq := func(calls []call) string {
		var out []string
		for _, c := range calls {
			out = append(out, filepath.Base(c.program)+" "+c.args)
		}
		return strings.Join(out, " | ")
	}
	for name, c := range map[string]struct {
		in   []string
		mode string
		want string
	}{
		// Compte neuf, ouvert : il entre dans le groupe des sites, puis dans celui du mode ; ni
		// verrou, ni session coupée.
		"neuf vers shell": {nil, SiteLoginShell, "gpasswd -a example " + SiteOwnersGroup + " | gpasswd -a example " + SiteShellGroup},
		"neuf vers sftp":  {nil, SiteLoginSFTP, "gpasswd -a example " + SiteOwnersGroup + " | gpasswd -a example " + SiteSFTPGroup},
		// Du shell au SFTP seul : retrait d'abord, et les sessions ouvertes sont coupées.
		"shell vers sftp": {[]string{SiteOwnersGroup, SiteShellGroup}, SiteLoginSFTP, "gpasswd -d example " + SiteShellGroup + " | gpasswd -a example " + SiteSFTPGroup + " | pkill " + kill},
		// Du SFTP au shell : un droit de plus, rien n'est coupé.
		"sftp vers shell": {[]string{SiteOwnersGroup, SiteSFTPGroup}, SiteLoginShell, "gpasswd -d example " + SiteSFTPGroup + " | gpasswd -a example " + SiteShellGroup},
		// Fermeture : hors des deux groupes, mot de passe verrouillé, sessions coupées.
		"shell vers fermé": {[]string{SiteOwnersGroup, SiteShellGroup}, SiteLoginOff, "gpasswd -d example " + SiteShellGroup + " | usermod -L -- example | pkill " + kill},
		"sftp vers fermé":  {[]string{SiteOwnersGroup, SiteSFTPGroup}, SiteLoginOff, "gpasswd -d example " + SiteSFTPGroup + " | usermod -L -- example | pkill " + kill},
		// Déjà dans l'état demandé : aucun groupe touché.
		"shell inchangé": {[]string{SiteOwnersGroup, SiteShellGroup}, SiteLoginShell, ""},
		"sftp inchangé":  {[]string{SiteOwnersGroup, SiteSFTPGroup}, SiteLoginSFTP, ""},
		// État anormal (dans les deux groupes) : ramené au mode demandé.
		"deux groupes vers sftp": {[]string{SiteOwnersGroup, SiteShellGroup, SiteSFTPGroup}, SiteLoginSFTP, "gpasswd -d example " + SiteShellGroup + " | pkill " + kill},
	} {
		h, calls := host(t, c.in...)
		if code, err := h.Account([]string{"site-login", "example", c.mode}, nil); code != 0 || err != nil || seq(*calls) != c.want {
			t.Errorf("%s : %d %v\n  %s\n  attendu %s", name, code, err, seq(*calls), c.want)
		}
	}
	// « ssh-deny » (G-195) reste, et vaut « site-login … off ».
	h, calls := host(t, SiteOwnersGroup, SiteShellGroup)
	if code, err := h.Account([]string{"ssh-deny", "example"}, nil); code != 0 || err != nil || seq(*calls) != "gpasswd -d example "+SiteShellGroup+" | usermod -L -- example | pkill "+kill {
		t.Errorf("ssh-deny : %d %v %s", code, err, seq(*calls))
	}
	// Refus, sans rien lancer : compte qui n'est pas celui d'un site, mode inconnu, arguments.
	for _, args := range [][]string{{"site-login", "ubuntu", "shell"}, {"site-login", "bob-ssh", "shell"}, {"site-login", "root", "shell"}, {"site-login", "www-data", "sftp"},
		{"site-login", "example", "root"}, {"site-login", "example", ""}, {"site-login", "example"}, {"site-login", "example", "shell", "sftp"}} {
		h, calls := host(t)
		if code, err := h.Account(args, nil); code != CodeRefused || !errors.Is(err, ErrRefused) || len(*calls) != 0 {
			t.Errorf("%v : %d %v %+v", args, code, err, *calls)
		}
	}
	// Groupe absent (paquet mis à jour sans w3panel-setup) : refus expliqué, rien de lancé.
	h, calls = newHost(t, 0)
	os.WriteFile(h.GroupFile, []byte(strings.Replace(testGroup, SiteShellGroup+":x:124:\n", "", 1)), 0o644)
	if code, err := h.Account([]string{"site-login", "example", "sftp"}, nil); code != CodeRefused || err == nil || !strings.Contains(err.Error(), "w3panel-setup") || len(*calls) != 0 {
		t.Errorf("groupe absent : %d %v", code, err)
	}
	// gpasswd en échec : arrêt, l'erreur est rendue.
	h, _ = newHost(t, 3)
	if code, _ := h.Account([]string{"site-login", "example", "shell"}, nil); code != 3 {
		t.Errorf("gpasswd en échec : code %d", code)
	}
}

// G-263 (LP-AUDIT-157) : à la fermeture, la crontab personnelle est copiée pour root
// (CrontabBackupDir, 0600) puis retirée ; sans crontab, rien n'est retiré ; loginctl sans
// session (code 1) n'est pas un échec. « site-logout » coupe les sessions sans toucher aux
// groupes ni à la crontab, et seulement pour le compte d'un site.
func TestAccountSiteLogoutAndCrontab(t *testing.T) {
	setup := func(t *testing.T, crontab string, crontabCode, loginctlCode int) (*Host, *[]call) {
		h, calls := newHost(t, 0)
		h.FSRoot = t.TempDir()
		h.Chown = func(string, int, int) error { return nil }
		os.MkdirAll(filepath.Join(h.FSRoot, "usr/bin"), 0o755)
		os.WriteFile(filepath.Join(h.FSRoot, progLoginctl), nil, 0o755)
		h.Capture = func(program string, args []string) ([]byte, int, error) {
			if program != progCrontab || strings.Join(args, " ") != "-l -u example" {
				t.Errorf("lecture inattendue : %s %v", program, args)
			}
			return []byte(crontab), crontabCode, nil
		}
		run := h.Run
		h.Run = func(program string, args []string, stdin []byte) (int, error) {
			run(program, args, stdin)
			if program == progLoginctl {
				return loginctlCode, nil
			}
			return 0, nil
		}
		return h, calls
	}
	h, calls := setup(t, "*/5 * * * * /home/example/job.sh\n", 0, 1)
	if code, err := h.Account([]string{"site-login", "example", SiteLoginOff}, nil); code != 0 || err != nil {
		t.Fatalf("fermeture : %d %v", code, err)
	}
	backup := filepath.Join(h.FSRoot, CrontabBackupDir, "example.crontab")
	if got, err := os.ReadFile(backup); err != nil || string(got) != "*/5 * * * * /home/example/job.sh\n" {
		t.Fatalf("copie de la crontab : %q %v", got, err)
	}
	if st, _ := os.Stat(backup); st.Mode().Perm() != 0o600 {
		t.Fatalf("copie : %v", st.Mode())
	}
	if last := (*calls)[len(*calls)-1]; last.program != progCrontab || last.args != "-r -u example" {
		t.Fatalf("crontab non retirée : %+v", *calls)
	}
	// Sans crontab (« no crontab for example », code 1) : ni copie ni retrait.
	h, calls = setup(t, "", 1, 0)
	if code, err := h.Account([]string{"site-login", "example", SiteLoginOff}, nil); code != 0 || err != nil {
		t.Fatalf("fermeture sans crontab : %d %v", code, err)
	}
	for _, c := range *calls {
		if c.program == progCrontab {
			t.Fatalf("crontab retirée alors qu'il n'y en a pas : %+v", *calls)
		}
	}
	// site-logout : sessions seulement.
	h, calls = setup(t, "", 1, 0)
	if code, err := h.Account([]string{"site-logout", "example"}, nil); code != 0 || err != nil {
		t.Fatalf("site-logout : %d %v", code, err)
	}
	var got []string
	for _, c := range *calls {
		got = append(got, filepath.Base(c.program)+" "+c.args)
	}
	if strings.Join(got, " | ") != "pkill -u example -x sshd|sshd-session | loginctl terminate-user example" {
		t.Fatalf("site-logout : %s", strings.Join(got, " | "))
	}
	for _, args := range [][]string{{"site-logout", "bob-ssh"}, {"site-logout", "root"}, {"site-logout", "ubuntu"}, {"site-logout"}, {"site-logout", "example", "shop"}} {
		refused(t, "", args...)
	}
}

// LP-AUDIT-221 : à la suppression d'un compte, la copie de sa crontab (gardée à la fermeture de
// sa connexion) est retirée ; elle revenait sinon au client suivant qui reprenait le domaine.
func TestCrontabRemoveDropsBackup(t *testing.T) {
	h, _ := newHost(t, 0)
	h.FSRoot = t.TempDir()
	dir := filepath.Join(h.FSRoot, CrontabBackupDir)
	os.MkdirAll(dir, 0o700)
	copyPath := filepath.Join(dir, "example.crontab")
	os.WriteFile(copyPath, []byte("* * * * * echo\n"), 0o600)
	if code, err := h.Account([]string{"crontab-remove", "example"}, strings.NewReader("")); code != 0 || err != nil {
		t.Fatalf("crontab-remove : %d %v", code, err)
	}
	if _, err := os.Stat(copyPath); !os.IsNotExist(err) {
		t.Fatal("copie de la crontab gardée après la suppression du compte")
	}
}
