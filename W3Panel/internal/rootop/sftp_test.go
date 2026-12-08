package rootop

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Comptes SFTP enfermés dans /home (G-130).

// sftpHost : machine d'essai d'account_test.go, plus un compte SFTP d'example (bob-sftp,
// membre de w3panel-sftp) ; le lanceur note les appels, Capture rend la sortie donnée.
func sftpHost(t *testing.T, sshdOut string) (*Host, *[]call) {
	t.Helper()
	h, calls := newHost(t, 0)
	passwd := testPasswd + "bob-sftp:x:1006:1001::/example:/usr/sbin/nologin\n"
	group := strings.Replace(testGroup, "w3panel-sites:x:121:example,shop,bob-ssh,bob-ftp", "w3panel-sites:x:121:example,shop,bob-ssh,bob-ftp,bob-sftp\nw3panel-sftp:x:122:bob-sftp", 1)
	if err := os.WriteFile(h.PasswdFile, []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.GroupFile, []byte(group), 0o644); err != nil {
		t.Fatal(err)
	}
	h.Capture = func(program string, args []string) ([]byte, int, error) {
		*calls = append(*calls, call{program: program, args: strings.Join(args, " ")})
		return []byte(sshdOut), 0, nil
	}
	return h, calls
}

// pubKey : ligne authorized_keys d'une clé neuve.
func pubKey(t *testing.T, key any, comment string) string {
	t.Helper()
	pk, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
	if comment != "" {
		line += " " + comment
	}
	return line
}

// repoTemplate : modèle du fichier de sshd tel que le paquet le livre.
func repoTemplate(t *testing.T) []byte {
	t.Helper()
	tpl, err := os.ReadFile("../../resources/etc/ssh/w3panel-sftp.conf")
	if err != nil {
		t.Fatal(err)
	}
	return tpl
}

// renderRepo : modèle du paquet, contrôlé.
func renderRepo(t *testing.T) string {
	t.Helper()
	c, err := RenderSFTPConfig(repoTemplate(t))
	if err != nil {
		t.Fatal(err)
	}
	return string(c)
}

// Le modèle livré par le paquet porte l'enfermement et ferme tout le reste ; depuis G-244 il n'a
// plus de variable : le mot de passe se règle par site, par le bloc de SitePasswordGroup en tête.
func TestSFTPConfigTemplate(t *testing.T) {
	c := renderRepo(t)
	for _, want := range []string{
		"\nMatch Group w3panel-sftp\n", "\n  ChrootDirectory /home\n", "\n  ForceCommand internal-sftp -u 0007\n",
		"\n  AuthorizedKeysFile /etc/ssh/w3panel-keys/%u\n", "\n  KbdInteractiveAuthentication no\n", "\n  AllowTcpForwarding no\n",
		"\n  AllowAgentForwarding no\n", "\n  AllowStreamLocalForwarding no\n", "\n  X11Forwarding no\n", "\n  PermitTunnel no\n",
		"\n  PermitTTY no\n", "\n  PermitUserRC no\n",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("%q absent", want)
		}
	}
	// G-263 (LP-AUDIT-159) : ~/.ssh/rc refusé aussi aux comptes des sites avec shell.
	shell := c[strings.Index(c, "\nMatch Group w3panel-site-shell\n"):]
	shell = shell[:strings.Index(shell[1:], "\nMatch ")+1]
	if !strings.Contains(shell, "\n  PermitUserRC no\n") {
		t.Errorf("bloc shell sans PermitUserRC no :\n%s", shell)
	}
	// Le bloc du mot de passe est le premier et ne pose que la méthode d'authentification ; les
	// trois blocs suivants (comptes SFTP d'avant, comptes de sites en SFTP seul ou avec shell)
	// sont en clés seules.
	first := c[strings.Index(c, "\nMatch "):]
	if !strings.HasPrefix(first, "\nMatch Group "+SitePasswordGroup+"\n  PasswordAuthentication yes\n  AuthenticationMethods publickey password\nMatch ") {
		t.Errorf("bloc du mot de passe absent ou pas en tête :\n%s", c)
	}
	if strings.Count(c, "\n  PasswordAuthentication no\n") != 3 || strings.Count(c, "\n  AuthenticationMethods publickey\n") != 3 || strings.Count(c, "PasswordAuthentication yes") != 1 {
		t.Errorf("blocs en clés seules :\n%s", c)
	}
	// Le dernier bloc est refermé : la suite de sshd_config, lue après l'inclusion, ne tombe pas
	// dedans.
	if !strings.HasSuffix(c, "\nMatch all\n") || strings.Contains(c, "{{") {
		t.Error("bloc non refermé ou variable restante")
	}
	// Modèle abîmé : refusé, jamais posé.
	tpl := string(repoTemplate(t))
	for name, bad := range map[string]string{
		"variable":                 tpl + "  {{shell}}\n",
		"mot de passe pas en tête": strings.Replace(tpl, "Match Group "+SitePasswordGroup, "Match Group autre", 1),
		"sans Match all":           strings.TrimSuffix(strings.TrimSpace(tpl), "Match all"),
	} {
		if _, err := RenderSFTPConfig([]byte(bad)); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
}

// « sshd config » écrit le fichier depuis le modèle du paquet (root, 644, par renommage), le fait
// contrôler par sshd -t et remet l'ancien s'il est refusé ; le panneau ne peut pas l'écrire par
// « file write ».
func TestSSHDConfig(t *testing.T) {
	h, calls := sftpHost(t, "")
	root := t.TempDir()
	h.FSRoot = root
	h.Chown = func(string, int, int) error { return nil }
	os.MkdirAll(filepath.Join(root, filepath.Dir(SFTPConfigTemplate)), 0o755)
	os.MkdirAll(filepath.Join(root, filepath.Dir(SFTPConfigFile)), 0o755)
	os.WriteFile(filepath.Join(root, SFTPConfigTemplate), repoTemplate(t), 0o644)
	dst := filepath.Join(root, SFTPConfigFile)
	if code, err := h.SSHD([]string{"config"}, nil, nil); code != 0 || err != nil {
		t.Fatalf("config : %d %v", code, err)
	}
	got, _ := os.ReadFile(dst)
	if st, _ := os.Stat(dst); string(got) != renderRepo(t) || st.Mode().Perm() != 0o644 {
		t.Fatalf("config : fichier %v\n%s", st.Mode(), got)
	}
	if len(*calls) != 1 || (*calls)[0].program != progSshd || (*calls)[0].args != "-t" {
		t.Fatalf("contrôle par sshd -t : %+v", *calls)
	}
	// Déjà à jour : rien d'écrit, rien de lancé.
	*calls = nil
	if code, err := h.SSHD([]string{"config"}, nil, nil); code != 0 || err != nil || len(*calls) != 0 {
		t.Fatalf("à jour : %d %v %+v", code, err, *calls)
	}
	for _, args := range [][]string{{"config", "yes"}, {"config", "no"}, {"config", "/tmp/x"}} {
		if code, err := h.SSHD(args, nil, nil); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%v accepté : %d %v", args, code, err)
		}
	}
	// Refusé par sshd -t : l'ancien fichier est remis.
	os.WriteFile(dst, []byte("# ancien\n"), 0o644)
	bad, _ := sftpHost(t, "")
	bad.FSRoot, bad.Chown = root, h.Chown
	bad.Run = func(string, []string, []byte) (int, error) { return 255, nil }
	if code, err := bad.SSHD([]string{"config"}, nil, nil); code == 0 || err == nil || !strings.Contains(err.Error(), "sshd -t") {
		t.Fatalf("refus de sshd -t : %d %v", code, err)
	}
	if after, _ := os.ReadFile(dst); string(after) != "# ancien\n" {
		t.Fatalf("ancien fichier non remis :\n%s", after)
	}
	// Modèle absent ou abîmé : rien d'écrit.
	os.WriteFile(filepath.Join(root, SFTPConfigTemplate), []byte("Match all\n"), 0o644)
	before, _ := os.ReadFile(dst)
	if code, _ := h.SSHD([]string{"config"}, nil, nil); code == 0 {
		t.Fatal("modèle abîmé accepté")
	}
	if after, _ := os.ReadFile(dst); string(after) != string(before) {
		t.Fatal("fichier changé par un modèle abîmé")
	}
	// Écriture directe refusée, quel que soit le contenu ; retrait permis.
	for _, c := range []string{renderRepo(t), "PermitRootLogin yes\n"} {
		if code, err := h.File([]string{"write", SFTPConfigFile}, strings.NewReader(c)); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("écriture directe acceptée : %d %v", code, err)
		}
	}
	if code, err := h.File([]string{"remove", SFTPConfigFile}, nil); code != 0 || err != nil {
		t.Fatalf("retrait : %d %v", code, err)
	}
	if code, _ := h.File([]string{"write", "/etc/ssh/sshd_config.d/zz.conf"}, strings.NewReader("x\n")); code != CodeRefused {
		t.Error("autre fichier de sshd_config.d accepté")
	}
}

func TestCheckAuthorizedKeys(t *testing.T) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaOK, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	rsaShort, _ := rsa.GenerateKey(rand.Reader, 2048)
	ed, ecLine, rsaLine := pubKey(t, edPub, "bob@poste"), pubKey(t, &ec.PublicKey, ""), pubKey(t, &rsaOK.PublicKey, "rsa 3072")
	for name, keys := range map[string]string{
		"vide":            "",
		"ed25519":         ed,
		"trois clés":      ed + "\n" + ecLine + "\n" + rsaLine + "\n",
		"lignes vides":    "\n" + ed + "\n\n" + ecLine + "\n",
		"espaces de bord": "  " + ed + "  \n",
		// Ce qui suit la clé est un commentaire, pour sshd aussi : une seconde clé y est sans effet.
		"commentaire qui ressemble à une clé": ed + " " + ecLine,
	} {
		if err := CheckAuthorizedKeys([]byte(keys)); err != nil {
			t.Errorf("%s refusées : %v", name, err)
		}
	}
	many := strings.Repeat(ed+"\n", MaxSFTPKeys+1)
	for name, keys := range map[string]string{
		"RSA 2048":              pubKey(t, &rsaShort.PublicKey, ""),
		"option command":        `command="/bin/sh" ` + ed,
		"option from":           `from="1.2.3.4" ` + ed,
		"option restrict":       "restrict " + ed,
		"texte":                 "bonjour",
		"type inconnu":          "ssh-dss AAAAB3NzaC1kc3MAAACBAP",
		"commentaire seul":      "# clé de Bob",
		"retour chariot":        ed + "\r\n",
		"caractère de contrôle": ed + "\x1b[31m",
		"trop de clés":          many,
		"base64 abîmée":         strings.Replace(ed, "AAAA", "@@@@", 1),
	} {
		if err := CheckAuthorizedKeys([]byte(keys)); !errors.Is(err, ErrRefused) {
			t.Errorf("%s acceptées : %v", name, err)
		}
	}
}

// Fichier de clés : seulement pour un compte SFTP, contenu contrôlé, mode 644 en root.
func TestSFTPKeysFileRule(t *testing.T) {
	h, _ := sftpHost(t, "")
	root := t.TempDir()
	h.FSRoot = root
	var owners []string
	h.Chown = func(path string, uid, gid int) error {
		owners = append(owners, filepath.Base(path))
		if uid != 0 || gid != 0 {
			t.Errorf("propriétaire %d:%d", uid, gid)
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Join(root, SFTPKeysDir), 0o755); err != nil {
		t.Fatal(err)
	}
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	key := pubKey(t, edPub, "bob") + "\n"
	if code, err := h.File([]string{"write", SFTPKeysDir + "/bob-sftp"}, strings.NewReader(key)); code != 0 || err != nil {
		t.Fatalf("clé d'un compte SFTP refusée : %d %v", code, err)
	}
	st, err := os.Stat(filepath.Join(root, SFTPKeysDir, "bob-sftp"))
	if err != nil || st.Mode().Perm() != 0o644 || len(owners) != 1 {
		t.Fatalf("fichier écrit : %v %v %v", st, err, owners)
	}
	if b, _ := os.ReadFile(filepath.Join(root, SFTPKeysDir, "bob-sftp")); string(b) != key {
		t.Fatalf("contenu : %q", b)
	}
	// Compte d'un site (G-241) : ses clés sont tenues ici aussi, il ne peut pas s'en ajouter.
	if code, err := h.File([]string{"write", SFTPKeysDir + "/example"}, strings.NewReader(key)); code != 0 || err != nil {
		t.Fatalf("clé du compte d'un site : %d %v", code, err)
	}
	if code, _ := h.File([]string{"write", SFTPKeysDir + "/example"}, strings.NewReader(`command="id" `+key)); code != CodeRefused {
		t.Error("clé avec option écrite pour le compte d'un site")
	}
	// Comptes qui ne sont ni des comptes SFTP ni des comptes de sites : refusés, même avec une
	// clé valable.
	for _, account := range []string{"root", "ubuntu", "wpanel", "bob-ssh", "bob-ftp", "legacy", "gone", "Bob-sftp"} {
		if code, err := h.File([]string{"write", SFTPKeysDir + "/" + account}, strings.NewReader(key)); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("clé de %s acceptée : %d %v", account, code, err)
		}
	}
	// Clé refusée : rien d'écrit.
	if code, _ := h.File([]string{"write", SFTPKeysDir + "/bob-sftp"}, strings.NewReader(`command="id" `+key)); code != CodeRefused {
		t.Error("clé avec option écrite")
	}
	if b, _ := os.ReadFile(filepath.Join(root, SFTPKeysDir, "bob-sftp")); string(b) != key {
		t.Fatalf("contenu changé par un refus : %q", b)
	}
	// Retrait : le fichier d'un compte, rien hors du dossier.
	if code, err := h.File([]string{"remove", SFTPKeysDir + "/bob-sftp"}, nil); code != 0 || err != nil {
		t.Fatalf("retrait : %d %v", code, err)
	}
	for _, p := range []string{SFTPKeysDir, SFTPKeysDir + "/../ssh_host_ed25519_key", SFTPKeysDir + "/a/b"} {
		if code, _ := h.File([]string{"remove", p}, nil); code != CodeRefused {
			t.Errorf("retrait de %s accepté", p)
		}
	}
}

// Nom du groupe des comptes SFTP de l'ancien modèle : jamais celui d'un site.
func TestSFTPGroupReserved(t *testing.T) {
	if !PrivilegedName("w3panel-sftp") {
		t.Error("nom du groupe SFTP non réservé pour le panneau")
	}
}

// sshdOutput : extrait de « sshd -T » pour un compte enfermé.
const sshdOutput = "port 22\nchrootdirectory /home\nforcecommand internal-sftp -u 0007\npermittty no\nallowtcpforwarding no\npasswordauthentication no\n"

func TestSSHDDomain(t *testing.T) {
	h, calls := sftpHost(t, sshdOutput)
	if code, err := h.SSHD([]string{"test"}, nil, nil); code != 0 || err != nil || len(*calls) != 1 || (*calls)[0].program != progSshd || (*calls)[0].args != "-t" {
		t.Fatalf("sshd test : %d %v %+v", code, err, *calls)
	}
	*calls = nil
	if code, err := h.SSHD([]string{"check", "bob-sftp"}, nil, nil); code != 0 || err != nil || len(*calls) != 1 ||
		(*calls)[0].args != "-T -C user=bob-sftp,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22" {
		t.Fatalf("sshd check : %d %v %+v", code, err, *calls)
	}
	// Bloc Match non appliqué (sshd_config sans « Include ») : refus, le panneau retire le compte.
	for name, out := range map[string]string{
		"sans enfermement":      strings.Replace(sshdOutput, "chrootdirectory /home\n", "chrootdirectory none\n", 1),
		"sans internal-sftp":    strings.Replace(sshdOutput, "forcecommand internal-sftp -u 0007\n", "", 1),
		"tty permis":            strings.Replace(sshdOutput, "permittty no", "permittty yes", 1),
		"redirections permises": strings.Replace(sshdOutput, "allowtcpforwarding no", "allowtcpforwarding yes", 1),
		"sortie vide":           "",
	} {
		h, _ := sftpHost(t, out)
		if code, err := h.SSHD([]string{"check", "bob-sftp"}, nil, nil); code != CodeRefused || !errors.Is(err, ErrRefused) {
			t.Errorf("%s : accepté (%d %v)", name, code, err)
		}
	}
	// Comptes qui ne sont pas des comptes SFTP, arguments inconnus : refus, rien de lancé.
	for _, args := range [][]string{{"check", "bob-ssh"}, {"check", "root"}, {"check", "ubuntu"}, {"check", "gone"}, {"check"}, {"check", "bob-sftp", "x"},
		{"-T"}, {"test", "-f", "/tmp/x"}, {"reload"}, {}, {"check", "bob-sftp\nroot"}} {
		h, calls := sftpHost(t, sshdOutput)
		if code, err := h.SSHD(args, nil, nil); code != CodeRefused || !errors.Is(err, ErrRefused) || len(*calls) != 0 {
			t.Errorf("sshd %v : accepté (%d %v %+v)", args, code, err, *calls)
		}
	}
}

// sshd ne fait que relire sa configuration : ni restart, ni stop, ni disable ; try-reload ne
// vaut que pour lui (le Redis d'un site, en particulier, ne l'accepte pas).
func TestServiceTryReloadOnlySSH(t *testing.T) {
	domainAllowed(t, "/usr/bin/systemctl", "try-reload-or-restart -- ssh", "service", "try-reload", "ssh")
	for _, args := range [][]string{
		{"restart", "ssh"}, {"reload", "ssh"}, {"disable-now", "ssh"}, {"enable-now", "ssh"}, {"try-reload", "sshd"}, {"try-reload", "ssh.service"},
		{"try-reload", "nginx"}, {"try-reload", "mariadb"}, {"try-reload", "php8.3-fpm"}, {"try-reload", RedisUnitPrefix + "example"},
	} {
		domainRefused(t, "service", args...)
	}
}

// Contrôle du rendu par le vrai sshd : syntaxe acceptée pour les deux réglages, bloc limité au
// groupe des comptes SFTP. La configuration principale suit celle d'Ubuntu : inclusion en
// haut, réglages ensuite ; sans « Match all », ces réglages tomberaient dans le bloc et ne
// vaudraient plus pour les autres comptes. Sauté sans /usr/sbin/sshd.
func TestSFTPConfigAgainstSshd(t *testing.T) {
	const sshd = "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		t.Skip("sshd absent")
	}
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	grp, err := user.LookupGroupId(me.Gid)
	if err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	hostKey := filepath.Join(dir, "hostkey")
	if err := os.WriteFile(hostKey, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dir, "d"), 0o755)
	main := "HostKey " + hostKey + "\nPidFile none\nInclude " + dir + "/d/*.conf\nPasswordAuthentication no\nX11Forwarding yes\nAllowTcpForwarding yes\nSubsystem sftp internal-sftp\n"
	cfg := filepath.Join(dir, "sshd_config")
	os.WriteFile(cfg, []byte(main), 0o644)
	query := func(user string) map[string]string {
		t.Helper()
		out, err := exec.Command(sshd, "-T", "-f", cfg, "-C", "user="+user+",host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22").CombinedOutput()
		if err != nil {
			t.Skipf("sshd -T indisponible ici : %v %s", err, out)
		}
		m := map[string]string{}
		for _, l := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(l, " "); ok {
				m[k] = v
			}
		}
		return m
	}
	// Comptes SFTP d'avant : le groupe des comptes SFTP est remplacé par celui du compte qui lance
	// l'essai ; le groupe du mot de passe (G-244) aussi quand pw, sinon par un nom absent.
	for _, pw := range []bool{false, true} {
		pwGroup := "absent-password"
		if pw {
			pwGroup = grp.Name
		}
		conf := strings.NewReplacer("Match Group "+SFTPGroup+"\n", "Match Group "+grp.Name+"\n", "Match Group "+SitePasswordGroup+"\n", "Match Group "+pwGroup+"\n").Replace(renderRepo(t))
		os.WriteFile(filepath.Join(dir, "d", "w3panel-sftp.conf"), []byte(conf), 0o644)
		if out, err := exec.Command(sshd, "-t", "-f", cfg).CombinedOutput(); err != nil {
			t.Fatalf("mot de passe %v : refusé par sshd -t : %v\n%s", pw, err, out)
		}
		in := query(me.Username)
		wantPW, wantMethods := map[bool]string{false: "no", true: "yes"}[pw], map[bool]string{false: "publickey", true: "publickey password"}[pw]
		if in["chrootdirectory"] != "/home" || in["forcecommand"] != "internal-sftp -u 0007" || in["permittty"] != "no" ||
			in["allowtcpforwarding"] != "no" || in["x11forwarding"] != "no" || in["passwordauthentication"] != wantPW || in["authenticationmethods"] != wantMethods {
			t.Errorf("mot de passe %v : compte du groupe : %v", pw, in)
		}
		out := query("root")
		if out["chrootdirectory"] != "none" || out["passwordauthentication"] != "no" || out["x11forwarding"] != "yes" || out["allowtcpforwarding"] != "yes" || out["forcecommand"] != "none" {
			t.Errorf("mot de passe %v : compte hors du groupe touché par le bloc : %v", pw, out)
		}
	}
	// Comptes des sites (G-241). Les trois groupes sont remplacés par des groupes du compte qui
	// lance l'essai, ou par des noms qui n'existent pas, pour jouer les trois états d'un compte
	// de site ; tout le reste est le rendu tel quel.
	gids, _ := me.GroupIds()
	var mine []string
	for _, id := range gids {
		if g, err := user.LookupGroupId(id); err == nil && g.Name != grp.Name {
			mine = append(mine, g.Name)
		}
	}
	if len(mine) < 2 {
		t.Skip("compte d'essai sans deux groupes secondaires")
	}
	site := func(owners, sftp, shell string) map[string]string {
		t.Helper()
		conf := strings.NewReplacer(SitePasswordGroup, "absent-password", SiteOwnersGroup, owners, SiteSFTPGroup, sftp, SiteShellGroup, shell).Replace(renderRepo(t))
		os.WriteFile(filepath.Join(dir, "d", "w3panel-sftp.conf"), []byte(conf), 0o644)
		if out, err := exec.Command(sshd, "-t", "-f", cfg).CombinedOutput(); err != nil {
			t.Fatalf("refusé par sshd -t : %v\n%s", err, out)
		}
		return query(me.Username)
	}
	// Compte de site que rien n'a ouvert : refusé.
	if got := site(grp.Name, "absent-sftp", "absent-shell"); got["denygroups"] != grp.Name || got["authorizedkeysfile"] == SFTPKeysDir+"/%u" {
		t.Errorf("compte de site fermé : %v", got)
	}
	// Shell : clés tenues par root, aucun tunnel, pas d'enfermement, pas refusé.
	if got := site(grp.Name, "absent-sftp", mine[0]); got["denygroups"] != "" || got["authorizedkeysfile"] != SFTPKeysDir+"/%u" || got["allowtcpforwarding"] != "no" ||
		got["x11forwarding"] != "no" || got["chrootdirectory"] != "none" || got["forcecommand"] != "none" || got["permittty"] != "yes" || got["passwordauthentication"] != "no" {
		t.Errorf("compte de site avec shell : %v", got)
	}
	// SFTP seul : enfermé dans /home, internal-sftp au masque 0027, arrivée dans son dossier.
	if got := site(grp.Name, mine[0], "absent-shell"); got["denygroups"] != "" || got["authorizedkeysfile"] != SFTPKeysDir+"/%u" || got["chrootdirectory"] != SFTPChroot ||
		got["forcecommand"] != "internal-sftp -u "+SiteSFTPUmask+" -d /%u" || got["permittty"] != "no" || got["allowtcpforwarding"] != "no" {
		t.Errorf("compte de site en SFTP seul : %v", got)
	}
	// Shell, et mot de passe permis par le site (G-244) : seule la méthode change, les règles du
	// mode restent (clés tenues par root, aucun tunnel).
	conf := strings.NewReplacer(SitePasswordGroup, mine[1], SiteOwnersGroup, grp.Name, SiteSFTPGroup, "absent-sftp", SiteShellGroup, mine[0]).Replace(renderRepo(t))
	os.WriteFile(filepath.Join(dir, "d", "w3panel-sftp.conf"), []byte(conf), 0o644)
	if got := query(me.Username); got["passwordauthentication"] != "yes" || got["authenticationmethods"] != "publickey password" ||
		got["authorizedkeysfile"] != SFTPKeysDir+"/%u" || got["allowtcpforwarding"] != "no" || got["denygroups"] != "" {
		t.Errorf("compte de site avec shell et mot de passe permis : %v", got)
	}
	// Compte qui n'est pas celui d'un site : aucun des blocs ne le touche.
	if got := site("absent-owners", "absent-sftp", "absent-shell"); got["denygroups"] != "" || got["authorizedkeysfile"] == SFTPKeysDir+"/%u" || got["allowtcpforwarding"] != "yes" {
		t.Errorf("compte hors des groupes des sites : %v", got)
	}
}

// G-195 (AG-02) : « sshd check-deny » confirme par sshd -T -C que sshd refuse le compte du site
// (DenyGroups w3panel-site-owners) ; sans le bloc (sshd_config sans Include), refus expliqué.
// Seulement pour le compte d'un site déjà membre du groupe.
func TestSSHDCheckDeny(t *testing.T) {
	h, calls := sftpHost(t, "port 22\ndenygroups w3panel-site-owners\npermittty yes\n")
	if code, err := h.SSHD([]string{"check-deny", "shop"}, nil, nil); code != 0 || err != nil {
		t.Fatalf("check-deny : %d %v", code, err)
	}
	if len(*calls) != 1 || (*calls)[0].program != progSshd || (*calls)[0].args != "-T -C user=shop,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22" {
		t.Fatalf("appel de sshd : %+v", *calls)
	}
	for _, out := range []string{"port 22\npermittty yes\n", "denygroups w3panel-site-owners-x\n", "denygroups autre\n"} {
		h, _ := sftpHost(t, out)
		if code, err := h.SSHD([]string{"check-deny", "shop"}, nil, nil); code != CodeRefused || !errors.Is(err, ErrRefused) ||
			!strings.Contains(err.Error(), "Include") {
			t.Errorf("%q accepté : %d %v", out, code, err)
		}
	}
	// Compte hors du groupe, compte SSH ou SFTP, compte du système : refusés sans lancer sshd.
	for _, name := range []string{"example", "bob-ssh", "bob-sftp", "root", "inconnu"} {
		h, calls := sftpHost(t, "denygroups w3panel-site-owners\n")
		if code, err := h.SSHD([]string{"check-deny", name}, nil, nil); code != CodeRefused || !errors.Is(err, ErrRefused) || len(*calls) != 0 {
			t.Errorf("%s : %d %v %+v", name, code, err, *calls)
		}
	}
}

// sshd applique-t-il au compte d'un site les règles de son mode (G-241) ? Sans le bloc de
// W3Panel, un compte ouvert aurait les réglages généraux de sshd : clés qu'il pose lui-même,
// tunnels, et pour le SFTP seul un accès sans enfermement.
func TestSSHDCheckSite(t *testing.T) {
	const keys = "authorizedkeysfile /etc/ssh/w3panel-keys/%u\nauthenticationmethods publickey\n"
	shell := keys + "allowtcpforwarding no\npermittty yes\nchrootdirectory none\nforcecommand none\n"
	sftp := keys + "allowtcpforwarding no\npermittty no\nchrootdirectory /home\nforcecommand internal-sftp -u 0027 -d /%u\n"
	// with : le compte « shop » (déjà dans le groupe des comptes de sites) mis dans un groupe.
	with := func(t *testing.T, out, group string) *Host {
		h, _ := sftpHost(t, out)
		raw, _ := os.ReadFile(h.GroupFile)
		text := string(raw)
		if group != "" {
			text = strings.Replace(text, group+":x:12", group+":x:12", 1)
			lines := strings.Split(text, "\n")
			for i, l := range lines {
				if strings.HasPrefix(l, group+":") {
					lines[i] = l + "shop"
				}
			}
			text = strings.Join(lines, "\n")
		}
		os.WriteFile(h.GroupFile, []byte(text), 0o644)
		return h
	}
	for name, c := range map[string]struct {
		out, group, mode string
		ok               bool
		miss             string
	}{
		"shell appliqué":                    {shell, SiteShellGroup, SiteLoginShell, true, ""},
		"sftp appliqué":                     {sftp, SiteSFTPGroup, SiteLoginSFTP, true, ""},
		"fermé appliqué":                    {"denygroups w3panel-site-owners\n", "", SiteLoginOff, true, ""},
		"shell sans le bloc":                {"authorizedkeysfile .ssh/authorized_keys\nallowtcpforwarding yes\nauthenticationmethods any\n", SiteShellGroup, SiteLoginShell, false, "allowtcpforwarding, authenticationmethods, authorizedkeysfile"},
		"shell encore refusé":               {shell + "denygroups w3panel-site-owners\n", SiteShellGroup, SiteLoginShell, false, "denygroups"},
		"sftp sans enfermement":             {shell, SiteSFTPGroup, SiteLoginSFTP, false, "chrootdirectory, forcecommand, permittty"},
		"sftp, masque de l'ancien bloc":     {strings.Replace(sftp, "-u 0027 -d /%u", "-u 0007", 1), SiteSFTPGroup, SiteLoginSFTP, false, "forcecommand"},
		"fermé non refusé":                  {shell, "", SiteLoginOff, false, ""},
		"groupe qui ne va pas avec le mode": {shell, SiteSFTPGroup, SiteLoginShell, false, ""},
		"mode ouvert, compte dans aucun":    {shell, "", SiteLoginShell, false, ""},
	} {
		h := with(t, c.out, c.group)
		code, err := h.SSHD([]string{"check-site", "shop", c.mode}, nil, nil)
		if c.ok && (code != 0 || err != nil) {
			t.Errorf("%s : %d %v", name, code, err)
		}
		if !c.ok && (code != CodeRefused || !errors.Is(err, ErrRefused) || (c.miss != "" && !strings.Contains(err.Error(), "("+c.miss+")"))) {
			t.Errorf("%s : accepté ou mal expliqué : %d %v", name, code, err)
		}
	}
	// Mot de passe permis par le site (G-244, compte dans SitePasswordGroup) : sshd doit appliquer
	// « publickey password » ; la méthode des clés seules ne suffit plus.
	pw := func(t *testing.T, out string) *Host {
		h := with(t, out, SiteShellGroup)
		raw, _ := os.ReadFile(h.GroupFile)
		os.WriteFile(h.GroupFile, []byte(strings.Replace(string(raw), SitePasswordGroup+":x:127:", SitePasswordGroup+":x:127:shop", 1)), 0o644)
		return h
	}
	if code, err := pw(t, shell).SSHD([]string{"check-site", "shop", SiteLoginShell}, nil, nil); code != CodeRefused || err == nil || !strings.Contains(err.Error(), "(authenticationmethods, passwordauthentication)") {
		t.Errorf("mot de passe permis, sshd en clés seules : %d %v", code, err)
	}
	withPW := strings.Replace(shell, "authenticationmethods publickey\n", "authenticationmethods publickey password\npasswordauthentication yes\n", 1)
	if code, err := pw(t, withPW).SSHD([]string{"check-site", "shop", SiteLoginShell}, nil, nil); code != 0 || err != nil {
		t.Errorf("mot de passe permis et appliqué : %d %v", code, err)
	}
	// Refus sans lancer sshd : compte qui n'est pas celui d'un site, mode inconnu.
	for _, args := range [][]string{{"check-site", "bob-sftp", "sftp"}, {"check-site", "root", "shell"}, {"check-site", "shop", "admin"}, {"check-site", "shop"}} {
		h, calls := sftpHost(t, shell)
		if code, err := h.SSHD(args, nil, nil); code != CodeRefused || !errors.Is(err, ErrRefused) || len(*calls) != 0 {
			t.Errorf("%v : %d %v %+v", args, code, err, *calls)
		}
	}
}
