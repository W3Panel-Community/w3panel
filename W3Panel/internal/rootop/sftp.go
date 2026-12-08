package rootop

// Comptes SFTP des sites, enfermés dans /home par OpenSSH (G-130). Un compte SFTP n'a pas de
// shell : sshd lui impose internal-sftp et l'enferme dans /home (dossier de root, seule forme
// qu'OpenSSH accepte sans montage) ; il arrive dans le dossier de son site (dossier personnel
// « /<site> », vu depuis l'enfermement) et n'entre que là où les droits Unix le laissent
// entrer. Ses clés sont dans /etc/ssh/w3panel-keys/<compte>, écrites ici en root : le
// compte ne peut ni en ajouter ni y mettre d'option (« command= »…).
//
// Le fichier de sshd est rendu ici, à partir du modèle du paquet et d'un seul réglage (mot de
// passe permis ou non) : le panneau ne l'écrit jamais lui-même.

import (
	"bytes"
	"crypto/rsa"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	// SFTPGroup : groupe des comptes SFTP ; le bloc Match du fichier de sshd ne vise que lui.
	SFTPGroup = "w3panel-sftp"
	// SFTPConfigFile : bloc Match des comptes SFTP, inclus par sshd_config (Debian 12 et plus,
	// Ubuntu 22.04 et plus : « Include /etc/ssh/sshd_config.d/*.conf »).
	SFTPConfigFile = "/etc/ssh/sshd_config.d/w3panel-sftp.conf"
	// SFTPConfigTemplate : modèle de SFTPConfigFile, livré par le paquet (jamais un chemin
	// reçu du panneau ni celui de app.resources_dir).
	SFTPConfigTemplate = "/usr/share/w3panel/resources/etc/ssh/w3panel-sftp.conf"
	// SFTPKeysDir : clés des comptes SFTP, une par fichier au nom du compte.
	SFTPKeysDir = "/etc/ssh/w3panel-keys"
	// SFTPChroot : enfermement des comptes SFTP. /home appartient à root ; les dossiers des sites
	// (770) et des personnes (750) restent fermés aux autres comptes.
	SFTPChroot = "/home"
	// SFTPUmask : masque des fichiers créés en SFTP (fichiers 660, dossiers 770 : le groupe du
	// site, qui est celui de PHP-FPM, peut les lire et les modifier).
	SFTPUmask = "0007"
	// MaxSFTPKeys : nombre maximal de clés d'un compte.
	MaxSFTPKeys = 50
	// MinRSABits : taille minimale d'une clé RSA.
	MinRSABits = 3072
	progSshd   = "/usr/sbin/sshd"
)

// RenderSFTPConfig contrôle le modèle du fichier de sshd des comptes de sites (SFTPConfigTemplate,
// livré par le paquet) et le rend tel quel : depuis G-244 il n'a plus de variable, le mot de
// passe se règle par site (groupe SitePasswordGroup, bloc en tête du modèle). Un modèle qui
// garde une variable, ou qui n'a pas ce bloc en tête, n'est jamais posé. Il se termine par
// « Match all » : le fichier est inclus en haut de sshd_config, dont la suite tomberait sinon
// dans le dernier bloc.
func RenderSFTPConfig(tpl []byte) ([]byte, error) {
	out := string(tpl)
	if strings.Contains(out, "{{") {
		return nil, fmt.Errorf("modèle %s : variable inattendue", SFTPConfigTemplate)
	}
	first := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "Match ") {
			first = l
			break
		}
	}
	if first != "Match Group "+SitePasswordGroup {
		return nil, fmt.Errorf("modèle %s : le bloc du groupe %s doit être le premier", SFTPConfigTemplate, SitePasswordGroup)
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "Match all") {
		return nil, fmt.Errorf("modèle %s : « Match all » attendu à la fin", SFTPConfigTemplate)
	}
	return []byte(out), nil
}

// sshdConfig écrit le fichier de sshd des comptes de sites à partir du modèle du paquet, lu par
// sshd en root ; le panneau n'en donne jamais le texte. Contrôlé par « sshd -t » : refusé, l'ancien
// fichier est remis (ou le nouveau retiré s'il n'y en avait pas). Le rechargement de sshd reste au
// panneau. Rien n'est écrit si le fichier est déjà à jour.
func (h *Host) sshdConfig() (int, error) {
	tpl, err := os.ReadFile(h.fs(SFTPConfigTemplate))
	if err != nil {
		return 1, err
	}
	content, err := RenderSFTPConfig(tpl)
	if err != nil {
		return 1, err
	}
	old, oerr := os.ReadFile(h.fs(SFTPConfigFile))
	if oerr == nil && bytes.Equal(old, content) {
		return 0, nil
	}
	t := &target{path: SFTPConfigFile, mode: 0o644}
	if err := h.writeFile(&accounts{}, t, content); err != nil {
		return 1, err
	}
	if code, err := h.Run(progSshd, []string{"-t"}, nil); code == 0 && err == nil {
		return 0, nil
	}
	if oerr == nil {
		if err := h.writeFile(&accounts{}, t, old); err != nil {
			return 1, fmt.Errorf("configuration refusée par sshd -t ; ancien fichier non remis : %w", err)
		}
	} else if err := os.Remove(h.fs(SFTPConfigFile)); err != nil {
		return 1, fmt.Errorf("configuration refusée par sshd -t ; nouveau fichier non retiré : %w", err)
	}
	return 1, fmt.Errorf("configuration refusée par sshd -t : ancien fichier gardé")
}

// sftpKeyTypes : types de clé acceptés (OpenSSH 8.2 et plus pour les clés matérielles « sk- »).
// Ni DSA (retiré d'OpenSSH), ni certificats.
var sftpKeyTypes = map[string]bool{
	ssh.KeyAlgoED25519: true, ssh.KeyAlgoECDSA256: true, ssh.KeyAlgoECDSA384: true, ssh.KeyAlgoECDSA521: true,
	ssh.KeyAlgoSKED25519: true, ssh.KeyAlgoSKECDSA256: true, ssh.KeyAlgoRSA: true,
}

// CheckAuthorizedKeys contrôle les clés d'un compte SFTP, une par ligne (lignes vides
// ignorées) : forme OpenSSH « type clé [commentaire] », sans aucune option (« command= »,
// « from= »… changeraient ce que sshd permet), d'un type accepté, RSA d'au moins MinRSABits.
// Le panneau s'en sert pour répondre dans le formulaire ; le contrôle qui compte est celui-ci,
// refait du côté root avant l'écriture du fichier.
func CheckAuthorizedKeys(content []byte) error {
	ls, err := lines(content)
	if err != nil {
		return err
	}
	n := 0
	for i, l := range ls {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if n++; n > MaxSFTPKeys {
			return refuse("plus de %d clés", MaxSFTPKeys)
		}
		if strings.HasPrefix(l, "#") {
			return refuse("clé %d : commentaire seul refusé", i+1)
		}
		key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil {
			return refuse("clé %d : clé publique OpenSSH attendue (« type clé commentaire »)", i+1)
		}
		if len(options) > 0 || len(rest) > 0 {
			return refuse("clé %d : options et lignes multiples refusées", i+1)
		}
		if !sftpKeyTypes[key.Type()] {
			return refuse("clé %d : type %q refusé", i+1, key.Type())
		}
		if key.Type() == ssh.KeyAlgoRSA {
			ck, ok := key.(ssh.CryptoPublicKey)
			if !ok {
				return refuse("clé %d : clé RSA illisible", i+1)
			}
			if pk, ok := ck.CryptoPublicKey().(*rsa.PublicKey); !ok || pk.N.BitLen() < MinRSABits {
				return refuse("clé %d : clé RSA de moins de %d bits", i+1, MinRSABits)
			}
		}
	}
	return nil
}

// sftp renvoie un compte SFTP : compte géré, membre de SFTPGroup.
func (a *accounts) sftp(name string) (passwdEntry, error) {
	u, err := a.managed(name)
	if err != nil {
		return passwdEntry{}, err
	}
	if !slices.Contains(a.groups[SFTPGroup].Members, name) {
		return passwdEntry{}, refuse("compte %q : pas un compte SFTP", name)
	}
	return u, nil
}

// SSHD exécute une opération sur sshd : args est la ligne reçue après « sshd ».
//
//	test               sshd -t (configuration valide ?)
//	check <compte>     sshd applique bien l'enfermement au compte SFTP
//	config yes|no      fichier des comptes SFTP rendu depuis le modèle, mot de passe permis ou non
//	limits, effective, penalties, clear-penalties : Login Protection (sshlimits.go)
func (h *Host) SSHD(args []string, _ io.Reader, out io.Writer) (int, error) {
	if err := cleanArgs(args); err != nil {
		return CodeRefused, err
	}
	switch {
	case len(args) == 1 && args[0] == "test":
		return h.Run(progSshd, []string{"-t"}, nil)
	case len(args) == 2 && args[0] == "check":
		return h.sshdCheck(args[1])
	case len(args) == 1 && args[0] == "config":
		return h.sshdConfig()
	case len(args) == 2 && args[0] == "check-deny":
		return h.sshdCheckSite(args[1], SiteLoginOff)
	case len(args) == 3 && args[0] == "check-site":
		return h.sshdCheckSite(args[1], args[2])
	case len(args) >= 1 && args[0] == "limits":
		return h.sshdLimits(args[1:])
	case len(args) == 1 && args[0] == "effective":
		return h.sshdEffective(out)
	case len(args) == 1 && args[0] == "penalties":
		return h.sshdPenalties(out)
	case len(args) == 1 && args[0] == "clear-penalties":
		return h.sshdReload()
	}
	return CodeRefused, refuse("sshd : « test », « check <compte> », « check-deny <compte> », « check-site <compte> <mode> », « config », « limits … », « effective », « penalties » ou « clear-penalties » attendu")
}

// SiteSFTPUmask : masque des fichiers créés en SFTP par le compte d'un site : 640 et 750
// (docs/todo_compte-unique-par-site.md ; le groupe du site n'a plus de membre qui écrive).
const SiteSFTPUmask = "0027"

// sshdCheckSite vérifie, par « sshd -T -C », que sshd applique au compte d'un site ce que son
// mode demande (G-195, G-241). Sans le bloc Match (sshd_config sans « Include » de
// sshd_config.d, fichier retiré ou refusé par sshd -t), le compte aurait les réglages généraux
// de sshd : joignable alors qu'il doit être refusé, avec un shell alors qu'il doit être
// enfermé, ou avec des clés qu'il pose lui-même. Le panneau n'ouvre une connexion que si ce
// contrôle passe.
//   - off : son groupe SiteOwnersGroup figure dans DenyGroups ;
//   - shell : clés lues dans SFTPKeysDir, aucun tunnel, et il n'est pas refusé ;
//   - sftp : en plus, enfermé dans SFTPChroot avec internal-sftp, sans terminal.
func (h *Host) sshdCheckSite(name, mode string) (int, error) {
	a, err := h.load()
	if err != nil {
		return 1, err
	}
	if _, err := a.site(name); err != nil {
		return CodeRefused, err
	}
	member := func(group string) bool { return slices.Contains(a.groups[group].Members, name) }
	expected := map[string]bool{SiteOwnersGroup: true, SiteShellGroup: mode == SiteLoginShell, SiteSFTPGroup: mode == SiteLoginSFTP}
	if mode != SiteLoginOff && mode != SiteLoginShell && mode != SiteLoginSFTP {
		return CodeRefused, refuse("sshd check-site : « shell », « sftp » ou « off » attendu")
	}
	for group, in := range expected {
		if member(group) != in {
			return CodeRefused, refuse("compte %q : groupe %s inattendu pour le mode %s", name, group, mode)
		}
	}
	if h.Capture == nil {
		return 1, fmt.Errorf("sshd : lecture de la configuration indisponible")
	}
	out, code, err := h.Capture(progSshd, []string{"-T", "-C", "user=" + name + ",host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22"})
	if err != nil || code != 0 {
		return 1, fmt.Errorf("sshd -T : code %d : %v", code, err)
	}
	got := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		got[strings.ToLower(k)] = strings.TrimSpace(v)
	}
	denied := slices.Contains(strings.Fields(got["denygroups"]), SiteOwnersGroup)
	hint := " : vérifier « Include /etc/ssh/sshd_config.d/*.conf » dans sshd_config"
	if mode == SiteLoginOff {
		if !denied {
			return CodeRefused, refuse("sshd ne refuse pas le compte du site %q%s", name, hint)
		}
		return 0, nil
	}
	want := map[string]string{"authorizedkeysfile": SFTPKeysDir + "/%u", "allowtcpforwarding": "no", "authenticationmethods": "publickey"}
	// Mot de passe permis par le site (G-244) : le bloc de SitePasswordGroup, en tête du fichier,
	// doit l'emporter sur celui du mode.
	if member(SitePasswordGroup) {
		want["authenticationmethods"], want["passwordauthentication"] = "publickey password", "yes"
	}
	if mode == SiteLoginSFTP {
		want["chrootdirectory"], want["forcecommand"], want["permittty"] = SFTPChroot, "internal-sftp -u "+SiteSFTPUmask+" -d /%u", "no"
	}
	var missing []string
	for k, v := range want {
		if got[k] != v {
			missing = append(missing, k)
		}
	}
	if denied {
		missing = append(missing, "denygroups")
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return CodeRefused, refuse("sshd n'applique pas au compte du site %q les règles du mode %s (%s)%s", name, mode, strings.Join(missing, ", "), hint)
	}
	return 0, nil
}

// sshdCheck vérifie, par « sshd -T -C », que sshd applique au compte SFTP l'enfermement et
// internal-sftp. Sans le bloc Match (sshd_config sans « Include » de sshd_config.d, fichier
// absent ou retiré), un compte SFTP aurait l'accès SFTP de sshd sans enfermement si le serveur
// sert internal-sftp à tous : le panneau ne crée le compte que si ce contrôle passe.
func (h *Host) sshdCheck(name string) (int, error) {
	a, err := h.load()
	if err != nil {
		return 1, err
	}
	if _, err := a.sftp(name); err != nil {
		return CodeRefused, err
	}
	if h.Capture == nil {
		return 1, fmt.Errorf("sshd : lecture de la configuration indisponible")
	}
	out, code, err := h.Capture(progSshd, []string{"-T", "-C", "user=" + name + ",host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22"})
	if err != nil || code != 0 {
		return 1, fmt.Errorf("sshd -T : code %d : %v", code, err)
	}
	want := map[string]string{"chrootdirectory": SFTPChroot, "forcecommand": "internal-sftp -u " + SFTPUmask, "permittty": "no", "allowtcpforwarding": "no"}
	for _, l := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		if w, ok := want[strings.ToLower(k)]; ok && strings.TrimSpace(v) == w {
			delete(want, strings.ToLower(k))
		}
	}
	if len(want) > 0 {
		missing := make([]string, 0, len(want))
		for k := range want {
			missing = append(missing, k)
		}
		slices.Sort(missing)
		return CodeRefused, refuse("sshd n'applique pas l'enfermement SFTP au compte %q (%s) : vérifier « Include /etc/ssh/sshd_config.d/*.conf » dans sshd_config", name, strings.Join(missing, ", "))
	}
	return 0, nil
}
