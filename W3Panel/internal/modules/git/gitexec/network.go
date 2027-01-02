package gitexec

import (
	"bytes"
	"context"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Délais des opérations réseau (§5.4).
const (
	TimeoutRemote = 30 * time.Second
	TimeoutFetch  = 5 * time.Minute
	TimeoutClone  = 15 * time.Minute
)

// Extra : ce qu'une commande git reçoit en plus pour joindre un dépôt : options -c,
// environnement, et identifiants confiés à l'unité seule (clé et clés d'hôte, lus par ssh dans
// $CREDENTIALS_DIRECTORY ; jamais sur le disque du site).
type Extra struct {
	Args  []string
	Env   []string
	Creds map[string][]byte
	// Output : octets gardés de la sortie standard (listes de fichiers du dépôt local, MaxList) ;
	// 0 : MaxOutput.
	Output int
}

// Network : options de connexion au dépôt r, à l'adresse épinglée ip. SSH : clé et clés d'hôte
// obligatoires, ssh sans configuration, hôte vérifié strictement sous son nom (HostKeyAlias),
// connexion à l'adresse épinglée (HostName). HTTPS : adresse épinglée (http.curloptResolve),
// aucune redirection, aucun identifiant (dépôt public).
func Network(r Remote, ip netip.Addr, key []byte, knownHosts string) (Extra, error) {
	var x Extra
	switch r.Scheme {
	case "https":
		addr := ip.String()
		if ip.Is6() {
			addr = "[" + addr + "]"
		}
		x.Args = []string{"-c", "http.curloptResolve=" + r.Host + ":" + strconv.Itoa(r.Port) + ":" + addr, "-c", "http.followRedirects=false"}
	case "ssh":
		if len(key) == 0 || strings.TrimSpace(knownHosts) == "" {
			return x, refuse("dépôt SSH : clé du site et clés d'hôte attendues")
		}
		x.Creds = map[string][]byte{"key": key, "known_hosts": []byte(knownHosts)}
		x.Env = []string{"GIT_SSH_VARIANT=ssh", "GIT_SSH_COMMAND=" + SSHCommand(r, ip)}
	default:
		return x, refuse("protocole %q", r.Scheme)
	}
	return x, nil
}

// SSHCommand : commande ssh de git (interprétée par le shell de git : seules des valeurs
// contrôlées y entrent, nom d'hôte et adresse).
func SSHCommand(r Remote, ip netip.Addr) string {
	return `ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityFile="$CREDENTIALS_DIRECTORY/key"` +
		` -o UserKnownHostsFile="$CREDENTIALS_DIRECTORY/known_hosts" -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes` +
		` -o UpdateHostKeys=no -o HostKeyAlias=` + r.Host + ` -o HostName=` + ip.String() + ` -o ConnectTimeout=20`
}

// HostKey : clé d'hôte présentée par un serveur personnel.
type HostKey struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

// Keyscan : clés d'hôte d'un serveur (ssh-keyscan, en root : aucun secret) ; remplacé dans les
// essais.
var Keyscan = func(ctx context.Context, ip netip.Addr, port int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/ssh-keyscan", "-T", "10", "-p", strconv.Itoa(port), "-t", "ed25519,ecdsa,rsa", "--", ip.String())
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	var out limitedBuffer
	cmd.Stdout = &out
	err := cmd.Run()
	return out.kept.Bytes(), err
}

// ScanHostKeys : clés d'hôte du serveur, réécrites sous le nom de l'hôte (alias des
// known_hosts), avec leurs empreintes. accept non vide : seule la clé de cette empreinte est
// gardée (refus si le serveur ne la présente plus).
func ScanHostKeys(ctx context.Context, r Remote, ip netip.Addr, accept string) (lines string, keys []HostKey, err error) {
	out, _ := Keyscan(ctx, ip, r.Port)
	var b strings.Builder
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || strings.HasPrefix(line, "#") {
			continue
		}
		pub, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(f[1] + " " + f[2]))
		if perr != nil {
			continue
		}
		fp := ssh.FingerprintSHA256(pub)
		if accept != "" && fp != accept {
			continue
		}
		keys = append(keys, HostKey{Type: pub.Type(), Fingerprint: fp})
		b.WriteString(r.Host + " " + f[1] + " " + f[2] + "\n")
	}
	if len(keys) == 0 {
		if accept != "" {
			return "", nil, &Failure{Kind: FailHostKey, Detail: "the server no longer presents the accepted host key " + accept}
		}
		return "", nil, &Failure{Kind: FailNetwork, Detail: "no SSH host key could be read from " + r.Host}
	}
	return b.String(), keys, nil
}

// Natures d'échec rendues au panneau (messages compréhensibles, §5.6, étape 6).
const (
	FailAuth      = "auth"      // clé refusée : clé publique pas ajoutée chez le fournisseur
	FailHostKey   = "hostkey"   // clé d'hôte inconnue ou changée
	FailNotFound  = "notfound"  // dépôt introuvable (ou privé sans accès)
	FailNetwork   = "network"   // résolution, connexion, délai
	FailBranch    = "branch"    // branche absente
	FailNoBranch  = "nobranch"  // dépôt sans branche
	FailNotEmpty  = "notempty"  // dossier de destination non vide
	FailOverwrite = "overwrite" // fichiers présents qui seraient écrasés
	FailState     = "state"     // état du dossier incompatible (dépôt présent, pas un dépôt…)
	FailReadOnly  = "readonly"  // clé sans droit d'écriture chez le fournisseur (envoi)
	FailOther     = "other"
)

// Failure : échec d'une opération, sans secret.
type Failure struct {
	Kind   string `json:"kind"`
	Detail string `json:"detail,omitempty"`
}

func (f *Failure) Error() string { return f.Kind + ": " + f.Detail }

// classify : nature d'un échec de git d'après sa sortie d'erreur (git en anglais, LC_ALL=C).
func classify(stderr []byte) *Failure {
	s := string(stderr)
	kind := FailOther
	switch {
	case strings.Contains(s, "Permission denied (publickey"):
		kind = FailAuth
	case readOnly(s):
		kind = FailReadOnly
	case strings.Contains(s, "could not read Username") || strings.Contains(s, "Authentication failed"):
		// HTTPS sans identifiant (dépôt public) : le fournisseur demande une authentification
		// pour un dépôt qui n'existe pas ou qui est privé (GitHub répond 401 dans les deux cas).
		kind = FailNotFound
	case strings.Contains(s, "Host key verification failed") || strings.Contains(s, "REMOTE HOST IDENTIFICATION HAS CHANGED") || strings.Contains(s, "No ED25519 host key is known") || strings.Contains(s, "host key is known"):
		kind = FailHostKey
	case strings.Contains(s, "Repository not found") || strings.Contains(s, "does not appear to be a git repository") || strings.Contains(s, "not found") && strings.Contains(s, "repository"):
		kind = FailNotFound
	case strings.Contains(s, "Could not resolve") || strings.Contains(s, "Connection timed out") || strings.Contains(s, "Connection refused") || strings.Contains(s, "Network is unreachable") || strings.Contains(s, "timed out"):
		kind = FailNetwork
	case strings.Contains(s, "would be overwritten"):
		kind = FailOverwrite
	case strings.Contains(s, "Remote branch") && strings.Contains(s, "not found") || strings.Contains(s, "couldn't find remote ref"):
		kind = FailBranch
	}
	return &Failure{Kind: kind, Detail: cleanDetail(stderr)}
}

// readOnly : refus d'écriture d'une clé de déploiement en lecture seule (messages de GitHub,
// GitLab et Bitbucket).
func readOnly(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "marked as read only") || strings.Contains(l, "is read-only") || strings.Contains(l, "not allowed to push") ||
		strings.Contains(l, "does not have write access") || strings.Contains(l, "write access to this project")
}

// cleanDetail : sortie d'erreur gardée pour l'utilisateur : lignes utiles, sans caractères de
// contrôle, 800 octets au plus.
func cleanDetail(b []byte) string {
	var lines []string
	for _, l := range bytes.Split(b, []byte("\n")) {
		t := clip(strings.TrimSpace(string(l)), 300)
		if t == "" || strings.HasPrefix(t, "Warning: Permanently added") {
			continue
		}
		lines = append(lines, t)
	}
	return clip(strings.Join(lines, " | "), 800)
}
