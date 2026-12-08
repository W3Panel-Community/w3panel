package remotebackup

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"w3panel/internal/system"
)

// Épinglage de la clé du serveur SFTP (G-067) : les clés présentées par le serveur sont lues
// par w3panel-rclone hostkey (ssh-keyscan), montrées à l'administrateur avec leur empreinte
// SHA256, puis enregistrées à sa confirmation (bouton « Save »). rclone les lit dans
// known_hosts (option known_hosts_file) et refuse la connexion si le serveur en présente une
// autre.

// hostKeyTypes : types de clés acceptés (ceux que ssh-keyscan demande).
var hostKeyTypes = map[string]bool{
	ssh.KeyAlgoED25519: true, ssh.KeyAlgoECDSA256: true, ssh.KeyAlgoECDSA384: true, ssh.KeyAlgoECDSA521: true, ssh.KeyAlgoRSA: true,
}

// maxHostKeys : nombre de clés gardées pour un serveur.
const maxHostKeys = 8

// ErrNoHostKey : le serveur n'a présenté aucune clé (injoignable, ou pas un serveur SSH).
var ErrNoHostKey = errors.New("The server did not present any SSH host key.")

// parseHostKey lit une clé « <type> <base64> » (un commentaire final est ignoré).
func parseHostKey(line string) (ssh.PublicKey, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 || !hostKeyTypes[fields[0]] {
		return nil, fmt.Errorf("clé SSH invalide : %q", line)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, err
	}
	key, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, err
	}
	if key.Type() != fields[0] {
		return nil, fmt.Errorf("type de clé %q annoncé, %q trouvé", fields[0], key.Type())
	}
	return key, nil
}

// ParseHostKeys contrôle les clés saisies (une « <type> <base64> » par ligne, lignes vides
// ignorées) et les rend sous forme normalisée, sans doublon ni commentaire.
func ParseHostKeys(text string) (string, error) {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		key, err := parseHostKey(line)
		if err != nil {
			return "", err
		}
		norm := key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	if len(out) == 0 || len(out) > maxHostKeys {
		return "", fmt.Errorf("%d clé(s) SSH", len(out))
	}
	return strings.Join(out, "\n"), nil
}

// HostKeyFingerprints : « <type> SHA256:… » de chaque clé valide (affichage).
func HostKeyFingerprints(text string) []string {
	out := []string{} // jamais nil : liste lue par les gabarits
	for _, line := range strings.Split(text, "\n") {
		if key, err := parseHostKey(strings.TrimSpace(line)); err == nil {
			out = append(out, key.Type()+" "+ssh.FingerprintSHA256(key))
		}
	}
	return out
}

// KnownHostsContent : fichier known_hosts de rclone pour le serveur host:port et ses clés
// (« [hôte]:port » hors du port 22, comme OpenSSH).
func KnownHostsContent(host, port, keys string) (string, error) {
	norm, err := ParseHostKeys(keys)
	if err != nil {
		return "", err
	}
	if !iniSafe(host) || strings.ContainsAny(host, " ,") {
		return "", fmt.Errorf("hôte invalide : %q", host)
	}
	addr := knownhosts.Normalize(net.JoinHostPort(host, port))
	var b strings.Builder
	for _, line := range strings.Split(norm, "\n") {
		key, err := parseHostKey(line)
		if err != nil {
			return "", err
		}
		b.WriteString(knownhosts.Line([]string{addr}, key))
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// FetchHostKeys : clés présentées par le serveur SFTP host:port (w3panel-rclone hostkey),
// normalisées, à montrer à l'administrateur avant leur enregistrement.
func (s *Service) FetchHostKeys(ctx context.Context, host, port string) (string, error) {
	p, err := strconv.Atoi(port)
	if err != nil || !validHost(host) {
		return "", fmt.Errorf("Host or port is not valid.")
	}
	res, err := s.commandRunner(ctx)(system.RcloneHostKey(host, p))
	// ssh-keyscan (sortie d'erreur écartée par w3panel-rclone, dont les refus sortent en
	// code 2) répond 1 quand il n'a reçu aucune clé : port fermé, hôte injoignable, pas un
	// serveur SSH. Sur la VM, la page n'affichait que « commande rclone hostkey : code 1 ».
	var se *system.Error
	if errors.As(err, &se) && se.Code == 1 && !se.TimedOut && se.Err == nil && se.Stderr == "" {
		return "", ErrNoHostKey
	}
	if err != nil {
		return "", err
	}
	var lines []string
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		// ssh-keyscan : « <hôte> <type> <base64> » ; commentaires « # … ».
		f := strings.Fields(line)
		if len(f) == 3 && !strings.HasPrefix(f[0], "#") {
			if _, err := parseHostKey(f[1] + " " + f[2]); err == nil {
				lines = append(lines, f[1]+" "+f[2])
			}
		}
	}
	if len(lines) == 0 {
		return "", ErrNoHostKey
	}
	return ParseHostKeys(strings.Join(lines, "\n"))
}
