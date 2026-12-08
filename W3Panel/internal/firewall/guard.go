package firewall

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// DefaultSSHConfig : configuration de sshd lue pour connaître le port SSH protégé.
const DefaultSSHConfig = "/etc/ssh/sshd_config"

// LockoutError : modification refusée par le garde-fou (G-082). Message en anglais (langue de
// l'interface), affiché tel quel.
type LockoutError struct {
	Port int
	Name string     // « SSH » ou « W3Panel »
	From netip.Addr // valide : l'accès de cette adresse serait coupé ; sinon : de toute adresse
}

func (e *LockoutError) Error() string {
	if e.From.IsValid() {
		return fmt.Sprintf("This change would block your own access to the panel (port %d from %s). Keep a rule that allows this address.", e.Port, e.From)
	}
	return fmt.Sprintf("This change would close port %d (%s) to every address. Keep at least one rule for this port.", e.Port, e.Name)
}

// guard refuse le passage de current à next s'il ferme un port protégé (SSH, panneau) qui
// était ouvert, ou le port du panneau à l'adresse from (si valide et hors boucle locale, que
// UFW laisse toujours passer). Une liste vide vaut « tout ouvert » (UFW désactivé).
func (s *Service) guard(current, next []Rule, from netip.Addr) error {
	panel := s.PanelPort
	if panel == 0 {
		panel = 8443
	}
	protected := []LockoutError{{Port: panel, Name: "W3Panel"}}
	for _, p := range SSHPorts(s.sshConfig()) {
		if p != panel {
			protected = append(protected, LockoutError{Port: p, Name: "SSH"})
		}
	}
	for _, p := range protected {
		if opened(current, p.Port, netip.Addr{}) && !opened(next, p.Port, netip.Addr{}) {
			e := p
			return &e
		}
	}
	from = from.Unmap()
	if from.IsValid() && !from.IsLoopback() && opened(current, panel, from) && !opened(next, panel, from) {
		return &LockoutError{Port: panel, Name: "W3Panel", From: from}
	}
	return nil
}

// opened : vrai si rules ouvre port (à from si valide, sinon à au moins une adresse) ; liste
// vide : UFW désactivé, tout est ouvert.
func opened(rules []Rule, port int, from netip.Addr) bool {
	if len(rules) == 0 {
		return true
	}
	for _, r := range rules {
		if !portIn(r.PortRange, port) {
			continue
		}
		if !from.IsValid() {
			return true
		}
		if pfx, err := netip.ParsePrefix(r.Source); err == nil && pfx.Contains(from) {
			return true
		}
		if a, err := netip.ParseAddr(r.Source); err == nil && a == from {
			return true
		}
	}
	return false
}

// portIn : vrai si port est dans la plage « a » ou « a-b ».
func portIn(rng string, port int) bool {
	lo, hi, found := strings.Cut(rng, "-")
	if !found {
		hi = lo
	}
	a, err1 := strconv.Atoi(lo)
	b, err2 := strconv.Atoi(hi)
	return err1 == nil && err2 == nil && a <= port && port <= b
}

func (s *Service) sshConfig() string {
	if s.SSHConfig != "" {
		return s.SSHConfig
	}
	return DefaultSSHConfig
}

// SSHPorts : ports des lignes « Port » de la configuration de sshd et des fichiers .conf de
// <configuration>.d (ordre de lecture d'OpenSSH ; un fichier illisible, comme le 0600 de
// cloud-init sur Ubuntu, est ignoré) ; 22 si aucune ligne n'est trouvée. Les blocs Match ne
// peuvent pas contenir Port : toutes les lignes comptent.
func SSHPorts(config string) []int {
	files := []string{config}
	if more, err := filepath.Glob(config + ".d/*.conf"); err == nil {
		sort.Strings(more)
		files = append(files, more...)
	}
	seen := map[int]bool{}
	var out []int
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			fields := strings.Fields(strings.ReplaceAll(sc.Text(), "=", " "))
			if len(fields) != 2 || !strings.EqualFold(fields[0], "port") {
				continue
			}
			if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p < 65536 && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		fh.Close()
	}
	if len(out) == 0 {
		return []int{22}
	}
	return out
}
