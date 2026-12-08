package siteusers

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// SSHPasswordLogin lit dans la configuration de sshd si la connexion par mot de passe est
// permise hors des blocs Match, c'est-à-dire pour les comptes SSH des sites (le bloc de
// W3Panel ne la règle que pour le groupe w3panel-sftp). Lecture dans l'ordre
// d'OpenSSH : les lignes « Include » insèrent leurs fichiers à leur place, la première valeur
// trouvée l'emporte, un bloc « Match » (sauf « Match all ») suspend la lecture jusqu'au Match
// suivant, et la valeur par défaut d'OpenSSH est « yes ». known est faux si un fichier inclus
// est illisible (le 50-cloud-init.conf en 0600 d'Ubuntu, qui pose souvent
// « PasswordAuthentication no ») avant qu'une valeur ne soit trouvée.
func SSHPasswordLogin(config string) (allowed, known bool) {
	st := &sshdScan{base: filepath.Dir(config)}
	if !st.file(config, 0) {
		return true, false
	}
	if st.found {
		return st.value, true
	}
	return true, !st.unreadable
}

type sshdScan struct {
	base       string
	inMatch    bool
	found      bool
	value      bool
	unreadable bool
}

// file lit un fichier de configuration ; faux s'il est illisible.
func (st *sshdScan) file(path string, depth int) bool {
	fh, err := os.Open(path)
	if err != nil {
		return false
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	for sc.Scan() && !st.found {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(strings.Replace(line, "=", " ", 1))
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		switch {
		case key == "match":
			st.inMatch = !(len(fields) == 2 && strings.EqualFold(fields[1], "all"))
		case key == "include" && depth < 8:
			for _, pattern := range fields[1:] {
				if !filepath.IsAbs(pattern) {
					pattern = filepath.Join(st.base, pattern)
				}
				matches, _ := filepath.Glob(pattern)
				sort.Strings(matches)
				for _, m := range matches {
					if !st.file(m, depth+1) && !st.found {
						st.unreadable = true
					}
					if st.found {
						break
					}
				}
			}
		case key == "passwordauthentication" && !st.inMatch:
			if st.unreadable {
				return true // valeur d'un fichier illisible inconnue : rien de sûr
			}
			st.found, st.value = true, strings.EqualFold(fields[1], "yes")
		}
	}
	return true
}
