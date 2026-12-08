// Package provider : fournisseurs Git du module (docs/todo_module-git.md, §5.6, lot G2) :
// hôtes, clés d'hôte SSH épinglées, liens d'aide pour déposer la clé publique du site.
package provider

import (
	"bufio"
	_ "embed"
	"strings"
)

// Fournisseurs.
const (
	Custom    = "custom"
	GitHub    = "github"
	GitLab    = "gitlab"
	Bitbucket = "bitbucket"
)

// Provider : fournisseur Git.
type Provider struct {
	ID    string
	Label string
	// Hosts : hôtes SSH du fournisseur (clés épinglées dans known_hosts) ; vide : serveur
	// personnel, clé d'hôte acceptée explicitement par l'utilisateur (lot G3).
	Hosts []string
	// DeployKeysHelp : aide officielle des clés de déploiement (lecture seule, propres à un
	// dépôt), recommandées ; AccountKeys : page des clés du compte (accès à tous ses dépôts,
	// déconseillée).
	DeployKeysHelp string
	AccountKeys    string
}

var all = []Provider{
	{ID: Custom, Label: "Personal Git server"},
	{ID: GitHub, Label: "GitHub", Hosts: []string{"github.com"},
		DeployKeysHelp: "https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys", AccountKeys: "https://github.com/settings/keys"},
	{ID: GitLab, Label: "GitLab", Hosts: []string{"gitlab.com"}, DeployKeysHelp: "https://docs.gitlab.com/user/project/deploy_keys/"},
	{ID: Bitbucket, Label: "Bitbucket", Hosts: []string{"bitbucket.org", "ssh.bitbucket.org"}, DeployKeysHelp: "https://support.atlassian.com/bitbucket-cloud/docs/add-access-keys/"},
}

// All : fournisseurs, dans l'ordre de l'assistant.
func All() []Provider { return append([]Provider(nil), all...) }

// Get : fournisseur id (faux s'il est inconnu).
func Get(id string) (Provider, bool) {
	for _, p := range all {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

//go:embed known_hosts
var knownHosts string

// KnownHosts : lignes known_hosts épinglées des hôtes du fournisseur (vide : serveur personnel).
func KnownHosts(id string) string {
	p, ok := Get(id)
	if !ok || len(p.Hosts) == 0 {
		return ""
	}
	var b strings.Builder
	sc := bufio.NewScanner(strings.NewReader(knownHosts))
	for sc.Scan() {
		line := sc.Text()
		host, _, _ := strings.Cut(line, " ")
		for _, h := range p.Hosts {
			if host == h {
				b.WriteString(line + "\n")
			}
		}
	}
	return b.String()
}
