package provider

import (
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Clés d'hôte épinglées : chaque ligne se lit, et les empreintes sont celles publiées par les
// fournisseurs (relevé du 1er déc. 2026 : API de GitHub, documentation de GitLab.com, fichier
// known_hosts de Bitbucket). Une clé changée ou ajoutée par erreur fait échouer l'essai.
func TestKnownHostsPinned(t *testing.T) {
	want := map[string][]string{
		GitHub:    {"SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU", "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM", "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s"},
		GitLab:    {"SHA256:eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8", "SHA256:ROQFvPThGrW4RuWLoL9tq9I9zJ42fK4XywyRtbOz/EQ", "SHA256:HbW3g8zUjNSksFbqTiUWPWg2Bq1x8xdGUrliXFzSnUw"},
		Bitbucket: {"SHA256:46OSHA1Rmj8E8ERTC6xkNcmGOw9oFxYr0WF6zWW8l1E", "SHA256:FC73VB6C4OQLSCrjEayhMp9UMxS97caD/Yyi2bhW/J0", "SHA256:ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM"},
	}
	for id, fps := range want {
		kh := KnownHosts(id)
		var got []string
		rest := []byte(kh)
		for len(rest) > 0 {
			_, hosts, key, _, r, err := ssh.ParseKnownHosts(rest)
			if err != nil {
				break
			}
			rest = r
			p, _ := Get(id)
			for _, h := range hosts {
				if !strings.Contains(strings.Join(p.Hosts, " "), h) {
					t.Errorf("%s : hôte %s", id, h)
				}
			}
			if !strings.Contains(strings.Join(got, " "), ssh.FingerprintSHA256(key)) {
				got = append(got, ssh.FingerprintSHA256(key))
			}
		}
		if strings.Join(got, " ") != strings.Join(fps, " ") {
			t.Errorf("%s : empreintes %v", id, got)
		}
	}
	if KnownHosts(Custom) != "" || KnownHosts("absent") != "" {
		t.Fatal("clés pour un serveur personnel")
	}
	if p, ok := Get(GitHub); !ok || p.AccountKeys != "https://github.com/settings/keys" || !strings.HasPrefix(p.DeployKeysHelp, "https://") {
		t.Fatalf("%+v", p)
	}
}
