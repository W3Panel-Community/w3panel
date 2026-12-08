package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runSetupOut lance w3panel-setup avec ses arguments et renvoie sa sortie standard.
func (e *env) runSetupOut(t *testing.T, args []string, more ...string) string {
	t.Helper()
	cmd := exec.Command("bash", append([]string{"w3panel-setup"}, args...)...)
	cmd.Env = append(append(os.Environ(), e.extra...), more...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("w3panel-setup %v : %v\n%s\n%s", args, err, out.String(), errb.String())
	}
	return out.String()
}

func readToken(t *testing.T, e *env) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.root, "opt/w3panel/htdocs/app/data/setup_token"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// Installation neuve : liens de création de l'administrateur, jeton après « # » (G-048),
// pour chaque adresse de la machine (IPv6 entre crochets) et son nom complet. Aussi quand le
// panneau ne répond pas : voir TestSetupHealthFailureFails (sortie en erreur, G-379).
func TestSetupPrintsSetupLinks(t *testing.T) {
	{
		e := newEnv(t)
		out := e.runSetupOut(t, nil)
		token := readToken(t, e)
		for _, host := range []string{"192.0.2.10", "[2001:db8::10]", "vm1.example.test"} {
			if want := "https://" + host + ":8443/admin/user/creation#setup=" + token + "\n"; !strings.Contains(out, want) {
				t.Errorf("lien absent : %s\n%s", want, out)
			}
		}
		if !strings.Contains(out, "Jeton seul, pour le champ « Setup Token » : "+token+"\n") {
			t.Errorf("jeton seul absent :\n%s", out)
		}
		// Jamais dans la requête (?setup=) : le jeton serait envoyé au serveur.
		if strings.Contains(out, "?setup=") || strings.Contains(out, "?token=") {
			t.Errorf("jeton dans la requête :\n%s", out)
		}
	}
}

// --setup-links [hôte…] : réaffiche les liens (hôtes donnés, port du [server] de la
// configuration) sans rien modifier ; rien une fois le jeton consommé.
func TestSetupLinksCommand(t *testing.T) {
	e := newEnv(t)
	e.runSetupOut(t, nil)
	token := readToken(t, e)
	conf := filepath.Join(e.root, "etc/w3panel/config.toml")
	if err := os.WriteFile(conf, []byte("[api]\nlisten = \"127.0.0.1:8444\"\n\n[server]\nlisten = \"0.0.0.0:9443\"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(e.log)
	out := e.runSetupOut(t, []string{"--setup-links", "51.178.60.140", "2001:db8::1"})
	for _, want := range []string{
		"https://51.178.60.140:9443/admin/user/creation#setup=" + token + "\n",
		"https://[2001:db8::1]:9443/admin/user/creation#setup=" + token + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lien absent : %s\n%s", want, out)
		}
	}
	if strings.Contains(out, "192.0.2.10") {
		t.Errorf("adresses de la machine affichées malgré les hôtes donnés :\n%s", out)
	}
	if log, _ := os.ReadFile(e.log); strings.Contains(string(log), "systemctl") || strings.Contains(string(log), "useradd") {
		t.Errorf("--setup-links a modifié la machine :\n%s", log)
	}
	if err := os.Remove(filepath.Join(e.root, "opt/w3panel/htdocs/app/data/setup_token")); err != nil {
		t.Fatal(err)
	}
	if out := e.runSetupOut(t, []string{"--setup-links"}); out != "" {
		t.Errorf("liens affichés sans jeton :\n%s", out)
	}
}

// w3panel-install termine par les liens de w3panel-setup (paquet installé).
func TestInstallPrintsSetupLinks(t *testing.T) {
	e := newInstallEnv(t)
	setup := filepath.Join(e.root, "usr/lib/w3panel/w3panel-setup")
	if err := os.MkdirAll(filepath.Dir(setup), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(setup, []byte("#!/bin/bash\necho \"LIENS $*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, stdout, stderr, err := e.run(t, []string{"--package", e.deb})
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if !strings.Contains(stdout, "LIENS --setup-links\n") {
		t.Fatalf("liens de création absents :\n%s", stdout)
	}
}

// Jeton remplacé par un lien (LP-AUDIT-180) : root ne le suit pas, rien n'est affiché. Avant,
// un wpanel compromis faisait afficher /etc/shadow (lien posé à la place du jeton) dans la sortie
// de la mise à jour suivante et dans son journal.
func TestSetupLinksIgnoresSymlink(t *testing.T) {
	e := newEnv(t)
	e.runSetupOut(t, nil)
	witness := filepath.Join(t.TempDir(), "temoin")
	if err := os.WriteFile(witness, []byte(strings.Repeat("ab", 24)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok := filepath.Join(e.root, "opt/w3panel/htdocs/app/data/setup_token")
	if err := os.Remove(tok); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(witness, tok); err != nil {
		t.Fatal(err)
	}
	out := e.runSetupOut(t, []string{"--setup-links", "192.0.2.1"})
	if strings.Contains(out, strings.Repeat("ab", 24)) || strings.Contains(out, "creation#setup=") {
		t.Errorf("jeton lu à travers un lien :\n%s", out)
	}
}

// Contenu qui n'a pas la forme d'un jeton (48 chiffres hexadécimaux) : rien n'est affiché.
func TestSetupLinksRejectsMalformedToken(t *testing.T) {
	for _, content := range []string{"root:$y$j9T$secret:19000:0:99999:7:::", strings.Repeat("a", 47), strings.Repeat("A", 48), strings.Repeat("a", 49)} {
		e := newEnv(t)
		e.runSetupOut(t, nil)
		tok := filepath.Join(e.root, "opt/w3panel/htdocs/app/data/setup_token")
		if err := os.WriteFile(tok, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		out := e.runSetupOut(t, []string{"--setup-links", "192.0.2.1"})
		if strings.Contains(out, content) || strings.Contains(out, "creation#setup=") {
			t.Errorf("contenu %q affiché :\n%s", content, out)
		}
	}
}
