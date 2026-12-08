package git_test

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/module"
	"w3panel/internal/modules/git"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/modules/git/keys"
)

// fakeSSH : remplace ssh (voir gitexec/net_test.go) : clé et clés d'hôte lues dans
// $CREDENTIALS_DIRECTORY, hôte connu sous son nom, clé autorisée, puis vrai git-upload-pack, ou
// git-receive-pack (envoi refusé comme chez GitHub pour une clé de $FAKE_READONLY, lot L3b).
const fakeSSH = `#!/bin/bash
key=""; kh=""; alias=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) case "$2" in IdentityFile=*) key="${2#IdentityFile=}";; UserKnownHostsFile=*) kh="${2#UserKnownHostsFile=}";; HostKeyAlias=*) alias="${2#HostKeyAlias=}";; esac; shift 2;;
    -F|-p) shift 2;;
    -*) shift;;
    *) break;;
  esac
done
shift
case "$key" in "$CREDENTIALS_DIRECTORY"/key) ;; *) echo "key not from credentials" >&2; exit 255;; esac
grep -q "^$alias " "$kh" || { echo "Host key verification failed." >&2; exit 255; }
pub=$(ssh-keygen -y -f "$key" | cut -d' ' -f1-2)
grep -qF "$pub" "$FAKE_AUTHORIZED" || { echo "git@$alias: Permission denied (publickey)." >&2; exit 255; }
cmd=$(echo "$*" | cut -d' ' -f1)
repo=$(echo "$*" | sed -E "s/^git-(upload|receive)-pack '\/?([^']*)'$/\2/")
[ -d "$FAKE_ROOT/$repo" ] || { echo "ERROR: Repository not found." >&2; exit 1; }
case "$cmd" in
  git-upload-pack) exec git-upload-pack "$FAKE_ROOT/$repo";;
  git-receive-pack)
    if [ -n "$FAKE_READONLY" ] && grep -qF "$pub" "$FAKE_READONLY"; then
      echo "ERROR: The key you are authenticating with has been marked as read only." >&2; exit 1
    fi
    exec git-receive-pack "$FAKE_ROOT/$repo";;
esac
exit 1
`

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, os.ErrNotExist
}

// wizardEnv : panneau avec un dépôt « distant » acme/site.git (branches production, par défaut,
// et develop), joint par un faux ssh ; la clé autorisée est ajoutée par authorize.
type wizardEnv struct {
	*env
	authorized string
	readonly   string // clés publiques en lecture seule chez le « fournisseur » (lot L3b)
	work, bare string // copie de travail et dépôt nu du dépôt « distant »
}

func newWizardEnv(t *testing.T) *wizardEnv {
	t.Helper()
	for _, p := range []string{"git", "ssh-keygen", "bash"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip(p + " absent")
		}
	}
	root := t.TempDir()
	srv := filepath.Join(root, "srv")
	bare := filepath.Join(srv, "acme", "site.git")
	os.MkdirAll(bare, 0o755)
	gitT(t, bare, "init", "-q", "--bare", "-b", "production")
	work := filepath.Join(root, "work")
	os.MkdirAll(work, 0o755)
	gitT(t, work, "init", "-q", "-b", "production")
	os.WriteFile(filepath.Join(work, "index.php"), []byte("<?php echo 'v1';\n"), 0o644)
	gitT(t, work, "add", ".")
	gitT(t, work, "commit", "-q", "-m", "v1")
	gitT(t, work, "push", "-q", bare, "production", "production:develop")
	auth := filepath.Join(root, "authorized")
	os.WriteFile(auth, nil, 0o644)
	script := filepath.Join(root, "fakessh")
	os.WriteFile(script, []byte(fakeSSH), 0o755)
	readonly := filepath.Join(root, "readonly")
	os.WriteFile(readonly, nil, 0o644)
	runner := directRunner{fakeSSH: script, env: []string{"FAKE_ROOT=" + srv, "FAKE_AUTHORIZED=" + auth, "FAKE_READONLY=" + readonly, "PATH=/usr/bin:/bin:/usr/lib/git-core"}}
	e := setupWith(t, runner, fakeResolver{"github.com": {netip.MustParseAddr("140.82.121.3")}, "gitlab.com": {netip.MustParseAddr("172.65.251.78")}})
	e.enable(t)
	return &wizardEnv{env: e, authorized: auth, readonly: readonly, work: work, bare: bare}
}

// genKey : clé du site générée par le panneau ; authorized : ajoutée chez le « fournisseur ».
func (w *wizardEnv) genKey(t *testing.T, name, pass string, authorized bool) string {
	t.Helper()
	_, body := w.get(t, "/site/www.example.test/git")
	tok := tokenRe.FindStringSubmatch(body)[1]
	w.post(t, "/site/www.example.test/git/keys", url.Values{"_token": {tok}, "name": {name}, "passphrase": {pass}, "passphraseConfirm": {pass}})
	var id, pub string
	w.db.QueryRow(`SELECT id, public_key FROM w3panel_git_key WHERE name = ?`, name).Scan(&id, &pub)
	if authorized {
		f, _ := os.OpenFile(w.authorized, os.O_APPEND|os.O_WRONLY, 0)
		f.WriteString(pub + "\n")
		f.Close()
	}
	return id
}

var connectTokRe = regexp.MustCompile(`name="_token" value="([^"]+)"`)

func (w *wizardEnv) connectToken(t *testing.T) string {
	t.Helper()
	_, body := w.get(t, "/site/www.example.test/git/connect")
	m := connectTokRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("formulaire :\n%s", body)
	}
	return m[1]
}

func (w *wizardEnv) postBody(t *testing.T, path string, v url.Values) (*http.Response, string) {
	t.Helper()
	resp, err := w.c.PostForm(w.srv.URL+path, v)
	if err != nil {
		t.Fatal(err)
	}
	b := new(strings.Builder)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	resp.Body.Close()
	return resp, b.String()
}

// Lot G3 (G-335) : GitHub privé de bout en bout : clé générée, accès refusé tant qu'elle n'est
// pas ajoutée, puis branches lues (branche par défaut présélectionnée, pas « main »), clone dans
// un dossier neuf, dépôt relié, état lu, historique et audit.
func TestConnectGitHubPrivateClone(t *testing.T) {
	w := newWizardEnv(t)
	keyID := w.genKey(t, "github_site", "", false)
	tok := w.connectToken(t)
	form := url.Values{"_token": {tok}, "choice": {"github-private"}, "url": {"git@github.com:acme/site.git"}, "dir": {"custom"},
		"customDir": {"htdocs/www.example.test/app"}, "present": {"no"}, "keyId": {keyID}}
	// Clé pas encore ajoutée chez GitHub : accès refusé, message clair.
	if _, body := w.postBody(t, "/site/www.example.test/git/connect/check", form); !strings.Contains(body, "public key of this site has not been added") {
		t.Fatalf("clé non ajoutée :\n%s", body)
	}
	w.genKey(t, "unused", "", false)
	var pub string
	w.db.QueryRow(`SELECT public_key FROM w3panel_git_key WHERE id = ?`, keyID).Scan(&pub)
	os.WriteFile(w.authorized, []byte(pub+"\n"), 0o644)
	_, body := w.postBody(t, "/site/www.example.test/git/connect/check", form)
	if !strings.Contains(body, `data-git-confirm="clone"`) || !strings.Contains(body, `<option value="production" selected>production</option>`) ||
		!strings.Contains(body, `<option value="develop">develop</option>`) || !strings.Contains(body, "/home/example/htdocs/www.example.test/app") || strings.Contains(body, "PRIVATE") {
		t.Fatalf("confirmation :\n%s", body)
	}
	confirm := url.Values{"_token": {tok}, "choice": {"github-private"}, "url": {"git@github.com:acme/site.git"}, "dir": {"htdocs/www.example.test/app"},
		"present": {"no"}, "keyId": {keyID}, "plan": {"clone"}, "branch": {"develop"}}
	// Opération falsifiée (init au lieu de clone) : refusée, rien de relié.
	bad := url.Values{}
	for k, v := range confirm {
		bad[k] = v
	}
	bad.Set("plan", "init")
	w.post(t, "/site/www.example.test/git/connect", bad)
	if _, body = w.get(t, "/site/www.example.test/git"); !strings.Contains(body, `data-git-state="disconnected"`) || !strings.Contains(body, "The directory has changed since the check") {
		t.Fatalf("opération falsifiée :\n%s", body)
	}
	if r := w.post(t, "/site/www.example.test/git/connect", confirm); r.StatusCode != http.StatusFound {
		t.Fatalf("connexion : %d", r.StatusCode)
	}
	_, body = w.get(t, "/site/www.example.test/git")
	for _, want := range []string{`data-git-state="connected"`, `data-git-url>git@github.com:acme/site.git<`, `data-git-active-branch>develop<`, `data-git-operation="clone"`, "The repository has been connected."} {
		if !strings.Contains(body, want) {
			t.Errorf("absent : %q", want)
		}
	}
	var events, inUse int
	w.db.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'GIT_CONNECT'`).Scan(&events)
	w.db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_git WHERE key_id = ? AND provider = 'github' AND private = 1 AND branch = 'develop' AND known_hosts = ''`, keyID).Scan(&inUse)
	if events != 1 || inUse != 1 {
		t.Fatalf("audit %d, lien %d", events, inUse)
	}
	if _, err := os.Stat(filepath.Join(w.home, "htdocs/www.example.test/app/index.php")); err != nil {
		t.Fatal("dépôt non cloné")
	}
	// Déjà relié : l'assistant renvoie à l'onglet.
	if r, _ := w.get(t, "/site/www.example.test/git/connect"); r.StatusCode != http.StatusFound {
		t.Fatalf("assistant d'un site relié : %d", r.StatusCode)
	}
}

// Saisies refusées avant tout accès : fournisseur et URL incohérents, URL publique en SSH,
// dossier réservé, passphrase fausse ; fichiers existants : création du dépôt sur confirmation.
func TestConnectRefusalsAndInit(t *testing.T) {
	w := newWizardEnv(t)
	keyID := w.genKey(t, "protected", "correct horse battery", true)
	tok := w.connectToken(t)
	base := func() url.Values {
		return url.Values{"_token": {tok}, "choice": {"github-private"}, "url": {"git@github.com:acme/site.git"}, "dir": {"htdocs/www.example.test"},
			"present": {"yes"}, "keyId": {keyID}, "passphrase": {"correct horse battery"}}
	}
	for want, change := range map[string][2]string{
		"does not point to the chosen provider":     {"url", "git@gitlab.com:acme/site.git"},
		"A public repository is reached over HTTPS": {"choice", "github-public"},
		"This directory cannot be used":             {"dir", "logs"},
		"passphrase of the SSH key is wrong":        {"passphrase", "mauvaise"},
		"repository URL is not valid":               {"url", "file:///etc"},
	} {
		v := base()
		v.Set(change[0], change[1])
		if _, body := w.postBody(t, "/site/www.example.test/git/connect/check", v); !strings.Contains(body, want) {
			t.Errorf("%s : message absent", want)
		}
	}
	// Racine web avec des fichiers du site : dépôt créé sur confirmation, fichiers gardés.
	root := filepath.Join(w.home, "htdocs/www.example.test")
	os.MkdirAll(filepath.Join(root, "uploads"), 0o750)
	os.WriteFile(filepath.Join(root, "uploads/a.jpg"), []byte("jpg"), 0o640)
	_, body := w.postBody(t, "/site/www.example.test/git/connect/check", base())
	if !strings.Contains(body, `data-git-confirm="init"`) || !strings.Contains(body, "data-git-confirm-init") {
		t.Fatalf("init :\n%s", body)
	}
	confirm := base()
	confirm.Set("plan", "init")
	confirm.Set("branch", "production")
	w.post(t, "/site/www.example.test/git/connect", confirm)
	if _, body = w.get(t, "/site/www.example.test/git"); !strings.Contains(body, "Confirm the creation of a Git repository") || strings.Contains(body, `data-git-state="connected"`) {
		t.Fatalf("confirmation exigée :\n%s", body)
	}
	confirm.Set("confirmInit", "1")
	w.post(t, "/site/www.example.test/git/connect", confirm)
	if _, body = w.get(t, "/site/www.example.test/git"); !strings.Contains(body, `data-git-state="connected"`) || !strings.Contains(body, `data-git-operation="init"`) {
		t.Fatalf("init :\n%s", body)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "uploads/a.jpg")); string(b) != "jpg" {
		t.Fatal("fichier du site touché")
	}
}

// Serveur personnel : clé d'hôte présentée avec son empreinte, acceptée par l'utilisateur, puis
// gardée avec le dépôt relié.
func TestConnectCustomServerHostKey(t *testing.T) {
	w := newWizardEnv(t)
	keyID := w.genKey(t, "deploy_site", "", true)
	hostKey, _ := keys.Generate("host", "")
	old := gitexec.Keyscan
	gitexec.Keyscan = func(context.Context, netip.Addr, int) ([]byte, error) {
		return []byte("203.0.114.7 " + strings.Join(strings.Fields(hostKey.Public)[:2], " ") + "\n"), nil
	}
	t.Cleanup(func() { gitexec.Keyscan = old })
	w.sys.reg.Get("git").(*git.Module).Resolver = fakeResolver{"git.example.org": {netip.MustParseAddr("203.0.114.7")}}
	tok := w.connectToken(t)
	form := url.Values{"_token": {tok}, "choice": {"custom"}, "url": {"git@git.example.org:acme/site.git"}, "dir": {"htdocs/www.example.test/app"},
		"present": {"no"}, "keyId": {keyID}}
	_, body := w.postBody(t, "/site/www.example.test/git/connect/check", form)
	if !strings.Contains(body, "data-git-hostkeys") || !strings.Contains(body, hostKey.Fingerprint) {
		t.Fatalf("clé d'hôte :\n%s", body)
	}
	form.Set("acceptFingerprint", hostKey.Fingerprint)
	if _, body = w.postBody(t, "/site/www.example.test/git/connect/check", form); !strings.Contains(body, `data-git-confirm="clone"`) {
		t.Fatalf("confirmation :\n%s", body)
	}
	form.Set("plan", "clone")
	form.Set("branch", "production")
	w.post(t, "/site/www.example.test/git/connect", form)
	var known string
	w.db.QueryRow(`SELECT known_hosts FROM w3panel_site_git`).Scan(&known)
	if !strings.HasPrefix(known, "git.example.org ssh-ed25519 ") {
		t.Fatalf("clé d'hôte gardée : %q", known)
	}
}

// Répertoire du dépôt choisi dans un select : racine du site par défaut ; un répertoire saisi
// qui n'est pas proposé est réaffiché en « Other directory » avec sa saisie.
func TestConnectDirSelect(t *testing.T) {
	w := newWizardEnv(t)
	keyID := w.genKey(t, "deploy", "", true)
	_, body := w.get(t, "/site/www.example.test/git/connect")
	if strings.Contains(body, `<option value="htdocs/`) {
		t.Errorf("dossier absent proposé :\n%s", body)
	}
	// Seuls les dossiers qui existent sont proposés : dossier du site et public, pas
	// public_html ni app.
	os.MkdirAll(filepath.Join(w.home, "htdocs/www.example.test/public"), 0o750)
	_, body = w.get(t, "/site/www.example.test/git/connect")
	if !strings.Contains(body, `<option value="htdocs/www.example.test/public">`) || strings.Contains(body, `public_html`) || strings.Contains(body, `www.example.test/app"`) {
		t.Errorf("dossiers proposés :\n%s", body)
	}
	if !strings.Contains(body, `<select id="git_dir" name="dir" required>`) || strings.Contains(body, `type="radio" name="dir"`) {
		t.Fatalf("select absent :\n%s", body)
	}
	if !strings.Contains(body, `<option value="htdocs/www.example.test" selected>`) {
		t.Errorf("racine du site non présélectionnée")
	}
	tok := connectTokRe.FindStringSubmatch(body)[1]
	v := url.Values{"_token": {tok}, "choice": {"github-private"}, "url": {"git@github.com:acme/site.git"}, "dir": {"custom"},
		"customDir": {"logs"}, "present": {"no"}, "keyId": {keyID}}
	_, body = w.postBody(t, "/site/www.example.test/git/connect/check", v)
	if !strings.Contains(body, `<option value="custom" selected>`) || !strings.Contains(body, `name="customDir" value="logs"`) {
		t.Errorf("répertoire saisi non réaffiché :\n%s", body)
	}
	// Une seule clé, sans passphrase : ni choix de clé, ni passphrase, ni case « clé ajoutée » ;
	// la clé est prise d'office, même sans keyId envoyé.
	if strings.Contains(body, `id="git_key"`) || strings.Contains(body, `type="password"`+` id="git_passphrase"`) || strings.Contains(body, "I have added") ||
		!strings.Contains(body, `<input type="hidden" name="keyId" value="`+keyID+`" data-passphrase="0">`) ||
		!strings.Contains(body, `data-passphrase="key" data-passphrase-if-field="choice" data-passphrase-if-values="custom,github-private,gitlab-private,bitbucket-private"`) ||
		!strings.Contains(body, `id="passphrase-dialog"`) {
		t.Errorf("bloc de la clé SSH :\n%s", body)
	}
	v.Set("dir", "htdocs/www.example.test/app")
	v.Del("keyId")
	_, body = w.postBody(t, "/site/www.example.test/git/connect/check", v)
	if !strings.Contains(body, `data-git-confirm="clone"`) || !strings.Contains(body, `name="keyId" value="`+keyID+`"`) {
		t.Fatalf("clé prise d'office :\n%s", body)
	}
	// Deux clés : choix proposé, la plus récente présélectionnée.
	newer := w.genKey(t, "second", "", false)
	_, body = w.get(t, "/site/www.example.test/git/connect")
	if !strings.Contains(body, `id="git_key"`) || !strings.Contains(body, `<option value="`+newer+`" data-passphrase="0" selected>`) ||
		!strings.Contains(body, `data-show-when="choice" data-show-values="custom,github-private,gitlab-private,bitbucket-private"`) {
		t.Errorf("choix de la clé :\n%s", body)
	}
}

// Clé publique abrégée dans la carte « SSH keys » ; entière seulement dans le bouton de copie (G-339).
func TestPublicKeyShortened(t *testing.T) {
	w := newWizardEnv(t)
	keyID := w.genKey(t, "deploy", "", false)
	var pub string
	w.db.QueryRow(`SELECT public_key FROM w3panel_git_key WHERE id = ?`, keyID).Scan(&pub)
	_, body := w.get(t, "/site/www.example.test/git")
	f := strings.Fields(pub)
	short := f[0] + " " + f[1][:12] + "…" + f[1][len(f[1])-8:] + " " + f[2]
	if n := strings.Count(body, pub); n != 1 || !strings.Contains(body, `data-copy="`+pub+`"`) || !strings.Contains(body, short) {
		t.Fatalf("clé publique affichée %d fois :\n%s", n, body)
	}
}

// Dossiers proposés en partant de htdocs : le dossier du site d'abord (choisi par défaut), puis
// la racine web quand elle est plus bas (<domaine>/public d'un modèle Laravel), puis les
// sous-dossiers usuels du dossier du site, sans doublon.
func TestDirOptionsStartAtSiteDirectory(t *testing.T) {
	values := func(rootDir string) []string {
		var out []string
		for _, d := range git.DirOptions(module.SiteRef{User: "example", RootDirectory: rootDir}, func(s string) string { return s }) {
			out = append(out, d.(map[string]any)["value"].(string)+"="+d.(map[string]any)["label"].(string))
		}
		return out
	}
	got := strings.Join(values("www.example.test/public"), " ")
	want := "htdocs/www.example.test=Site root htdocs/www.example.test/public=Root Directory htdocs/www.example.test/public_html=public_html directory htdocs/www.example.test/app=app directory"
	if got != want {
		t.Errorf("racine web en sous-dossier :\n%s\nattendu :\n%s", got, want)
	}
	got = strings.Join(values("www.example.test"), " ")
	want = "htdocs/www.example.test=Site root htdocs/www.example.test/public=public directory htdocs/www.example.test/public_html=public_html directory htdocs/www.example.test/app=app directory"
	if got != want {
		t.Errorf("racine web au niveau du site :\n%s\nattendu :\n%s", got, want)
	}
	if choice, _ := git.DirSelection(git.DirOptions(module.SiteRef{User: "example", RootDirectory: "www.example.test/web"}, func(s string) string { return s }), ""); choice != "htdocs/www.example.test" {
		t.Errorf("choix par défaut : %q", choice)
	}
}
