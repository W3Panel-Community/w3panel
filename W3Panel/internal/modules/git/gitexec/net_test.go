package gitexec

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/keys"
)

func TestParseURL(t *testing.T) {
	for raw, want := range map[string]Remote{
		"https://github.com/acme/site.git":           {Scheme: "https", Host: "github.com", Port: 443, Path: "/acme/site.git"},
		"https://git.example.com:8443/a/b":           {Scheme: "https", Host: "git.example.com", Port: 8443, Path: "/a/b"},
		"git@github.com:acme/site.git":               {Scheme: "ssh", User: "git", Host: "github.com", Port: 22, Path: "acme/site.git"},
		"ssh://git@git.example.com:2222/srv/app.git": {Scheme: "ssh", User: "git", Host: "git.example.com", Port: 2222, Path: "/srv/app.git"},
	} {
		got, err := ParseURL(raw)
		want.Raw = raw
		if err != nil || got != want {
			t.Errorf("%q : %+v %v", raw, got, err)
		}
	}
	for _, bad := range []string{"", "file:///etc/passwd", "ext::sh -c id", "git://github.com/a/b", "http://github.com/a/b",
		"https://user:pass@github.com/a/b", "https://token@github.com/a/b", "https://github.com", "https://localhost/a", "https://10.0.0.1/a",
		"https://github.com/a/b?x=1", "https://github.com/a/../b", "github.com:a/b", "-oProxyCommand=id@github.com:a", "git@github.com:-a",
		"git@github.com:a b", "git@github.com:a;id", "git@github.com:a$(id)", "ssh://github.com/a", "https://github.com/a/b\n",
		" https://github.com/a/b", "https://GITHUB.com/a/b", "https://github.com:0/a", "https://github.com:99999/a", "git@github.com:a`id`"} {
		if _, err := ParseURL(bad); !errors.Is(err, ErrRefused) {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestCheckBranch(t *testing.T) {
	for _, ok := range []string{"main", "master", "develop", "feature/new-ui", "release-1.2", "v2"} {
		if CheckBranch(ok) != nil {
			t.Errorf("%q refusée", ok)
		}
	}
	for _, bad := range []string{"", "-f", "--upload-pack=x", "a..b", "a//b", "/a", "a/", "a.", "a.lock", ".a", "a/.b", "a b", "a@{1}", "a~1", "a^", "a:b", "a\\b"} {
		if CheckBranch(bad) == nil {
			t.Errorf("%q acceptée", bad)
		}
	}
}

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

// Adresse épinglée : publique seulement (sauf hôte permis par l'administrateur) ; HTTPS par
// http.curloptResolve sans redirection ; SSH avec clé, clés d'hôte, HostKeyAlias et HostName.
func TestPinAndNetwork(t *testing.T) {
	res := fakeResolver{"github.com": {netip.MustParseAddr("140.82.121.3")}, "git.lan.example": {netip.MustParseAddr("10.0.0.5")},
		"v6.example.com": {netip.MustParseAddr("2a01:4f8::1")}, "meta.example.com": {netip.MustParseAddr("169.254.169.254")}}
	if ip, err := Pin(ctx, res, "github.com", false); err != nil || ip.String() != "140.82.121.3" {
		t.Fatalf("%v %v", ip, err)
	}
	for _, h := range []string{"git.lan.example", "meta.example.com"} {
		if _, err := Pin(ctx, res, h, false); !errors.Is(err, ErrRefused) {
			t.Errorf("%s : %v", h, err)
		}
	}
	if ip, err := Pin(ctx, res, "git.lan.example", true); err != nil || ip.String() != "10.0.0.5" {
		t.Fatalf("hôte permis : %v %v", ip, err)
	}
	// Hôte permis : jamais le bouclage ni le lien local (métadonnées du nuage).
	res["git.loop.example"] = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}
	for _, h := range []string{"git.loop.example", "meta.example.com"} {
		if _, err := Pin(ctx, res, h, true); !errors.Is(err, ErrRefused) {
			t.Errorf("%s permis : %v", h, err)
		}
	}
	var f *Failure
	if _, err := Pin(ctx, res, "absent.example.com", false); !errors.As(err, &f) || f.Kind != FailNetwork {
		t.Fatalf("hôte inconnu : %v", err)
	}
	r, _ := ParseURL("https://v6.example.com/a/b.git")
	x, err := Network(r, netip.MustParseAddr("2a01:4f8::1"), nil, "")
	if err != nil || strings.Join(x.Args, " ") != "-c http.curloptResolve=v6.example.com:443:[2a01:4f8::1] -c http.followRedirects=false" || len(x.Creds) != 0 {
		t.Fatalf("https : %+v %v", x, err)
	}
	r, _ = ParseURL("git@github.com:a/b.git")
	if _, err := Network(r, netip.MustParseAddr("140.82.121.3"), nil, "x"); !errors.Is(err, ErrRefused) {
		t.Fatalf("ssh sans clé : %v", err)
	}
	x, err = Network(r, netip.MustParseAddr("140.82.121.3"), []byte("KEY"), "github.com ssh-ed25519 AAAA")
	cmd := strings.Join(x.Env, " ")
	if err != nil || string(x.Creds["key"]) != "KEY" || !strings.Contains(cmd, `IdentityFile="$CREDENTIALS_DIRECTORY/key"`) ||
		!strings.Contains(cmd, "-o HostKeyAlias=github.com -o HostName=140.82.121.3") || !strings.Contains(cmd, "StrictHostKeyChecking=yes") ||
		!strings.Contains(cmd, "-F /dev/null") || strings.Contains(cmd, "KEY") {
		t.Fatalf("ssh : %+v %v", x, err)
	}
}

// fakeSSH : remplace ssh pour les essais : il vérifie que la clé et les clés d'hôte arrivent par
// $CREDENTIALS_DIRECTORY, que l'hôte est connu sous son nom, que la clé est autorisée, puis lance
// le vrai git-upload-pack (lecture) ou git-receive-pack (envoi, refusé comme chez GitHub pour une
// clé de $FAKE_READONLY) sur un dépôt nu local.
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
case "$key" in "$CREDENTIALS_DIRECTORY"/key) ;; *) echo "key not from credentials: $key" >&2; exit 255;; esac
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

type netEnv struct {
	acct     module.SiteAccount
	ops      Ops
	key      *keys.Key
	plainKey string
	known    string
	work     string // copie de travail du dépôt distant
	srv      string // dossier des dépôts nus (« git@git.example.com:<chemin> »)
	readonly string // clés publiques en lecture seule (envoi refusé)
}

func newNetEnv(t *testing.T) *netEnv {
	t.Helper()
	for _, p := range []string{"git", "ssh-keygen", "bash"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip(p + " absent")
		}
	}
	acct := testAccount(t)
	root := t.TempDir()
	srv := filepath.Join(root, "srv")
	bare := filepath.Join(srv, "acme", "site.git")
	os.MkdirAll(bare, 0o755)
	gitT(t, bare, "init", "-q", "--bare", "-b", "production")
	work := filepath.Join(root, "work")
	os.MkdirAll(work, 0o755)
	gitT(t, work, "init", "-q", "-b", "production")
	os.WriteFile(filepath.Join(work, "index.php"), []byte("<?php echo 'v1';\n"), 0o644)
	os.WriteFile(filepath.Join(work, "deploy.sh"), []byte("#!/bin/sh\n"), 0o755)
	gitT(t, work, "add", ".")
	gitT(t, work, "commit", "-q", "-m", "v1")
	gitT(t, work, "remote", "add", "origin", bare)
	gitT(t, work, "push", "-q", "origin", "production")
	gitT(t, work, "push", "-q", "origin", "production:develop")
	k, err := keys.Generate("deploy_site", "")
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := keys.Unlock(k.Private, "")
	auth := filepath.Join(root, "authorized")
	os.WriteFile(auth, []byte(k.Public+"\n"), 0o644)
	script := filepath.Join(root, "fakessh")
	os.WriteFile(script, []byte(fakeSSH), 0o755)
	readonly := filepath.Join(root, "readonly")
	os.WriteFile(readonly, nil, 0o644)
	r := &directRunner{fakeSSH: script, env: []string{"FAKE_ROOT=" + srv, "FAKE_AUTHORIZED=" + auth, "FAKE_READONLY=" + readonly,
		"PATH=/usr/bin:/bin:/usr/lib/git-core"}}
	res := fakeResolver{"git.example.com": {netip.MustParseAddr("140.82.121.3")}}
	return &netEnv{acct: acct, ops: Ops{Runner: r, Resolver: res}, key: k, plainKey: string(plain),
		known: "git.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n", work: work, srv: srv,
		readonly: readonly}
}

func (n *netEnv) req(op, dir, branch string) Request {
	return Request{Op: op, Account: "site", Dir: dir, URL: "git@git.example.com:acme/site.git", Branch: branch, Key: n.plainKey, KnownHosts: n.known}
}

func (n *netEnv) serve(t *testing.T, req Request) (*Response, error) {
	t.Helper()
	b, _ := json.Marshal(req)
	var out strings.Builder
	code, err := Serve(ctx, fakeHost{n.acct}, n.ops, strings.NewReader(string(b)), &out)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		t.Fatalf("code %d", code)
	}
	if strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatal("clé privée dans la réponse")
	}
	var resp Response
	if err := json.Unmarshal([]byte(out.String()), &resp); err != nil {
		t.Fatal(err)
	}
	return &resp, nil
}

// Accès au dépôt distant : branches (sans supposer « main ») et branche par défaut ; clé non
// autorisée, dépôt inconnu, clé d'hôte inconnue ; adresse non publique refusée.
func TestRemote(t *testing.T) {
	n := newNetEnv(t)
	resp, err := n.serve(t, n.req(OpRemote, "", ""))
	if err != nil || resp.Remote == nil || !slices.Equal(resp.Remote.Branches, []string{"develop", "production"}) || resp.Remote.Default != "production" {
		t.Fatalf("%+v %v", resp, err)
	}
	other, _ := keys.Generate("other", "")
	plain, _ := keys.Unlock(other.Private, "")
	r := n.req(OpRemote, "", "")
	r.Key = string(plain)
	if resp, _ = n.serve(t, r); resp.Failure == nil || resp.Failure.Kind != FailAuth {
		t.Fatalf("clé non autorisée : %+v", resp)
	}
	r = n.req(OpRemote, "", "")
	r.URL = "git@git.example.com:acme/absent.git"
	if resp, _ = n.serve(t, r); resp.Failure == nil || resp.Failure.Kind != FailNotFound {
		t.Fatalf("dépôt inconnu : %+v", resp)
	}
	r = n.req(OpRemote, "", "")
	r.KnownHosts = "autre.example.com ssh-ed25519 AAAA\n"
	if resp, _ = n.serve(t, r); resp.Failure == nil || resp.Failure.Kind != FailHostKey {
		t.Fatalf("clé d'hôte : %+v", resp)
	}
	n.ops.Resolver = fakeResolver{"git.example.com": {netip.MustParseAddr("192.168.1.10")}}
	if _, err := n.serve(t, n.req(OpRemote, "", "")); !errors.Is(err, ErrRefused) {
		t.Fatalf("adresse privée : %v", err)
	}
}

// Serveur personnel : clés d'hôte lues et rendues avec leurs empreintes ; l'empreinte acceptée
// est seule gardée et rendue pour être enregistrée ; une empreinte que le serveur ne présente
// plus est refusée.
func TestHostKeyAcceptance(t *testing.T) {
	n := newNetEnv(t)
	hk, _ := keys.Generate("host", "")
	pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(hk.Public))
	old := Keyscan
	Keyscan = func(context.Context, netip.Addr, int) ([]byte, error) {
		return []byte("# 140.82.121.3:22 SSH-2.0\n140.82.121.3 " + strings.Join(strings.Fields(hk.Public)[:2], " ") + "\n"), nil
	}
	t.Cleanup(func() { Keyscan = old })
	r := n.req(OpRemote, "", "")
	r.KnownHosts, r.Scan = "", true
	resp, err := n.serve(t, r)
	if err != nil || len(resp.HostKeys) != 1 || resp.HostKeys[0].Fingerprint != ssh.FingerprintSHA256(pub) || resp.Remote != nil {
		t.Fatalf("lecture : %+v %v", resp, err)
	}
	r.Scan, r.AcceptFingerprint = false, resp.HostKeys[0].Fingerprint
	resp, err = n.serve(t, r)
	if err != nil || resp.Remote == nil || !strings.HasPrefix(resp.Remote.KnownHosts, "git.example.com ssh-ed25519 ") {
		t.Fatalf("acceptée : %+v %v", resp, err)
	}
	r.AcceptFingerprint = "SHA256:autre"
	if resp, _ = n.serve(t, r); resp.Failure == nil || resp.Failure.Kind != FailHostKey {
		t.Fatalf("empreinte disparue : %+v", resp)
	}
}

// Clone : dossier absent (créé) ou vide ; jamais un dossier qui contient des fichiers ; dépôt
// réglé (core.fileMode=false).
func TestClone(t *testing.T) {
	n := newNetEnv(t)
	resp, err := n.serve(t, n.req(OpClone, "htdocs/www.example.com/app", "develop"))
	if err != nil || resp.Inspect == nil || !resp.Inspect.Repo || resp.Inspect.Branch != "develop" || resp.Inspect.Origin != "git@git.example.com:acme/site.git" {
		t.Fatalf("%+v %v", resp, err)
	}
	cfg, _ := os.ReadFile(filepath.Join(n.acct.Home, "htdocs/www.example.com/app/.git/config"))
	if !strings.Contains(string(cfg), "fileMode = false") {
		t.Fatalf("core.fileMode :\n%s", cfg)
	}
	os.MkdirAll(filepath.Join(n.acct.Home, "htdocs/full"), 0o750)
	os.WriteFile(filepath.Join(n.acct.Home, "htdocs/full/a.txt"), []byte("garder"), 0o640)
	if resp, _ = n.serve(t, n.req(OpClone, "htdocs/full", "production")); resp.Failure == nil || resp.Failure.Kind != FailNotEmpty {
		t.Fatalf("dossier non vide : %+v", resp)
	}
	if b, _ := os.ReadFile(filepath.Join(n.acct.Home, "htdocs/full/a.txt")); string(b) != "garder" {
		t.Fatal("fichier touché")
	}
	os.MkdirAll(filepath.Join(n.acct.Home, "htdocs/empty"), 0o750)
	if resp, _ = n.serve(t, n.req(OpClone, "htdocs/empty", "production")); resp.Inspect == nil || !resp.Inspect.Repo {
		t.Fatalf("dossier vide : %+v", resp)
	}
	if resp, _ = n.serve(t, n.req(OpClone, "htdocs/x", "absente")); resp.Failure == nil || resp.Failure.Kind != FailBranch {
		t.Fatalf("branche absente : %+v", resp)
	}
	other := t.TempDir()
	os.Symlink(other, filepath.Join(n.acct.Home, "htdocs/lien"))
	if _, err := n.serve(t, n.req(OpClone, "htdocs/lien/x", "production")); !errors.Is(err, ErrRefused) {
		t.Fatalf("lien : %v", err)
	}
}

// Reprise d'un dépôt présent : origin différent non remplacé sans confirmation, remplacé avec ;
// origin absent ajouté ; dossier qui n'est pas un dépôt refusé.
func TestAttach(t *testing.T) {
	n := newNetEnv(t)
	dir := filepath.Join(n.acct.Home, "htdocs/a")
	os.MkdirAll(dir, 0o750)
	gitT(t, dir, "init", "-q", "-b", "production")
	gitT(t, dir, "remote", "add", "origin", "https://ghp_x@github.com/old/repo.git")
	resp, err := n.serve(t, n.req(OpAttach, "htdocs/a", "production"))
	if err != nil || resp.OriginMismatch != "https://github.com/old/repo.git" {
		t.Fatalf("origin différent : %+v %v", resp, err)
	}
	r := n.req(OpAttach, "htdocs/a", "production")
	r.ReplaceOrigin = true
	if resp, err = n.serve(t, r); err != nil || resp.Inspect == nil || resp.Inspect.Origin != "git@git.example.com:acme/site.git" {
		t.Fatalf("origin remplacé : %+v %v", resp, err)
	}
	out, _ := exec.Command("git", "-C", dir, "rev-parse", "--verify", "refs/remotes/origin/production").Output()
	if len(strings.TrimSpace(string(out))) != 40 {
		t.Fatal("branche non récupérée")
	}
	dir2 := filepath.Join(n.acct.Home, "htdocs/b")
	os.MkdirAll(dir2, 0o750)
	gitT(t, dir2, "init", "-q")
	if resp, err = n.serve(t, n.req(OpAttach, "htdocs/b", "production")); err != nil || resp.Inspect == nil || resp.Inspect.Origin == "" {
		t.Fatalf("origin ajouté : %+v %v", resp, err)
	}
	os.MkdirAll(filepath.Join(n.acct.Home, "htdocs/c"), 0o750)
	os.WriteFile(filepath.Join(n.acct.Home, "htdocs/c/x"), []byte("x"), 0o640)
	if resp, _ = n.serve(t, n.req(OpAttach, "htdocs/c", "production")); resp.Failure == nil || resp.Failure.Kind != FailState {
		t.Fatalf("pas un dépôt : %+v", resp)
	}
}

// Dépôt créé sur des fichiers présents : les fichiers absents du dépôt restent ; un fichier qui
// serait écrasé arrête tout, sans rien modifier.
func TestInit(t *testing.T) {
	n := newNetEnv(t)
	dir := filepath.Join(n.acct.Home, "htdocs/site")
	os.MkdirAll(filepath.Join(dir, "uploads"), 0o750)
	os.WriteFile(filepath.Join(dir, "uploads", "photo.jpg"), []byte("jpg"), 0o640)
	resp, err := n.serve(t, n.req(OpInit, "htdocs/site", "production"))
	if err != nil || resp.Inspect == nil || !resp.Inspect.Repo || resp.Inspect.Branch != "production" || resp.Inspect.Dirty {
		t.Fatalf("%+v %v", resp, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "uploads", "photo.jpg")); string(b) != "jpg" {
		t.Fatal("fichier du site touché")
	}
	dir2 := filepath.Join(n.acct.Home, "htdocs/conflict")
	os.MkdirAll(dir2, 0o750)
	os.WriteFile(filepath.Join(dir2, "index.php"), []byte("<?php echo 'local';\n"), 0o640)
	if resp, _ = n.serve(t, n.req(OpInit, "htdocs/conflict", "production")); resp.Failure == nil || resp.Failure.Kind != FailOverwrite || !strings.Contains(resp.Failure.Detail, "index.php") {
		t.Fatalf("écrasement : %+v", resp)
	}
	if b, _ := os.ReadFile(filepath.Join(dir2, "index.php")); string(b) != "<?php echo 'local';\n" {
		t.Fatal("fichier écrasé")
	}
	if resp, _ = n.serve(t, n.req(OpInit, "htdocs/site", "production")); resp.Failure == nil || resp.Failure.Kind != FailState {
		t.Fatalf("déjà un dépôt : %+v", resp)
	}
}

// TestClassify : nature des échecs vus sur les VM (G-338) ; un dépôt HTTPS introuvable ou privé
// n'est pas un refus de clé.
func TestClassify(t *testing.T) {
	cases := map[string]string{
		"git@140.82.121.4: Permission denied (publickey).\nfatal: Could not read from remote repository.":                                              FailAuth,
		"error: unable to read askpass response from '/bin/false'\nfatal: could not read Username for 'https://github.com': terminal prompts disabled": FailNotFound,
		"remote: Repository not found.\nfatal: repository 'https://github.com/a/b.git/' not found":                                                     FailNotFound,
		"@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @":                                                                             FailHostKey,
		"ssh: connect to host x port 22: Connection timed out":                                                                                         FailNetwork,
	}
	for in, want := range cases {
		if got := classify([]byte(in)).Kind; got != want {
			t.Errorf("classify(%q) = %s, attendu %s", in, got, want)
		}
	}
}
