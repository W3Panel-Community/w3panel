package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"w3panel/internal/panel"
	"w3panel/internal/system"
)

// localRunner : exécute réellement les commandes du gestionnaire de fichiers, sous l'utilisateur
// courant (sans sudo), et note l'identité demandée.
type localRunner struct {
	mu sync.Mutex
	as map[string]bool
}

func (l *localRunner) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	l.mu.Lock()
	if l.as == nil {
		l.as = map[string]bool{}
	}
	l.as[c.As] = true
	l.mu.Unlock()
	cmd := exec.CommandContext(ctx, c.Program, c.Args...)
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	res := system.Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	if c.MaxOutput > 0 && len(res.Stdout) > c.MaxOutput {
		res.Stdout, res.Truncated = res.Stdout[:c.MaxOutput], true
	}
	if cmd.ProcessState != nil {
		res.Code = cmd.ProcessState.ExitCode()
	}
	if err != nil && cmd.ProcessState == nil {
		return res, &system.Error{Name: c.Name, Code: -1, Err: err}
	}
	ok := []int{0}
	if len(c.OKCodes) > 0 {
		ok = c.OKCodes
	}
	for _, code := range ok {
		if res.Code == code {
			return res, nil
		}
	}
	return res, &system.Error{Name: c.Name, Code: res.Code}
}

// scanner : antivirus d'essai (contenu qui contient « EICAR-TEST » refusé).
type scanner struct{}

func (scanner) ScanUpload(_ context.Context, _ string, content []byte) string {
	if bytes.Contains(content, []byte("EICAR-TEST")) {
		return "Eicar-Signature"
	}
	return ""
}

type filesEnv struct {
	*env
	tok        string
	root, home string // dossier des comptes ; /<root>/example
	htdocs     string
	run        *localRunner
}

// filesSetup : site « example » avec un vrai arbre, un autre site, des liens vers l'extérieur de
// htdocs (~/.ssh, le dossier personnel, l'autre site, /etc), un lien cassé.
func filesSetup(t *testing.T) *filesEnv {
	t.Helper()
	root := t.TempDir()
	run := &localRunner{}
	e := setupWith(t, func(p *panel.Panel) { p.System, p.ModuleHomeRoot, p.UploadScanner = run, root, scanner{} })
	e.enable()
	f := &filesEnv{env: e, root: root, home: filepath.Join(root, "example"), run: run}
	f.htdocs = filepath.Join(f.home, "htdocs")
	for path, content := range map[string]string{
		"htdocs/index.php": "<?php echo 'ok';\n", "htdocs/sub/a.txt": "a\n", "htdocs/sub/deep/b.txt": "b\n", "htdocs/empty/.keep": "",
		".ssh/authorized_keys": "ssh-ed25519 AAAA original\n", "logs/access.log": "log\n", "../other/htdocs/secret.txt": "secret\n", "../outside.txt": "outside\n",
	} {
		full := filepath.Join(f.home, path)
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte(content), 0o644)
	}
	os.Remove(filepath.Join(f.htdocs, "empty", ".keep"))
	os.WriteFile(filepath.Join(f.htdocs, "logo.png"), []byte{0x89, 'P', 'N', 'G', 0xff, 0x00, 0xfe}, 0o644)
	for link, to := range map[string]string{"ssh-link": "../.ssh", "keys-link": "../.ssh/authorized_keys", "home-link": "..", "other-link": filepath.Join(root, "other", "htdocs"),
		"etc-link": "/etc/hostname", "dangling": "../.ssh/new_key", "inside-link": "sub/a.txt"} {
		os.Symlink(to, filepath.Join(f.htdocs, link))
	}
	f.tok = e.create(e.login("client"), "laptop", 30)
	return f
}

// tool : appel d'outil ; rend le texte et isError.
func (f *filesEnv) tool(name string, args map[string]any) (string, bool) {
	f.t.Helper()
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	resp, body := f.rpc(f.tok, "/mcp", string(b))
	r := decode(f.t, body)
	if resp.StatusCode != 200 || r.Error != nil {
		f.t.Fatalf("%s : %d %s", name, resp.StatusCode, body)
	}
	c := r.Result["content"].([]any)[0].(map[string]any)
	return c["text"].(string), r.Result["isError"].(bool)
}

// refused : l'outil refuse, avec ce code au journal.
func (f *filesEnv) refused(name string, args map[string]any, code string) {
	f.t.Helper()
	text, isErr := f.tool(name, args)
	var got string
	f.db.QueryRow(`SELECT result FROM w3panel_mcp_log ORDER BY id DESC LIMIT 1`).Scan(&got)
	if !isErr || got != code || strings.Contains(text, f.root) {
		f.t.Errorf("%s %v : %q %v, journal %q (attendu %q)", name, args, text, isErr, got, code)
	}
}

func (f *filesEnv) read(rel string) string {
	b, err := os.ReadFile(filepath.Join(f.home, rel))
	if err != nil {
		return "<absent>"
	}
	return string(b)
}

// Lot M3 : outils de lecture ; tout sous le compte du site ; liste et description.
func TestToolsRead(t *testing.T) {
	f := filesSetup(t)
	_, body := f.rpc(f.tok, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	var names []string
	for _, tl := range decode(t, body).Result["tools"].([]any) {
		names = append(names, tl.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "list_files,get_file_info,read_file,write_file,upload_file,download_file,rename_file,rename_directory,create_directory,delete_file,delete_directory,change_permissions,list_databases,create_database,create_database_user,query_database,execute_sql,change_tables,delete_database,read_logs,read_vhost,update_vhost,get_site_info,set_nodejs_version,set_redis" {
		t.Fatalf("outils : %v", names)
	}
	text, isErr := f.tool("list_files", map[string]any{})
	var list struct {
		Path    string
		Entries []struct{ Name, Path, Type, Mode string }
	}
	json.Unmarshal([]byte(text), &list)
	types := map[string]string{}
	for _, e := range list.Entries {
		types[e.Name] = e.Type
	}
	if isErr || list.Path != "/" || types["sub"] != "directory" || types["index.php"] != "file" || types["ssh-link"] != "link to directory" || types["keys-link"] != "link" ||
		list.Entries[0].Type != "directory" {
		t.Fatalf("list_files / : %s", text)
	}
	if text, _ = f.tool("list_files", map[string]any{"path": "sub"}); !strings.Contains(text, `"path": "/sub/a.txt"`) {
		t.Fatalf("list_files sub : %s", text)
	}
	if text, _ = f.tool("get_file_info", map[string]any{"path": "/index.php"}); !strings.Contains(text, `"size": 17`) || !strings.Contains(text, `"type": "file"`) {
		t.Fatalf("get_file_info : %s", text)
	}
	if text, isErr = f.tool("read_file", map[string]any{"path": "/index.php"}); isErr || text != "<?php echo 'ok';\n" {
		t.Fatalf("read_file : %q", text)
	}
	if text, _ = f.tool("read_file", map[string]any{"path": "inside-link"}); text != "a\n" {
		t.Fatalf("lien intérieur : %q", text)
	}
	f.refused("read_file", map[string]any{"path": "/logo.png"}, "binary")
	if text, isErr = f.tool("download_file", map[string]any{"path": "/logo.png"}); isErr || text != base64.StdEncoding.EncodeToString([]byte{0x89, 'P', 'N', 'G', 0xff, 0x00, 0xfe}) {
		t.Fatalf("download_file : %q", text)
	}
	f.refused("read_file", map[string]any{"path": "/sub"}, "is_directory")
	f.refused("read_file", map[string]any{"path": "/absent.php"}, "not_found")
	f.refused("read_file", map[string]any{}, "invalid_arguments")
	f.refused("list_files", map[string]any{"path": "/index.php"}, "not_found")
	if f.count(`SELECT COUNT(*) FROM w3panel_mcp_log WHERE tool = 'read_file' AND path = '/index.php' AND result = 'ok'`) != 1 {
		t.Fatal("lecture non journalisée")
	}
	// Tout sous le compte du site.
	if len(f.run.as) != 1 || !f.run.as["example"] {
		t.Fatalf("identités : %v", f.run.as)
	}
}

// Lot M3 : rien ne sort de htdocs ; ni par « .. », ni par un chemin absolu, ni par un lien
// (~/.ssh, dossier personnel, autre site, /etc), ni par un lien cassé ; encodages pris à la
// lettre.
func TestToolsEscape(t *testing.T) {
	f := filesSetup(t)
	for _, p := range []string{"../.ssh/authorized_keys", "/../.ssh/authorized_keys", "sub/../../.ssh/authorized_keys", "..", "/..", "a\x00b", "a\nb"} {
		f.refused("read_file", map[string]any{"path": p}, "invalid_path")
	}
	for _, p := range []string{"keys-link", "ssh-link/authorized_keys", "home-link/.ssh/authorized_keys", "home-link/logs/access.log", "other-link/secret.txt", "etc-link"} {
		f.refused("read_file", map[string]any{"path": p}, "invalid_path")
	}
	for _, p := range []string{"ssh-link", "home-link", "other-link"} {
		f.refused("list_files", map[string]any{"path": p}, "invalid_path")
	}
	// Chemin absolu du système : relatif à htdocs, donc absent ; encodages : noms littéraux.
	for _, p := range []string{"/etc/passwd", f.home + "/.ssh/authorized_keys", "%2e%2e/.ssh/authorized_keys", "..%2f.ssh", "&#46;&#46;/.ssh"} {
		f.refused("read_file", map[string]any{"path": p}, "not_found")
	}
	// Écrire par un lien vers ~/.ssh, par le dossier personnel, par un lien cassé : refusé, rien
	// d'écrit.
	f.refused("write_file", map[string]any{"path": "keys-link", "content": "ssh-ed25519 AAAA attacker"}, "invalid_path")
	f.refused("write_file", map[string]any{"path": "ssh-link/authorized_keys", "content": "x"}, "invalid_path")
	f.refused("write_file", map[string]any{"path": "home-link/.bashrc", "content": "x"}, "invalid_path")
	f.refused("write_file", map[string]any{"path": "dangling", "content": "x"}, "not_found")
	f.refused("write_file", map[string]any{"path": "other-link/secret.txt", "content": "x"}, "invalid_path")
	if f.read(".ssh/authorized_keys") != "ssh-ed25519 AAAA original\n" || f.read(".ssh/new_key") != "<absent>" || f.read(".bashrc") != "<absent>" || f.read("../other/htdocs/secret.txt") != "secret\n" {
		t.Fatal("fichier hors de htdocs écrit")
	}
	// Déplacer vers l'extérieur, droits sur l'extérieur, suppression de la racine.
	f.refused("rename_file", map[string]any{"path": "/index.php", "new_path": "../index.php"}, "invalid_path")
	f.refused("rename_file", map[string]any{"path": "/index.php", "new_path": "home-link/index.php"}, "invalid_path")
	f.refused("change_permissions", map[string]any{"path": "keys-link", "mode": "666"}, "invalid_path")
	f.refused("delete_directory", map[string]any{"path": "/", "recursive": true}, "protected")
	f.refused("delete_directory", map[string]any{"path": "", "recursive": true}, "protected")
	if f.read("htdocs/index.php") == "<absent>" {
		t.Fatal("fichier déplacé hors de htdocs")
	}
	if st, _ := os.Stat(filepath.Join(f.home, ".ssh", "authorized_keys")); st.Mode().Perm() != 0o644 {
		t.Fatal("droits changés hors de htdocs")
	}
	// Supprimer un lien supprime le lien, pas sa cible.
	if _, isErr := f.tool("delete_file", map[string]any{"path": "ssh-link"}); isErr {
		t.Fatal("suppression du lien")
	}
	if f.read(".ssh/authorized_keys") == "<absent>" {
		t.Fatal("cible du lien supprimée")
	}
}

// Lot M3 : outils d'écriture.
func TestToolsWrite(t *testing.T) {
	f := filesSetup(t)
	if text, isErr := f.tool("write_file", map[string]any{"path": "/new/dir/page.php", "content": "<?php // é\n"}); isErr || f.read("htdocs/new/dir/page.php") != "<?php // é\n" {
		t.Fatalf("write_file : %q", text)
	}
	f.tool("write_file", map[string]any{"path": "index.php", "content": "v2"})
	if f.read("htdocs/index.php") != "v2" {
		t.Fatal("write_file : remplacement")
	}
	f.tool("write_file", map[string]any{"path": "inside-link", "content": "via link"})
	if f.read("htdocs/sub/a.txt") != "via link" {
		t.Fatal("write_file : lien intérieur")
	}
	f.refused("write_file", map[string]any{"path": "/sub", "content": "x"}, "is_directory")
	f.refused("write_file", map[string]any{"path": "/", "content": "x"}, "invalid_path")
	f.refused("write_file", map[string]any{"path": "/virus.php", "content": "X5O EICAR-TEST"}, "infected")
	if f.read("htdocs/virus.php") != "<absent>" {
		t.Fatal("fichier infecté écrit")
	}
	f.refused("write_file", map[string]any{"path": "/big.txt", "content": strings.Repeat("a", 8<<20+1)}, "too_large")
	data := []byte{0, 1, 2, 0xff}
	if _, isErr := f.tool("upload_file", map[string]any{"path": "img/x.bin", "content_base64": base64.StdEncoding.EncodeToString(data)}); isErr || f.read("htdocs/img/x.bin") != string(data) {
		t.Fatal("upload_file")
	}
	f.refused("upload_file", map[string]any{"path": "y.bin", "content_base64": "!!"}, "invalid_arguments")

	f.tool("create_directory", map[string]any{"path": "/cache"})
	if st, err := os.Stat(filepath.Join(f.htdocs, "cache")); err != nil || !st.IsDir() {
		t.Fatal("create_directory")
	}
	f.refused("create_directory", map[string]any{"path": "/cache"}, "already_exists")
	f.refused("create_directory", map[string]any{"path": "/no/parent"}, "not_found")

	f.tool("rename_file", map[string]any{"path": "/sub/a.txt", "new_path": "/sub/renamed.txt"})
	f.tool("rename_file", map[string]any{"path": "/sub/renamed.txt", "new_path": "/cache/moved.txt"})
	if f.read("htdocs/cache/moved.txt") != "via link" || f.read("htdocs/sub/renamed.txt") != "<absent>" {
		t.Fatal("rename_file : renommage puis déplacement renommé")
	}
	f.tool("rename_directory", map[string]any{"path": "/sub/deep", "new_path": "/cache/deep2"})
	if f.read("htdocs/cache/deep2/b.txt") != "b\n" {
		t.Fatal("rename_directory")
	}
	f.refused("rename_file", map[string]any{"path": "/cache", "new_path": "/c2"}, "is_directory")
	f.refused("rename_directory", map[string]any{"path": "/index.php", "new_path": "/i2"}, "not_directory")
	f.refused("rename_file", map[string]any{"path": "/index.php", "new_path": "/cache/moved.txt"}, "already_exists")
	if f.read("htdocs/index.php") != "v2" || f.read("htdocs/cache/index.php") != "<absent>" {
		t.Fatal("entrée déplacée malgré une destination prise")
	}
	f.refused("rename_directory", map[string]any{"path": "/cache", "new_path": "/cache/deep2/in"}, "invalid_path")
	var logged string
	f.db.QueryRow(`SELECT path FROM w3panel_mcp_log WHERE tool = 'rename_directory' AND result = 'ok'`).Scan(&logged)
	if logged != "/sub/deep -> /cache/deep2" {
		t.Fatalf("journal du renommage : %q", logged)
	}

	f.refused("delete_directory", map[string]any{"path": "/cache"}, "not_empty")
	f.refused("delete_file", map[string]any{"path": "/cache"}, "is_directory")
	f.refused("delete_directory", map[string]any{"path": "/index.php"}, "not_directory")
	if _, isErr := f.tool("delete_directory", map[string]any{"path": "/empty"}); isErr || f.read("htdocs/empty") != "<absent>" {
		t.Fatal("delete_directory d'un dossier vide")
	}
	if _, isErr := f.tool("delete_directory", map[string]any{"path": "/cache", "recursive": true}); isErr {
		t.Fatal("delete_directory récursif")
	}
	if _, err := os.Stat(filepath.Join(f.htdocs, "cache")); err == nil {
		t.Fatal("dossier non supprimé")
	}
	f.tool("delete_file", map[string]any{"path": "/index.php"})
	f.refused("delete_file", map[string]any{"path": "/index.php"}, "not_found")

	f.tool("change_permissions", map[string]any{"path": "/new/dir/page.php", "mode": "600"})
	if st, _ := os.Stat(filepath.Join(f.htdocs, "new", "dir", "page.php")); st.Mode().Perm() != 0o600 {
		t.Fatal("change_permissions")
	}
	f.refused("change_permissions", map[string]any{"path": "/new", "mode": "rwx"}, "invalid_mode")
	if len(f.run.as) != 1 || !f.run.as["example"] {
		t.Fatalf("identités : %v", f.run.as)
	}
}

// G-420 : le site ne peut pas être supprimé par le MCP. La racine, le dossier servi et ses
// parents ne sont ni supprimés, ni renommés, ni changés de droits, même par un lien ; leur contenu
// reste libre. Les droits ne font que baisser, sur une seule entrée.
func TestToolsProtection(t *testing.T) {
	f := filesSetup(t)
	if _, err := f.db.Exec(`UPDATE site SET root_directory = 'www.example.com/public' WHERE id = ?`, f.site); err != nil {
		t.Fatal(err)
	}
	served := filepath.Join(f.htdocs, "www.example.com", "public")
	os.MkdirAll(filepath.Join(served, "assets"), 0o755)
	os.WriteFile(filepath.Join(served, "index.php"), []byte("<?php\n"), 0o640)
	os.WriteFile(filepath.Join(served, "assets", "a.css"), []byte("a{}\n"), 0o644)
	os.Symlink(".", filepath.Join(f.htdocs, "root-link"))
	os.Symlink("www.example.com/public", filepath.Join(f.htdocs, "served-link"))
	mode := func(rel string) os.FileMode {
		st, err := os.Stat(filepath.Join(f.htdocs, rel))
		if err != nil {
			return 0
		}
		return st.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
	}

	for _, p := range []string{"/", "/www.example.com", "/www.example.com/public", "root-link/www.example.com", "root-link/www.example.com/public", "www.example.com/./public/"} {
		f.refused("delete_directory", map[string]any{"path": p, "recursive": true}, "protected")
		f.refused("rename_directory", map[string]any{"path": p, "new_path": "/moved"}, "protected")
		f.refused("change_permissions", map[string]any{"path": p, "mode": "700"}, "protected")
	}
	// Par un lien vers le dossier servi : le lien se supprime ou se renomme (lui seul), mais ses
	// droits seraient ceux de sa cible.
	f.refused("change_permissions", map[string]any{"path": "served-link", "mode": "700"}, "protected")
	f.refused("change_permissions", map[string]any{"path": "root-link", "mode": "700"}, "protected")
	if mode("www.example.com/public") != 0o755 || mode("www.example.com") != 0o755 || f.read("htdocs/www.example.com/public/index.php") != "<?php\n" {
		t.Fatal("dossier protégé modifié")
	}
	text, _ := f.tool("delete_directory", map[string]any{"path": "/www.example.com"})
	if !strings.Contains(text, "root directory of the website") {
		t.Fatalf("message : %q", text)
	}

	// Droits seulement à la baisse : rien d'ajouté, bits spéciaux compris.
	f.refused("change_permissions", map[string]any{"path": "/www.example.com/public/index.php", "mode": "644"}, "permissions_raise")
	if text, _ = f.tool("change_permissions", map[string]any{"path": "/www.example.com/public/index.php", "mode": "660"}); !strings.Contains(text, "current mode 0640") {
		t.Fatalf("message : %q", text)
	}
	f.refused("change_permissions", map[string]any{"path": "/www.example.com/public/index.php", "mode": "4640"}, "permissions_raise")
	for _, m := range []string{"640", "0640", "600"} {
		if text, isErr := f.tool("change_permissions", map[string]any{"path": "/www.example.com/public/index.php", "mode": m}); isErr {
			t.Fatalf("%s : %q", m, text)
		}
	}
	f.refused("change_permissions", map[string]any{"path": "/www.example.com/public/index.php", "mode": "640"}, "permissions_raise")
	if mode("www.example.com/public/index.php") != 0o600 {
		t.Fatalf("droits : %o", mode("www.example.com/public/index.php"))
	}
	// Un dossier : lui seul, jamais son contenu.
	f.tool("change_permissions", map[string]any{"path": "/www.example.com/public/assets", "mode": "750"})
	if mode("www.example.com/public/assets") != 0o750 || mode("www.example.com/public/assets/a.css") != 0o644 {
		t.Fatalf("dossier : %o, contenu : %o", mode("www.example.com/public/assets"), mode("www.example.com/public/assets/a.css"))
	}
	f.refused("change_permissions", map[string]any{"path": "/www.example.com/public/assets", "mode": "1750"}, "permissions_raise")
	f.refused("change_permissions", map[string]any{"path": "/www.example.com/public/assets", "mode": "755"}, "permissions_raise")

	// Le contenu reste libre ; un lien vers le dossier servi se supprime sans toucher sa cible.
	if _, isErr := f.tool("rename_directory", map[string]any{"path": "/www.example.com/public/assets", "new_path": "/www.example.com/public/static"}); isErr {
		t.Fatal("renommage du contenu")
	}
	if _, isErr := f.tool("delete_directory", map[string]any{"path": "/www.example.com/public/static", "recursive": true}); isErr {
		t.Fatal("suppression du contenu")
	}
	if _, isErr := f.tool("delete_file", map[string]any{"path": "served-link"}); isErr || mode("www.example.com/public") == 0 {
		t.Fatal("suppression du lien")
	}
	if _, isErr := f.tool("delete_file", map[string]any{"path": "/www.example.com/public/index.php"}); isErr {
		t.Fatal("suppression d'un fichier du site")
	}

	// Recalculé à chaque requête : un autre dossier servi protège le nouveau, plus l'ancien.
	f.db.Exec(`UPDATE site SET root_directory = 'sub' WHERE id = ?`, f.site)
	f.refused("delete_directory", map[string]any{"path": "/sub", "recursive": true}, "protected")
	if _, isErr := f.tool("delete_directory", map[string]any{"path": "/www.example.com", "recursive": true}); isErr || mode("www.example.com") != 0 {
		t.Fatal("ancien dossier servi")
	}
}

// TestToolSchemas : schémas des outils tels qu'envoyés au client. Claude Code refuse toute la liste
// des outils si un schéma n'est pas du JSON Schema valide : « required » nul (list_files) l'a
// bloqué à l'essai M4. « required » absent ou liste non vide de propriétés existantes ; chaque
// propriété a un type et une description ; aucun argument inconnu accepté.
func TestToolSchemas(t *testing.T) {
	tools := fileTools()
	if len(tools) != 12 {
		t.Fatalf("%d outils", len(tools))
	}
	for _, tool := range tools {
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatalf("%s : %v", tool.Name, err)
		}
		var s map[string]json.RawMessage
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatal(err)
		}
		if string(s["type"]) != `"object"` || string(s["additionalProperties"]) != "false" {
			t.Errorf("%s : %s", tool.Name, raw)
		}
		var props map[string]map[string]any
		if err := json.Unmarshal(s["properties"], &props); err != nil || len(props) == 0 {
			t.Errorf("%s : propriétés %s", tool.Name, s["properties"])
		}
		for name, p := range props {
			if p["type"] == nil || p["description"] == nil {
				t.Errorf("%s.%s : %v", tool.Name, name, p)
			}
		}
		if req, ok := s["required"]; ok {
			var list []string
			if err := json.Unmarshal(req, &list); err != nil || len(list) == 0 {
				t.Errorf("%s : required %s", tool.Name, req)
			}
			for _, name := range list {
				if props[name] == nil {
					t.Errorf("%s : required %q sans propriété", tool.Name, name)
				}
			}
		}
	}
}
