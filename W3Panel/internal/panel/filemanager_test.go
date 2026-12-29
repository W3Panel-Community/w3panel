package panel

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/filemanager"
	"w3panel/internal/system"
)

func fmEnv(t *testing.T) (*env, *system.Fake) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.seedSite(t)
	run := &system.Fake{Responses: map[string]system.FakeResponse{
		"gestionnaire de fichiers : realpath": {Result: system.Result{Stdout: []byte("/home/example\x00/home/example/htdocs\x00")}},
		"gestionnaire de fichiers : find":     {Result: system.Result{Stdout: []byte("d\td\t4096\t1700000000.5\t755\texample:example\tpublic\x00f\tf\t12\t1700000000.0\t644\texample:example\t<x>.html\x00")}},
		"gestionnaire de fichiers : base64":   {Result: system.Result{Stdout: []byte("PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==")}},
	}}
	e.p.System = run
	e.login(t, "admin", "admin123!")
	return e, run
}

func TestFileManagerFlow(t *testing.T) {
	e, run := fmEnv(t)
	// Ancien chemin (site mémorisé en session, avant G-273) : n'existe plus ; site inconnu : refus.
	if resp, _ := e.get(t, "/file-manager/backend/files?id=/"); resp.StatusCode != 404 {
		t.Fatalf("ancien chemin : %d", resp.StatusCode)
	}
	if resp, _ := e.get(t, "/site/inconnu.test/file-manager/backend/files?id=/"); resp.StatusCode != 403 {
		t.Fatalf("site inconnu : %d", resp.StatusCode)
	}
	// Page du site : application dans la page (composant Alpine), sans cadre ni Webix ;
	// jeton des actions et point d'API en attributs.
	_, page := e.get(t, "/site/www.example.test/file-manager")
	m := regexp.MustCompile(`data-csrf="([^"]+)"`).FindStringSubmatch(page)
	if m == nil || !strings.Contains(page, `x-data="fileManager"`) || !strings.Contains(page, `data-backend="/site/www.example.test/file-manager/backend/"`) ||
		strings.Contains(page, "<iframe") || strings.Contains(strings.ToLower(page), "webix") {
		t.Fatalf("application : %s", page)
	}
	// Fenêtre des permissions : explication des chiffres, valeurs usuelles, avertissement
	// (demande de l'utilisateur du 17 nov. 2026).
	for _, want := range []string{`x-show="dialogIsPermissions"`, `x-text="modeSummary"`, `:class="modeAlertClass"`, "Usual values: 644 for files, 755 for folders", "Avoid 777 and the special bits"} {
		if !strings.Contains(page, want) {
			t.Errorf("fenêtre des permissions : %q absent", want)
		}
	}
	// Session expirée (ARC2-068) : message en attribut, et erreur visible dans la fenêtre d'édition.
	for _, want := range []string{`data-t-expired="Your session has expired: this action was not done.`, `data-editor-error`} {
		if !strings.Contains(page, want) {
			t.Errorf("session expirée : %q absent", want)
		}
	}
	// Ancienne application Webix : retirée (licence commerciale, L71, G-038).
	if resp, _ := e.get(t, "/file-manager/"); resp.StatusCode != 404 {
		t.Fatalf("/file-manager/ : %d", resp.StatusCode)
	}
	token := m[1]
	resp, body := e.get(t, "/site/www.example.test/file-manager/backend/files?id=/htdocs")
	var list []map[string]any
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list) != 2 || list[0]["type"] != "folder" || list[1]["value"] != "&lt;x&gt;.html" || list[1]["id"] != "/htdocs/&lt;x&gt;.html" {
		t.Fatalf("liste : %d %s", resp.StatusCode, body)
	}
	resp, body = e.get(t, "/site/www.example.test/file-manager/backend/text?id=/htdocs/x.html")
	if resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox") || body != "<script>alert(1)</script>" {
		t.Fatalf("texte : %v %q", resp.Header, body)
	}
	resp, _ = e.get(t, "/site/www.example.test/file-manager/backend/direct?id=/htdocs/x.html")
	if !strings.HasPrefix(resp.Header.Get("Content-Disposition"), `inline; filename="x.html"`) || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("téléchargement : %v", resp.Header)
	}
	post := func(action string, v url.Values, tok string) (*http.Response, string) {
		req, _ := http.NewRequest("POST", e.srv.URL+"/site/www.example.test/file-manager/backend/"+action, strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if tok != "" {
			req.Header.Set("X-CSRF-Token", tok)
		}
		resp, err := e.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	before := len(run.Calls)
	if resp, _ := post("delete", url.Values{"id": {"/htdocs/x"}}, ""); resp.StatusCode != 403 || len(run.Calls) != before {
		t.Fatal("POST sans jeton CSRF accepté")
	}
	if resp, body := post("permissions", url.Values{"id": {"/htdocs"}, "permissions": {"u+s"}}, token); resp.StatusCode != 400 || !strings.Contains(body, "Invalid permissions.") {
		t.Fatalf("mode symbolique : %d %s", resp.StatusCode, body)
	}
	if resp, body := post("makedir", url.Values{"id": {"/htdocs"}, "name": {"../x"}}, token); resp.StatusCode != 400 || !strings.Contains(body, "Invalid name.") {
		t.Fatalf("nom : %d %s", resp.StatusCode, body)
	}
	if resp, body := post("compress", url.Values{"files": {`[{"id":"/../../etc/shadow"}]`}, "target": {"/"}}, token); resp.StatusCode != 200 || !strings.Contains(body, `"error":"Invalid path."`) {
		t.Fatalf("archive hors racine : %d %s", resp.StatusCode, body)
	}
	if resp, _ := post("delete", url.Values{"id": {"/htdocs/old"}}, token); resp.StatusCode != 200 {
		t.Fatalf("suppression : %d", resp.StatusCode)
	}
	// SEC-03 (audit du 3 déc. 2026) : une action autre que l'enregistrement d'un fichier est
	// bornée à fileManagerFormLimit (le corps était lu en mémoire jusqu'à 1,5 Gio) ; rien n'est lancé.
	before = len(run.Calls)
	if resp, body := post("rename", url.Values{"id": {"/htdocs/x.html"}, "name": {strings.Repeat("a", fileManagerFormLimit)}}, token); resp.StatusCode != 413 || len(run.Calls) != before {
		t.Fatalf("rename de plus de 256 Kio : %d %s", resp.StatusCode, body)
	}
	// L'enregistrement d'un fichier garde sa propre limite (taille des transferts).
	if resp, body := post("text", url.Values{"id": {"/htdocs/x.html"}, "content": {strings.Repeat("a", 2*fileManagerFormLimit)}}, token); resp.StatusCode == 413 {
		t.Fatalf("enregistrement de 512 Kio refusé : %d %s", resp.StatusCode, body)
	}
	// Envoi d'un fichier.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("upload", "a.txt")
	fw.Write([]byte("hello"))
	mw.WriteField("upload_fullpath", "sub/a.txt")
	mw.Close()
	req, _ := http.NewRequest("POST", e.srv.URL+"/site/www.example.test/file-manager/backend/upload?id=/htdocs", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-CSRF-Token", token)
	resp, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"uid":"/htdocs"`) {
		t.Fatalf("envoi : %d %s", resp.StatusCode, b)
	}
	var wrote bool
	for _, c := range run.Snapshot() {
		if c.As != "example" {
			t.Fatalf("commande %q sous %q", c.Name, c.As)
		}
		if c.Program == system.ProgDd && string(c.Stdin) == "hello" && c.Args[0] == "of=/home/example/htdocs/a.txt" {
			wrote = true
		}
	}
	if !wrote {
		t.Fatal("contenu non écrit")
	}
	// Antivirus (G-223) : envoi détecté refusé (422, signature dans le message), rien d'écrit,
	// événement d'audit.
	e.p.UploadScanner = uploadScannerFunc(func(user string, c []byte) string {
		if user == "example" && string(c) == "EICAR" {
			return "Eicar-Test-Signature"
		}
		return ""
	})
	buf.Reset()
	mw = multipart.NewWriter(&buf)
	fw, _ = mw.CreateFormFile("upload", "shell.php")
	fw.Write([]byte("EICAR"))
	mw.Close()
	req, _ = http.NewRequest("POST", e.srv.URL+"/site/www.example.test/file-manager/backend/upload?id=/htdocs", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-CSRF-Token", token)
	before = len(run.Snapshot())
	if resp, err = e.c.Do(req); err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(b), `"error":"The antivirus detected a threat in this file (Eicar-Test-Signature): it was not saved."`) {
		t.Fatalf("envoi détecté : %d %s", resp.StatusCode, b)
	}
	for _, c := range run.Snapshot()[before:] {
		if c.Program == system.ProgDd || c.Program == system.ProgMkdir {
			t.Fatalf("écriture d'un envoi refusé : %+v", c)
		}
	}
	if eventCount(e, "ANTIVIRUS_UPLOAD_BLOCKED") != 1 {
		t.Fatal("envoi refusé absent du journal d'audit")
	}
	e.p.UploadScanner = nil
	// Le site du chemin est relu à chaque appel (G-273) : site renommé ou supprimé, l'API refuse.
	e.p.DB.Exec(`UPDATE site SET domain_name = 'autre.example.test' WHERE domain_name = 'www.example.test'`)
	if resp, _ := e.get(t, "/site/www.example.test/file-manager/backend/files?id=/"); resp.StatusCode != 403 {
		t.Fatal("site disparu : accès maintenu")
	}
}

// uploadScannerFunc : antivirus des envois simulé (filemanager.Scanner).
type uploadScannerFunc func(user string, content []byte) string

func (f uploadScannerFunc) ScanUpload(_ context.Context, user string, content []byte) string {
	return f(user, content)
}

// ARC2-067 : fichier qui n'est pas en UTF-8 : refusé par l'éditeur, jamais transformé.
func TestFileManagerNotUTF8(t *testing.T) {
	e, run := fmEnv(t)
	const path = "/site/www.example.test/file-manager/backend/"
	content := func(data string) {
		run.Responses["gestionnaire de fichiers : base64"] = system.FakeResponse{Result: system.Result{Stdout: []byte(base64.StdEncoding.EncodeToString([]byte(data)))}}
	}
	content("caf\xe9 \x80") // ISO-8859-1 / Windows-1252
	resp, body := e.get(t, path+"text?id=/htdocs/x.html")
	var got map[string]any
	if resp.StatusCode != http.StatusUnsupportedMediaType || json.Unmarshal([]byte(body), &got) != nil || got["error"] != filemanager.ErrNotUTF8.Error() {
		t.Fatalf("fichier ISO-8859-1 : %d %q", resp.StatusCode, body)
	}
	// Téléchargement : toujours possible, octets intacts.
	if resp, body := e.get(t, path+"direct?id=/htdocs/x.html&download"); resp.StatusCode != 200 || body != "caf\xe9 \x80" {
		t.Fatalf("téléchargement : %d %q", resp.StatusCode, body)
	}
	// UTF-8, y compris « � » déjà présent dans le fichier : ouvert tel quel.
	for _, data := range []string{"café €\r\nfin", "d\uFFFDjà", ""} {
		content(data)
		if resp, body := e.get(t, path+"text?id=/htdocs/x.html"); resp.StatusCode != 200 || body != data {
			t.Fatalf("%q : %d %q", data, resp.StatusCode, body)
		}
	}
}

// G-273 (LP-AUDIT-179 c) : deux onglets sur deux sites dans la même session. La page du second
// site ouverte après le premier ne détourne pas les actions du premier : chaque appel vise le
// site de son chemin, sous le compte de ce site.
func TestFileManagerTwoTabs(t *testing.T) {
	e, run := fmEnv(t)
	e.addSite(t, "b.example.test") // compte bexampletest
	_, pageA := e.get(t, "/site/www.example.test/file-manager")
	_, pageB := e.get(t, "/site/b.example.test/file-manager")
	if !strings.Contains(pageB, `data-backend="/site/b.example.test/file-manager/backend/"`) {
		t.Fatal("point d'API du second site")
	}
	token := regexp.MustCompile(`data-csrf="([^"]+)"`).FindStringSubmatch(pageA)[1]
	run.Calls = nil
	req, _ := http.NewRequest("POST", e.srv.URL+"/site/www.example.test/file-manager/backend/makedir", strings.NewReader(url.Values{"id": {"/htdocs"}, "name": {"nouveau"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", token)
	resp, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(run.Calls) == 0 {
		t.Fatalf("aucune commande : %d", resp.StatusCode)
	}
	asA := false
	for _, c := range run.Calls {
		if c.As == "bexampletest" {
			t.Fatalf("action du premier onglet lancée sous le compte du second site : %+v", c)
		}
		asA = asA || c.As == "example"
	}
	if !asA {
		t.Fatalf("action non lancée sous le compte du premier site : %v", run.Names())
	}
}

// PERF-01 (G-369) : l'éditeur de texte suivait la limite des transferts (512 Mio par défaut) ;
// l'enregistrement acceptait un corps de 1,5 Gio, lu en mémoire plusieurs fois. Il est borné à
// filemanager.MaxEditorBytes (ou à la limite des transferts si elle est plus petite), à
// l'ouverture comme à l'enregistrement, avec un message qui renvoie au téléchargement. Le
// téléchargement (direct) garde la limite des transferts.
func TestFileManagerEditorLimit(t *testing.T) {
	e, run := fmEnv(t)
	_, page := e.get(t, "/site/www.example.test/file-manager")
	m := regexp.MustCompile(`data-csrf="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("jeton du gestionnaire absent")
	}
	post := func(content string) (*http.Response, string) {
		v := url.Values{"id": {"/htdocs/x.html"}, "content": {content}}
		req, _ := http.NewRequest("POST", e.srv.URL+"/site/www.example.test/file-manager/backend/text", strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-Token", m[1])
		resp, err := e.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	tooLarge := filemanager.ErrTooLargeForEditor.Error()

	// Enregistrement : juste au-dessus de la limite (refusé avant toute commande), corps
	// au-delà de 3 × la limite + 1 Mio (refusé à la lecture), puis à la limite (accepté).
	before := len(run.Calls)
	if resp, body := post(strings.Repeat("a", filemanager.MaxEditorBytes+1)); resp.StatusCode != 413 || !strings.Contains(body, tooLarge) || len(run.Calls) != before {
		t.Fatalf("enregistrement de 16 Mio + 1 : %d %.200s", resp.StatusCode, body)
	}
	if resp, body := post(strings.Repeat("a", 3*filemanager.MaxEditorBytes+(1<<20)+1)); resp.StatusCode != 413 || !strings.Contains(body, tooLarge) || len(run.Calls) != before {
		t.Fatalf("corps de plus de 49 Mio : %d %.200s", resp.StatusCode, body)
	}
	if resp, body := post(strings.Repeat("a", filemanager.MaxEditorBytes)); resp.StatusCode != 200 || strings.Contains(body, "error") {
		t.Fatalf("enregistrement de 16 Mio : %d %.200s", resp.StatusCode, body)
	}

	// Ouverture : base64 borné à la taille de l'éditeur ; au-delà, message de l'éditeur.
	maxOutput := func() int {
		for i := len(run.Calls) - 1; i >= 0; i-- {
			if run.Calls[i].Name == "gestionnaire de fichiers : base64" {
				return run.Calls[i].MaxOutput
			}
		}
		return -1
	}
	run.Responses["gestionnaire de fichiers : base64"] = system.FakeResponse{Result: system.Result{Stdout: []byte(base64.StdEncoding.EncodeToString(make([]byte, filemanager.MaxEditorBytes+1)))}}
	resp, body := e.get(t, "/site/www.example.test/file-manager/backend/text?id=/htdocs/x.html")
	if resp.StatusCode != 413 || !strings.Contains(body, tooLarge) {
		t.Fatalf("ouverture de 16 Mio + 1 : %d %.200s", resp.StatusCode, body)
	}
	if got, want := maxOutput(), (filemanager.MaxEditorBytes+2)/3*4+4; got != want {
		t.Errorf("sortie de base64 bornée à %d, attendu %d", got, want)
	}
	// Le téléchargement du même fichier reste permis (limite des transferts).
	if resp, _ := e.get(t, "/site/www.example.test/file-manager/backend/direct?id=/htdocs/x.html"); resp.StatusCode != 200 {
		t.Fatalf("téléchargement de 16 Mio + 1 : %d", resp.StatusCode)
	}

	// Limite des transferts plus petite que celle de l'éditeur : c'est elle qui compte.
	e.p.FileManagerMaxBytes = 1 << 20
	if resp, body := post(strings.Repeat("a", 1<<20+1)); resp.StatusCode != 413 || !strings.Contains(body, tooLarge) {
		t.Fatalf("enregistrement au-delà d'une limite des transferts de 1 Mio : %d %.200s", resp.StatusCode, body)
	}
}
