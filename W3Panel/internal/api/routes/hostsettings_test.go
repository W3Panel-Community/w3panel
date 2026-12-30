package routes

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/certs"
	"w3panel/internal/customdomain"
	"w3panel/internal/tlsconf"
)

// domainEnv : panneau qui sert HTTPS lui-même (paire du domaine dans un dossier d'essai), avec
// un site www.shop.example.test ; réseau du domaine simulé.
func domainEnv(t *testing.T) (*testEnv, *customdomain.Service) {
	t.Helper()
	e := accessEnv(t)
	dir := t.TempDir()
	cd := &customdomain.Service{DB: e.panel, Run: e.fake, Now: time.Now, CertFile: filepath.Join(dir, "domain.crt"), KeyFile: filepath.Join(dir, "domain.key"),
		LegacyVhost: filepath.Join(dir, "legacy.conf"), MotdFile: filepath.Join(dir, "motd"), Vhost: filepath.Join(dir, "panel-domain.conf"),
		ChallengeRoot: filepath.Join(dir, "acme"), PanelPort: 8443, ServedWait: time.Millisecond, LocalWait: 50 * time.Millisecond}
	cd.LookupHost = func(context.Context, string) ([]string, error) { return []string{"203.0.113.5"}, nil }
	cd.HTTPGet = func(_ context.Context, url string) (int, string, error) { return 200, path.Base(url), nil }
	cd.LocalGet = func(_ context.Context, _, p string) (int, string, error) { return 200, path.Base(p), nil }
	cd.ServedLeaf = func(context.Context, string, string) ([]byte, error) { return nil, errors.New("pas encore servi") }
	cd.Certs = &certs.Manager{DB: e.panel, Run: e.fake, Now: time.Now, KeyBits: 1024, Cipher: e.deps.Services.Databases.Cipher, NewIssuer: func(bool, crypto.Signer) certs.Issuer { return acceptingCA{} }}
	e.deps.Services.CustomDomain = cd
	return e, cd
}

// Domaine du panneau : lecture, certificat auto-signé ou fourni (immédiats), Let's Encrypt en
// tâche, retrait ; contrôles avant toute écriture.
func TestHostDomain(t *testing.T) {
	e, cd := domainEnv(t)
	path := "/api/v1/host/domain"
	status, env := e.call("GET", path, e.token(apikey.ScopeHostRead), "")
	if status != 200 || string(env["data"]) != `{"domainName":"","certificate":null}` {
		t.Fatalf("%d %s", status, env["data"])
	}
	// Refus avant toute écriture : nom invalide, domaine d'un site, type inconnu, PEM hors de propos.
	before := len(e.fake.Snapshot())
	for field, in := range map[string]string{
		"domainName":       `{"domainName":"pas un domaine","certificate":{"type":"self-signed"}}`,
		"certificate.type": `{"domainName":"panel.example.test","certificate":{"type":"magique"}}`,
		"certificate":      `{"domainName":"panel.example.test","certificate":{"type":"self-signed","certificate":"x"}}`,
	} {
		if status, env := e.call("PUT", path, e.admin, in); status != 422 || len(errFields(env)[field]) == 0 {
			t.Errorf("%s : %d %s", in, status, env["error"])
		}
	}
	if status, env := e.call("PUT", path, e.admin, `{"domainName":"shop.example.test","certificate":{"type":"self-signed"}}`); status != 422 || len(errFields(env)["domainName"]) == 0 {
		t.Errorf("domaine d'un site : %d %s", status, env["error"])
	}
	if status, env := e.call("PUT", path, e.admin, `{"domainName":"","certificate":{"type":"self-signed"}}`); status != 422 || len(errFields(env)["certificate"]) == 0 {
		t.Errorf("retrait avec un certificat : %d %s", status, env["error"])
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Fatalf("%d commandes pour des saisies refusées", n)
	}
	if status, env := e.call("PUT", path, e.token(apikey.ScopeHostRead), `{"domainName":"panel.example.test"}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Auto-signé : immédiat ; domaine et source enregistrés, paire écrite par le compte du panneau.
	var dom HostDomain
	e.data("PUT", path, e.token(apikey.ScopeHostWrite), `{"domainName":" Panel.Example.Test ","certificate":{"type":"self-signed"}}`, 200, &dom)
	if dom.DomainName != "panel.example.test" || dom.Certificate == nil || dom.Certificate.Type != "self-signed" {
		t.Fatalf("%+v %+v", dom, dom.Certificate)
	}
	if cmds := cmdLines(e.fake, before); !strings.Contains(cmds, "domain.key") || !strings.Contains(cmds, "domain.crt") {
		t.Fatalf("paire non écrite :\n%s", cmds)
	}
	// Certificat en place lu sur le disque (l'exécuteur simulé n'écrit pas : posé ici).
	crt, key, _ := tlsconf.SelfSigned([]string{"panel.example.test"}, 24*time.Hour, time.Now())
	os.WriteFile(cd.CertFile, crt, 0o644)
	e.data("GET", path, e.admin, "", 200, &dom)
	if dom.Certificate.ExpiresAt == nil || strings.Join(dom.Certificate.Domains, ",") != "panel.example.test" {
		t.Fatalf("%+v", dom.Certificate)
	}
	// Certificat fourni : il doit couvrir le domaine ; clé jamais rendue ni inscrite.
	other, otherKey, _ := tlsconf.SelfSigned([]string{"autre.example.test"}, 24*time.Hour, time.Now())
	in, _ := json.Marshal(HostDomainInput{DomainName: "panel.example.test", Certificate: &HostDomainCertInput{Type: "custom", Certificate: string(other), PrivateKey: string(otherKey)}})
	if status, env := e.call("PUT", path, e.admin, string(in)); status != 422 || len(errFields(env)["certificate.certificate"]) != 1 {
		t.Fatalf("certificat d'un autre nom : %d %s", status, env["error"])
	}
	in, _ = json.Marshal(HostDomainInput{DomainName: "panel.example.test", Certificate: &HostDomainCertInput{Type: "custom", Certificate: string(crt), PrivateKey: string(key)}})
	status, env = e.call("PUT", path, e.admin, string(in))
	json.Unmarshal(env["data"], &dom)
	if status != 200 || dom.Certificate == nil || dom.Certificate.Type != "custom" || strings.Contains(string(env["data"]), "PRIVATE KEY") {
		t.Fatalf("%d %s", status, env["data"])
	}
	// Let's Encrypt (type par défaut) : en tâche ; installé, pas encore servi : réussite avec une note.
	var j jobs.Job
	e.data("PUT", path, e.admin, `{"domainName":"panel.example.test"}`, 202, &j)
	done := e.waitJob(j.ID)
	var res HostDomainDone
	if j.Kind != "host.domain" || j.Target != "panel.example.test" || done.Status != jobs.Completed || json.Unmarshal(done.Result, &res) != nil ||
		res.DomainName != "panel.example.test" || res.Note == "" {
		t.Fatalf("%+v %s %+v", done, done.Result, done.Error)
	}
	if src, _ := cd.Source(context.Background()); src != customdomain.SourceLetsEncrypt {
		t.Fatalf("source : %q", src)
	}
	// Le domaine ne se résout pas : tâche en échec, code stable, source inchangée.
	cd.LookupHost = func(context.Context, string) ([]string, error) { return nil, errors.New("no such host") }
	e.data("PUT", path, e.admin, `{"domainName":"ailleurs.example.test","certificate":{"type":"letsencrypt"}}`, 202, &j)
	if done := e.waitJob(j.ID); done.Status != jobs.Failed || done.Error == nil || done.Error.Code != "DOMAIN_DNS_FAILED" {
		t.Fatalf("%+v %+v", done, done.Error)
	}
	if cur, _ := cd.Current(context.Background()); cur != "panel.example.test" {
		t.Fatalf("domaine changé malgré l'échec : %q", cur)
	}
	// Retrait : domaine vide ; réglages effacés.
	status, env = e.call("PUT", path, e.admin, `{"domainName":""}`)
	if status != 200 || !strings.Contains(string(env["data"]), `"domainName":""`) || !strings.Contains(metaMessage(env), "retiré") {
		t.Fatalf("%d %s %s", status, env["data"], env["meta"])
	}
	if cur, _ := cd.Current(context.Background()); cur != "" {
		t.Fatalf("domaine encore enregistré : %q", cur)
	}
	events := strings.Join(e.panelEvents("ADMIN_CUSTOM_DOMAIN_ENABLE"), "\n")
	if len(e.panelEvents("ADMIN_CUSTOM_DOMAIN_ENABLE")) != 3 || countEvents(e, "ADMIN_CUSTOM_DOMAIN_DISABLE") != 1 || strings.Contains(events, "PRIVATE") ||
		!strings.Contains(events, `"certificate":"letsencrypt"`) || !strings.Contains(events, `"certificate":"imported"`) {
		t.Fatalf("audit : %s", events)
	}
	// Panneau derrière un proxy (il ne sert pas HTTPS lui-même) : pas de domaine.
	e.deps.Services.CustomDomain = nil
	for _, c := range [][2]string{{"GET", ""}, {"PUT", `{"domainName":"panel.example.test"}`}} {
		if status, env := e.call(c[0], path, e.admin, c[1]); status != 409 || errCode(env) != "HTTPS_REQUIRED" {
			t.Errorf("%s : %d %s", c[0], status, env["error"])
		}
	}
}

// Serveurs de bases : liste sans mot de passe ; identifiants maîtres par serveur, sous leur
// portée à part, chaque lecture inscrite à l'audit.
func TestHostDatabaseServers(t *testing.T) {
	e, _ := dbSetup(t)
	enc, _ := e.deps.Services.Databases.Cipher.Encrypt("pg-master-pw")
	e.panel.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 0, 'PostgreSQL', '18.4', 'pg.example.test', 'w3panel', ?, 5432)`, enc)
	var list []DatabaseServer
	status, env := e.call("GET", "/api/v1/host/database-servers", e.token(apikey.ScopeHostRead), "")
	json.Unmarshal(env["data"], &list)
	if status != 200 || len(list) != 2 || list[0].Host != "127.0.0.1" || list[0].Engine != "MySQL" || list[0].Port != 3306 || list[0].UserName != "root" || !list[0].Active || !list[0].Default ||
		list[1].Engine != "PostgreSQL" || list[1].Default || strings.Contains(strings.ToLower(string(env["data"])), "password") || strings.Contains(string(env["data"]), "master-pw") {
		t.Fatalf("%d %s", status, env["data"])
	}
	// Identifiants : portée à part (ni host:read ni databases:write ne suffisent).
	cred := "/api/v1/host/database-servers/" + strconv.FormatInt(list[1].ID, 10) + "/credentials"
	for _, tok := range []string{e.token(apikey.ScopeHostRead, apikey.ScopeHostWrite), e.token(apikey.ScopeDatabasesRead, apikey.ScopeDatabasesWrite)} {
		if status, env := e.call("GET", cred, tok, ""); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
			t.Fatalf("%d %s", status, env["error"])
		}
	}
	var mc MasterCredentials
	e.data("GET", cred, e.token(apikey.ScopeDatabasesCredentials), "", 200, &mc)
	if mc != (MasterCredentials{Host: "pg.example.test", Port: 5432, UserName: "w3panel", Password: "pg-master-pw"}) {
		t.Fatalf("%+v", mc)
	}
	e.data("GET", "/api/v1/host/database-servers/"+strconv.FormatInt(list[0].ID, 10)+"/credentials", e.token(apikey.ScopeDatabasesCredentials), "", 200, &mc)
	if mc.Password != "master-pw" || mc.Host != "127.0.0.1" {
		t.Fatalf("%+v", mc)
	}
	if ev := e.panelEvents("API_DATABASE_CREDENTIALS_READ"); len(ev) != 2 || !strings.Contains(ev[0], "pg.example.test") || strings.Contains(ev[0]+ev[1], "master-pw") {
		t.Fatalf("audit : %v", ev)
	}
	for _, id := range []string{"999", "abc", "0", "01"} {
		if status, env := e.call("GET", "/api/v1/host/database-servers/"+id+"/credentials", e.admin, ""); status != 404 || errCode(env) != "DATABASE_SERVER_NOT_FOUND" {
			t.Errorf("%s : %d %s", id, status, env["error"])
		}
	}
	// L'ancienne adresse est retirée (elle est lue comme une base nommée « master-credentials »).
	if status, env := e.call("GET", "/api/v1/databases/master-credentials", e.admin, ""); status != 404 || errCode(env) != "DATABASE_NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
}

// G-207 (AG-36, AG-39) : méthode de validation rendue (http-01, dns-01-acmedns) ; un PUT du même
// objet garde le DNS-01 automatique au lieu de repasser en HTTP-01 ; dns-01-acmedns pour un autre
// domaine refusé (il se règle dans le panneau) ; pendant une émission (ressource host:domain
// tenue), tout autre changement répond 409 JOB_ALREADY_RUNNING sans rien écrire.
func TestHostDomainValidationAndLock(t *testing.T) {
	e, cd := domainEnv(t)
	path := "/api/v1/host/domain"
	var j jobs.Job
	e.data("PUT", path, e.admin, `{"domainName":"panel.example.test"}`, 202, &j)
	e.waitJob(j.ID)
	var dom HostDomain
	e.data("GET", path, e.admin, "", 200, &dom)
	if dom.Certificate == nil || dom.Certificate.Validation != "http-01" {
		t.Fatalf("HTTP-01 : %+v", dom.Certificate)
	}
	e.panel.Exec(`UPDATE config SET value = ? WHERE "key" = ?`, customdomain.SourceLetsEncryptDNS, customdomain.ConfigSourceKey)
	e.data("GET", path, e.admin, "", 200, &dom)
	if dom.Certificate.Type != "letsencrypt" || dom.Certificate.Validation != "dns-01-acmedns" {
		t.Fatalf("DNS-01 : %+v", dom.Certificate)
	}
	// Même objet renvoyé, ou letsencrypt sans validation : rien refait, source gardée.
	body, _ := json.Marshal(HostDomainInput{DomainName: dom.DomainName, Certificate: &HostDomainCertInput{Type: "letsencrypt", Validation: dom.Certificate.Validation}})
	for _, in := range []string{string(body), `{"domainName":"panel.example.test","certificate":{"type":"letsencrypt"}}`} {
		if status, env := e.call("PUT", path, e.admin, in); status != 200 {
			t.Fatalf("%s : %d %s", in, status, env["error"])
		}
		if src, _ := cd.Source(context.Background()); src != customdomain.SourceLetsEncryptDNS {
			t.Fatalf("%s : source passée à %q", in, src)
		}
	}
	if status, env := e.call("PUT", path, e.admin, `{"domainName":"autre.example.test","certificate":{"type":"letsencrypt","validation":"dns-01-acmedns"}}`); status != 422 || len(errFields(env)["certificate.validation"]) == 0 {
		t.Fatalf("dns-01-acmedns ailleurs : %d %s", status, env["error"])
	}
	// Émission en cours (ressource tenue par une tâche) : 409 pour tout changement, rien écrit.
	release := make(chan struct{})
	if _, err := e.deps.Jobs.SubmitLocked("host.domain", "x", "", "essai", []jobs.Lock{jobs.Exclusive(hostDomainLock)}, func(ctx context.Context, _ func(string, ...any)) (any, error) {
		<-release
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	defer close(release)
	before := len(e.fake.Snapshot())
	for _, in := range []string{`{"domainName":""}`, `{"domainName":"panel.example.test","certificate":{"type":"self-signed"}}`, `{"domainName":"autre.example.test"}`} {
		if status, env := e.call("PUT", path, e.admin, in); status != 409 || errCode(env) != "JOB_ALREADY_RUNNING" {
			t.Errorf("%s pendant une émission : %d %s", in, status, env["error"])
		}
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Fatalf("%d commandes pendant une émission", n)
	}
}
