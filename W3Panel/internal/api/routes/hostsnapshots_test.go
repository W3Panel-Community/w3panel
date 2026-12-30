package routes

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/cloud"
	"w3panel/internal/remotebackup"
	"w3panel/internal/secret"
	"w3panel/internal/system"
)

// stubHoster : hébergeur simulé (aucun appel réseau).
type stubHoster struct {
	snaps   []cloud.Snapshot
	created []string
	deleted []string
	err     error
}

func (s *stubHoster) Check(context.Context) error                 { return s.err }
func (s *stubHoster) DefaultName(context.Context) (string, error) { return "web1-20261121", s.err }
func (s *stubHoster) Snapshots(context.Context) ([]cloud.Snapshot, error) {
	return s.snaps, s.err
}
func (s *stubHoster) Create(_ context.Context, name string, _ bool) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	s.created = append(s.created, name)
	return name + "-wpanel", nil
}
func (s *stubHoster) Delete(_ context.Context, id string) (*cloud.Snapshot, error) {
	for _, sn := range s.snaps {
		if sn.ID == id && !sn.DeleteProtected {
			s.deleted = append(s.deleted, id)
			return &sn, nil
		}
	}
	return nil, nil
}
func (s *stubHoster) Clean(context.Context, time.Time) error { return nil }

// snapshotEnv : machine avec /home sur ZFS (zfs) ou non, et Hetzner réglé avec un identifiant
// (hoster) ou non. ZFS passe par le vrai fournisseur et l'exécuteur simulé.
func snapshotEnv(t *testing.T, zfs, hoster bool) (*testEnv, *stubHoster) {
	t.Helper()
	e := newEnv(t)
	stub := &stubHoster{snaps: []cloud.Snapshot{
		{ID: "11", Name: "web1-snap", CreatedAt: time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC), Size: "2.5", Status: "available"},
		{ID: "12", Name: "protégé", CreatedAt: time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC), Size: "2.4", Status: "available", DeleteProtected: true},
	}}
	specs := cloud.Specs(time.Now)
	for _, sp := range specs {
		sp.New = func([]string, string) cloud.Provider { return stub }
		if sp.Local() {
			sp.Dataset = func() (string, bool) { return "rpool/home", zfs }
		}
	}
	e.deps.Services.CloudSpecs = specs
	if hoster {
		e.panel.Exec(`INSERT INTO config ("key", value) VALUES ('cloud', 'hetzner'), ('hetzner_api_token', 'jeton-secret-de-hetzner')`)
	}
	e.fake.Responses = map[string]system.FakeResponse{"zfs list": {Result: system.Result{Stdout: []byte(
		"rpool/home@w3panel-auto-20261121-020000\t1795312800\t4096\nrpool/home@w3panel-avant-maj\t1795226400\t1048576\nrpool/home@zfs-auto-snap_daily\t1795140000\t0\n")}}}
	return e, stub
}

// Instantanés (docs/doc_api.md ; G-168) : ZFS et hébergeur dans une seule liste ;
// création immédiate (ZFS) ou en tâche (hébergeur) ; suppression sous une portée à part.
func TestHostSnapshots(t *testing.T) {
	e, stub := snapshotEnv(t, true, true)
	var list []Snapshot
	status, env := e.call("GET", "/api/v1/host/snapshots", e.token(apikey.ScopeHostRead), "")
	json.Unmarshal(env["data"], &list)
	if status != 200 || len(list) != 5 || !strings.Contains(string(env["meta"]), `"total":5`) || strings.Contains(string(env["data"]), "jeton-secret") {
		t.Fatalf("%d %s %s", status, env["data"], env["meta"])
	}
	// Du plus récent au plus ancien, les deux fournisseurs mêlés.
	var ids []string
	for _, s := range list {
		ids = append(ids, s.ID)
	}
	if strings.Join(ids, " ") != "zfs:w3panel-auto-20261121-020000 zfs:w3panel-avant-maj hetzner:11 zfs:zfs-auto-snap_daily hetzner:12" {
		t.Fatalf("ordre : %v", ids)
	}
	auto, manual, foreign, hetz, prot := list[0], list[1], list[3], list[2], list[4]
	if auto.Automatic == nil || !*auto.Automatic || !auto.Deletable || auto.Provider != "zfs" || auto.Size == "" || manual.Automatic == nil || *manual.Automatic ||
		foreign.Deletable || hetz.Automatic != nil || hetz.Size != "2.5" || !hetz.Deletable || prot.Deletable {
		t.Fatalf("%+v", list)
	}
	var only []Snapshot
	e.data("GET", "/api/v1/host/snapshots?provider=hetzner", e.admin, "", 200, &only)
	if len(only) != 2 || only[0].Provider != "hetzner" {
		t.Fatalf("filtre : %+v", only)
	}
	var one Snapshot
	e.data("GET", "/api/v1/host/snapshots/zfs:w3panel-avant-maj", e.admin, "", 200, &one)
	if one.ID != manual.ID || one.Name != "w3panel-avant-maj" || one.Provider != "zfs" || one.Size != manual.Size || !one.CreatedAt.Equal(manual.CreatedAt) || !one.Deletable {
		t.Fatalf("%+v", one)
	}
	for _, id := range []string{"zfs:absent", "hetzner:99", "vultr:11", "w3panel-avant-maj", "zfs:"} {
		if status, env := e.call("GET", "/api/v1/host/snapshots/"+id, e.admin, ""); status != 404 || errCode(env) != "SNAPSHOT_NOT_FOUND" {
			t.Errorf("%s : %d %s", id, status, env["error"])
		}
	}

	// Création : deux fournisseurs, il faut dire lequel.
	if status, env := e.call("POST", "/api/v1/host/snapshots", e.admin, `{"name":"avant-migration"}`); status != 422 || len(errFields(env)["provider"]) != 1 {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, env := e.call("POST", "/api/v1/host/snapshots", e.admin, `{"provider":"vultr"}`); status != 422 || len(errFields(env)["provider"]) != 1 {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, env := e.call("POST", "/api/v1/host/snapshots", e.token(apikey.ScopeHostRead), `{"provider":"zfs"}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// ZFS : immédiat, préfixé, par w3panel-zfs en root ; nom refusé : 422 sans commande.
	before := len(e.fake.Snapshot())
	if status, env := e.call("POST", "/api/v1/host/snapshots", e.admin, `{"provider":"zfs","name":"avant migration; rm"}`); status != 422 || len(errFields(env)["name"]) != 1 {
		t.Fatalf("%d %s", status, env["error"])
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Fatalf("%d commandes pour un nom refusé", n)
	}
	var created Snapshot
	e.data("POST", "/api/v1/host/snapshots", e.token(apikey.ScopeHostWrite), `{"provider":"zfs","name":"avant-migration"}`, 201, &created)
	if created.ID != "zfs:w3panel-avant-migration" || created.Name != "w3panel-avant-migration" || !created.Deletable {
		t.Fatalf("%+v", created)
	}
	calls := e.fake.Snapshot()[before:]
	if calls[0].Program != system.ProgZFS || strings.Join(calls[0].Args, " ") != "create w3panel-avant-migration" || calls[0].As != system.AsRoot {
		t.Fatalf("%+v", calls)
	}
	// Hébergeur : en tâche ; nom par défaut du fournisseur.
	var j jobs.Job
	e.data("POST", "/api/v1/host/snapshots", e.admin, `{"provider":"hetzner"}`, 202, &j)
	done := e.waitJob(j.ID)
	var res SnapshotCreated
	if j.Kind != "snapshot.create" || j.Target != "hetzner" || done.Status != jobs.Completed || json.Unmarshal(done.Result, &res) != nil ||
		res != (SnapshotCreated{Provider: "hetzner", Name: "web1-20261121-wpanel"}) || strings.Join(stub.created, ",") != "web1-20261121" {
		t.Fatalf("%+v %s %v", done, done.Result, stub.created)
	}

	// Suppression : portée à part, confirmation, instantané protégé ou étranger refusé.
	del := "/api/v1/host/snapshots/hetzner:11"
	if status, env := e.call("DELETE", del+"?confirm=hetzner:11", e.token(apikey.ScopeHostRead, apikey.ScopeHostWrite), ""); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("suppression sous host:write : %d %s", status, env["error"])
	}
	tok := e.token(apikey.ScopeSnapshotsWrite)
	if status, env := e.call("DELETE", del, tok, ""); status != 428 || errCode(env) != "CONFIRMATION_REQUIRED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	before = len(e.fake.Snapshot())
	for _, id := range []string{"hetzner:12", "zfs:zfs-auto-snap_daily"} {
		if status, env := e.call("DELETE", "/api/v1/host/snapshots/"+id+"?confirm="+id, tok, ""); status != 409 || errCode(env) != "SNAPSHOT_PROTECTED" {
			t.Errorf("%s : %d %s", id, status, env["error"])
		}
	}
	if len(stub.deleted) != 0 || strings.Contains(cmdLines(e.fake, before), "destroy") {
		t.Fatalf("instantané protégé supprimé : %v\n%s", stub.deleted, cmdLines(e.fake, before))
	}
	e.data("DELETE", del+"?confirm=hetzner:11", tok, "", 204, nil)
	e.data("DELETE", "/api/v1/host/snapshots/zfs:w3panel-avant-maj?confirm=zfs:w3panel-avant-maj", tok, "", 204, nil)
	if strings.Join(stub.deleted, ",") != "11" || !strings.Contains(cmdLines(e.fake, before), "destroy w3panel-avant-maj") {
		t.Fatalf("suppressions : %v\n%s", stub.deleted, cmdLines(e.fake, before))
	}
	// Audit : les événements du panneau.
	if len(e.panelEvents("ZFS_SNAPSHOT_CREATE")) != 1 || countEvents(e, "HETZNER_SNAPSHOT_CREATE") != 1 || len(e.panelEvents("HETZNER_SNAPSHOT_DELETE")) != 1 || len(e.panelEvents("ZFS_SNAPSHOT_DELETE")) != 1 ||
		!strings.Contains(e.panelEvents("ZFS_SNAPSHOT_CREATE")[0], "w3panel-avant-migration") {
		t.Fatalf("audit : %v %v", e.panelEvents("ZFS_SNAPSHOT_CREATE"), e.panelEvents("HETZNER_SNAPSHOT_DELETE"))
	}
	// Identifiant refusé par l'hébergeur : 409 ; autre refus : 502 sans le détail.
	stub.err = &cloud.APIError{Status: 401, Message: "jeton invalide"}
	if status, env := e.call("GET", "/api/v1/host/snapshots", e.admin, ""); status != 409 || errCode(env) != "PROVIDER_CREDENTIAL_INVALID" {
		t.Fatalf("%d %s", status, env["error"])
	}
	stub.err = &cloud.APIError{Status: 500, Message: "détail interne de l'hébergeur"}
	if status, env := e.call("GET", "/api/v1/host/snapshots?provider=hetzner", e.admin, ""); status != 502 || errCode(env) != "PROVIDER_ERROR" || strings.Contains(string(env["error"]), "détail interne") {
		t.Fatalf("%d %s", status, env["error"])
	}
	stub.err = errors.New("panne")
	if status, _ := e.call("GET", "/api/v1/host/snapshots", e.admin, ""); status != 500 {
		t.Fatalf("panne : %d", status)
	}
}

// Machine sans ZFS ni hébergeur, ou avec un hébergeur sans identifiant : 409.
func TestHostSnapshotsUnavailable(t *testing.T) {
	e, _ := snapshotEnv(t, false, false)
	for _, c := range [][3]string{{"GET", "/api/v1/host/snapshots", ""}, {"POST", "/api/v1/host/snapshots", `{}`}, {"GET", "/api/v1/host/snapshot-schedule", ""},
		{"PUT", "/api/v1/host/snapshot-schedule", `{"automatic":true,"frequencyHours":12,"retentionDays":7}`}} {
		if status, env := e.call(c[0], c[1], e.admin, c[2]); status != 409 || errCode(env) != "SNAPSHOTS_UNAVAILABLE" {
			t.Errorf("%s %s : %d %s", c[0], c[1], status, env["error"])
		}
	}
	// Hébergeur réglé mais sans identifiant : rien à lister ; ZFS seul : le fournisseur va de soi.
	e.panel.Exec(`INSERT INTO config ("key", value) VALUES ('cloud', 'hetzner')`)
	if status, env := e.call("GET", "/api/v1/host/snapshots", e.admin, ""); status != 409 || errCode(env) != "SNAPSHOTS_UNAVAILABLE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	e2, _ := snapshotEnv(t, true, false)
	var created Snapshot
	e2.data("POST", "/api/v1/host/snapshots", e2.admin, "", 201, &created)
	if !strings.HasPrefix(created.ID, "zfs:w3panel-20") {
		t.Fatalf("nom par défaut : %+v", created)
	}
}

// Instantanés automatiques : réglages par fournisseur, valeurs permises seulement.
func TestHostSnapshotSchedule(t *testing.T) {
	e, _ := snapshotEnv(t, true, true)
	path := "/api/v1/host/snapshot-schedule"
	var list []SnapshotSchedule
	e.data("GET", path, e.token(apikey.ScopeHostRead), "", 200, &list)
	if len(list) != 2 || list[0].Provider != "zfs" || list[1].Provider != "hetzner" || list[0].Automatic || list[0].FrequencyHours != 12 || list[0].RetentionDays != 7 ||
		len(list[0].Frequencies) != 5 || len(list[0].Retentions) != 6 {
		t.Fatalf("%+v", list)
	}
	for field, in := range map[string]string{
		"provider":       `{"automatic":true,"frequencyHours":12,"retentionDays":7}`,
		"automatic":      `{"provider":"zfs","frequencyHours":12,"retentionDays":7}`,
		"frequencyHours": `{"provider":"zfs","automatic":true,"frequencyHours":5,"retentionDays":7}`,
		"retentionDays":  `{"provider":"zfs","automatic":true,"frequencyHours":12}`,
	} {
		if status, env := e.call("PUT", path, e.admin, in); status != 422 || len(errFields(env)[field]) != 1 {
			t.Errorf("%s : %d %s", in, status, env["error"])
		}
	}
	if status, env := e.call("PUT", path, e.token(apikey.ScopeHostRead), `{"provider":"zfs","automatic":true,"frequencyHours":6,"retentionDays":3}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// AX-19 : réduire la conservation (7 → 3 jours) demande aussi snapshots:write.
	if status, env := e.call("PUT", path, e.token(apikey.ScopeHostWrite), `{"provider":"zfs","automatic":true,"frequencyHours":6,"retentionDays":3}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("conservation réduite avec host:write seul : %d %s", status, env["error"])
	}
	e.data("PUT", path, e.token(apikey.ScopeHostWrite), `{"provider":"zfs","automatic":true,"frequencyHours":6,"retentionDays":7}`, 200, &list)
	e.data("PUT", path, e.token(apikey.ScopeHostWrite, apikey.ScopeSnapshotsWrite), `{"provider":"zfs","automatic":true,"frequencyHours":6,"retentionDays":3}`, 200, &list)
	if !list[0].Automatic || list[0].FrequencyHours != 6 || list[0].RetentionDays != 3 || list[1].Automatic {
		t.Fatalf("%+v", list)
	}
	if ev := e.panelEvents("ZFS_SNAPSHOTS_SETTINGS_UPDATE"); len(ev) != 2 || !strings.Contains(ev[1], `"automaticSnapshots":1`) || !strings.Contains(ev[1], `"frequency":6`) {
		t.Fatalf("audit : %v", ev)
	}
	// Types de sauvegarde : ce qui sauvegarde ce serveur, sans identifiant.
	e.panel.Exec(`INSERT INTO config ("key", value) VALUES ('remote_backup_storage_provider', 'sftp'), ('remote_backup_enabled', '1'), ('remote_backup_frequency', 'daily'),
		('remote_backup_retention_period', '14'), ('remote_backup_age_recipient', 'age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq'), ('remote_backup_password', 'mot-de-passe-sftp')`)
	var types []BackupType
	status, env := e.call("GET", "/api/v1/host/backup-types", e.token(apikey.ScopeHostRead), "")
	json.Unmarshal(env["data"], &types)
	if status != 200 || len(types) != 5 || strings.Contains(string(env["data"]), "mot-de-passe-sftp") || strings.Contains(string(env["data"]), "jeton-secret") || strings.Contains(string(env["data"]), "age1") {
		t.Fatalf("%d %s", status, env["data"])
	}
	by := map[string]BackupType{}
	for _, bt := range types {
		by[bt.Type] = bt
	}
	if r := by["remote"]; !r.Available || !r.Enabled || r.Destination != "sftp" || r.Schedule != "daily" || r.Encrypted == nil || !*r.Encrypted || r.Resource != "/api/v1/host/backups" {
		t.Fatalf("remote : %+v", r)
	}
	if z := by["zfs"]; !z.Available || !z.Enabled || z.FrequencyHours != 6 || z.RetentionDays != 3 || z.Resource != "/api/v1/host/snapshots" {
		t.Fatalf("zfs : %+v", z)
	}
	if c := by["cloud"]; !c.Available || c.Enabled || c.Destination != "hetzner" {
		t.Fatalf("cloud : %+v", c)
	}
	if d, p := by["databases"], by["panel"]; !d.Enabled || d.RetentionDays != 7 || d.Resource != "" || p.Keep != 3 || p.Resource != "" {
		t.Fatalf("databases, panel : %+v %+v", d, p)
	}
}

// Les tâches planifiées annoncées par /host/backup-types sont celles du paquet.
func TestBackupTypesMatchPackagedCron(t *testing.T) {
	b, err := os.ReadFile("../../../packaging/cron/w3panel")
	if err != nil {
		t.Fatal(err)
	}
	cron := string(b)
	for _, line := range []string{
		databasesBackupSchedule + " wpanel " + remotebackup.LowPriority + "/usr/bin/wpanelctl db:backup",
		"--retentionPeriod=7",
		panelBackupSchedule + " wpanel /usr/bin/w3panel",
		"db backup --dir /opt/w3panel/backups --keep 3",
	} {
		if !strings.Contains(cron, line) {
			t.Errorf("packaging/cron/w3panel ne contient plus %q : mettre à jour les constantes de hostsnapshots.go", line)
		}
	}
	if databasesBackupRetention != 7 || panelBackupKeep != 3 {
		t.Fatal("constantes changées sans ce test")
	}
}

// Identifiant que le secret applicatif ne déchiffre plus : l'API répond, comme sans identifiant.
func TestHostSnapshotsUnreadableCredential(t *testing.T) {
	e, _ := snapshotEnv(t, false, true)
	other, _ := secret.New([]byte("autre secret"))
	sealed, err := secret.Seal(other, "jeton-secret-de-hetzner")
	if err != nil {
		t.Fatal(err)
	}
	e.panel.Exec(`UPDATE config SET value = ? WHERE "key" = 'hetzner_api_token'`, sealed)
	if status, env := e.call("GET", "/api/v1/host/backup-types", e.token(apikey.ScopeHostRead), ""); status != 200 {
		t.Fatalf("types de sauvegarde : %d %v", status, env)
	}
	if status, env := e.call("GET", "/api/v1/host/snapshots", e.token(apikey.ScopeHostRead), ""); status == 500 {
		t.Fatalf("instantanés : %d %v", status, env)
	}
}
