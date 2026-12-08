package routes

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"

	"w3panel/internal/api/jobs"
	"w3panel/internal/system"
)

// Forme d'une tâche dans l'API (audit de l'API, API-14) : objet propre à l'API, dont les champs
// sont fixés ici ; un changement du paquet des tâches ne les change pas sans que ce test le voie.
func TestJobContract(t *testing.T) {
	e := accessEnv(t)
	keys := func(raw json.RawMessage) string {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("%v (%s)", err, raw)
		}
		var out []string
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	rp, _ := system.RealPath("/x", "y")
	e.fake.Responses = map[string]system.FakeResponse{rp.Name: {Result: system.Result{Stdout: []byte("/home/shop\n")}}}
	// Tâche lancée (202), puis terminée, lue par sa fiche et par la liste.
	status, env := e.call("POST", "/api/v1/sites/shop.example.test/actions?confirm=shop.example.test", e.admin, `{"action":"reset-permissions"}`)
	if status != 202 || keys(env["data"]) != "createdAt,id,keyName,kind,status,target" {
		t.Fatalf("tâche lancée : %d %s", status, env["data"])
	}
	var j jobs.Job
	json.Unmarshal(env["data"], &j)
	e.waitJob(j.ID)
	_, env = e.call("GET", "/api/v1/jobs/"+j.ID, e.admin, "")
	if got := keys(env["data"]); got != "createdAt,finishedAt,id,keyName,kind,progress,result,startedAt,status,target" {
		t.Fatalf("tâche terminée : %s (%s)", got, env["data"])
	}
	_, env = e.call("GET", "/api/v1/jobs", e.admin, "")
	var list []json.RawMessage
	json.Unmarshal(env["data"], &list)
	if len(list) != 1 || keys(list[0]) != "createdAt,finishedAt,id,keyName,kind,progress,result,startedAt,status,target" {
		t.Fatalf("liste : %s", env["data"])
	}
	// Tâche en échec : erreur à deux champs.
	// (sauvegarde distante non configurée)
	status, env = e.call("POST", "/api/v1/sites/shop.example.test/backups", e.admin, "")
	json.Unmarshal(env["data"], &j)
	if status != 202 {
		t.Fatalf("%d %s", status, env["error"])
	}
	failed := e.waitJob(j.ID)
	_, env = e.call("GET", "/api/v1/jobs/"+j.ID, e.admin, "")
	var withError struct{ Error json.RawMessage }
	json.Unmarshal(env["data"], &withError)
	if failed.Status != jobs.Failed || keys(withError.Error) != "code,message" {
		t.Fatalf("tâche en échec : %s", env["data"])
	}
	// Journal : lignes à deux champs.
	_, env = e.call("GET", "/api/v1/jobs/"+j.ID+"/logs", e.admin, "")
	var lines []json.RawMessage
	json.Unmarshal(env["data"], &lines)
	var first JobLogLine
	if len(lines) > 0 {
		json.Unmarshal(lines[0], &first)
	}
	if len(lines) == 0 || keys(lines[0]) != "line,time" || !strings.Contains(first.Line, "shop.example.test") || first.Time.IsZero() {
		t.Fatalf("journal : %s", env["data"])
	}
	// Aucune route ne déclare plus le type du paquet des tâches comme réponse.
	for _, rt := range e.srv.Routes() {
		if rt.Response == nil {
			continue
		}
		if typ := reflect.TypeOf(rt.Response); strings.Contains(typ.String(), "jobs.") {
			t.Errorf("%s %s : réponse %s", rt.Method, rt.Path, typ)
		}
	}
}
