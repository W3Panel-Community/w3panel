package routes

import (
	"encoding/json"
	"strings"
	"testing"

	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
)

// Audit de l'API, API-3 et API-4 : aucune écriture réussie sans événement dans le journal
// d'audit du panneau. Le gestionnaire écrit le sien, sinon le cadre écrit API_WRITE ; une
// tâche lancée écrit API_JOB_SUBMIT ; la lecture des identifiants maîtres SQL est inscrite.
func TestWritesAlwaysAudited(t *testing.T) {
	e, _ := dbSetup(t)
	count := func() int {
		var n int
		e.panel.QueryRow(`SELECT COUNT(*) FROM event`).Scan(&n)
		return n
	}
	// Écriture sans événement propre : API_WRITE, avec la route et ses paramètres.
	body, _ := json.Marshal(NewVhostTemplate{Name: "My-App", Content: "server { {{server_name}} {{root}} }\n"})
	before := count()
	e.data("POST", "/api/v1/host/vhost-templates", e.admin, string(body), 201, nil)
	e.data("DELETE", "/api/v1/host/vhost-templates/My-App?confirm=My-App", e.admin, "", 204, nil)
	ev := e.panelEvents("API_WRITE")
	if count() != before+2 || len(ev) != 2 || !strings.Contains(ev[0], `"route":"/host/vhost-templates"`) || !strings.Contains(ev[0], `"method":"POST"`) ||
		!strings.Contains(ev[1], `"name":"My-App"`) || strings.Contains(ev[1], "confirm") {
		t.Fatalf("API_WRITE : %v (%d événements de plus)", ev, count()-before)
	}
	// Événement propre du gestionnaire : un seul, pas de doublon générique.
	before = count()
	e.data("POST", "/api/v1/users", e.admin, `{"userName":"bob","email":"bob@example.test","firstName":"Bob","lastName":"Bee","password":"Passw0rd-long","role":"ROLE_ADMIN"}`, 201, nil)
	if count() != before+1 || len(e.panelEvents("API_WRITE")) != 2 {
		t.Fatalf("écriture déjà inscrite : %d événements de plus", count()-before)
	}
	// Tâche : inscrite à son lancement.
	var j jobs.Job
	e.data("POST", "/api/v1/sites/shop.example.test/actions?confirm=shop.example.test", e.admin, `{"action":"reset-permissions"}`, 202, &j)
	e.waitJob(j.ID)
	if ev := e.panelEvents("API_JOB_SUBMIT"); len(ev) != 1 || !strings.Contains(ev[0], j.ID) || !strings.Contains(ev[0], `"kind":"site.reset-permissions"`) {
		t.Fatalf("API_JOB_SUBMIT : %v", ev)
	}
	// Lecture, écriture refusée : rien.
	before = count()
	e.data("GET", "/api/v1/sites", e.admin, "", 200, nil)
	if status, _ := e.call("POST", "/api/v1/host/vhost-templates", e.admin, `{"name":""}`); status < 400 {
		t.Fatalf("création vide acceptée : %d", status)
	}
	if status, _ := e.call("DELETE", "/api/v1/host/vhost-templates/Nope", e.admin, ""); status != 428 {
		t.Fatalf("sans confirmation : %d", status)
	}
	if count() != before {
		t.Fatalf("%d événements pour une lecture et deux refus", count()-before)
	}
	// Identifiants maîtres SQL : lecture inscrite, sans le mot de passe.
	e.data("GET", "/api/v1/host/database-servers/1/credentials", e.token(apikey.ScopeDatabasesCredentials), "", 200, nil)
	if ev := e.panelEvents("API_DATABASE_CREDENTIALS_READ"); len(ev) != 1 || !strings.Contains(ev[0], "127.0.0.1") || strings.Contains(ev[0], "master-pw") {
		t.Fatalf("lecture des identifiants : %v", ev)
	}
}
