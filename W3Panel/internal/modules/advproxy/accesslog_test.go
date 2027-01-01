package advproxy

import (
	"testing"
	"time"
)

// G-480 : lecteur du format « w3panel_proxy ». Valeurs relevées sur nginx 1.28 (essai du 1er janv.
// 2027) : un essai, une requête rejouée vers un second backend, aucun backend joint, réponse
// servie par le cache. Les lignes de l'ancien format du site sont ignorées.
func TestParseAccessLog(t *testing.T) {
	log := `203.0.113.9 - - [01/Jan/2027:10:00:00 +0100] "GET / HTTP/2.0" 200 612 "-" "curl/8.5.0" "-" "203.0.113.9" up="192.0.2.10:8080" ust="200" urt="0.012" cache="-"
203.0.113.9 - - [01/Jan/2027:10:00:01 +0100] "GET /a HTTP/2.0" 200 12 "-" "curl/8.5.0" "-" "203.0.113.9" up="192.0.2.10:8080, 192.0.2.11:8080" ust="502, 200" urt="0.001, 0.020" cache="MISS"
203.0.113.9 - alice [01/Jan/2027:10:00:02 +0100] "POST /b HTTP/1.1" 502 157 "https://www.example.com/" "Mozilla/5.0 \"x\"" "198.51.100.4" "203.0.113.9" up="192.0.2.10:8080" ust="-" urt="-" cache="-"
203.0.113.9 - - [01/Jan/2027:10:00:03 +0100] "GET /c HTTP/2.0" 200 40 "-" "curl/8.5.0" "-" "203.0.113.9" up="-" ust="-" urt="-" cache="HIT"
203.0.113.9 - - [01/Jan/2027:10:00:04 +0100] "GET /d HTTP/2.0" 200 40 "-" "curl/8.5.0" "-" "203.0.113.9" up="192.0.2.10:8080 : 192.0.2.12:8080" ust="302 : 200" urt="0.002 : 0.004" cache="-"
203.0.113.9 - - [01/Jan/2027:09:00:00 +0100] "GET /old HTTP/2.0" 200 612 "-" "curl/8.5.0" "-" "203.0.113.9"
ligne illisible
`
	got := ParseAccessLog(log)
	if len(got) != 5 {
		t.Fatalf("%d lignes lues, attendu 5 : %+v", len(got), got)
	}
	at := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	if !got[0].Time.Equal(at) || got[0].Status != 200 || got[0].Cache != "" || len(got[0].Attempts) != 1 ||
		got[0].Attempts[0] != (Attempt{Backend: "192.0.2.10:8080", Status: 200, Duration: 12 * time.Millisecond}) {
		t.Errorf("un essai : %+v", got[0])
	}
	if a := got[1].Attempts; got[1].Cache != "MISS" || len(a) != 2 || a[0].Status != 502 || a[0].Backend != "192.0.2.10:8080" ||
		a[1] != (Attempt{Backend: "192.0.2.11:8080", Status: 200, Duration: 20 * time.Millisecond}) {
		t.Errorf("requête rejouée : %+v", got[1])
	}
	if a := got[2].Attempts; got[2].Status != 502 || len(a) != 1 || a[0].Status != 0 || a[0].Duration >= 0 || a[0].Backend != "192.0.2.10:8080" {
		t.Errorf("backend sans réponse : %+v", got[2])
	}
	if got[3].Cache != "HIT" || len(got[3].Attempts) != 0 {
		t.Errorf("réponse du cache : %+v", got[3])
	}
	if a := got[4].Attempts; len(a) != 2 || a[0].Status != 302 || a[1].Backend != "192.0.2.12:8080" || a[1].Duration != 4*time.Millisecond {
		t.Errorf("redirection interne : %+v", got[4])
	}
	if ParseAccessLog("") != nil {
		t.Error("journal vide")
	}
}
