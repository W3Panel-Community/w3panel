package proxyconf

import (
	"os"
	"strings"
	"testing"
	"time"
)

// G-480 : lecteur du format « w3panel_proxy ». Valeurs relevées sur nginx 1.28 (essai du 1er janv.
// 2027) : un essai, une requête rejouée vers un second backend, aucun backend joint, réponse
// servie par le cache. Les lignes de l'ancien format du site sont ignorées.
func TestParseAccessLog(t *testing.T) {
	log := `203.0.113.9 - - [01/Jan/2027:10:00:00 +0100] "GET / HTTP/2.0" 200 612 "-" "curl/8.5.0" "-" "203.0.113.9" up="192.0.2.10:8080" ust="200" urt="0.012" cache="-"
203.0.113.9 - - [01/Jan/2027:10:00:01 +0100] "GET /a HTTP/2.0" 200 12 "-" "curl/8.5.0" "-" "203.0.113.9" up="192.0.2.10:8080, 192.0.2.11:8080" ust="502, 200" urt="-, 0.020" cache="MISS"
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
	if a := got[1].Attempts; got[1].Cache != "MISS" || len(a) != 2 || a[0].Status != 502 || a[0].Backend != "192.0.2.10:8080" || a[0].Duration >= 0 ||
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

// G-481 : lignes réelles, écrites par nginx 1.28.3 pendant l'essai du routage (testdata/
// access-real.log : requête servie, WebSocket, backend gRPC éteint, flux de trois secondes, requête
// rejouée d'une adresse IPv6 vers une adresse IPv4, refus du cœur sans backend). Toutes se
// lisent. Une connexion refusée par le backend porte le code 502, que nginx écrit lui-même. Ces
// lignes datent d'avant G-487 : leur temps est celui de la réponse entière.
func TestParseRealAccessLog(t *testing.T) {
	raw, err := os.ReadFile("testdata/access-real.log")
	if err != nil {
		t.Fatal(err)
	}
	got := ParseAccessLog(string(raw))
	if want := strings.Count(string(raw), "\n"); len(got) != want || want != 9 {
		t.Fatalf("%d lignes lues sur %d", len(got), want)
	}
	one := func(i int, status int, backend string, upstream int) {
		t.Helper()
		e := got[i]
		if e.Status != status || len(e.Attempts) != 1 || e.Attempts[0].Backend != backend || e.Attempts[0].Status != upstream || e.Attempts[0].Duration < 0 || e.Cache != "" {
			t.Errorf("ligne %d : %+v", i+1, e)
		}
	}
	one(0, 200, "127.0.0.1:19001", 200)
	one(1, 101, "127.0.0.1:19004", 101)
	one(3, 502, "127.0.0.1:19050", 502) // backend éteint : connexion refusée
	one(4, 200, "127.0.0.1:19002", 200)
	if d := got[4].Attempts[0].Duration; d != 3003*time.Millisecond {
		t.Errorf("flux : durée %v", d)
	}
	if a := got[5].Attempts; got[5].Status != 200 || len(a) != 2 || a[0] != (Attempt{Backend: "[::1]:19003", Status: 502, Duration: 0}) ||
		a[1] != (Attempt{Backend: "127.0.0.1:19003", Status: 200, Duration: time.Millisecond}) {
		t.Errorf("requête rejouée : %+v", got[5])
	}
	for i, status := range map[int]int{6: 403, 7: 444, 8: 429} {
		if got[i].Status != status || len(got[i].Attempts) != 0 {
			t.Errorf("ligne %d, refus sans backend : %+v", i+1, got[i])
		}
	}
	if !got[0].Time.Equal(time.Date(2027, 1, 1, 5, 34, 12, 0, time.UTC)) {
		t.Errorf("date : %v", got[0].Time)
	}
}
