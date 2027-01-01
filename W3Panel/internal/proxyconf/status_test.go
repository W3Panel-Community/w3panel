package proxyconf

import (
	"os"
	"strings"
	"testing"
	"time"
)

// G-482 (lot P2) : état observé des backends, tiré du journal d'accès (décision D3).

// observed : document des essais de l'état. g1 : deux actifs, un secours, un désactivé, une adresse
// IPv6 que nginx n'abrège pas comme le document ; g2 : un backend désigné par un nom ; g3 : un
// backend seul, écrit en direct dans le vhost.
func observed(t *testing.T) *Config {
	t.Helper()
	c := &Config{Version: FormatVersion,
		Groups: []Group{
			{ID: "g1", Name: "Application", Scheme: SchemeHTTP, Method: MethodRoundRobin, Backends: []Backend{
				{Host: "192.0.2.10", Port: 8080, Weight: 1, Role: RoleActive},
				{Host: "192.0.2.11", Port: 8080, Weight: 1, Role: RoleActive},
				{Host: "192.0.2.12", Port: 8080, Weight: 1, Role: RoleBackup},
				{Host: "192.0.2.13", Port: 8080, Weight: 1, Role: RoleDisabled},
				{Host: "2001:db8:0:1:1:1:1:10", Port: 8080, Weight: 1, Role: RoleActive},
			}},
			{ID: "g2", Name: "External", Scheme: SchemeHTTPS, Method: MethodRoundRobin, Backends: []Backend{{Host: "backend.example.com", Port: 443, Weight: 1, Role: RoleActive}}},
			{ID: "g3", Name: "Direct", Scheme: SchemeHTTP, Method: MethodRoundRobin, Backends: []Backend{{Host: "192.0.2.30", Port: 9000, Weight: 1, Role: RoleActive}}},
		},
		Rules: []Rule{{Path: "/", Group: "g1", Preset: PresetHTTP, Rewrite: Rewrite{Mode: RewriteKeep}}},
	}
	if err := c.Validate(nil); err != nil {
		t.Fatal(err)
	}
	return c
}

var observedAt = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

// try : une requête, ago avant l'instant de la lecture, et ses essais.
func try(ago time.Duration, attempts ...Attempt) Entry {
	return Entry{Time: observedAt.Add(-ago), Status: 200, Attempts: attempts}
}

func ok(backend string, ms int) Attempt {
	return Attempt{Backend: backend, Status: 200, Duration: time.Duration(ms) * time.Millisecond}
}

func failed(backend string, status int) Attempt {
	return Attempt{Backend: backend, Status: status, Duration: 0}
}

// Chaque état, sur un journal dans l'ordre du temps : le dernier essai récent fait l'état ; un
// essai sans code (visiteur parti) ne dit rien ; une requête pour laquelle nginx n'a trouvé aucun
// backend porte le nom du bloc « upstream » du groupe, de ce site seulement.
func TestObserve(t *testing.T) {
	const a, b, backup, disabled, six, direct = "192.0.2.10:8080", "192.0.2.11:8080", "192.0.2.12:8080", "192.0.2.13:8080", "[2001:db8::1:1:1:1:10]:8080", "192.0.2.30:9000"
	log := []Entry{
		try(2*time.Hour, ok(backup, 8)),
		try(16*time.Minute, failed(direct, 200)),
		try(10*time.Minute, ok(a, 10)),
		try(5*time.Minute, failed(a, 502), ok(b, 30)),
		try(2*time.Minute, failed(a, 504), ok(b, 50)),
		try(90*time.Second, ok(disabled, 5)),
		try(80*time.Second, ok(six, 20)),
		// Visiteur parti avant la réponse : ni réponse, ni échec.
		try(70*time.Second, Attempt{Backend: b, Status: 0, Duration: -1}),
		try(60*time.Second, failed(UpstreamName(7, "g1"), 502)),
		// Bloc d'un autre site, adresse inconnue du document, même adresse sur un autre port.
		try(50*time.Second, failed(UpstreamName(8, "g1"), 502)),
		try(40*time.Second, failed("192.0.2.99:8080", 502), failed("192.0.2.11:8081", 502)),
		try(30*time.Second, failed(direct, 503)),
	}
	got := Observe(observed(t), 7, log, observedAt)
	if len(got) != 3 || len(got["g1"].Backends) != 5 || len(got["g2"].Backends) != 1 || len(got["g3"].Backends) != 1 {
		t.Fatalf("groupes : %+v", got)
	}
	g1 := got["g1"]
	at := func(ago time.Duration) time.Time { return observedAt.Add(-ago) }
	for name, tc := range map[string]struct{ got, want BackendStatus }{
		"en échec":         {g1.Backends[0], BackendStatus{State: StateFailing, Last: at(2 * time.Minute), LastOK: at(10 * time.Minute), Attempts: 3, Failures: 2, Mean: 10 * time.Millisecond}},
		"en ligne":         {g1.Backends[1], BackendStatus{State: StateOnline, Last: at(2 * time.Minute), LastOK: at(2 * time.Minute), Attempts: 2, Mean: 40 * time.Millisecond}},
		"sans trafic":      {g1.Backends[2], BackendStatus{State: StateIdle, Last: at(2 * time.Hour), LastOK: at(2 * time.Hour), Attempts: 1, Mean: 8 * time.Millisecond}},
		"désactivé":        {g1.Backends[3], BackendStatus{State: StateDisabled, Last: at(90 * time.Second), LastOK: at(90 * time.Second), Attempts: 1, Mean: 5 * time.Millisecond}},
		"IPv6":             {g1.Backends[4], BackendStatus{State: StateOnline, Last: at(80 * time.Second), LastOK: at(80 * time.Second), Attempts: 1, Mean: 20 * time.Millisecond}},
		"désigné par nom":  {got["g2"].Backends[0], BackendStatus{State: StateUnobserved, Mean: -1}},
		"direct, en échec": {got["g3"].Backends[0], BackendStatus{State: StateFailing, Last: at(30 * time.Second), LastOK: at(16 * time.Minute), Attempts: 2, Failures: 1, Mean: 0}},
	} {
		if tc.got != tc.want {
			t.Errorf("%s :\n    %+v\nattendu\n    %+v", name, tc.got, tc.want)
		}
	}
	if g1.Unavailable != 1 || !g1.LastUnavailable.Equal(at(time.Minute)) || !g1.UnavailableRecent {
		t.Errorf("aucun backend disponible : %+v", g1)
	}
	if g := got["g3"]; g.Unavailable != 0 || g.UnavailableRecent || !g.LastUnavailable.IsZero() {
		t.Errorf("groupe sans requête refusée : %+v", g)
	}
}

// Sans trafic n'est pas en panne : un backend sans essai, ou dont le dernier essai a plus d'un
// quart d'heure, est « Sans trafic », que cet essai ait réussi ou non. Le quart d'heure compte.
func TestObserveWithoutRecentTraffic(t *testing.T) {
	c := observed(t)
	const a, b = "192.0.2.10:8080", "192.0.2.11:8080"
	none := Observe(c, 7, nil, observedAt)
	for i, want := range []string{StateIdle, StateIdle, StateIdle, StateDisabled, StateIdle} {
		if st := none["g1"].Backends[i]; st.State != want || st.Attempts != 0 || !st.Last.IsZero() || st.Mean >= 0 {
			t.Errorf("journal vide, backend %d : %+v", i, st)
		}
	}
	if none["g2"].Backends[0].State != StateUnobserved || none["g1"].UnavailableRecent {
		t.Errorf("journal vide : %+v", none)
	}
	old := Observe(c, 7, []Entry{
		try(StatusRecent+time.Second, failed(a, 502), failed(UpstreamName(7, "g1"), 502)),
		try(StatusRecent, failed(b, 502)),
	}, observedAt)
	if st := old["g1"].Backends[0]; st.State != StateIdle || st.Failures != 1 {
		t.Errorf("échec ancien : %+v", st)
	}
	if st := old["g1"].Backends[1]; st.State != StateFailing {
		t.Errorf("échec d'un quart d'heure juste : %+v", st)
	}
	if g := old["g1"]; g.Unavailable != 1 || g.UnavailableRecent {
		t.Errorf("requête refusée ancienne : %+v", g)
	}
	// Un backend revenu : le dernier essai l'emporte.
	back := Observe(c, 7, []Entry{try(3*time.Minute, failed(a, 502)), try(time.Minute, ok(a, 12))}, observedAt)
	if st := back["g1"].Backends[0]; st.State != StateOnline || st.Failures != 1 || st.Attempts != 2 {
		t.Errorf("backend revenu : %+v", st)
	}
}

// Lignes réelles, écrites par nginx 1.28.3 pendant l'essai de la répartition (1er janv. 2027,
// testdata/access-balancing.log), avec le vhost rendu pour le document testdata/lb-trial.json : un
// actif arrêté essayé trois fois puis écarté, requêtes rejouées, POST non rejoué, aucun backend
// disponible (tous écartés dans g3, limite de connexions atteinte dans g2), visiteur parti, puis
// l'arrêt du second actif et le secours qui répond. L'état qu'en tire W3Panel est celui que l'essai
// a constaté.
func TestObserveRealAccessLog(t *testing.T) {
	raw, err := os.ReadFile("testdata/access-balancing.log")
	if err != nil {
		t.Fatal(err)
	}
	entries := ParseAccessLog(string(raw))
	if want := strings.Count(string(raw), "\n"); len(entries) != want || want != 64 {
		t.Fatalf("%d lignes lues sur %d", len(entries), want)
	}
	// Critère du lot : un backend arrêté, le visiteur ne voit aucune erreur. Les cinq requêtes qui
	// ont trouvé un actif du groupe g1 arrêté (trois le premier, deux le second) ont toutes été
	// servies par un autre backend.
	replayed := 0
	for _, e := range entries {
		for _, a := range e.Attempts {
			if (a.Backend == "127.0.0.1:19101" || a.Backend == "127.0.0.1:19102") && a.Status == 502 {
				replayed++
				if last := e.Attempts[len(e.Attempts)-1]; e.Status != 200 || last.Status != 200 {
					t.Errorf("backend arrêté, erreur rendue au visiteur : %+v", e)
				}
			}
		}
	}
	if replayed != 5 {
		t.Errorf("%d requêtes rejouées après un backend arrêté, attendu 5", replayed)
	}
	c := vectors(t)["lb-trial"]
	got := Observe(c, vectorSite, entries, entries[len(entries)-1].Time.Add(time.Minute))
	g1 := got["g1"]
	stopped, second, backup := g1.Backends[0], g1.Backends[1], g1.Backends[2]
	// Arrêté avant l'essai : trois essais, trois échecs, puis nginx ne l'essaie plus.
	if stopped.State != StateFailing || stopped.Attempts != 3 || stopped.Failures != 3 || !stopped.LastOK.IsZero() || stopped.Mean >= 0 {
		t.Errorf("actif arrêté : %+v", stopped)
	}
	// Arrêté à la fin de l'essai : en échec, avec une dernière réponse. Le visiteur parti (499)
	// n'est pas compté : 33 essais pour 34 lignes qui le nomment.
	if second.State != StateFailing || second.Attempts != 33 || second.Failures != 4 || second.LastOK.IsZero() || second.Mean <= 0 {
		t.Errorf("second actif : %+v", second)
	}
	if backup.State != StateOnline || backup.Attempts != 21 || backup.Failures != 1 || backup.LastOK != backup.Last {
		t.Errorf("secours : %+v", backup)
	}
	if g1.Unavailable != 0 || g1.UnavailableRecent {
		t.Errorf("g1 : %+v", g1)
	}
	if g2 := got["g2"]; g2.Unavailable != 1 || !g2.UnavailableRecent {
		t.Errorf("g2, limite de connexions atteinte : %+v", g2)
	}
	g3 := got["g3"]
	if g3.Unavailable != 2 || !g3.UnavailableRecent {
		t.Errorf("g3, tous les backends écartés : %+v", g3)
	}
	for i, st := range g3.Backends {
		if st.State != StateFailing || st.Attempts != 3 || st.Failures != 3 {
			t.Errorf("g3, backend %d : %+v", i, st)
		}
	}
	// Le backend arrêté, désactivé dans g4 : « Désactivé », quoi que dise le journal.
	if st := got["g4"].Backends[2]; st.State != StateDisabled {
		t.Errorf("g4, backend désactivé : %+v", st)
	}
	for i, st := range got["g8"].Backends {
		if st.State != StateOnline || st.Attempts != 1 {
			t.Errorf("g8, backend %d : %+v", i, st)
		}
	}
	// Un quart d'heure plus tard, sans autre requête : plus rien n'est dit en panne.
	later := Observe(c, vectorSite, entries, entries[len(entries)-1].Time.Add(StatusRecent+time.Second))
	for id, gs := range later {
		for i, st := range gs.Backends {
			if st.State != StateIdle && st.State != StateDisabled {
				t.Errorf("%s, backend %d, un quart d'heure plus tard : %s", id, i, st.State)
			}
		}
		if gs.UnavailableRecent {
			t.Errorf("%s : requête refusée encore dite récente", id)
		}
	}
}
