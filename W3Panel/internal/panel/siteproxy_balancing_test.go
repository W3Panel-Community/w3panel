package panel

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/proxyconf"
	"w3panel/internal/system"
)

// G-482 (lot P2) : les formulaires des backends dans le vrai panneau, jusqu'au vhost écrit par le
// cœur, et l'état observé montré dans la page. Outils du banc dans module_test.go et
// routing_test.go.

// groupCard : carte d'un groupe dans l'onglet Load Balancing.
func groupCard(t *testing.T, page, id string) string {
	t.Helper()
	i := strings.Index(page, `data-rproxy-group="`+id+`"`)
	if i < 0 {
		t.Fatalf("carte du groupe %s absente", id)
	}
	card := page[i:]
	if j := strings.Index(card, "</section>"); j >= 0 {
		card = card[:j]
	}
	return card
}

// Critères du lot P2, du formulaire au vhost : un second backend fait du groupe un bloc
// « upstream » ; poids, rôle et limite de connexions y sont écrits ; un backend se modifie et se
// retire ; le dernier backend ramène la forme directe. Chaque envoi écrit le vhost par le cœur
// (« nginx -t », rechargement) et laisse une trace d'audit.
func TestBackendForms(t *testing.T) {
	b := proxySetup(t)
	id := b.taken("www.example.test", "exwww01", "http://192.0.2.10:8080")
	const domain = "www.example.test"
	const tab = "/site/" + domain + "/reverse-proxy/balancing"
	admin := b.login("admin")
	up := proxyconf.UpstreamName(id, "g1")

	// Un backend seul : écrit en direct, pas de bouton de retrait, un lien d'ajout. Aucun formulaire
	// ouvert (G-494) : le bouton d'ajout est le seul, et la méthode ne se propose qu'à plusieurs.
	_, page := b.get(admin, tab)
	for want, ok := range map[string]bool{"data-rproxy-backend-form": false, "data-rproxy-group-form": false, `data-rproxy-backend="192.0.2.10:8080"`: true, `/balancing/backend/delete"`: false,
		`href="` + tab + `?group=g1" data-dialog-load="backend-form" data-rproxy-add-backend`: true, `href="` + tab + `?add=group" data-dialog-load="group-form" data-rproxy-add-group`: true,
		"data-rproxy-change-method": false, "data-rproxy-held-by-name": false, `href="` + tab + `?backend=g1%7C192.0.2.10%3A8080"`: true} {
		if strings.Contains(page, want) != ok {
			t.Errorf("onglet, un backend : %q présent = %v", want, !ok)
		}
	}
	// Le bouton ouvre l'ajout dans son groupe. Un seul groupe : il n'est pas nommé.
	_, page = b.get(admin, tab+"?group=g1")
	for want, ok := range map[string]bool{`data-rproxy-backend-form="add"`: true, `name="group" value="g1"`: true, `name="max_conns"`: true, `<option value="backup"`: true,
		`<option value="disabled"`: true, "rproxy_backend_group": false, "data-rproxy-group-form": false} {
		if strings.Contains(page, want) != ok {
			t.Errorf("formulaire d'ajout d'un backend : %q présent = %v", want, !ok)
		}
	}
	if st := b.state(id); strings.Contains(st.file, "upstream") || !strings.Contains(st.file, "proxy_pass http://192.0.2.10:8080;") {
		t.Fatal("vhost de départ : forme directe attendue")
	}

	// Second backend : bloc « upstream », requête rejouée une fois.
	b.run.Reset()
	code, body := b.send(admin, domain, "balancing", "/backend", backend("g1", "", "192.0.2.11", 8080))
	b.saved("second backend", code, body, domain, "balancing")
	if got := b.commands(); !strings.Contains(got, "nginx -t") || !strings.Contains(got, "reload") {
		t.Errorf("second backend : commandes %q", got)
	}
	st := b.state(id)
	for _, want := range []string{"upstream " + up + " {\n  zone " + up + " 128k;\n  server 192.0.2.10:8080 max_fails=3 fail_timeout=30s;\n  server 192.0.2.11:8080 max_fails=3 fail_timeout=30s;\n}\n",
		"proxy_pass http://" + up + ";", "proxy_next_upstream error timeout http_502 http_503 http_504;", "proxy_next_upstream_tries 2;"} {
		if !strings.Contains(st.file, want) {
			t.Errorf("second backend : %q absent du vhost", want)
		}
	}
	if strings.Contains(st.file, "proxy_pass http://192.0.2.10:8080;") {
		t.Error("second backend : la règle vise encore le premier backend seul")
	}
	if got := b.site(id).ReverseProxyURL; got != "http://192.0.2.10:8080" {
		t.Errorf("adresse rendue au cœur : %q", got)
	}

	// Secours avec poids et limite ; adresse IPv6 saisie entre crochets, en majuscules ; poids vide.
	code, body = b.send(admin, domain, "balancing", "/backend", with(backend("g1", "", "192.0.2.12", 8080), "weight", "5", "role", proxyconf.RoleBackup, "max_conns", "50"))
	b.saved("secours", code, body, domain, "balancing")
	code, body = b.send(admin, domain, "balancing", "/backend", with(backend("g1", "", "[2001:DB8::12]", 8080), "weight", ""))
	b.saved("IPv6", code, body, domain, "balancing")
	st = b.state(id)
	for _, want := range []string{"  server 192.0.2.12:8080 weight=5 max_fails=3 fail_timeout=30s max_conns=50 backup;\n", "  server [2001:db8::12]:8080 max_fails=3 fail_timeout=30s;\n"} {
		if !strings.Contains(st.file, want) {
			t.Errorf("secours, IPv6 : %q absent du vhost", want)
		}
	}
	g := mustLoad(t, b, id).Config.Group("g1")
	if len(g.Backends) != 4 || g.Backends[2] != (proxyconf.Backend{Host: "192.0.2.12", Port: 8080, Weight: 5, Role: proxyconf.RoleBackup, MaxConns: 50}) ||
		g.Backends[3] != (proxyconf.Backend{Host: "2001:db8::12", Port: 8080, Weight: 1, Role: proxyconf.RoleActive}) {
		t.Fatalf("backends : %+v", g.Backends)
	}

	// La carte montre chaque backend, sa limite, ses boutons ; le formulaire s'ouvre sur un backend.
	_, page = b.get(admin, tab)
	card := groupCard(t, page, "g1")
	for _, want := range []string{`href="` + tab + `?edit=g1" data-dialog-load="group-form" data-rproxy-change-method`, `data-rproxy-backend="192.0.2.12:8080"`, "data-rproxy-max-conns", `/balancing/backend/delete"`, `name="key" value="192.0.2.12:8080"`,
		`data-rproxy-backend="[2001:db8::12]:8080"`, `?backend=g1%7C%5B2001%3Adb8%3A%3A12%5D%3A8080"`, `data-rproxy-state="idle"`} {
		if !strings.Contains(card, want) {
			t.Errorf("carte du groupe : %q absent", want)
		}
	}
	_, page = b.get(admin, tab+"?backend=g1%7C192.0.2.12%3A8080")
	form := page[strings.Index(page, `data-rproxy-backend-form="edit"`):]
	for _, want := range []string{`name="key" value="192.0.2.12:8080"`, `name="group" value="g1"`, `name="host" value="192.0.2.12"`, `name="port" value="8080"`, `name="weight" value="5"`,
		`name="max_conns" value="50"`, `<option value="backup" selected`, "data-rproxy-advanced open"} {
		if !strings.Contains(page, `data-rproxy-backend-form="edit"`) || !strings.Contains(form, want) {
			t.Errorf("formulaire de modification d'un backend : %q absent", want)
		}
	}
	if _, page = b.get(admin, tab+"?backend="+url.QueryEscape("g1|[2001:db8::12]:8080")); !strings.Contains(page, `name="host" value="2001:db8::12"`) {
		t.Error("formulaire de modification d'un backend IPv6 : adresse absente")
	}
	// Un backend ou un groupe inconnu n'ouvre rien.
	for _, q := range []string{"?backend=g1%7C192.0.2.99%3A1", "?group=g9", "?edit=g9"} {
		if _, page = b.get(admin, tab+q); strings.Contains(page, "data-rproxy-backend-form") || strings.Contains(page, "data-rproxy-group-form") {
			t.Errorf("%s : formulaire ouvert sur un élément inconnu", q)
		}
	}

	// Modification : désactivé (« down », sans perdre sa ligne), puis autre adresse à la même place.
	code, body = b.send(admin, domain, "balancing", "/backend", with(backend("g1", "192.0.2.11:8080", "192.0.2.11", 8080), "role", proxyconf.RoleDisabled, "weight", "3"))
	b.saved("désactivé", code, body, domain, "balancing")
	if st = b.state(id); !strings.Contains(st.file, "  server 192.0.2.11:8080 weight=3 down;\n") {
		t.Error("désactivé : « down » absent du vhost")
	}
	code, body = b.send(admin, domain, "balancing", "/backend", backend("g1", "192.0.2.11:8080", "192.0.2.21", 9090))
	b.saved("autre adresse", code, body, domain, "balancing")
	if g = mustLoad(t, b, id).Config.Group("g1"); len(g.Backends) != 4 || g.Backends[1] != (proxyconf.Backend{Host: "192.0.2.21", Port: 9090, Weight: 1, Role: proxyconf.RoleActive}) {
		t.Fatalf("autre adresse : %+v", g.Backends)
	}

	// Second groupe, d'un backend désigné par un nom.
	code, body = b.send(admin, domain, "balancing", "", group("External", "https", "backend.example.com", 443))
	b.saved("groupe par nom", code, body, domain, "balancing")

	// Refus : rien ne change, le formulaire revient avec ce qui a été saisi.
	held := b.state(id)
	for name, tc := range map[string]struct {
		action string
		form   url.Values
		want   string
	}{
		"nom d'hôte parmi plusieurs backends": {"/backend", backend("g1", "", "backend.example.com", 443), proxyconf.MsgNameInBalancedGroup},
		"localhost parmi plusieurs backends":  {"/backend", backend("g1", "", "localhost", 3000), proxyconf.MsgNameInBalancedGroup},
		"adresse IP ajoutée à côté d'un nom":  {"/backend", backend("g2", "", "192.0.2.30", 443), msgProxyBackendByName},
		"limite sur un nom d'hôte":            {"/backend", with(backend("g2", "backend.example.com:443", "backend.example.com", 443), "max_conns", "5"), proxyconf.MsgNameInBalancedGroup},
		"adresse déjà dans le groupe":         {"/backend", backend("g1", "", "192.0.2.10", 8080), proxyconf.MsgDuplicateBackend},
		"modification vers une adresse prise": {"/backend", backend("g1", "192.0.2.21:9090", "192.0.2.10", 8080), proxyconf.MsgDuplicateBackend},
		"plus aucun actif":                    {"/backend", with(backend("g2", "backend.example.com:443", "backend.example.com", 443), "role", proxyconf.RoleBackup), proxyconf.MsgNoActiveBackend},
		"dernier actif désactivé":             {"/backend", with(backend("g2", "backend.example.com:443", "backend.example.com", 443), "role", proxyconf.RoleDisabled), proxyconf.MsgNoActiveBackend},
		"poids nul":                           {"/backend", with(backend("g1", "", "192.0.2.40", 80), "weight", "0"), msgProxyWeightNotNumber},
		"poids trop grand":                    {"/backend", with(backend("g1", "", "192.0.2.40", 80), "weight", "101"), msgProxyWeightNotNumber},
		"poids qui n'est pas un nombre":       {"/backend", with(backend("g1", "", "192.0.2.40", 80), "weight", "2 down"), msgProxyWeightNotNumber},
		"limite nulle":                        {"/backend", with(backend("g1", "", "192.0.2.40", 80), "max_conns", "0"), msgProxyMaxConnsNotNumber},
		"limite négative":                     {"/backend", with(backend("g1", "", "192.0.2.40", 80), "max_conns", "-1"), msgProxyMaxConnsNotNumber},
		"limite trop grande":                  {"/backend", with(backend("g1", "", "192.0.2.40", 80), "max_conns", "100001"), msgProxyMaxConnsNotNumber},
		"limite qui n'est pas un nombre":      {"/backend", with(backend("g1", "", "192.0.2.40", 80), "max_conns", "5 backup"), msgProxyMaxConnsNotNumber},
		"rôle inconnu":                        {"/backend", with(backend("g1", "", "192.0.2.40", 80), "role", "primary"), "This role is not available."},
		"rôle avec point-virgule":             {"/backend", with(backend("g1", "", "192.0.2.40", 80), "role", "backup; server 192.0.2.66"), "This role is not available."},
		"port qui n'est pas un nombre":        {"/backend", with(backend("g1", "", "192.0.2.40", 80), "port", "80 backup"), msgProxyPortNotNumber},
		"port hors bornes":                    {"/backend", backend("g1", "", "192.0.2.40", 70000), "The port is between 1 and 65535."},
		"adresse avec point-virgule":          {"/backend", backend("g1", "", "192.0.2.40; server 192.0.2.66", 80), "The address of the backend is an IP address or a host name."},
		"adresse avec accolade":               {"/backend", backend("g1", "", "192.0.2.40 } upstream x {", 80), "The address of the backend is an IP address or a host name."},
		"lien local":                          {"/backend", backend("g1", "", "169.254.169.254", 80), ""},
		"groupe absent":                       {"/backend", backend("g9", "", "192.0.2.40", 80), msgProxyGroupGone},
		"backend absent":                      {"/backend", backend("g1", "192.0.2.99:1", "192.0.2.40", 80), msgProxyBackendGone},
		"retrait d'un backend absent":         {"/backend/delete", url.Values{"group": {"g1"}, "key": {"192.0.2.99:1"}}, msgProxyBackendGone},
		"retrait dans un groupe absent":       {"/backend/delete", url.Values{"group": {"g9"}, "key": {"192.0.2.10:8080"}}, msgProxyGroupGone},
		"retrait du dernier backend":          {"/backend/delete", url.Values{"group": {"g2"}, "key": {"backend.example.com:443"}}, msgProxyBackendLast},
		"par adresse avec un secours":         {"", with(group("Application", "http", "", 0), "id", "g1", "method", proxyconf.MethodIPHash), proxyconf.MsgIPHashBackup},
	} {
		code, body := b.send(admin, domain, "balancing", tc.action, tc.form)
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, "data-rproxy-failure") || !strings.Contains(body, tc.want) {
			t.Errorf("%s : %d, message attendu %q", name, code, tc.want)
		}
		b.unchanged(name, id, held)
	}
	// Le formulaire refusé garde la saisie, et ne la rend jamais telle quelle à nginx.
	_, body = b.send(admin, domain, "balancing", "/backend", with(backend("g1", "", "192.0.2.40", 80), "weight", "101", "max_conns", "7"))
	if !strings.Contains(body, `name="host" value="192.0.2.40"`) || !strings.Contains(body, `name="weight" value="101"`) || !strings.Contains(body, `name="max_conns" value="7"`) ||
		!strings.Contains(body, "data-rproxy-advanced open") {
		t.Error("formulaire refusé : la saisie n'est pas gardée")
	}
	// nginx refuse la configuration : l'ancien vhost et l'ancien document restent.
	b.run.refuse = nginxRefuses
	if code, body = b.send(admin, domain, "balancing", "/backend", backend("g1", "", "192.0.2.41", 80)); code != http.StatusUnprocessableEntity || !strings.Contains(body, "proxy_nope") {
		t.Errorf("refus de nginx : %d", code)
	}
	b.run.refuse = nil
	b.unchanged("refus de nginx", id, held)

	// Retrait du secours : la répartition par adresse devient possible, et refuse ensuite un secours.
	code, body = b.send(admin, domain, "balancing", "/backend/delete", url.Values{"group": {"g1"}, "key": {"192.0.2.12:8080"}})
	b.saved("retrait du secours", code, body, domain, "balancing")
	code, body = b.send(admin, domain, "balancing", "", with(group("Application", "http", "", 0), "id", "g1", "method", proxyconf.MethodIPHash))
	b.saved("par adresse", code, body, domain, "balancing")
	if st = b.state(id); !strings.Contains(st.file, "  zone "+up+" 128k;\n  ip_hash;\n  server 192.0.2.10:8080 ") || strings.Contains(st.file, "192.0.2.12") {
		t.Error("par adresse : « ip_hash » absent du vhost, ou secours encore écrit")
	}
	held = b.state(id)
	if code, body = b.send(admin, domain, "balancing", "/backend", with(backend("g1", "", "192.0.2.12", 8080), "role", proxyconf.RoleBackup)); code != http.StatusUnprocessableEntity || !strings.Contains(body, proxyconf.MsgIPHashBackup) {
		t.Errorf("secours avec la répartition par adresse : %d", code)
	}
	b.unchanged("secours avec la répartition par adresse", id, held)

	// Le premier backend désactivé : l'adresse rendue au cœur est celle du premier actif.
	code, body = b.send(admin, domain, "balancing", "/backend", with(backend("g1", "192.0.2.10:8080", "192.0.2.10", 8080), "role", proxyconf.RoleDisabled))
	b.saved("premier désactivé", code, body, domain, "balancing")
	if got := b.site(id).ReverseProxyURL; got != "http://192.0.2.21:9090" {
		t.Errorf("adresse rendue au cœur, premier backend désactivé : %q", got)
	}

	// Retour à un backend seul : forme directe ; puis une limite de connexions : bloc « upstream ».
	for _, key := range []string{"192.0.2.10:8080", "[2001:db8::12]:8080"} {
		code, body = b.send(admin, domain, "balancing", "/backend/delete", url.Values{"group": {"g1"}, "key": {key}})
		b.saved("retrait de "+key, code, body, domain, "balancing")
	}
	if st = b.state(id); strings.Contains(st.file, "upstream") || strings.Contains(st.file, "next_upstream") || !strings.Contains(st.file, "proxy_pass http://192.0.2.21:9090;") {
		t.Error("un backend seul : forme directe attendue")
	}
	_, page = b.get(admin, tab)
	if card = groupCard(t, page, "g1"); strings.Contains(card, "/balancing/backend/delete") {
		t.Error("un backend seul : bouton de retrait proposé")
	}
	code, body = b.send(admin, domain, "balancing", "/backend", with(backend("g1", "192.0.2.21:9090", "192.0.2.21", 9090), "max_conns", "20"))
	b.saved("limite sur un backend seul", code, body, domain, "balancing")
	if st = b.state(id); !strings.Contains(st.file, "  ip_hash;\n  server 192.0.2.21:9090 max_fails=3 fail_timeout=30s max_conns=20;\n}\n") || !strings.Contains(st.file, "proxy_pass http://"+up+";") {
		t.Error("limite sur un backend seul : bloc upstream attendu")
	}

	ev := b.events()
	for _, want := range []string{
		EventSiteProxyBackend + ` {"backend":"192.0.2.11:8080","group":"g1","maxConns":0,"new":true,"role":"active","site":"www.example.test","weight":1}`,
		EventSiteProxyBackend + ` {"backend":"192.0.2.12:8080","group":"g1","maxConns":50,"new":true,"role":"backup","site":"www.example.test","weight":5}`,
		EventSiteProxyBackend + ` {"backend":"192.0.2.21:9090","group":"g1","maxConns":0,"new":false,"role":"active","site":"www.example.test","weight":1}`,
		EventSiteProxyBackendDelete + ` {"backend":"192.0.2.12:8080","group":"g1","site":"www.example.test"}`} {
		if !strings.Contains(ev, want) {
			t.Errorf("audit : %s absent de\n%s", want, ev)
		}
	}
	if strings.Contains(ev, "192.0.2.40") || strings.Contains(ev, "192.0.2.41") {
		t.Error("audit : un backend refusé est tracé comme enregistré")
	}
}

// Vingt backends par groupe au plus : le vingt et unième est refusé, et la carte ne propose plus
// d'ajout.
func TestBackendLimit(t *testing.T) {
	b := proxySetup(t)
	id := b.taken("www.example.test", "exwww01", "http://192.0.2.10:8080")
	const domain = "www.example.test"
	admin := b.login("admin")
	c := mustLoad(t, b, id).Config.Clone()
	c.Groups[0].Backends = nil
	for i := 0; i < proxyconf.MaxBackends; i++ {
		c.Groups[0].Backends = append(c.Groups[0].Backends, proxyconf.Backend{Host: "192.0.2." + strconv.Itoa(101+i), Port: 8080, Weight: 1, Role: proxyconf.RoleActive})
	}
	if err := b.svc.Save(context.Background(), id, "admin", c); err != nil {
		t.Fatal(err)
	}
	held := b.state(id)
	if n := strings.Count(held.file, "\n  server 192.0.2."); n != proxyconf.MaxBackends {
		t.Fatalf("%d backends dans le vhost", n)
	}
	_, page := b.get(admin, "/site/"+domain+"/reverse-proxy/balancing")
	if card := groupCard(t, page, "g1"); strings.Contains(card, "data-rproxy-add-backend") || strings.Count(card, "data-rproxy-backend=") != proxyconf.MaxBackends {
		t.Error("groupe plein : ajout encore proposé, ou backends absents")
	}
	code, body := b.send(admin, domain, "balancing", "/backend", backend("g1", "", "192.0.2.200", 8080))
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, msgProxyBackendsFull) {
		t.Errorf("vingt et unième backend : %d", code)
	}
	b.unchanged("vingt et unième backend", id, held)
	// Un backend d'un groupe plein se modifie encore.
	code, body = b.send(admin, domain, "balancing", "/backend", with(backend("g1", "192.0.2.101:8080", "192.0.2.101", 8080), "weight", strconv.Itoa(proxyconf.MaxWeight)))
	b.saved("modification dans un groupe plein", code, body, domain, "balancing")
}

// logLine : ligne du journal d'accès au format « w3panel_proxy », il y a ago.
func logLine(ago time.Duration, status int, up, ust, urt string) string {
	at := time.Now().Add(-ago).UTC().Format("02/Jan/2006:15:04:05 -0700")
	return fmt.Sprintf(`203.0.113.9 - - [%s] "GET / HTTP/2.0" %d 612 "-" "curl/8.5.0" "-" "203.0.113.9" up="%s" ust="%s" urt="%s" cache="-"`, at, status, up, ust, urt)
}

// accessLog : le journal d'accès que lira l'onglet (lecture sous le compte du site, simulée).
func (b *proxyBench) accessLog(lines ...string) {
	b.run.Responses = map[string]system.FakeResponse{
		"liste des journaux": {Result: system.Result{Stdout: []byte("access.log\nerror.log\n")}},
		"lecture du journal": {Result: system.Result{Stdout: []byte(strings.Join(lines, "\n") + "\n")}},
	}
}

// Critère du lot P2 : un backend arrêté passe « En échec » dans la page. L'état vient du journal
// d'accès du site, lu sous son compte à l'ouverture de l'onglet : en ligne, en échec, sans trafic,
// désactivé, non observé ; la page dit que c'est une observation, et signale les requêtes pour
// lesquelles nginx n'a trouvé aucun backend. Un Client le lit aussi.
func TestObservedStateInThePage(t *testing.T) {
	b := proxySetup(t)
	id := b.taken("www.example.test", "exwww01", "http://192.0.2.10:8080")
	b.grant(id)
	const tab = "/site/www.example.test/reverse-proxy/balancing"
	c := mustLoad(t, b, id).Config.Clone()
	c.Groups[0].Backends = append(c.Groups[0].Backends,
		proxyconf.Backend{Host: "192.0.2.11", Port: 8080, Weight: 1, Role: proxyconf.RoleActive},
		proxyconf.Backend{Host: "192.0.2.12", Port: 8080, Weight: 1, Role: proxyconf.RoleBackup},
		proxyconf.Backend{Host: "192.0.2.13", Port: 8080, Weight: 1, Role: proxyconf.RoleDisabled})
	c.Groups = append(c.Groups, proxyconf.Group{ID: "g2", Name: "External", Scheme: proxyconf.SchemeHTTPS, Method: proxyconf.MethodRoundRobin, Backends: []proxyconf.Backend{{Host: "backend.example.com", Port: 443, Weight: 1, Role: proxyconf.RoleActive}}})
	if err := b.svc.Save(context.Background(), id, "admin", c); err != nil {
		t.Fatal(err)
	}
	admin := b.login("admin")
	state := func(page, addr string) string {
		t.Helper()
		i := strings.Index(page, `data-rproxy-backend="`+addr+`"`)
		if i < 0 {
			t.Fatalf("backend %s absent de la page", addr)
		}
		row := page[i:]
		return row[:strings.Index(row, "</tr>")]
	}

	// Journal illisible (aucun fichier) : la page s'affiche, sans état, et le dit.
	code, page := b.get(admin, tab)
	if code != 200 || !strings.Contains(page, "data-rproxy-log-unread") || !strings.Contains(page, "data-rproxy-observed") {
		t.Fatalf("journal illisible : %d", code)
	}
	if row := state(page, "192.0.2.10:8080"); !strings.Contains(row, `data-rproxy-state="idle"`) || !strings.Contains(row, "No traffic") {
		t.Errorf("journal illisible : état %s", row)
	}

	// Le premier actif est arrêté : ses requêtes sont rejouées vers le second, le visiteur est servi.
	up := proxyconf.UpstreamName(id, "g1")
	b.accessLog(
		logLine(2*time.Hour+10*time.Minute, 200, "192.0.2.12:8080", "200", "0.008"),
		logLine(5*time.Minute, 200, "192.0.2.10:8080", "200", "0.010"),
		logLine(3*time.Minute, 200, "192.0.2.10:8080, 192.0.2.11:8080", "502, 200", "0.001, 0.030"),
		logLine(90*time.Second, 200, "192.0.2.10:8080, 192.0.2.11:8080", "502, 200", "0.000, 0.050"),
		logLine(80*time.Second, 200, "192.0.2.13:8080", "200", "0.005"),
		`ligne d'un autre format`,
	)
	b.run.Reset()
	_, page = b.get(admin, tab)
	if strings.Contains(page, "data-rproxy-log-unread") || strings.Contains(page, "data-rproxy-unavailable") {
		t.Error("journal lu : mention de journal illisible ou de groupe indisponible")
	}
	for addr, want := range map[string][]string{
		"192.0.2.10:8080": {`data-rproxy-state="failing"`, "badge-red", "Failing", "data-rproxy-failures", "Failures: 2 of 3 attempts (last attempt: 1 min ago)", "Last answer: 5 min ago", "average response time: 10 ms"},
		"192.0.2.11:8080": {`data-rproxy-state="online"`, "badge-green", "Online", "Last answer: 1 min ago", "average response time: 40 ms"},
		"192.0.2.12:8080": {`data-rproxy-state="idle"`, "No traffic", "Last answer: 2 h ago"},
		"192.0.2.13:8080": {`data-rproxy-state="disabled"`, "Disabled"},
	} {
		row := state(page, addr)
		for _, w := range want {
			if !strings.Contains(row, w) {
				t.Errorf("%s : %q absent de\n%s", addr, w, row)
			}
		}
	}
	if row := state(page, "192.0.2.11:8080"); strings.Contains(row, "data-rproxy-failures") {
		t.Error("backend en ligne : échecs annoncés")
	}
	if row := state(page, "backend.example.com:443"); !strings.Contains(row, `data-rproxy-state="unobserved"`) || !strings.Contains(row, "Not observed") {
		t.Errorf("backend désigné par un nom : %s", row)
	}
	// Le journal est lu sous le compte du site, les deux mille dernières lignes.
	read := false
	for _, cmd := range b.run.Snapshot() {
		if cmd.Name == "lecture du journal" {
			read = cmd.As == "exwww01" && strings.Join(cmd.Args, " ") == "-n 2000 -- "+cmd.Args[len(cmd.Args)-1] && strings.HasSuffix(cmd.Args[len(cmd.Args)-1], "/access.log")
		}
	}
	if !read {
		t.Errorf("lecture du journal : %+v", b.run.Snapshot())
	}

	// Tous les backends écartés : nginx répond 502 sans en joindre aucun, la carte le signale.
	b.accessLog(
		logLine(2*time.Minute, 502, "192.0.2.10:8080, 192.0.2.11:8080", "502, 502", "0.000, 0.000"),
		logLine(70*time.Second, 502, up, "502", "0.000"),
		logLine(65*time.Second, 502, up, "502", "0.000"),
		logLine(30*time.Second, 502, proxyconf.UpstreamName(id+1, "g1"), "502", "0.000"),
	)
	_, page = b.get(admin, tab)
	card := groupCard(t, page, "g1")
	if !strings.Contains(card, "data-rproxy-unavailable") || !strings.Contains(card, "for 2 recent requests (last one: 1 min ago)") {
		t.Errorf("groupe indisponible : pas signalé\n%s", card[:min(len(card), 1500)])
	}
	if strings.Contains(groupCard(t, page, "g2"), "data-rproxy-unavailable") {
		t.Error("groupe indisponible : signalé sur un autre groupe")
	}
	for _, addr := range []string{"192.0.2.10:8080", "192.0.2.11:8080"} {
		if row := state(page, addr); !strings.Contains(row, `data-rproxy-state="failing"`) {
			t.Errorf("%s : en échec attendu", addr)
		}
	}
	// Un Client lit le même état ; un formulaire refusé le montre aussi.
	if _, page = b.get(b.login("client"), tab); !strings.Contains(state(page, "192.0.2.10:8080"), `data-rproxy-state="failing"`) || !strings.Contains(page, "data-rproxy-unavailable") {
		t.Error("Client : état absent")
	}
	if code, page = b.send(admin, "www.example.test", "balancing", "/backend", backend("g1", "", "192.0.2.10", 8080)); code != http.StatusUnprocessableEntity ||
		!strings.Contains(state(page, "192.0.2.11:8080"), `data-rproxy-state="failing"`) {
		t.Errorf("formulaire refusé : %d, état absent", code)
	}
	// Les autres onglets ne lisent pas le journal.
	b.run.Reset()
	b.get(admin, "/site/www.example.test/reverse-proxy/routing")
	for _, cmd := range b.run.Snapshot() {
		if cmd.Name == "lecture du journal" {
			t.Error("l'onglet Routing lit le journal d'accès")
		}
	}
}

// G-494, parcours « un simple répartiteur » d'un site créé vers un nom d'hôte : nginx ne répartit
// qu'entre des adresses IP. L'onglet le dit à la place du bouton d'ajout et mène au backend en cause ;
// un envoi quand même est refusé en nommant ce backend, pas celui qui vient d'être saisi, et sans
// chemin du document (« groups[0]… »).
func TestBackendHeldByName(t *testing.T) {
	b := proxySetup(t)
	const domain = "www.example.test"
	const tab = "/site/" + domain + "/reverse-proxy/balancing"
	id := b.taken(domain, "exwww01", "http://app1.example.net:3000")
	admin := b.login("admin")
	open := tab + "?backend=g1%7Capp1.example.net%3A3000"
	_, page := b.get(admin, tab)
	for want, ok := range map[string]bool{"data-rproxy-held-by-name": true, `href="` + open + `" data-dialog-load="backend-form"`: true, "data-rproxy-add-backend": false} {
		if strings.Contains(page, want) != ok {
			t.Errorf("backend donné par un nom : %q présent = %v", want, !ok)
		}
	}
	if _, page = b.get(admin, tab+"?group=g1"); strings.Contains(page, "data-rproxy-backend-form") {
		t.Error("backend donné par un nom : formulaire d'ajout ouvert")
	}
	held := b.state(id)
	for _, host := range []string{"192.0.2.11", "app2.example.net"} {
		code, body := b.send(admin, domain, "balancing", "/backend", backend("g1", "", host, 3000))
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, msgProxyBackendByName+" (app1.example.net:3000)") || strings.Contains(body, "groups[") || !strings.Contains(body, `name="host" value="`+host+`"`) {
			t.Errorf("ajout de %s : %d, refus attendu sur app1.example.net:3000", host, code)
		}
		b.unchanged("ajout de "+host, id, held)
	}
	// Le nom remplacé par une adresse, le second backend passe ; un nom est alors refusé, et nommé.
	code, body := b.send(admin, domain, "balancing", "/backend", backend("g1", "app1.example.net:3000", "192.0.2.10", 3000))
	b.saved("nom remplacé", code, body, domain, "balancing")
	code, body = b.send(admin, domain, "balancing", "/backend", backend("g1", "", "192.0.2.11", 3000))
	b.saved("second backend", code, body, domain, "balancing")
	code, body = b.send(admin, domain, "balancing", "/backend", backend("g1", "", "app3.example.net", 3000))
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, proxyconf.MsgNameInBalancedGroup+" (app3.example.net:3000)") || strings.Contains(body, "groups[") {
		t.Errorf("nom ajouté à deux adresses : %d", code)
	}
	// Le nom du premier groupe est traduit ; celui que l'utilisateur choisit est montré tel quel.
	fr := func(s string) string { return "«" + s + "»" }
	g := *mustLoad(t, b, id).Config.Group("g1")
	if got := proxyGroupName(fr, &g); got != "«Default»" {
		t.Errorf("groupe par défaut : %q", got)
	}
	if got := proxyGroupTitle(fr, &g); got != "«Default group»" {
		t.Errorf("titre du groupe par défaut : %q", got)
	}
	if g.Name = "Shop"; proxyGroupName(fr, &g) != "Shop" || proxyGroupTitle(fr, &g) != "«Group Shop»" {
		t.Errorf("groupe nommé par l'utilisateur : %q, titre %q", proxyGroupName(fr, &g), proxyGroupTitle(fr, &g))
	}
}

// G-498 : les formulaires d'une règle, d'un groupe et d'un backend sont des fenêtres. Chaque bouton
// de la liste nomme la fenêtre qu'il ouvre ; la page du bouton la contient, ouverte au chargement,
// et la liste reste derrière avec ses boutons. Un refus se lit dans la fenêtre, avec la saisie, et
// nulle part ailleurs ; celui d'un retrait, qui n'a pas de fenêtre, en haut de l'onglet.
func TestProxyFormsAreDialogs(t *testing.T) {
	b := proxySetup(t)
	const domain = "www.example.test"
	const base = "/site/" + domain + "/reverse-proxy/"
	b.taken(domain, "exwww01", "http://192.0.2.10:8080")
	admin := b.login("admin")
	code, body := b.send(admin, domain, "balancing", "", group("API", "http", "192.0.2.20", 9000))
	b.saved("groupe", code, body, domain, "balancing")
	code, body = b.send(admin, domain, "balancing", "/backend", backend("g1", "", "192.0.2.11", 8080))
	b.saved("backend", code, body, domain, "balancing")

	_, page := b.get(admin, base+"balancing")
	if strings.Contains(page, `<dialog id="backend-form"`) || strings.Contains(page, `<dialog id="group-form"`) {
		t.Error("liste des groupes : une fenêtre est déjà là")
	}
	for id, want := range map[string]string{"g1": `<h2 class="card-title">Default group</h2>`, "g2": `<h2 class="card-title">Group API</h2>`} {
		if !strings.Contains(groupCard(t, page, id), want) {
			t.Errorf("titre de la carte de %s : %q absent", id, want)
		}
	}
	link := regexp.MustCompile(`<a [^>]*data-dialog-load="[^"]+"[^>]*>`)
	part := regexp.MustCompile(`href="([^"]+)".*data-dialog-load="([^"]+)"`)
	for tab, least := range map[string]int{"balancing": 9, "routing": 2} {
		_, page = b.get(admin, base+tab)
		links := link.FindAllString(page, -1)
		if len(links) < least {
			t.Errorf("%s : %d boutons ouvrent une fenêtre", tab, len(links))
		}
		for _, l := range links {
			m := part.FindStringSubmatch(l)
			if m == nil {
				t.Errorf("bouton sans adresse : %s", l)
				continue
			}
			_, opened := b.get(admin, html.UnescapeString(m[1]))
			d := dialogPart(t, opened, m[2])
			if !strings.Contains(d, "data-dialog-show") || !strings.Contains(d, `aria-labelledby="`+m[2]+`-title"`) || !strings.Contains(d, `id="`+m[2]+`-title"`) ||
				strings.Count(d, "data-dialog-close") != 2 || strings.Contains(opened, "data-rproxy-failure") {
				t.Errorf("%s : fenêtre %s incomplète", m[1], m[2])
			}
			if got := len(link.FindAllString(opened, -1)); got != len(links) {
				t.Errorf("%s : %d boutons derrière la fenêtre au lieu de %d", m[1], got, len(links))
			}
		}
	}

	for name, tc := range map[string]struct {
		tab, action string
		form        url.Values
		dialog      string
		held        string
	}{
		"règle":         {"routing", "", rule("", "/a b", "g1", proxyconf.PresetHTTP), "rule-form", `value="/a b"`},
		"groupe":        {"balancing", "", group("a{b", "http", "192.0.2.50", 80), "group-form", `value="a{b"`},
		"backend":       {"balancing", "/backend", backend("g1", "", "192.0.2.40", 70000), "backend-form", `value="70000"`},
		"retrait":       {"balancing", "/backend/delete", url.Values{"group": {"g1"}, "key": {"192.0.2.99:1"}}, "", ""},
		"règle retirée": {"routing", "/delete", url.Values{"key": {"|/nope"}}, "", ""},
	} {
		code, body := b.send(admin, domain, tc.tab, tc.action, tc.form)
		if code != http.StatusUnprocessableEntity || strings.Count(body, "data-rproxy-failure") != 1 {
			t.Errorf("%s : %d, %d messages de refus", name, code, strings.Count(body, "data-rproxy-failure"))
			continue
		}
		if tc.dialog == "" {
			for _, id := range []string{"rule-form", "group-form", "backend-form"} {
				if strings.Contains(body, `<dialog id="`+id+`"`) {
					t.Errorf("%s refusé : fenêtre %s ouverte", name, id)
				}
			}
		} else if d := dialogPart(t, body, tc.dialog); !strings.Contains(d, "data-dialog-show") || !strings.Contains(d, "data-rproxy-failure") || !strings.Contains(d, tc.held) {
			t.Errorf("%s : fenêtre fermée, ou sans le refus et la saisie", name)
		}
	}
}
