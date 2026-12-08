package siteops

import (
	"errors"
	"os"
	"strings"
	"testing"

	"w3panel/internal/site"
	"w3panel/internal/system"
)

// Cibles proxy_pass de l'application réécrites pour le mode voulu (G-214, AG-05), chemin gardé,
// aller-retour sans perte, reste du modèle inchangé, sans effet sur un modèle déjà au bon mode.
// Une cible qui n'est pas celle de l'application n'est pas touchée.
func TestAppUpstream(t *testing.T) {
	port := "location / { proxy_pass http://127.0.0.1:{{app_port}}; }\nlocation /api { proxy_pass http://127.0.0.1:{{app_port}}/v1/; }\nlocation /x { proxy_pass {{reverse_proxy_url}}; }"
	sock := "location / { proxy_pass http://unix:{{app_socket}}; }\nlocation /api { proxy_pass http://unix:{{app_socket}}:/v1/; }\nlocation /x { proxy_pass {{reverse_proxy_url}}; }"
	if got := AppUpstream(port, true); got != sock {
		t.Fatalf("vers le socket :\n%s", got)
	}
	if got := AppUpstream(sock, false); got != port {
		t.Fatalf("vers le port :\n%s", got)
	}
	if AppUpstream(sock, true) != sock || AppUpstream(port, false) != port {
		t.Fatal("modèle déjà au bon mode modifié")
	}
	for _, other := range []string{"proxy_pass http://unix:/home/autre/run/app.sock;", "proxy_pass http://127.0.0.1:8080;"} {
		if AppUpstream(other, true) != other || AppUpstream(other, false) != other {
			t.Fatalf("cible étrangère modifiée : %q", other)
		}
	}
}

// proxyCall : commande root qui active (enable-now) ou arrête (disable-now) la porte du compte
// en mode socket ; portCall : la porte du mode port (G-266).
func proxyCall(c system.Cmd, verb, user string) bool {
	return c.Program == system.ProgRoot && c.As == system.AsRoot && strings.Join(c.Args, " ") == "service "+verb+" w3panel-app@"+user+".socket"
}

func portCall(c system.Cmd, verb, user string) bool {
	return c.Program == system.ProgRoot && c.As == system.AsRoot && strings.Join(c.Args, " ") == "service "+verb+" w3panel-app-port@"+user+".socket"
}

// index : position de la première commande qui répond à ok (-1 : aucune).
func index(calls []system.Cmd, ok func(system.Cmd) bool) int {
	for i, c := range calls {
		if ok(c) {
			return i
		}
	}
	return -1
}

// Passage d'un site Node.js au socket puis retour au port. Socket : porte du mode port arrêtée,
// fichier du port retiré, dossier du socket créé sous le compte, porte du mode socket activée
// avant le vhost, vhost vers la porte. Port (G-266, LP-AUDIT-151) : fichier du port écrit, porte
// du mode socket arrêtée, porte du mode port relancée avant le vhost, qui vise toujours la porte
// (jamais 127.0.0.1:<port>) ; mode et port enregistrés.
func TestUpdateNodejsSwitchesListenMode(t *testing.T) {
	f := appFixture(t, "nodejs") // modèle d'avant, vers le port
	if err := f.ops.UpdateNodejs(ctx, f.site, site.AppSettings{Version: "20", Port: 3000}, site.AppSettings{Version: "20", Port: 3000, Socket: true}); err != nil {
		t.Fatal(err)
	}
	calls := f.fake.Calls
	stopPort := index(calls, func(c system.Cmd) bool { return portCall(c, "disable-now", "example") })
	mkdir := index(calls, func(c system.Cmd) bool {
		return c.Program == system.ProgInstall && c.As == "example" && c.Args[len(c.Args)-1] == "/home/example/run"
	})
	door := index(calls, func(c system.Cmd) bool { return proxyCall(c, "enable-now", "example") })
	vh := index(calls, func(c system.Cmd) bool {
		return c.Program == system.ProgRoot && strings.Join(c.Args, " ") == "file write "+f.ops.VhostFile("www.example.com")
	})
	if stopPort < 0 || mkdir < stopPort || door < mkdir || vh < door {
		t.Fatalf("ordre : porte du mode port %d, dossier %d, porte %d, vhost %d", stopPort, mkdir, door, vh)
	}
	if v := string(calls[vh].Stdin); !strings.Contains(v, "proxy_pass http://unix:/run/w3panel-app/example.sock;") || strings.Contains(v, "/home/example/run") {
		t.Fatalf("vhost : %s", v)
	}
	var tpl string
	var socket bool
	var port int
	f.ops.DB.QueryRow(`SELECT s.vhost_template, n.app_socket, n.port FROM site s JOIN nodejs_settings n ON n.site_id = s.id`).Scan(&tpl, &socket, &port)
	if tpl != "proxy_pass http://unix:{{app_socket}};" || !socket || port != 3000 || f.site.VhostTemplate != tpl {
		t.Fatalf("base : %q %v %d", tpl, socket, port)
	}
	f.fake.Calls = nil
	if err := f.ops.UpdateNodejs(ctx, f.site, site.AppSettings{Version: "20", Port: 3000, Socket: true}, site.AppSettings{Version: "20", Port: 3005}); err != nil {
		t.Fatal(err)
	}
	calls = f.fake.Calls
	w, ok := system.Written(calls, site.AppPortFile("example"))
	if !ok || string(w.Content) != "APP_PORT=3005\n" {
		t.Fatalf("fichier du port : %v %q", ok, w.Content)
	}
	// Dossier des ports créé avant l'écriture (absent sur un serveur neuf, essai VM).
	mk := index(calls, func(c system.Cmd) bool { return strings.Join(c.Args, " ") == "file mkdir /etc/w3panel/app-ports" })
	wr := index(calls, func(c system.Cmd) bool { return strings.Join(c.Args, " ") == "file write "+site.AppPortFile("example") })
	if mk < 0 || mk > wr {
		t.Fatalf("dossier des ports : mkdir %d, écriture %d", mk, wr)
	}
	stopSocket := index(calls, func(c system.Cmd) bool { return proxyCall(c, "disable-now", "example") })
	startPort := index(calls, func(c system.Cmd) bool { return portCall(c, "enable-now", "example") })
	vh = index(calls, func(c system.Cmd) bool {
		return c.Program == system.ProgRoot && strings.Join(c.Args, " ") == "file write "+f.ops.VhostFile("www.example.com")
	})
	if stopSocket < 0 || startPort < stopSocket || vh < startPort {
		t.Fatalf("ordre : porte du mode socket %d, porte du mode port %d, vhost %d", stopSocket, startPort, vh)
	}
	if v := string(calls[vh].Stdin); !strings.Contains(v, "proxy_pass http://unix:/run/w3panel-app/example.sock;") || strings.Contains(v, "127.0.0.1") {
		t.Fatalf("vhost du mode port : %s", v)
	}
	f.ops.DB.QueryRow(`SELECT s.vhost_template, n.app_socket, n.port FROM site s JOIN nodejs_settings n ON n.site_id = s.id`).Scan(&tpl, &socket, &port)
	if tpl != "proxy_pass http://unix:{{app_socket}};" || socket || port != 3005 {
		t.Fatalf("base : %q %v %d", tpl, socket, port)
	}
}

// Vhost qui ne vise pas la porte refusé avant toute écriture (éditeur de vhost, autres
// réglages) : vers 127.0.0.1:{{app_port}}, dans les deux modes depuis G-266 ; la porte est
// acceptée en mode port aussi.
func TestApplyVhostChecksAppMode(t *testing.T) {
	f := appFixture(t, "python") // mode socket (défaut), modèle vers le port
	vs, err := f.ops.VhostSite(ctx, f.site)
	if err != nil || vs.AppSocket != "/run/w3panel-app/example.sock" { // porte tenue par root (G-217)
		t.Fatalf("%+v %v", vs, err)
	}
	if err := f.ops.ApplyVhost(ctx, f.site, vs); !errors.Is(err, ErrAppNeedsSocket) || len(f.fake.Calls) != 0 {
		t.Fatalf("vhost vers le port en mode socket : %v, %d commande(s)", err, len(f.fake.Calls))
	}
	f.ops.DB.Exec(`UPDATE python_settings SET app_socket = 0`)
	vs, _ = f.ops.VhostSite(ctx, f.site)
	if err := f.ops.ApplyVhost(ctx, f.site, vs); !errors.Is(err, ErrAppNeedsSocket) || len(f.fake.Calls) != 0 {
		t.Fatalf("vhost vers le port en mode port : %v", err)
	}
	f.site.VhostTemplate = "proxy_pass http://unix:{{app_socket}};"
	vs, _ = f.ops.VhostSite(ctx, f.site)
	if vs.AppSocket != "/run/w3panel-app/example.sock" {
		t.Fatalf("mode port sans la porte : %+v", vs)
	}
	if err := f.ops.ApplyVhost(ctx, f.site, vs); err != nil {
		t.Fatalf("vhost vers la porte en mode port : %v", err)
	}
}

// Mise à jour : les sites passent derrière leur porte (G-217). Sites d'avant la migration 0023
// (vhost vers le port) : cible réécrite ; sites de la 0.6.5 (vhost vers le socket du site) :
// vhost rendu vers la porte ; site en mode port : porte du mode port (G-266). Seconde
// passe : vhosts à jour, rien n'est réappliqué mais la porte reste assurée. Un site refusé par
// nginx est signalé sans arrêter les autres.
func TestSyncAppSockets(t *testing.T) {
	f := appFixture(t, "nodejs")
	add := func(domain, user, typ, tpl string, socket int) {
		res, _ := f.ops.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, ?, '', ?, 0, ?, 0, 0)`, typ, domain, user, tpl)
		id, _ := res.LastInsertId()
		f.ops.DB.Exec(`INSERT INTO `+typ+`_settings (site_id, created_at, updated_at, `+typ+`_version, port, app_socket) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '3.12', ?, ?)`, id, 4000+id, socket)
	}
	add("done.test", "done", "python", "proxy_pass http://unix:{{app_socket}};", 1) // site de la 0.6.5
	add("port.test", "portu", "python", "proxy_pass http://127.0.0.1:{{app_port}};", 0)
	add("py.test", "pyu", "python", "proxy_pass http://127.0.0.1:{{app_port}}/app;", 1)
	// Vhost de la 0.6.5 sur le disque : vers le socket du site.
	os.WriteFile(f.ops.VhostFile("done.test"), []byte("proxy_pass http://unix:/home/done/run/app.sock;"), 0o644)
	res, err := f.ops.SyncAppSockets(ctx)
	if err != nil || strings.Join(res.Converted, ",") != "done.test,port.test,py.test,www.example.com" || len(res.Failed) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	tpls := map[string]string{}
	rows, _ := f.ops.DB.Query(`SELECT domain_name, vhost_template FROM site`)
	for rows.Next() {
		var d, tpl string
		rows.Scan(&d, &tpl)
		tpls[d] = tpl
	}
	rows.Close()
	if tpls["py.test"] != "proxy_pass http://unix:{{app_socket}}:/app;" || tpls["port.test"] != "proxy_pass http://unix:{{app_socket}};" || tpls["done.test"] != "proxy_pass http://unix:{{app_socket}};" {
		t.Fatalf("modèles : %v", tpls)
	}
	// Chaque site converti : porte activée, vhost écrit vers elle ; le site en mode port : rien.
	for domain, user := range map[string]string{"done.test": "done", "py.test": "pyu", "www.example.com": "example"} {
		enabled := false
		for _, c := range f.fake.Calls {
			enabled = enabled || proxyCall(c, "enable-now", user)
		}
		w, ok := system.Written(f.fake.Calls, f.ops.VhostFile(domain))
		if !enabled || !ok || !strings.Contains(string(w.Content), "http://unix:/run/w3panel-app/"+user+".sock") {
			t.Fatalf("%s : porte activée %v, vhost %q", domain, enabled, w.Content)
		}
		os.WriteFile(f.ops.VhostFile(domain), w.Content, 0o644) // le faux exécuteur n'écrit pas sur le disque
	}
	// Site en mode port (G-266) : porte du mode port, avec son port, vhost vers elle.
	if index(f.fake.Calls, func(c system.Cmd) bool { return portCall(c, "enable-now", "portu") }) < 0 ||
		index(f.fake.Calls, func(c system.Cmd) bool { return proxyCall(c, "enable-now", "portu") }) >= 0 {
		t.Fatal("site en mode port : porte du mode port non activée, ou porte du mode socket activée")
	}
	if w, ok := system.Written(f.fake.Calls, f.ops.VhostFile("port.test")); !ok || !strings.Contains(string(w.Content), "http://unix:/run/w3panel-app/portu.sock") {
		t.Fatalf("port.test : vhost %q", w.Content)
	} else {
		os.WriteFile(f.ops.VhostFile("port.test"), w.Content, 0o644)
	}
	if w, ok := system.Written(f.fake.Calls, site.AppPortFile("portu")); !ok || !strings.HasPrefix(string(w.Content), "APP_PORT=") {
		t.Fatalf("port.test : fichier du port %q", w.Content)
	}
	// Relancée : vhosts à jour, aucun n'est réappliqué ; la porte de chacun est assurée.
	f.fake.Calls = nil
	if res, err := f.ops.SyncAppSockets(ctx); err != nil || len(res.Converted) != 0 {
		t.Fatalf("seconde passe : %+v %v", res, err)
	}
	enables := 0
	for _, c := range f.fake.Calls {
		if c.Name == "nginx -t" {
			t.Fatal("vhost réappliqué à la seconde passe")
		}
		if c.Program == system.ProgRoot && len(c.Args) > 1 && c.Args[1] == "enable-now" {
			enables++
		}
	}
	if enables != 4 {
		t.Fatalf("portes assurées à la seconde passe : %d", enables)
	}
	// nginx refuse un vhost : site laissé tel quel, signalé, les autres convertis.
	add("bad.test", "badu", "python", "proxy_pass http://127.0.0.1:{{app_port}};", 1)
	add("good.test", "goodu", "python", "proxy_pass http://127.0.0.1:{{app_port}};", 1)
	f.fake.Responses = map[string]system.FakeResponse{"nginx -t": {Err: errors.New("nginx refuse")}}
	res, err = f.ops.SyncAppSockets(ctx)
	if err == nil || len(res.Failed) != 2 {
		t.Fatalf("échec de nginx : %+v %v", res, err)
	}
}
