package phpfpm

import (
	"strings"
	"testing"
)

// Modèle sorti dans resources/etc/php/pool.conf (demande du 22 nov. 2026) : en-tête « ; »
// retiré, aucune variable inconnue ; open_basedir (même jour) limité aux dossiers du site,
// fichiers temporaires et sessions dans son tmp, rien de commun (/tmp, /var/lib/php).
func TestPoolTemplateFromResources(t *testing.T) {
	got := Build(Pool{Name: "www.example.com", Socket: "/run/php/x.sock", User: "example", Group: "example", WebUser: "www-data"})
	if !strings.HasPrefix(got, "[www.example.com]\nlisten = /run/php/x.sock\n") || strings.HasSuffix(got, "\n") {
		t.Fatalf("pool : %q", got)
	}
	for _, v := range []string{"{{", "}}", " /tmp", ":/tmp", "/var/lib/php"} {
		if strings.Contains(got, v) {
			t.Fatalf("pool avec %q : %s", v, got)
		}
	}
	for _, want := range []string{
		"\nphp_admin_value[open_basedir] = /home/example/htdocs/:/home/example/tmp/:/home/example/logs/php/:/home/example/.wpanel-cache/\n",
		"\nphp_admin_value[upload_tmp_dir] = /home/example/tmp\n", "\nphp_admin_value[sys_temp_dir] = /home/example/tmp\n",
		"\nphp_value[session.save_path] = /home/example/tmp\n", "\nphp_value[session.gc_probability] = 1",
		"\nuser = example\ngroup = example\n", "\nlisten.owner = www-data\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("pool sans %q :\n%s", want, got)
		}
	}
}

// Réglages PHP du site dans le pool (demande du 22 nov. 2026) : écrits par Build, retrouvés par
// ParseLimits ; forme refusée remplacée par le défaut ; valeur hostile jamais retrouvée.
func TestPoolLimits(t *testing.T) {
	p := Pool{Name: "www.example.com", Socket: "/run/php/x.sock", User: "example", Group: "example", WebUser: "www-data",
		Limits: Limits{MemoryLimit: "1G", MaxExecutionTime: "300", MaxInputTime: "120", MaxInputVars: "20000", MaxChildren: "6"}}
	got := Build(p)
	// G-268 : processus au plus et request_terminate_timeout (max_execution_time + 30 s).
	for _, want := range []string{"\nphp_admin_value[memory_limit] = 1G\n", "\nphp_admin_value[max_execution_time] = 300\n",
		"\nphp_admin_value[max_input_time] = 120\n", "\nphp_admin_value[max_input_vars] = 20000\n", "\npm.max_children = 6\n", "\nrequest_terminate_timeout = 330s\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("pool sans %q", want)
		}
	}
	if l, ok := ParseLimits(got + "\n"); !ok || l != p.Limits {
		t.Fatalf("relu : %+v %v", l, ok)
	}
	// Vide ou hostile : défaut à l'écriture.
	bad := p
	bad.Limits = Limits{MemoryLimit: "1G\nuser = root", MaxExecutionTime: "", MaxInputTime: "x", MaxInputVars: "20000", MaxChildren: "500"}
	if want := (Limits{MemoryLimit: "512M", MaxExecutionTime: "60", MaxInputTime: "60", MaxInputVars: "20000", MaxChildren: "4"}); bad.Limits.OrDefault() != want || strings.Contains(Build(bad), "root") {
		t.Fatalf("défauts : %+v", bad.Limits.OrDefault())
	}
	// Pool trafiqué : réglage d'une autre forme, pas retrouvé.
	forged := strings.Replace(got, "memory_limit] = 1G", "memory_limit] = 1G -d x", 1)
	if _, ok := ParseLimits(forged); ok {
		t.Fatal("réglage trafiqué retrouvé")
	}
	if !(Limits{MemoryLimit: "-1", MaxExecutionTime: "0", MaxInputTime: "-1", MaxInputVars: "1000", MaxChildren: "8"}).Valid() || (Limits{}).Valid() {
		t.Fatal("Valid")
	}
}

// G-268 : processus au plus selon la mémoire du site et memory_limit, entre 4 et 80 ;
// request_terminate_timeout de max_execution_time plus 30 s (300 s sans limite).
func TestMaxChildrenAndTerminate(t *testing.T) {
	for _, c := range []struct {
		mem   int
		limit string
		want  string
	}{{1024, "128M", "16"}, {1024, "512M", "4"}, {1024, "1G", "4"}, {8192, "64M", "80"}, {1024, "-1", "80"}, {512, "256K", "80"}} {
		if got := MaxChildrenFor(c.mem, c.limit); got != c.want {
			t.Errorf("%d Mio, %s : %s, attendu %s", c.mem, c.limit, got, c.want)
		}
	}
	if requestTerminate("60") != "90" || requestTerminate("0") != "300" || requestTerminate("-1") != "300" {
		t.Fatal("request_terminate_timeout")
	}
}
