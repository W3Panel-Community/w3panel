package firewall

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/rootop"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// recorder : exécuteur de test ; échoue pour toute commande commençant par failOn ;
// « ufw status » répond actif si active.
type recorder struct {
	mu     sync.Mutex
	lines  []string
	failOn string
	active bool
	onRun  func(line string) // appelé après chaque commande lancée
}

// Run : comme l'exécuteur réel, une commande lancée avec un contexte annulé échoue.
func (r *recorder) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return system.Result{}, err
	}
	if c.Program != system.ProgRoot || c.As != system.AsRoot || len(c.Args) == 0 || c.Args[0] != "firewall" {
		return system.Result{}, errors.New("commande inattendue")
	}
	// AE-7 : la commande du panneau passe par le contrôle de w3panel-root ; la ligne notée
	// est celle d'ufw qu'il lancerait. Une commande qu'il refuserait fait échouer l'essai.
	var line string
	host := &rootop.Host{Run: func(program string, args []string, _ []byte) (int, error) {
		if program != "/usr/sbin/ufw" {
			return 1, errors.New("programme inattendu : " + program)
		}
		line = strings.Join(args, " ")
		return 0, nil
	}}
	if _, err := host.Firewall(c.Args[1:]); err != nil {
		return system.Result{}, err
	}
	r.lines = append(r.lines, line)
	if r.onRun != nil {
		r.onRun(line)
	}
	if r.failOn != "" && strings.HasPrefix(line, r.failOn) {
		return system.Result{Stderr: []byte("ERROR: refusé"), Code: 1}, errors.New("exit status 1")
	}
	if line == "status" && r.active {
		return system.Result{Stdout: []byte("Status: active\n")}, nil
	}
	return system.Result{}, nil
}

func (r *recorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.lines
	r.lines = nil
	return out
}

func newService(t *testing.T) (*Service, *recorder) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM firewall_rule`); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	// sshd sans fichier : port SSH 22.
	return &Service{DB: db, Run: rec, Now: time.Now, SSHConfig: filepath.Join(t.TempDir(), "sshd_config")}, rec
}

func TestNormalizeAndValidate(t *testing.T) {
	// G-082 : plus de conversion silencieuse (« 22,23 » devenait « 22 », « abc » devenait « 0 »).
	for in, want := range map[string]string{"22": "22", " 20 - 21 ": "20-21", "022": "22", "abc": "abc", "8000x-9000": "8000x-9000",
		"22,23": "22,23", "1-2-3": "1-2-3", "99999999999": "99999999999"} {
		if got := NormalizePortRange(in); got != want {
			t.Errorf("NormalizePortRange(%q) = %q", in, got)
		}
		if strings.ContainsAny(in, "abcx,") && ValidPortRange(NormalizePortRange(in)) {
			t.Errorf("%q accepté", in)
		}
	}
	for in, want := range map[string]bool{"22": true, "1-65535": true, "0": false, "65536": false, "30-20": false, "1-2-3": false, "": false, "22,23": false} {
		if got := ValidPortRange(in); got != want {
			t.Errorf("ValidPortRange(%q) = %v", in, got)
		}
	}
	for in, want := range map[string]string{
		"1.2.3.4": "1.2.3.4", "10.1.2.3/8": "10.0.0.0/8", "0.0.0.0/0": "0.0.0.0/0", "::/0": "::/0", "2001:DB8::1/64": "2001:db8::/64",
		"1.2.3.4/24;touch /tmp/x": "", "1.2.3.4/0 ; id": "", "1.2.3.4/33": "", "::ffff:1.2.3.4": "", "fe80::1%eth0": "", "exemple.com": "", "-1.2.3.4": "",
	} {
		got, ok := NormalizeSource(in)
		if (want == "") == ok || got != want {
			t.Errorf("NormalizeSource(%q) = %q, %v", in, got, ok)
		}
	}
	r := Rule{PortRange: "", Source: "x", Description: "a\nb"}
	v := Validate(&r)
	if len(v["portRange"]) != 1 || len(v["source"]) != 1 || len(v["description"]) != 1 {
		t.Fatalf("violations : %v", v)
	}
}

// seed : règles d'une installation neuve (0001_base_seed.sql) : 22, 80, 443, 8443 en IPv4 et IPv6.
func seed(t *testing.T, s *Service) map[string]int64 {
	t.Helper()
	ids := map[string]int64{}
	for _, pr := range []string{"22", "80", "443", "8443"} {
		for _, src := range []string{"0.0.0.0/0", "::/0"} {
			res, err := s.DB.Exec(`INSERT INTO firewall_rule (created_at, updated_at, port_range, source) VALUES ('2026-11-17 00:00:00', '2026-11-17 00:00:00', ?, ?)`, pr, src)
			if err != nil {
				t.Fatal(err)
			}
			ids[pr+" "+src], _ = res.LastInsertId()
		}
	}
	return ids
}

func noReset(t *testing.T, lines []string) {
	t.Helper()
	for _, l := range lines {
		if strings.Contains(l, "reset") {
			t.Fatalf("reset lancé (plus aucun filtrage le temps de le refaire) :\n%s", strings.Join(lines, "\n"))
		}
	}
}

// index : position de la première ligne égale à s (-1 sinon).
func index(lines []string, s string) int {
	for i, l := range lines {
		if l == s {
			return i
		}
	}
	return -1
}

// G-082 : plus de reset ; règles de la nouvelle liste ajoutées, puis retirées, puis activation
// seulement si UFW est inactif.
func TestApplyWithoutReset(t *testing.T) {
	s, rec := newService(t)
	ctx := context.Background()
	// UFW inactif, une seule règle (le panneau) dans la base.
	s.DB.Exec(`INSERT INTO firewall_rule (created_at, updated_at, port_range, source) VALUES ('2026-11-17 00:00:00', '2026-11-17 00:00:00', '8443', '0.0.0.0/0')`)
	if err := s.Add(ctx, Rule{PortRange: "22", Source: "0.0.0.0/0"}, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"--dry-run allow proto tcp from 0.0.0.0/0 to any port 22",
		"allow proto tcp from 0.0.0.0/0 to any port 22",
		"allow proto tcp from 0.0.0.0/0 to any port 8443",
		"allow proto udp from 0.0.0.0/0 to any port 443",
		"allow proto udp from ::/0 to any port 443",
		"status",
		"--force enable",
	}
	if got := rec.take(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("commandes :\n%s", strings.Join(got, "\n"))
	}

	// UFW déjà actif : pas de « enable » (qui rechargeait tout le pare-feu).
	rec.active = true
	s.DB.Exec(`DELETE FROM firewall_rule`)
	ids := seed(t, s)
	if err := s.Add(ctx, Rule{PortRange: "3306", Source: "192.0.2.0/24"}, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	got := rec.take()
	noReset(t, got)
	if index(got, "--force enable") >= 0 || got[len(got)-1] != "status" {
		t.Fatalf("UFW actif réactivé :\n%s", strings.Join(got, "\n"))
	}

	// Modification : la nouvelle règle est ajoutée avant que l'ancienne soit supprimée.
	rules, _ := s.List(ctx)
	var mysql Rule
	for _, r := range rules {
		if r.PortRange == "3306" {
			mysql = r
		}
	}
	mysql.Source = "198.51.100.7"
	if err := s.Update(ctx, mysql, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	got = rec.take()
	noReset(t, got)
	add, del := index(got, "allow proto tcp from 198.51.100.7 to any port 3306"), index(got, "delete allow proto tcp from 192.0.2.0/24 to any port 3306")
	if add < 0 || del < 0 || add > del {
		t.Fatalf("ajout %d, suppression %d :\n%s", add, del, strings.Join(got, "\n"))
	}
	// Une règle encore présente n'est jamais supprimée.
	for _, l := range got {
		if strings.HasPrefix(l, "delete") && l != "delete allow proto tcp from 192.0.2.0/24 to any port 3306" {
			t.Fatalf("suppression inattendue : %s", l)
		}
	}

	// Suppression : la règle seule est retirée.
	if err := s.Delete(ctx, ids["80 ::/0"], netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	got = rec.take()
	if index(got, "delete allow proto tcp from ::/0 to any port 80") < 0 || index(got, "allow proto tcp from ::/0 to any port 80") >= 0 {
		t.Fatalf("suppression :\n%s", strings.Join(got, "\n"))
	}
}

// Refus d'UFW : base inchangée, UFW remis dans l'état des règles précédentes (règle ajoutée
// retirée, règles précédentes remises), jamais de reset.
func TestApplyRollback(t *testing.T) {
	s, rec := newService(t)
	ctx := context.Background()
	rec.active = true
	ids := seed(t, s)
	rec.failOn = "delete allow proto tcp from ::/0 to any port 80"
	if err := s.Update(ctx, Rule{ID: ids["80 ::/0"], PortRange: "8080", Source: "::/0"}, netip.Addr{}); err == nil || !strings.Contains(err.Error(), "refusé") {
		t.Fatalf("erreur attendue : %v", err)
	}
	if r, _ := s.Get(ctx, ids["80 ::/0"]); r.PortRange != "80" {
		t.Fatalf("base modifiée malgré l'échec : %+v", r)
	}
	got := rec.take()
	noReset(t, got)
	failed := index(got, "delete allow proto tcp from ::/0 to any port 80")
	back := got[failed+1:]
	if index(back, "delete allow proto tcp from ::/0 to any port 8080") < 0 || index(back, "allow proto tcp from ::/0 to any port 80") < 0 {
		t.Fatalf("UFW non remis :\n%s", strings.Join(got, "\n"))
	}
}

// ARC2-069 : requête annulée (navigateur fermé, délai dépassé) au milieu des commandes : la
// modification va au bout, UFW et la base restent d'accord ; et si une commande échoue après
// l'annulation, le retour aux règles précédentes est fait quand même.
func TestChangeSurvivesCancel(t *testing.T) {
	s, rec := newService(t)
	rec.active = true
	ids := seed(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cancelAt := func(prefix string) {
		rec.onRun = func(line string) {
			if strings.HasPrefix(line, prefix) {
				cancel()
			}
		}
	}
	cancelAt("allow proto tcp from 203.0.113.0/24 to any port 9000")
	if err := s.Add(ctx, Rule{PortRange: "9000", Source: "203.0.113.0/24"}, netip.Addr{}); err != nil || ctx.Err() == nil {
		t.Fatalf("ajout annulé en cours : %v, %v", err, ctx.Err())
	}
	if got := rec.take(); got[len(got)-1] != "status" {
		t.Fatalf("application inachevée :\n%s", strings.Join(got, "\n"))
	}
	rules, err := s.List(context.Background())
	if err != nil || len(rules) != 9 {
		t.Fatalf("base : %d règles, %v", len(rules), err)
	}

	// Déjà annulée avant de commencer : rien n'est lancé.
	rec.onRun = nil
	if err := s.Delete(ctx, ids["80 ::/0"], netip.Addr{}); err == nil || len(rec.take()) != 0 {
		t.Fatalf("requête déjà annulée : %v", err)
	}

	// Annulée puis refus d'UFW : retour arrière complet.
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	cancelAt("allow proto tcp from ::/0 to any port 9090")
	rec.failOn = "delete allow proto tcp from ::/0 to any port 80"
	if err := s.Update(ctx, Rule{ID: ids["80 ::/0"], PortRange: "9090", Source: "::/0"}, netip.Addr{}); err == nil || !strings.Contains(err.Error(), "refusé") || strings.Contains(err.Error(), "impossible") {
		t.Fatalf("erreur attendue : %v", err)
	}
	got := rec.take()
	back := got[index(got, "delete allow proto tcp from ::/0 to any port 80")+1:]
	if index(back, "delete allow proto tcp from ::/0 to any port 9090") < 0 || index(back, "allow proto tcp from ::/0 to any port 80") < 0 {
		t.Fatalf("UFW non remis :\n%s", strings.Join(got, "\n"))
	}
}

// ARC2-069 : la base refuse l'écriture : UFW est remis, et un retour arrière manqué est signalé.
func TestDatabaseFailureRollsBack(t *testing.T) {
	s, rec := newService(t)
	ctx := context.Background()
	rec.active = true
	seed(t, s)
	if _, err := s.DB.Exec(`CREATE TRIGGER refus BEFORE INSERT ON firewall_rule BEGIN SELECT RAISE(ABORT, 'base en panne'); END`); err != nil {
		t.Fatal(err)
	}
	rule := Rule{PortRange: "9000", Source: "203.0.113.0/24"}
	if err := s.Add(ctx, rule, netip.Addr{}); err == nil || !strings.Contains(err.Error(), "base en panne") || strings.Contains(err.Error(), "impossible") {
		t.Fatalf("erreur attendue : %v", err)
	}
	const undo = "delete allow proto tcp from 203.0.113.0/24 to any port 9000"
	if got := rec.take(); index(got, undo) < 0 {
		t.Fatalf("UFW non remis :\n%s", strings.Join(got, "\n"))
	}
	rec.failOn = undo
	if err := s.Add(ctx, rule, netip.Addr{}); err == nil || !strings.Contains(err.Error(), "base en panne") || !strings.Contains(err.Error(), "retour aux règles précédentes impossible") {
		t.Fatalf("retour arrière manqué non signalé : %v", err)
	}
}

// Supprimer une règle FTP retire sa règle de ports passifs (même source), sauf si une autre
// règle FTP de cette source reste ; les ports passifs d'une autre source ne bougent pas.
func TestDeleteFTPRemovesPassivePorts(t *testing.T) {
	s, rec := newService(t)
	ctx := context.Background()
	rec.active = true
	seed(t, s)
	for _, r := range []Rule{{PortRange: "20-21", Source: "192.0.2.0/24"}, {PortRange: "20-22", Source: "192.0.2.0/24"}, {PortRange: "20-21", Source: "198.51.100.0/24"}} {
		if err := s.Add(ctx, r, netip.Addr{}); err != nil {
			t.Fatal(err)
		}
	}
	passive := func() []string {
		rules, _ := s.List(ctx)
		var out []string
		for _, r := range rules {
			if r.PortRange == proftpdPassivePorts {
				out = append(out, r.Source)
			}
		}
		return out
	}
	if got := passive(); len(got) != 2 {
		t.Fatalf("ports passifs en double à l'ajout : %v", got)
	}
	ftpID := func(rng, src string) int64 {
		rules, _ := s.List(ctx)
		for _, r := range rules {
			if r.PortRange == rng && r.Source == src {
				return r.ID
			}
		}
		t.Fatalf("règle %s %s absente", rng, src)
		return 0
	}
	// Une autre règle FTP de 192.0.2.0/24 reste : ports passifs gardés.
	if err := s.Delete(ctx, ftpID("20-21", "192.0.2.0/24"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if got := passive(); len(got) != 2 {
		t.Fatalf("ports passifs retirés alors qu'une règle FTP reste : %v", got)
	}
	rec.take()
	if err := s.Delete(ctx, ftpID("20-22", "192.0.2.0/24"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if got := passive(); len(got) != 1 || got[0] != "198.51.100.0/24" {
		t.Fatalf("ports passifs après suppression : %v", got)
	}
	if index(rec.take(), "delete allow proto tcp from 192.0.2.0/24 to any port 49152:65534") < 0 {
		t.Fatal("règle passive non retirée d'UFW")
	}
}

// Règle en double (même plage, même source) refusée, à l'ajout comme à la modification, sans
// toucher à UFW.
func TestDuplicateRefused(t *testing.T) {
	s, rec := newService(t)
	ctx := context.Background()
	ids := seed(t, s)
	rec.take()
	if err := s.Add(ctx, Rule{PortRange: "22", Source: "0.0.0.0/0"}, netip.Addr{}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("ajout en double : %v", err)
	}
	if err := s.Update(ctx, Rule{ID: ids["80 0.0.0.0/0"], PortRange: "443", Source: "0.0.0.0/0"}, netip.Addr{}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("modification en double : %v", err)
	}
	// Modifier une règle sans changer sa plage ni sa source reste permis.
	if err := s.Update(ctx, Rule{ID: ids["80 0.0.0.0/0"], PortRange: "80", Source: "0.0.0.0/0", Description: "Web"}, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	for _, l := range rec.take()[:2] {
		if !strings.HasPrefix(l, "--dry-run") {
			t.Fatalf("UFW modifié pour un doublon : %s", l)
		}
	}
}

// Garde-fou : SSH et le panneau ne peuvent pas être fermés à toute adresse, ni le panneau à
// l'adresse de l'administrateur ; restreindre reste permis ; rien n'est lancé en cas de refus.
func TestGuardKeepsAccess(t *testing.T) {
	admin := netip.MustParseAddr("203.0.113.5")
	t.Run("SSH", func(t *testing.T) {
		s, rec := newService(t)
		ctx := context.Background()
		ids := seed(t, s)
		if err := s.Delete(ctx, ids["22 ::/0"], admin); err != nil {
			t.Fatal(err) // reste 22 en IPv4
		}
		rec.take()
		var lock *LockoutError
		if err := s.Delete(ctx, ids["22 0.0.0.0/0"], admin); !errors.As(err, &lock) || lock.Port != 22 || lock.From.IsValid() {
			t.Fatalf("dernière règle SSH supprimée : %v", err)
		}
		if got := rec.take(); len(got) != 0 {
			t.Fatalf("UFW touché malgré le refus : %v", got)
		}
		if r, _ := s.Get(ctx, ids["22 0.0.0.0/0"]); r == nil {
			t.Fatal("règle supprimée de la base")
		}
		// Changer le port de la dernière règle SSH : refusé ; la restreindre : permis.
		if err := s.Update(ctx, Rule{ID: ids["22 0.0.0.0/0"], PortRange: "2222", Source: "0.0.0.0/0"}, admin); !errors.As(err, &lock) {
			t.Fatalf("port SSH changé : %v", err)
		}
		if err := s.Update(ctx, Rule{ID: ids["22 0.0.0.0/0"], PortRange: "22", Source: "198.51.100.9"}, admin); err != nil {
			t.Fatalf("restriction de SSH refusée : %v", err)
		}
	})
	t.Run("port SSH de sshd_config", func(t *testing.T) {
		s, _ := newService(t)
		ctx := context.Background()
		os.WriteFile(s.SSHConfig, []byte("Include /etc/ssh/sshd_config.d/*.conf\nPort 2222\n"), 0o644)
		ids := seed(t, s)
		if err := s.Add(ctx, Rule{PortRange: "2222", Source: "0.0.0.0/0"}, admin); err != nil {
			t.Fatal(err)
		}
		// 22 n'est plus protégé, 2222 l'est.
		for _, k := range []string{"22 ::/0", "22 0.0.0.0/0"} {
			if err := s.Delete(ctx, ids[k], admin); err != nil {
				t.Fatalf("22 protégé alors que sshd écoute 2222 : %v", err)
			}
		}
		rules, _ := s.List(ctx)
		var lock *LockoutError
		for _, r := range rules {
			if r.PortRange == "2222" {
				if err := s.Delete(ctx, r.ID, admin); !errors.As(err, &lock) || lock.Port != 2222 {
					t.Fatalf("dernière règle 2222 supprimée : %v", err)
				}
			}
		}
	})
	t.Run("panneau", func(t *testing.T) {
		s, _ := newService(t)
		s.PanelPort = 8443
		ctx := context.Background()
		ids := seed(t, s)
		var lock *LockoutError
		// Restreindre le panneau en IPv4 à une autre adresse : coupe l'administrateur.
		if err := s.Update(ctx, Rule{ID: ids["8443 0.0.0.0/0"], PortRange: "8443", Source: "198.51.100.0/24"}, admin); !errors.As(err, &lock) || lock.From != admin {
			t.Fatalf("accès de l'administrateur coupé : %v", err)
		}
		if !strings.Contains(lock.Error(), "your own access") {
			t.Errorf("message : %s", lock.Error())
		}
		// À sa propre adresse : permis. Depuis la boucle locale (tunnel SSH) : non contrôlé.
		if err := s.Update(ctx, Rule{ID: ids["8443 0.0.0.0/0"], PortRange: "8443", Source: "203.0.113.0/24"}, admin); err != nil {
			t.Fatal(err)
		}
		if err := s.Update(ctx, Rule{ID: ids["8443 0.0.0.0/0"], PortRange: "8443", Source: "198.51.100.0/24"}, netip.MustParseAddr("127.0.0.1")); err != nil {
			t.Fatal(err)
		}
		if err := s.Delete(ctx, ids["8443 ::/0"], netip.Addr{}); err != nil {
			t.Fatal(err)
		}
		if err := s.Delete(ctx, ids["8443 0.0.0.0/0"], netip.Addr{}); !errors.As(err, &lock) || lock.Port != 8443 {
			t.Fatalf("dernière règle du panneau supprimée : %v", err)
		}
	})
	t.Run("pare-feu vide", func(t *testing.T) {
		// Aucune règle (UFW désactivé, tout ouvert) : une première règle qui n'ouvre ni SSH
		// ni le panneau fermerait les deux en activant UFW.
		s, rec := newService(t)
		var lock *LockoutError
		if err := s.Add(context.Background(), Rule{PortRange: "3306", Source: "0.0.0.0/0"}, admin); !errors.As(err, &lock) {
			t.Fatalf("UFW activé sans SSH ni panneau : %v", err)
		}
		if index(rec.take(), "--force enable") >= 0 {
			t.Fatal("UFW activé")
		}
	})
}

// Dernière règle supprimée : UFW désactivé avant que ses règles soient retirées (sinon SSH
// était fermé entre les deux).
func TestLastRuleDisablesFirst(t *testing.T) {
	s, rec := newService(t)
	ctx := context.Background()
	res, _ := s.DB.Exec(`INSERT INTO firewall_rule (created_at, updated_at, port_range, source) VALUES ('2026-11-17 00:00:00', '2026-11-17 00:00:00', '22', '0.0.0.0/0')`)
	id, _ := res.LastInsertId()
	if err := s.Delete(ctx, id, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	want := []string{"--force disable", "delete allow proto tcp from 0.0.0.0/0 to any port 22"}
	if got := rec.take(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("commandes :\n%s", strings.Join(got, "\n"))
	}
}

// Ports de sshd : lignes Port de sshd_config et de sshd_config.d/*.conf, fichier illisible
// ignoré, 22 par défaut.
func TestSSHPorts(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "sshd_config")
	if got := SSHPorts(conf); len(got) != 1 || got[0] != 22 {
		t.Fatalf("sans fichier : %v", got)
	}
	os.WriteFile(conf, []byte("# Port 2200\nInclude /etc/ssh/sshd_config.d/*.conf\nPort 22\n"), 0o644)
	os.MkdirAll(conf+".d", 0o755)
	os.WriteFile(filepath.Join(conf+".d", "10-lp.conf"), []byte("port=2222\nPasswordAuthentication no\nPort 22\n"), 0o644)
	os.WriteFile(filepath.Join(conf+".d", "20-autre.txt"), []byte("Port 3333\n"), 0o644)
	if got := SSHPorts(conf); len(got) != 2 || got[0] != 22 || got[1] != 2222 {
		t.Fatalf("ports : %v", got)
	}
	if os.Geteuid() != 0 {
		os.WriteFile(filepath.Join(conf+".d", "50-cloud-init.conf"), []byte("Port 4444\n"), 0o600)
		os.Chmod(filepath.Join(conf+".d", "50-cloud-init.conf"), 0o000)
		if got := SSHPorts(conf); len(got) != 2 {
			t.Fatalf("fichier illisible : %v", got)
		}
	}
}

// La configuration ProFTPD livrée utilise la plage de ports passifs que la règle du pare-feu
// ouvre : sinon, pare-feu actif, le FTP passif était bloqué (VM de test).
func TestProftpdPassivePortsMatchFirewallRule(t *testing.T) {
	conf, err := os.ReadFile("../../packaging/system/proftpd-w3panel.conf")
	if err != nil {
		t.Fatal(err)
	}
	want := "\nPassivePorts " + strings.Replace(proftpdPassivePorts, "-", " ", 1) + "\n"
	if !strings.Contains(string(conf), want) {
		t.Fatalf("proftpd-w3panel.conf : %q absent", strings.TrimSpace(want))
	}
}

// G-191 : une règle du port 53 (serveur ACME-DNS) est posée en TCP et en UDP, et retirée des
// deux à sa suppression.
func TestDNSPortRuleTCPAndUDP(t *testing.T) {
	s, rec := newService(t)
	ctx := context.Background()
	rec.active = true
	s.DB.Exec(`INSERT INTO firewall_rule (created_at, updated_at, port_range, source) VALUES ('2026-11-17 00:00:00', '2026-11-17 00:00:00', '8443', '0.0.0.0/0')`)
	if err := s.Add(ctx, Rule{PortRange: DNSPort, Source: "0.0.0.0/0", Description: "ACME-DNS"}, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	got := rec.take()
	if index(got, "allow proto tcp from 0.0.0.0/0 to any port 53") < 0 || index(got, "allow proto udp from 0.0.0.0/0 to any port 53") < 0 {
		t.Fatalf("ajout :\n%s", strings.Join(got, "\n"))
	}
	rules, _ := s.List(ctx)
	for _, r := range rules {
		if r.PortRange == DNSPort {
			if err := s.Delete(ctx, r.ID, netip.Addr{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	got = rec.take()
	if index(got, "delete allow proto tcp from 0.0.0.0/0 to any port 53") < 0 || index(got, "delete allow proto udp from 0.0.0.0/0 to any port 53") < 0 {
		t.Fatalf("suppression :\n%s", strings.Join(got, "\n"))
	}
}
