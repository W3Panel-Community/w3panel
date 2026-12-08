package antivirus

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/system"
)

var ctx = context.Background()

// meminfo : faux /proc/meminfo de total Go.
func meminfo(t *testing.T, totalGB int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "meminfo")
	kb := totalGB << 20
	os.WriteFile(p, []byte("MemTotal:       "+strconv.Itoa(kb)+" kB\nMemFree:          100 kB\nMemAvailable:   "+strconv.Itoa(kb/2)+" kB\nSwapTotal:      0 kB\nSwapFree:       0 kB\n"), 0o644)
	return p
}

// fixture : service sur un faux exécuteur ; info : sortie de « w3panel-clamav info ».
func fixture(t *testing.T, info string, totalGB int) (*Service, *system.Fake) {
	t.Helper()
	fake := &system.Fake{Responses: map[string]system.FakeResponse{
		"clamav info": {Result: system.Result{Stdout: []byte(info)}},
	}}
	return &Service{Run: fake, Meminfo: meminfo(t, totalGB)}, fake
}

func names(f *system.Fake) []string {
	var n []string
	for _, c := range f.Calls {
		n = append(n, c.Name)
	}
	return n
}

// called : la commande root de ce nom a été lancée, avec ces arguments exactement.
func called(f *system.Fake, name string, args ...string) bool {
	for _, c := range f.Calls {
		if c.Name == name {
			return c.Program == system.ProgClamAV && c.As == system.AsRoot && strings.Join(c.Args, " ") == strings.Join(args, " ")
		}
	}
	return false
}

const installedOnDemand = "installed=yes\nmode=on-demand\ndaemon=inactive\nfreshclam=active\nengine=ClamAV 1.4.3/27831/Sat Nov 22 08:23:02 2026\nsignatures=yes\nsignatures_updated=2026-11-22T08:23:02Z\nsocket=no\n"

func TestParseInfo(t *testing.T) {
	i := ParseInfo(installedOnDemand)
	if !i.Installed || i.Mode != ModeOnDemand || i.Daemon || !i.Freshclam || !i.Signatures || i.Socket ||
		i.Engine != "ClamAV 1.4.3/27831/Sat Nov 22 08:23:02 2026" || !i.SignaturesUpdated.Equal(time.Date(2026, 11, 22, 8, 23, 2, 0, time.UTC)) || !i.Enabled() {
		t.Fatalf("%+v", i)
	}
	// Désactivé par défaut : sortie vide, absent, mode inconnu ou mode sans paquets.
	for _, out := range []string{"", "installed=no\nmode=off\n", "installed=yes\nmode=turbo\n", "installed=no\nmode=permanent\n"} {
		if i := ParseInfo(out); i.Mode != ModeOff || i.Enabled() {
			t.Errorf("%q : %+v", out, i)
		}
	}
}

func TestReadMemory(t *testing.T) {
	m, err := ReadMemory(meminfo(t, 2))
	if err != nil || m.Total != 2<<30 || m.Available != 1<<30 {
		t.Fatalf("%+v %v", m, err)
	}
	p := filepath.Join(t.TempDir(), "vide")
	os.WriteFile(p, []byte("rien\n"), 0o644)
	if _, err := ReadMemory(p); err == nil {
		t.Fatal("meminfo sans MemTotal accepté")
	}
}

// Activation sans ClamAV : installation lancée en tâche de fond avec le mode demandé.
// Activation avec ClamAV présent : mode appliqué aussitôt, aucune installation.
func TestEnable(t *testing.T) {
	s, fake := fixture(t, "installed=no\n", 2)
	started, err := s.Enable(ctx, ModeOnDemand, false)
	if err != nil || !started || !called(fake, "clamav install", "start", "install", "on-demand") {
		t.Fatalf("installation : %v %v %v", started, err, names(fake))
	}
	s, fake = fixture(t, installedOnDemand, 8)
	started, err = s.Enable(ctx, ModePermanent, false)
	if err != nil || started || !called(fake, "clamav mode permanent", "mode", "permanent") {
		t.Fatalf("changement de mode : %v %v %v", started, err, names(fake))
	}
	for _, n := range names(fake) {
		if n == "clamav install" {
			t.Fatal("installation relancée alors que ClamAV est présent")
		}
	}
}

// Mode permanent sous 3 Go : refusé sans confirmation, avant toute commande ; accepté avec.
// Mode inconnu ou « off » refusés par Enable.
func TestEnableRefusals(t *testing.T) {
	s, fake := fixture(t, "installed=no\n", 2)
	if _, err := s.Enable(ctx, ModePermanent, false); !errors.Is(err, ErrLowMemory) || len(fake.Calls) != 0 {
		t.Fatalf("mémoire : %v %v", err, names(fake))
	}
	if started, err := s.Enable(ctx, ModePermanent, true); err != nil || !started || !called(fake, "clamav install", "start", "install", "permanent") {
		t.Fatalf("confirmé : %v %v", err, names(fake))
	}
	for _, m := range []string{"", ModeOff, "turbo", "on-demand;id"} {
		if _, err := s.Enable(ctx, m, true); !errors.Is(err, ErrBadMode) {
			t.Errorf("%q : %v", m, err)
		}
	}
	// Opération en cours : refusée avant d'appeler le script.
	s, fake = fixture(t, "installed=no\n", 8)
	fake.Responses["clamav status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("action=install\nstatus=running\n--\n")}}
	if _, err := s.Enable(ctx, ModeOnDemand, false); !errors.Is(err, ErrBusy) {
		t.Fatalf("en cours : %v", err)
	}
	// Codes du script : 3 (en cours), 4 (déjà installé).
	for code, want := range map[int]error{3: ErrBusy, 4: ErrInstalled} {
		s, fake = fixture(t, "installed=no\n", 8)
		fake.Responses["clamav install"] = system.FakeResponse{Err: &system.Error{Name: "clamav install", Code: code}}
		if _, err := s.Enable(ctx, ModeOnDemand, false); !errors.Is(err, want) || !Refusal(err) {
			t.Errorf("code %d : %v", code, err)
		}
	}
}

// Désactivation : mode off ; sans ClamAV (code 4), sans effet. Retrait : tâche de fond ; code 4
// (rien à retirer) rendu comme refus.
func TestDisableAndRemove(t *testing.T) {
	s, fake := fixture(t, installedOnDemand, 2)
	if err := s.Disable(ctx); err != nil || !called(fake, "clamav mode off", "mode", "off") {
		t.Fatalf("%v %v", err, names(fake))
	}
	fake.Responses["clamav mode off"] = system.FakeResponse{Err: &system.Error{Code: 4}}
	if err := s.Disable(ctx); err != nil {
		t.Fatalf("sans ClamAV : %v", err)
	}
	if err := s.Remove(ctx); err != nil || !called(fake, "clamav remove", "start", "remove") {
		t.Fatalf("retrait : %v %v", err, names(fake))
	}
	fake.Responses["clamav remove"] = system.FakeResponse{Err: &system.Error{Code: 4}}
	if err := s.Remove(ctx); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("retrait sans ClamAV : %v", err)
	}
	fake.Responses["clamav remove"] = system.FakeResponse{Err: errors.New("panne")}
	if err := s.Remove(ctx); err == nil || Refusal(err) {
		t.Fatalf("panne : %v", err)
	}
}

// Commandes root : modes en liste fermée.
func TestCommandsClosedList(t *testing.T) {
	for _, m := range []string{"", "off", "x", "permanent "} {
		if _, err := system.ClamAVInstallStart(m); err == nil {
			t.Errorf("installation, mode %q accepté", m)
		}
	}
	for _, m := range []string{"", "x", "-v", "on-demand;id"} {
		if _, err := system.ClamAVMode(m); err == nil {
			t.Errorf("mode %q accepté", m)
		}
	}
	if !system.RootPrograms()[system.ProgClamAV] {
		t.Fatal("w3panel-clamav absent des programmes root")
	}
}

// Signatures web (G-224) : état lu (version contrôlée, date tirée de la version) ; commandes
// en liste fermée ; codes du script traduits (4 : désactivé, 1 : refusées ou injoignables).
func TestLMD(t *testing.T) {
	i := ParseInfo(installedOnDemand + "lmd=on\nlmd_version=2026052490478\n")
	if !i.LMD || i.LMDVersion != "2026052490478" || !i.LMDDate().Equal(time.Date(2026, 5, 24, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v", i)
	}
	if i := ParseInfo("lmd=off\n"); i.LMD {
		t.Errorf("off : %+v", i)
	}
	for _, out := range []string{"lmd=on\nlmd_version=x<script>\n", "lmd=on\nlmd_version=12345678901234567\n", "lmd=on\n"} {
		if i := ParseInfo(out); i.LMDVersion != "" || !i.LMDDate().IsZero() {
			t.Errorf("%q : %+v", out, i)
		}
	}
	if _, err := system.ClamAVLMD("purge"); err == nil {
		t.Error("action inconnue acceptée")
	}
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	svc := &Service{Run: fake}
	if err := svc.SetLMD(ctx, true); err != nil || fake.Calls[0].As != system.AsRoot || strings.Join(fake.Calls[0].Args, " ") != "lmd on" {
		t.Fatalf("%v %+v", err, fake.Calls)
	}
	svc.SetLMD(ctx, false)
	svc.UpdateLMD(ctx)
	if got := fake.Names(); !slices.Equal(got, []string{"clamav lmd on", "clamav lmd off", "clamav lmd update"}) {
		t.Errorf("commandes : %v", got)
	}
	fake.Responses["clamav lmd update"] = system.FakeResponse{Err: &system.Error{Name: "clamav lmd update", Code: 4}}
	if err := svc.UpdateLMD(ctx); !errors.Is(err, ErrDisabled) || !Refusal(err) {
		t.Errorf("désactivé : %v", err)
	}
	fake.Responses["clamav lmd update"] = system.FakeResponse{Err: &system.Error{Name: "clamav lmd update", Code: 1}}
	if err := svc.UpdateLMD(ctx); !errors.Is(err, ErrLMDFailed) || !Refusal(err) {
		t.Errorf("échec : %v", err)
	}
}
