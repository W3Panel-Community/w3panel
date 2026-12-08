package rootop

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hidepid (G-308) : machine simulée, /etc/fstab dans FSRoot, options de /proc tenues par le faux
// lanceur.

type procMachine struct {
	t         *testing.T
	root      string
	container bool
	mountOpts string // options de /proc vues par findmnt
	failMount bool
	calls     []string
}

func newProcMachine(t *testing.T, fstab string) (*procMachine, *Host) {
	t.Helper()
	m := &procMachine{t: t, root: t.TempDir(), mountOpts: "rw,nosuid,nodev,noexec,relatime"}
	if err := os.MkdirAll(filepath.Join(m.root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(m.root, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/fstab", fstab)
	write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nwpanel:x:998:998::/home/wpanel:/usr/sbin/nologin\n")
	write("etc/group", "root:x:0:\nwpanel:x:998:\nw3proc:x:990:wpanel,polkitd\n")
	h := &Host{FSRoot: m.root, PasswdFile: filepath.Join(m.root, "etc/passwd"), GroupFile: filepath.Join(m.root, "etc/group"), Capture: m.capture, Combined: m.combined}
	return m, h
}

func (m *procMachine) fstab() string {
	b, err := os.ReadFile(filepath.Join(m.root, "etc/fstab"))
	if err != nil {
		m.t.Fatal(err)
	}
	return string(b)
}

func (m *procMachine) capture(program string, args []string) ([]byte, int, error) {
	m.calls = append(m.calls, filepath.Base(program)+" "+strings.Join(args, " "))
	switch program {
	case progDetectVirt:
		if m.container {
			return nil, 0, nil
		}
		return nil, 1, nil
	case progFindmnt:
		if args[0] == "--verify" {
			return []byte("Success\n"), 0, nil
		}
		return []byte(m.mountOpts + "\n"), 0, nil
	}
	m.t.Fatalf("programme inattendu : %s", program)
	return nil, 1, nil
}

func (m *procMachine) combined(program string, args []string) ([]byte, int, error) {
	m.calls = append(m.calls, filepath.Base(program)+" "+strings.Join(args, " "))
	switch program {
	case progMount:
		if m.failMount {
			return []byte("mount: échec simulé\n"), 32, nil
		}
		if strings.Contains(args[1], "hidepid=off") {
			m.mountOpts = "rw,nosuid,nodev,noexec,relatime"
		} else {
			m.mountOpts = "rw,nosuid,nodev,noexec,relatime,gid=990,hidepid=invisible"
		}
	case progSystemctl:
	default:
		m.t.Fatalf("programme inattendu : %s", program)
	}
	return nil, 0, nil
}

func procStatus(t *testing.T, h *Host) map[string]string {
	t.Helper()
	var out bytes.Buffer
	if code, err := h.Proc([]string{"status"}, &out, &bytes.Buffer{}); code != 0 || err != nil {
		t.Fatalf("status : %d %v", code, err)
	}
	kv := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		k, v, _ := strings.Cut(l, "=")
		kv[k] = v
	}
	return kv
}

const procFstabBase = "# /etc/fstab\nUUID=1234 / ext4 rw,errors=remount-ro 0 1\n"

// Contrat : sans ligne de /proc, hidepid en ajoute une (commentée) et remonte /proc ; relancé,
// rien ; nohidepid retire la ligne ajoutée et remonte sans ; /etc/fstab revient à l'identique.
func TestProcHidepidRoundTrip(t *testing.T) {
	m, h := newProcMachine(t, procFstabBase)
	if kv := procStatus(t, h); kv["state"] != "off" || kv["gid"] != "990" {
		t.Fatalf("%v", kv)
	}
	if code, err := h.Proc([]string{"hidepid"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	want := procFstabBase + procFstabComment + "\nproc\t/proc\tproc\tdefaults,hidepid=invisible,gid=990\t0\t0\n"
	if got := m.fstab(); got != want {
		t.Fatalf("fstab :\n%q\nattendu :\n%q", got, want)
	}
	if !strings.Contains(strings.Join(m.calls, "\n"), "mount -o remount,hidepid=invisible,gid=990 /proc") {
		t.Fatalf("%v", m.calls)
	}
	if kv := procStatus(t, h); kv["state"] != "on" || kv["fstab"] != "yes" || kv["mounted"] != "yes" {
		t.Fatalf("%v", kv)
	}
	if b, err := os.ReadFile(filepath.Join(m.root, "etc/fstab.w3panel-proc")); err != nil || string(b) != procFstabBase {
		t.Fatalf("copie : %q %v", b, err)
	}
	m.calls = nil
	if code, _ := h.Proc([]string{"hidepid"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 || len(m.calls) != 2 {
		t.Fatalf("relance : %d %v", code, m.calls)
	}
	if code, err := h.Proc([]string{"nohidepid"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if got := m.fstab(); got != procFstabBase {
		t.Fatalf("fstab après nohidepid : %q", got)
	}
	if kv := procStatus(t, h); kv["state"] != "off" || !strings.Contains(strings.Join(m.calls, "\n"), "mount -o remount,hidepid=off /proc") {
		t.Fatalf("%v %v", kv, m.calls)
	}
}

// Ligne de /proc déjà présente (autres options, ancien hidepid et ancien gid) : options
// remplacées, les autres gardées, espacements intacts ; nohidepid la garde sans hidepid.
func TestProcFstabExistingLine(t *testing.T) {
	in := procFstabBase + "proc   /proc   proc   nosuid,hidepid=2,gid=50   0 0\n"
	got, err := procFstab(in, 990, true)
	if err != nil || got != procFstabBase+"proc   /proc   proc   defaults,nosuid,hidepid=invisible,gid=990   0 0\n" {
		t.Fatalf("%q %v", got, err)
	}
	off, err := procFstab(got, 990, false)
	if err != nil || off != procFstabBase+"proc   /proc   proc   nosuid   0 0\n" {
		t.Fatalf("%q %v", off, err)
	}
	// Plusieurs lignes ou autre type de système de fichiers : refus.
	if _, err := procFstab(in+"proc /proc proc defaults 0 0\n", 990, true); err == nil {
		t.Fatal("deux lignes acceptées")
	}
	if _, err := procFstab(procFstabBase+"none /proc tmpfs defaults 0 0\n", 990, true); err == nil {
		t.Fatal("type tmpfs accepté")
	}
	// Fichier sans fin de ligne : la ligne ajoutée commence sur une ligne neuve.
	if got, _ := procFstab("UUID=1 / ext4 rw 0 1", 990, true); !strings.HasPrefix(got, "UUID=1 / ext4 rw 0 1\n"+procFstabComment+"\n") {
		t.Fatalf("%q", got)
	}
}

// Échec du remontage : /etc/fstab remis ; conteneur : rien ; groupe absent : refus ; mauvais
// gid monté : état partiel.
func TestProcHidepidFailures(t *testing.T) {
	m, h := newProcMachine(t, procFstabBase)
	m.failMount = true
	if code, err := h.Proc([]string{"hidepid"}, &bytes.Buffer{}, &bytes.Buffer{}); code == 0 || err == nil {
		t.Fatal("remontage en échec accepté")
	}
	if m.fstab() != procFstabBase {
		t.Fatalf("fstab non remis : %q", m.fstab())
	}
	m, h = newProcMachine(t, procFstabBase)
	m.container = true
	var out bytes.Buffer
	if code, err := h.Proc([]string{"hidepid"}, &out, &bytes.Buffer{}); code != 0 || err != nil || !strings.Contains(out.String(), "skipped: container") || m.fstab() != procFstabBase {
		t.Fatal(code, err, out.String())
	}
	_, h = newProcMachine(t, procFstabBase)
	os.WriteFile(h.GroupFile, []byte("root:x:0:\n"), 0o644)
	if code, _ := h.Proc([]string{"hidepid"}, &bytes.Buffer{}, &bytes.Buffer{}); code != CodeRefused {
		t.Fatalf("groupe absent : %d", code)
	}
	m, h = newProcMachine(t, procFstabBase)
	m.mountOpts = "rw,gid=50,hidepid=invisible"
	if kv := procStatus(t, h); kv["state"] != "off" || kv["mounted"] != "no" {
		t.Fatalf("%v", kv)
	}
	if code, _ := h.Proc([]string{"bad"}, &bytes.Buffer{}, &bytes.Buffer{}); code != CodeRefused {
		t.Fatal("opération inconnue acceptée")
	}
}
