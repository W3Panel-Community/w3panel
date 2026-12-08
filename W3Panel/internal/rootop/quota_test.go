package rootop

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Quotas de disque (lot Q1, G-299) : machine simulée, avec /etc/fstab dans FSRoot et l'état du
// noyau (partition montée avec l'option, quotas allumés) tenu par le faux lanceur.

const quotaFstabSample = "# /etc/fstab: static file system information\n" +
	"UUID=1234-abcd /               ext4    rw,discard,errors=remount-ro,x-systemd.growfs 0 1\n" +
	"UUID=99AA      /boot/efi       vfat    umask=0077 0 1\n"

// quotaMachine : état simulé et commandes reçues.
type quotaMachine struct {
	t                *testing.T
	root             string
	fstype           string
	container        bool
	mounted, on      bool
	verifyAfterFails bool   // findmnt --verify échoue une fois l'option posée
	fail             string // programme qui échoue (code 1)
	calls            []string
}

func newQuotaMachine(t *testing.T) (*quotaMachine, *Host) {
	t.Helper()
	m := &quotaMachine{t: t, root: t.TempDir(), fstype: "ext4"}
	for _, d := range []string{"etc", "usr/sbin"} {
		if err := os.MkdirAll(filepath.Join(m.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	m.writeFstab(quotaFstabSample)
	if err := os.WriteFile(filepath.Join(m.root, "usr/sbin/quotaon"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	h := &Host{FSRoot: m.root, Capture: m.capture, Combined: m.combined}
	return m, h
}

func (m *quotaMachine) writeFstab(s string) {
	if err := os.WriteFile(filepath.Join(m.root, "etc/fstab"), []byte(s), 0o644); err != nil {
		m.t.Fatal(err)
	}
}

func (m *quotaMachine) fstab() string {
	b, err := os.ReadFile(filepath.Join(m.root, "etc/fstab"))
	if err != nil {
		m.t.Fatal(err)
	}
	return string(b)
}

func (m *quotaMachine) capture(program string, args []string) ([]byte, int, error) {
	m.calls = append(m.calls, filepath.Base(program)+" "+strings.Join(args, " "))
	switch program {
	case progDetectVirt:
		if m.container {
			return nil, 0, nil
		}
		return nil, 1, nil
	case progFindmnt:
		if args[0] == "--verify" {
			if m.verifyAfterFails && strings.Contains(m.fstab(), quotaMountOpt) {
				return []byte("[E] unknown option\n"), 1, nil
			}
			return []byte("Success, no errors or warnings detected\n"), 0, nil
		}
		opts := "rw,relatime,discard,errors=remount-ro"
		if m.mounted {
			opts += ",usrjquota=aquota.user,jqfmt=vfsv1"
		}
		return []byte("/ /dev/sda1 " + m.fstype + " " + opts + "\n"), 0, nil
	case progRepquota:
		// Sortie relevée sur adebian (G-303) : root, un service, le compte « debian » et le
		// site « example » au-delà de son seuil, marge en cours ; ligne abîmée ignorée.
		return []byte("User,BlockStatus,FileStatus,BlockUsed,BlockSoftLimit,BlockHardLimit,BlockGrace,FileUsed,FileSoftLimit,FileHardLimit,FileGrace\n" +
			"#0,ok,ok,2736632,0,0,0,55078,0,0,0\n#33,ok,ok,276,0,0,0,59,0,0,0\n#1000,ok,ok,122192,0,0,0,14,0,0,0\n" +
			"#1001,soft,ok,326292,262144,524288,1796494634,4485,0,0,0\n#1001,abîmée\n"), 0, nil
	case progQuotaon:
		state := "off"
		if m.on {
			state = "on"
		}
		return []byte("user quota on / (/dev/sda1) is " + state + "\n"), 0, nil
	}
	m.t.Fatalf("programme inattendu : %s", program)
	return nil, 1, nil
}

func (m *quotaMachine) combined(program string, args []string) ([]byte, int, error) {
	m.calls = append(m.calls, filepath.Base(program)+" "+strings.Join(args, " "))
	if program == m.fail {
		return []byte("échec simulé\n"), 1, nil
	}
	switch program {
	case progMount:
		m.mounted = args[1] == quotaRemountOpt
	case progQuotacheck:
		if err := os.WriteFile(filepath.Join(m.root, QuotaFile), []byte("q"), 0o600); err != nil {
			m.t.Fatal(err)
		}
		return []byte("quotacheck: Your kernel probably supports ext4 quota feature but you are using external quota files. Please switch your filesystem to use ext4 quota feature as external quota files on ext4 are deprecated.\n" +
			"quotacheck: Cannot stat() mounted device tmpfs: No such file or directory\n"), 0, nil
	case progQuotaon:
		m.on = true
	case progQuotaoff:
		m.on = false
	}
	return nil, 0, nil
}

func quotaStatus(t *testing.T, h *Host) map[string]string {
	t.Helper()
	var out bytes.Buffer
	if code, err := h.Quota([]string{"status"}, &out, &bytes.Buffer{}); code != 0 || err != nil {
		t.Fatalf("status : code %d, %v", code, err)
	}
	kv := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		k, v, _ := strings.Cut(l, "=")
		kv[k] = v
	}
	return kv
}

func TestQuotaStatusInactive(t *testing.T) {
	_, h := newQuotaMachine(t)
	kv := quotaStatus(t, h)
	if kv["state"] != QuotaInactive || kv["target"] != "/" || kv["source"] != "/dev/sda1" || kv["fstype"] != "ext4" || kv["fstab"] != "no" || kv["on"] != "no" {
		t.Fatalf("état %v", kv)
	}
}

func TestQuotaEnableDisable(t *testing.T) {
	m, h := newQuotaMachine(t)
	var stderr bytes.Buffer
	if code, err := h.Quota([]string{"enable"}, &bytes.Buffer{}, &stderr); code != 0 || err != nil {
		t.Fatalf("enable : code %d, %v (%s)", code, err, stderr.String())
	}
	if kv := quotaStatus(t, h); kv["state"] != QuotaActive {
		t.Fatalf("après enable : %v", kv)
	}
	want := "UUID=1234-abcd /               ext4    rw,discard,errors=remount-ro,x-systemd.growfs,usrjquota=aquota.user,jqfmt=vfsv1 0 1\n"
	if !strings.Contains(m.fstab(), want) || !strings.Contains(m.fstab(), "UUID=99AA      /boot/efi       vfat    umask=0077 0 1") {
		t.Fatalf("fstab :\n%s", m.fstab())
	}
	if b, _ := os.ReadFile(filepath.Join(m.root, quotaFstabCopy)); string(b) != quotaFstabSample {
		t.Fatalf("copie de fstab : %q", b)
	}
	if strings.Contains(stderr.String(), "deprecated") || strings.Contains(stderr.String(), "tmpfs") {
		t.Fatalf("avertissement des outils non filtré : %s", stderr.String())
	}
	joined := strings.Join(m.calls, "\n")
	for _, c := range []string{"systemctl daemon-reload", "mount -o " + quotaRemountOpt + " /", "quotacheck -ucm /", "quotaon -u /", "setquota -u -t 604800 604800 /"} {
		if !strings.Contains(joined, c) {
			t.Fatalf("%q non lancé :\n%s", c, joined)
		}
	}
	// Rejouable : déjà actif, rien n'est relancé.
	m.calls = nil
	if code, err := h.Quota([]string{"enable"}, &bytes.Buffer{}, &stderr); code != 0 || err != nil {
		t.Fatalf("enable rejoué : code %d, %v", code, err)
	}
	for _, c := range m.calls {
		if strings.HasPrefix(c, "mount") || strings.HasPrefix(c, "quotacheck") {
			t.Fatalf("enable rejoué a relancé %q", c)
		}
	}

	if code, err := h.Quota([]string{"disable"}, &bytes.Buffer{}, &stderr); code != 0 || err != nil {
		t.Fatalf("disable : code %d, %v (%s)", code, err, stderr.String())
	}
	if kv := quotaStatus(t, h); kv["state"] != QuotaInactive {
		t.Fatalf("après disable : %v", kv)
	}
	if m.fstab() != quotaFstabSample {
		t.Fatalf("fstab après disable :\n%s", m.fstab())
	}
	if _, err := os.Stat(filepath.Join(m.root, QuotaFile)); !os.IsNotExist(err) {
		t.Fatalf("fichier des quotas laissé : %v", err)
	}
	if !strings.Contains(strings.Join(m.calls, "\n"), "mount -o remount,usrjquota= /") {
		t.Fatalf("partition non remontée sans quotas :\n%s", strings.Join(m.calls, "\n"))
	}
	// Rien de posé : disable ne fait rien.
	m.calls = nil
	if code, err := h.Quota([]string{"disable"}, &bytes.Buffer{}, &stderr); code != 0 || err != nil {
		t.Fatalf("disable rejoué : code %d, %v", code, err)
	}
	for _, c := range m.calls {
		if !strings.HasPrefix(c, "systemd-detect-virt") && !strings.HasPrefix(c, "findmnt") && !strings.HasPrefix(c, "quotaon -p") {
			t.Fatalf("disable rejoué a lancé %q", c)
		}
	}
}

// Un échec en route retire ce qui a été posé : fstab remis, partition remontée sans l'option.
func TestQuotaEnableRollback(t *testing.T) {
	m, h := newQuotaMachine(t)
	m.fail = progQuotaon
	var stderr bytes.Buffer
	if code, err := h.Quota([]string{"enable"}, &bytes.Buffer{}, &stderr); code == 0 || err == nil {
		t.Fatal("enable accepté malgré l'échec de quotaon")
	}
	if m.fstab() != quotaFstabSample || m.mounted || m.on {
		t.Fatalf("pas de retour en arrière : monté %v, allumé %v, fstab :\n%s", m.mounted, m.on, m.fstab())
	}
	if _, err := os.Stat(filepath.Join(m.root, QuotaFile)); !os.IsNotExist(err) {
		t.Fatalf("fichier des quotas laissé : %v", err)
	}
	if !strings.Contains(stderr.String(), "échec simulé") {
		t.Fatalf("erreur de l'outil perdue : %q", stderr.String())
	}
}

// findmnt --verify refuse le fichier modifié alors qu'il acceptait l'ancien : fstab remis,
// rien de remonté.
func TestQuotaEnableFstabVerify(t *testing.T) {
	m, h := newQuotaMachine(t)
	m.verifyAfterFails = true
	if code, err := h.Quota([]string{"enable"}, &bytes.Buffer{}, &bytes.Buffer{}); code == 0 || err == nil || !strings.Contains(err.Error(), "findmnt --verify") {
		t.Fatalf("enable : code %d, %v", code, err)
	}
	if m.fstab() != quotaFstabSample || m.mounted {
		t.Fatalf("fstab non remis ou partition remontée :\n%s", m.fstab())
	}
}

// État partiel (option dans fstab, redémarrage manqué) : enable termine sans réécrire fstab.
func TestQuotaEnablePartial(t *testing.T) {
	m, h := newQuotaMachine(t)
	partial := strings.Replace(quotaFstabSample, "x-systemd.growfs", "x-systemd.growfs,usrjquota=aquota.user,jqfmt=vfsv1", 1)
	m.writeFstab(partial)
	if kv := quotaStatus(t, h); kv["state"] != QuotaPartial {
		t.Fatalf("état %v", kv)
	}
	if code, err := h.Quota([]string{"enable"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 || err != nil {
		t.Fatalf("enable : code %d, %v", code, err)
	}
	if m.fstab() != partial || !m.mounted || !m.on {
		t.Fatalf("monté %v, allumé %v, fstab :\n%s", m.mounted, m.on, m.fstab())
	}
	if _, err := os.Stat(filepath.Join(m.root, quotaFstabCopy)); !os.IsNotExist(err) {
		t.Fatal("fstab réécrit alors qu'il avait déjà l'option")
	}
}

func TestQuotaUnsupported(t *testing.T) {
	cases := []struct {
		name, reason string
		setup        func(m *quotaMachine)
	}{
		{"conteneur", QuotaReasonContainer, func(m *quotaMachine) { m.container = true }},
		{"xfs", QuotaReasonFSType, func(m *quotaMachine) { m.fstype = "xfs" }},
		{"outils absents", QuotaReasonTools, func(m *quotaMachine) { os.Remove(filepath.Join(m.root, "usr/sbin/quotaon")) }},
		{"aucune ligne", QuotaReasonFstab, func(m *quotaMachine) { m.writeFstab("UUID=99AA /boot/efi vfat umask=0077 0 1\n") }},
		{"deux lignes", QuotaReasonFstab, func(m *quotaMachine) {
			m.writeFstab(quotaFstabSample + "/dev/sdb1 / ext4 defaults 0 1\n")
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, h := newQuotaMachine(t)
			c.setup(m)
			before := m.fstab()
			if kv := quotaStatus(t, h); kv["state"] != QuotaUnsupported || kv["reason"] != c.reason {
				t.Fatalf("état %v", kv)
			}
			code, err := h.Quota([]string{"enable"}, &bytes.Buffer{}, &bytes.Buffer{})
			if code != CodeRefused || err == nil {
				t.Fatalf("enable : code %d, %v", code, err)
			}
			if code, err := h.Quota([]string{"disable"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 || err != nil {
				t.Fatalf("disable : code %d, %v", code, err)
			}
			if m.fstab() != before {
				t.Fatal("fstab modifié")
			}
			for _, call := range m.calls {
				if strings.HasPrefix(call, "mount") || strings.HasPrefix(call, "quotacheck") {
					t.Fatalf("%q lancé", call)
				}
			}
		})
	}
}

func TestQuotaArgs(t *testing.T) {
	_, h := newQuotaMachine(t)
	for _, args := range [][]string{nil, {"on"}, {"enable", "/home"}} {
		if code, err := h.Quota(args, &bytes.Buffer{}, &bytes.Buffer{}); code != CodeRefused || err == nil {
			t.Errorf("%q : code %d, %v", args, code, err)
		}
	}
}

func TestQuotaOptions(t *testing.T) {
	for _, c := range []struct{ in, on, off string }{
		{"defaults", "defaults,usrjquota=aquota.user,jqfmt=vfsv1", "defaults"},
		{"rw,usrquota", "rw,usrjquota=aquota.user,jqfmt=vfsv1", "rw"},
		{"usrjquota=aquota.user,jqfmt=vfsv0", "usrjquota=aquota.user,jqfmt=vfsv1", "defaults"},
	} {
		if got := quotaOptions(c.in, true); got != c.on {
			t.Errorf("%q avec quotas : %q", c.in, got)
		}
		if got := quotaOptions(c.in, false); got != c.off {
			t.Errorf("%q sans quotas : %q", c.in, got)
		}
	}
}

// quotaSetHost : machine simulée avec le compte de site « example » et le compte « debian ».
func quotaSetHost(t *testing.T) (*quotaMachine, *Host) {
	t.Helper()
	m, h := newQuotaMachine(t)
	h.PasswdFile, h.GroupFile = filepath.Join(m.root, "etc/passwd"), filepath.Join(m.root, "etc/group")
	os.WriteFile(h.PasswdFile, []byte("root:x:0:0::/root:/bin/bash\ndebian:x:1000:1000::/home/debian:/bin/bash\nexample:x:1001:1001::/home/example:/bin/bash\n"), 0o644)
	os.WriteFile(h.GroupFile, []byte("root:x:0:\ndebian:x:1000:\nw3panel-sites:x:121:example\nexample:x:1001:www-data\n"), 0o644)
	return m, h
}

// G-301 : seuil d'un site, limite dure à 10 % au-dessus (256 Mio au moins) ; quotas inactifs :
// rien ; compte qui n'est pas celui d'un site, ou valeur hors bornes : refusé.
func TestQuotaSet(t *testing.T) {
	m, h := quotaSetHost(t)
	var out bytes.Buffer
	if code, err := h.Quota([]string{"set", "example", "1024"}, &out, &bytes.Buffer{}); code != 0 || err != nil || strings.TrimSpace(out.String()) != "skipped" {
		t.Fatalf("quotas inactifs : code %d, %v, %q", code, err, out.String())
	}
	for _, c := range m.calls {
		if strings.HasPrefix(c, "setquota") {
			t.Fatalf("setquota lancé, quotas inactifs : %q", c)
		}
	}
	m.mounted, m.on = true, true
	m.writeFstab(strings.Replace(quotaFstabSample, "x-systemd.growfs", "x-systemd.growfs,usrjquota=aquota.user,jqfmt=vfsv1", 1))
	for _, c := range []struct{ mib, want string }{
		{"1024", "setquota -u example 1048576 1310720 0 0 /"},    // 1 Gio + 256 Mio
		{"10240", "setquota -u example 10485760 11534336 0 0 /"}, // 10 Gio + 1 Gio
		{"0", "setquota -u example 0 0 0 0 /"},
	} {
		m.calls, out = nil, bytes.Buffer{}
		if code, err := h.Quota([]string{"set", "example", c.mib}, &out, &bytes.Buffer{}); code != 0 || err != nil || strings.TrimSpace(out.String()) != "set" {
			t.Fatalf("%s : code %d, %v, %q", c.mib, code, err, out.String())
		}
		if !slices.Contains(m.calls, c.want) {
			t.Fatalf("%s : %q attendu dans %q", c.mib, c.want, m.calls)
		}
	}
	for _, args := range [][]string{{"set", "debian", "1024"}, {"set", "root", "1024"}, {"set", "example", "100"}, {"set", "example", "-1"}, {"set", "example", "01024"},
		{"set", "example", "1024x"}, {"set", "example", "99999999"}, {"set", "example"}, {"set", "exa\nmple", "1024"}} {
		m.calls = nil
		if code, err := h.Quota(args, &bytes.Buffer{}, &bytes.Buffer{}); code != CodeRefused || err == nil {
			t.Errorf("%q : code %d, %v", args, code, err)
		}
		for _, c := range m.calls {
			if strings.HasPrefix(c, "setquota") {
				t.Errorf("%q : setquota lancé", args)
			}
		}
	}
}

func TestHardLimitMiB(t *testing.T) {
	for soft, want := range map[int]int{0: 0, 256: 512, 2560: 2816, 3000: 3300, 100000: 110000} {
		if got := HardLimitMiB(soft); got != want {
			t.Errorf("%d : %d, %d attendu", soft, got, want)
		}
	}
}

// G-303 : usage des seuls comptes des sites ; quotas inactifs : « inactive ».
func TestQuotaReport(t *testing.T) {
	m, h := quotaSetHost(t)
	var out bytes.Buffer
	if code, err := h.Quota([]string{"report"}, &out, &bytes.Buffer{}); code != 0 || err != nil || out.String() != "inactive\n" {
		t.Fatalf("inactifs : code %d, %v, %q", code, err, out.String())
	}
	m.mounted, m.on = true, true
	m.writeFstab(strings.Replace(quotaFstabSample, "x-systemd.growfs", "x-systemd.growfs,usrjquota=aquota.user,jqfmt=vfsv1", 1))
	out.Reset()
	if code, err := h.Quota([]string{"report"}, &out, &bytes.Buffer{}); code != 0 || err != nil || out.String() != "example 326292 262144 524288 1796494634\n" {
		t.Fatalf("actifs : code %d, %v, %q", code, err, out.String())
	}
}
