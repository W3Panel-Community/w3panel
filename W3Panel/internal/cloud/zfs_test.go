package cloud

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/system"
)

func writeMounts(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// Dataset de /home : montage le plus long qui le contient ; ext4 ou absence : indisponible.
func TestHomeDataset(t *testing.T) {
	for _, c := range []struct {
		name, mounts, want string
		ok                 bool
	}{
		{"home zfs", "rpool/ROOT/debian / zfs rw 0 0\nrpool/home /home zfs rw 0 0\n", "rpool/home", true},
		{"racine zfs", "rpool/ROOT/debian / zfs rw 0 0\nproc /proc proc rw 0 0\n", "rpool/ROOT/debian", true},
		{"ext4", "/dev/sda1 / ext4 rw 0 0\n", "", false},
		{"home ext4 sur racine zfs", "rpool/ROOT/debian / zfs rw 0 0\n/dev/sdb1 /home ext4 rw 0 0\n", "", false},
		{"/homework ne compte pas", "/dev/sda1 / ext4 rw 0 0\ntank/w /homework zfs rw 0 0\n", "", false},
		{"échappement", "tank/my\\040home /home zfs rw 0 0\n", "tank/my home", true},
		{"dernier montage gagne", "tank/a /home zfs rw 0 0\n/dev/sdc1 /home ext4 rw 0 0\n", "", false},
	} {
		got, ok := HomeDataset(writeMounts(t, c.mounts), "/home")
		if got != c.want || ok != c.ok {
			t.Errorf("%s : %q %v", c.name, got, ok)
		}
	}
	if _, ok := HomeDataset(filepath.Join(t.TempDir(), "absent"), "/home"); ok {
		t.Fatal("fichier absent : disponible")
	}
}

// Fournisseur ZFS : liste lue par w3panel-zfs, noms préfixés, seuls les instantanés
// « w3panel-… » supprimables, rotation limitée aux automatiques.
func TestZFSProvider(t *testing.T) {
	now := time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC)
	list := "rpool/home@w3panel-auto-20261101-000000\t1761955200\t1048576\n" +
		"rpool/home@w3panel-manuel\t1762992000\t0\n" +
		"rpool/home@zfs-auto-snap_daily\t1763000000\t5368709120\n" +
		"ligne invalide\n"
	f := &system.Fake{Responses: map[string]system.FakeResponse{"zfs list": {Result: system.Result{Stdout: []byte(list)}}}}
	z := &ZFS{Run: f, Now: func() time.Time { return now }}
	snaps, err := z.Snapshots(ctx)
	if err != nil || len(snaps) != 3 {
		t.Fatalf("%+v %v", snaps, err)
	}
	if snaps[0].ID != "zfs-auto-snap_daily" || !snaps[0].DeleteProtected || snaps[0].Size != "5 GB" || snaps[2].Size != "1 MB" || snaps[1].DeleteProtected {
		t.Fatalf("liste : %+v", snaps)
	}
	if n, _ := z.DefaultName(ctx); n != "w3panel-20261114-100000" {
		t.Fatal(n)
	}
	if n, err := z.Create(ctx, "avant-maj", false); err != nil || n != "w3panel-avant-maj" {
		t.Fatal(n, err)
	}
	if n, err := z.Create(ctx, "", true); err != nil || n != "w3panel-auto-20261114-100000" {
		t.Fatal(n, err)
	}
	if _, err := z.Create(ctx, "nom; rm -rf /", false); err == nil {
		t.Fatal("nom invalide accepté")
	}
	if s, err := z.Delete(ctx, "zfs-auto-snap_daily"); s != nil || err != nil {
		t.Fatal("instantané tiers supprimé")
	}
	if s, err := z.Delete(ctx, "w3panel-manuel"); s == nil || err != nil {
		t.Fatal("suppression", err)
	}
	if err := z.Clean(ctx, now.AddDate(0, 0, -7)); err != nil {
		t.Fatal(err)
	}
	var mods []string
	for _, c := range f.Snapshot() {
		if c.Program != system.ProgZFS || c.As != system.AsRoot {
			t.Fatalf("commande : %+v", c)
		}
		if c.Args[0] != "list" {
			mods = append(mods, strings.Join(c.Args, " "))
		}
	}
	want := "create w3panel-avant-maj,create w3panel-auto-20261114-100000,destroy w3panel-manuel,destroy w3panel-auto-20261101-000000"
	if strings.Join(mods, ",") != want {
		t.Fatalf("commandes :\n%s\nattendu :\n%s", strings.Join(mods, ","), want)
	}
}

// Tâche planifiée : rien si /home n'est pas sur ZFS ; sinon création puis rotation.
func TestZFSRunAutomatic(t *testing.T) {
	s, _ := serviceFixture(t)
	f := &system.Fake{}
	s.Run = f
	sp := SpecFor(Specs(time.Now), ZFSCloud)
	if sp == nil || !sp.Local() || len(sp.Creds) != 0 {
		t.Fatal("spec ZFS")
	}
	if err := s.SaveAutomatic(ctx, sp, true, 6, 7); err != nil {
		t.Fatal(err)
	}
	sp.Dataset = func() (string, bool) { return "", false }
	if err := s.RunAutomatic(ctx, sp, 6); err != nil || len(f.Snapshot()) != 0 {
		t.Fatalf("ext4 : %v %d", err, len(f.Snapshot()))
	}
	sp.Dataset = func() (string, bool) { return "rpool/home", true }
	if err := s.RunAutomatic(ctx, sp, 3); err != nil || len(f.Snapshot()) != 0 {
		t.Fatal("autre fréquence : exécutée")
	}
	if err := s.RunAutomatic(ctx, sp, 6); err != nil {
		t.Fatal(err)
	}
	calls := f.Snapshot()
	if len(calls) != 2 || calls[0].Args[0] != "create" || !strings.HasPrefix(calls[0].Args[1], ZFSAutoPrefix) || calls[1].Args[0] != "list" {
		t.Fatalf("%+v", calls)
	}
}
