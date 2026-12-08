package system

import (
	"bytes"
	"strings"
	"testing"
)

const (
	testAgeIdentity  = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
	testAgeRecipient = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
)

// Commandes de la restauration et du chiffrement (G-067) : forme exacte, refus des valeurs
// invalides, clé privée jamais en argument.
func TestRcloneRestoreCommands(t *testing.T) {
	c, err := RcloneFetch("shop", "my-bucket/backups/2026-11-14/04.15/home/shop/backup.tar.age", "", []byte(testAgeIdentity))
	if err != nil {
		t.Fatal(err)
	}
	if c.Program != ProgRclone || c.As != AsRoot || strings.Join(c.Args, " ") != "fetch shop my-bucket/backups/2026-11-14/04.15/home/shop/backup.tar.age - age" ||
		string(c.Stdin) != testAgeIdentity+"\n" || c.Timeout != RcloneLongTimeout {
		t.Fatalf("%+v", c)
	}
	if c, err := RcloneFetch("shop", "/b/2026-11-14/04.15/home/shop/backup.tar", "a@b.test", nil); err != nil || c.Args[4] != "plain" || c.Args[3] != "a@b.test" || c.Stdin != nil {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []struct {
		user, src string
		id        []byte
	}{
		{"root", "/b/home/root/backup.tar", nil},
		{"shop", "/b/home/other/backup.tar", nil},
		{"shop", "/b/x/../home/shop/backup.tar", nil},
		{"shop", "/b/home/shop/backup.tar.gz", nil},
		{"shop", "/b/home/shop/backup.tar.age", nil},
		{"shop", "/b/home/shop/backup.tar.age", []byte("AGE-SECRET-KEY-1x")},
		{"shop", "/b/home/shop/backup.tar.age", []byte(testAgeIdentity + "\n--extra")},
		{"shop", "/b/home/shop/backup.tar", []byte(testAgeIdentity)},
	} {
		if _, err := RcloneFetch(bad.user, bad.src, "", bad.id); err == nil {
			t.Errorf("%+v accepté", bad)
		}
	}

	if c, err := RcloneCatalog("/backups/", ""); err != nil || strings.Join(c.Args, " ") != "catalog /backups/ -" || c.As != AsRoot {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := RcloneCatalog("../x", ""); err == nil {
		t.Error("chemin avec .. accepté")
	}

	if c, err := RcloneHostKey("2001:db8::1", 2222); err != nil || strings.Join(c.Args, " ") != "hostkey 2001:db8::1 2222" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, h := range []string{"-oProxyCommand=id", "a b", "", "x;id"} {
		if _, err := RcloneHostKey(h, 22); err == nil {
			t.Errorf("hôte %q accepté", h)
		}
	}
	if _, err := RcloneHostKey("backup.test", 0); err == nil {
		t.Error("port 0 accepté")
	}

	if c, err := RestoreFilesSwap("shop"); err != nil || c.As != "shop" || c.Program != ProgRestoreFiles || strings.Join(c.Args, " ") != "swap shop" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := RestoreFilesSwap("root"); err == nil {
		t.Error("root accepté")
	}
	if !UserPrograms()[ProgRestoreFiles] || RootPrograms()[ProgRestoreFiles] {
		t.Error("w3panel-restore-files : utilisateur de site seulement")
	}

	c, err = RcloneSite("shop", "shop.test", "/b/d/", "", testAgeRecipient, []string{"htdocs/cache"}, []byte(`{"a":1}`), []byte("vhost"))
	if err != nil || strings.Join(c.Args, " ") != "site shop shop.test /b/d/ - "+testAgeRecipient+" htdocs/cache" {
		t.Fatalf("%+v %v", c, err)
	}
	// LP-AUDIT-186 : description du site sur l'entrée standard, jamais dans le dossier du client.
	if string(c.Stdin) != "7\n{\"a\":1}vhost" {
		t.Fatalf("entrée standard : %q", c.Stdin)
	}
	if _, err := RcloneSite("shop", "shop.test", "/b/d/", "", "", nil, make([]byte, 1<<20+1), nil); err == nil {
		t.Error("description de plus de 1 Mio acceptée")
	}
	if c, err := RcloneSite("shop", "shop.test", "/b/d/", "", "", nil, nil, nil); err != nil || strings.Join(c.Args, " ") != "site shop shop.test /b/d/ - -" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, r := range []string{"age1x", testAgeIdentity, "-r", testAgeRecipient + " x"} {
		if _, err := RcloneSite("shop", "shop.test", "/b/d/", "", r, nil, nil, nil); err == nil {
			t.Errorf("clé publique %q acceptée", r)
		}
	}
	if bytes.Contains([]byte(strings.Join(c.Args, " ")), []byte("AGE-SECRET")) {
		t.Fatal("clé privée en argument")
	}
}

// API des sauvegardes : download (sortie en flux) et delete, archive de ce compte seulement.
func TestRcloneDownloadDeleteCommands(t *testing.T) {
	var out bytes.Buffer
	src := "my-bucket/backups/2026-11-14/04.15/home/shop/backup.tar.age"
	c, err := RcloneDownload("shop", src, "a@b.test", &out)
	if err != nil || c.Program != ProgRclone || c.As != AsRoot || strings.Join(c.Args, " ") != "download shop "+src+" a@b.test" ||
		c.Output != &out || c.Timeout != RcloneDownloadTimeout || c.Stdin != nil {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := RcloneDownload("shop", src, "", nil); err == nil {
		t.Error("téléchargement sans sortie accepté")
	}
	if c, err := RcloneDelete("shop", "/b/2026-11-14/04.15/home/shop/backup.tar", ""); err != nil || strings.Join(c.Args, " ") != "delete shop /b/2026-11-14/04.15/home/shop/backup.tar -" || c.Output != nil {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range [][2]string{
		{"root", "/b/2026-11-14/04.15/home/root/backup.tar"},
		{"shop", "/b/2026-11-14/04.15/home/other/backup.tar"},
		{"shop", "/b/2026-11-14/04.15/home/shop/../other/backup.tar"},
		{"shop", "/b/2026-11-14/04.15/home/shop/backup.tar.gz"},
		{"shop", "/b/home/shop/backup.tar"},
		{"shop", "/b/2026-11-14"},
		{"shop", "/etc/shadow"},
	} {
		if _, err := RcloneDownload(bad[0], bad[1], "", &out); err == nil {
			t.Errorf("download %q accepté", bad)
		}
		if _, err := RcloneDelete(bad[0], bad[1], ""); err == nil {
			t.Errorf("delete %q accepté", bad)
		}
	}
}

// Sortie en flux : Exec envoie la sortie standard à Output, sans la garder.
func TestExecOutputStream(t *testing.T) {
	var out bytes.Buffer
	e := &Exec{UserPrograms: map[string]bool{"/usr/bin/printf": true}}
	res, err := e.Run(t.Context(), Cmd{Name: "printf", Program: "/usr/bin/printf", Args: []string{"flux"}, Timeout: 5e9, Output: &out})
	if err != nil || out.String() != "flux" || len(res.Stdout) != 0 {
		t.Fatalf("%q %q %v", out.String(), res.Stdout, err)
	}
}
