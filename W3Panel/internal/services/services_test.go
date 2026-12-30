package services

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"w3panel/internal/config"
	"w3panel/internal/sitecreate"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

func build(t *testing.T, secretValue []byte, mutate func(*config.Config)) (*Services, *config.Config) {
	t.Helper()
	cfg := config.Default()
	dir := t.TempDir()
	cfg.Database.Path = filepath.Join(dir, "db.sq3")
	cfg.Server.Listen = "0.0.0.0:8443"
	if mutate != nil {
		mutate(&cfg)
	}
	db, err := store.Open(context.Background(), store.Options{Path: cfg.Database.Path, Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return Build(&cfg, db, &system.Fake{}, secretValue, slog.New(slog.NewTextHandler(io.Discard, nil))), &cfg
}

// Assemblage commun au panneau, à l'API et à wpanelctl (AG-65, lot 19 ; G-211) : avec le
// secret, tout ce qui déchiffre est présent et relié (DNS-01 automatique, crochet de
// suppression d'ACME-DNS, secrets chiffrés de la sauvegarde distante) ; pare-feu sur le port du
// panneau et resynchronisé par Cloudflare ; verrous à côté de la base.
func TestBuildWithSecret(t *testing.T) {
	s, cfg := build(t, []byte("def000test"), nil)
	if s.Databases == nil || s.Databases.Cipher == nil || s.Backup.Databases != s.Databases || s.Dumps.Databases != s.Databases {
		t.Fatal("bases sans chiffrement ou non partagées")
	}
	// Clés des certificats chiffrées en base : création des sites, émission, reconstruction.
	if s.Ops.Cipher == nil || s.Certs.Cipher == nil {
		t.Fatal("clés des certificats sans chiffrement")
	}
	if s.ACMEDNS == nil || s.ACMEDNS.Cipher == nil || s.Certs.AutoDNS == nil || len(s.Ops.OnDelete) != 3 {
		t.Fatalf("ACME-DNS : %+v, crochets %d", s.ACMEDNS, len(s.Ops.OnDelete))
	}
	if s.RemoteBackup.Cipher != s.Databases.Cipher || s.RemoteBackup.LockFile != filepath.Join(filepath.Dir(cfg.Database.Path), "remote-backup.lock") ||
		s.RemoteBackup.ImportDump == nil || s.RemoteBackup.DBBackup == nil || s.RemoteBackup.SiteDBBackup == nil {
		t.Fatalf("sauvegarde distante : %+v", s.RemoteBackup)
	}
	if s.Firewall.PanelPort != 8443 || s.Firewall.CloudflareRanges == nil || s.Cloudflare.AfterUpdate == nil {
		t.Fatalf("pare-feu : %+v", s.Firewall)
	}
	if s.Sites.LockFile != filepath.Join(filepath.Dir(cfg.Database.Path), sitecreate.LockFileName) || s.Sites.Ops != s.Ops {
		t.Fatalf("création de sites : %+v", s.Sites)
	}
	if s.SiteSecurity.Ops != s.Ops || s.SiteSecurity.Cloudflare != s.Cloudflare || s.WAF.Ops != s.Ops || s.PageCache.Ops != s.Ops {
		t.Fatal("services des sites sur d'autres opérations")
	}
	if s.CustomDomain == nil || s.CustomDomain.Certs != s.Certs || s.CustomDomain.PanelPort != 8443 {
		t.Fatalf("domaine du panneau : %+v", s.CustomDomain)
	}
	if s.Host == nil || s.SiteUsers == nil || s.CronJobs == nil || s.Cloud == nil || len(s.CloudSpecs) == 0 {
		t.Fatal("service absent")
	}
}

// Sans secret (wpanelctl lisible par tous ses appelants) : rien de ce qui déchiffre, et rien
// de relié à un service absent (restent les crochets du cache de pages et du Staging) ; le reste fonctionne. HTTP clair ou sans certificat du domaine
// personnalisé : pas de domaine du panneau.
func TestBuildWithoutSecret(t *testing.T) {
	s, _ := build(t, nil, func(c *config.Config) { c.Server.PlainHTTP = config.PlainHTTPDev })
	if s.Databases != nil || s.ACMEDNS != nil || s.Certs.AutoDNS != nil || len(s.Ops.OnDelete) != 2 || s.RemoteBackup.Cipher != nil {
		t.Fatal("service de déchiffrement construit sans secret")
	}
	if s.Certs == nil || s.Firewall == nil || s.Sites == nil || s.CustomDomain != nil {
		t.Fatal("assemblage incomplet sans secret")
	}
	s, _ = build(t, []byte("def000test"), func(c *config.Config) {
		c.Server.TLS.CustomDomainCertFile, c.Server.TLS.CustomDomainKeyFile = "", ""
	})
	if s.CustomDomain != nil {
		t.Fatal("domaine du panneau sans certificat")
	}
}

func TestListenPort(t *testing.T) {
	for in, want := range map[string]int{"0.0.0.0:8443": 8443, ":8444": 8444, "[::1]:9000": 9000, "8443": 0, "host:abc": 0, "": 0} {
		if got := ListenPort(in); got != want {
			t.Fatalf("%q : %d", in, got)
		}
	}
}
