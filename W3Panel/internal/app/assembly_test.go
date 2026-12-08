package app

import (
	"context"
	"io"
	"testing"

	"w3panel/internal/panel"
	"w3panel/internal/services"
	"w3panel/internal/store"
)

// Assemblage unique (G-211, AG-61) : le panneau reçoit les services de services.Build, les
// mêmes que l'API et wpanelctl, et non plus une copie construite à la main ou les replis
// des tests (pare-feu sans port du panneau, ACME-DNS sans chiffrement, certificats sans
// DNS-01 automatique).
func TestPanelUsesServicesBuild(t *testing.T) {
	f := newFixture(t)
	f.cfg.Server.Listen = "0.0.0.0:8443"
	db, err := store.Open(context.Background(), store.Options{Path: f.cfg.Database.Path})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	appSecret, err := f.cfg.LoadSecret()
	if err != nil {
		t.Fatal(err)
	}
	log := NewLogger(f.cfg.Log, io.Discard)
	svc := services.Build(f.cfg, db, NewRunner(f.cfg, log), appSecret, log)
	p := &panel.Panel{}
	useServices(p, svc)

	if p.Firewall == nil || p.Firewall != svc.Firewall || p.Firewall.PanelPort != 8443 || p.Firewall.CloudflareRanges == nil {
		t.Fatalf("pare-feu : %+v", p.Firewall)
	}
	if p.Cloudflare != svc.Cloudflare || p.Cloudflare.AfterUpdate == nil {
		t.Fatal("plages de Cloudflare non liées au pare-feu (G-107)")
	}
	if p.ACMEDNS == nil || p.ACMEDNS != svc.ACMEDNS || p.ACMEDNS.Cipher == nil {
		t.Fatal("ACME-DNS absent ou sans chiffrement")
	}
	if p.Certs != svc.Certs || p.Certs.AutoDNS == nil {
		t.Fatal("certificats sans DNS-01 automatique")
	}
	if p.RemoteBackup != svc.RemoteBackup || p.RemoteBackup.Cipher == nil {
		t.Fatal("sauvegarde distante sans chiffrement des secrets (G-205)")
	}
	if p.Databases != svc.Databases || p.Databases == nil || p.Host != svc.Host || p.Cloud != svc.Cloud || len(p.CloudSpecs) == 0 {
		t.Fatal("bases, hébergeur ou instantanés absents")
	}
	if p.CustomDomain == nil || p.CustomDomain != svc.CustomDomain || p.CustomDomain.PanelPort != 8443 {
		t.Fatalf("domaine du panneau : %+v", p.CustomDomain)
	}
}
