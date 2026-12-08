package siteops

import (
	"errors"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// G-387 : Node.js d'un site PHP. Version choisie : nvm copié au besoin puis version installée,
// sous le compte du site, version et copie de nvm en arguments séparés ; même valeur : rien ;
// « aucune » : ~/.nvm supprimé sous le compte du site ; version hors liste : refus sans rien
// lancer ; échec de nvm : base inchangée.
func TestUpdatePHPNodejs(t *testing.T) {
	f := setup(t, false)
	version := func() string {
		var v string
		f.ops.DB.QueryRow(`SELECT nodejs_version FROM php_settings WHERE site_id = ?`, f.site.ID).Scan(&v)
		return v
	}
	if err := f.ops.UpdatePHPNodejs(ctx, f.site, "/usr/share/w3panel/resources", "", "22"); err != nil {
		t.Fatal(err)
	}
	if len(f.fake.Calls) != 1 {
		t.Fatalf("appels : %+v", f.fake.Calls)
	}
	c := f.fake.Calls[0]
	if c.Program != system.ProgBash || c.As != "example" || len(c.Args) != 5 || c.Args[1] != PHPNvmScript ||
		c.Args[3] != "22" || c.Args[4] != "/usr/share/w3panel/resources/etc/skel/nvm" || strings.Contains(c.Args[1], "22") {
		t.Fatalf("nvm : %+v", c)
	}
	if version() != "22" {
		t.Fatalf("base : %q", version())
	}
	// Même valeur : rien n'est lancé.
	f.fake.Calls = nil
	if err := f.ops.UpdatePHPNodejs(ctx, f.site, "/r", "22", "22"); err != nil || len(f.fake.Calls) != 0 {
		t.Fatalf("sans changement : %v %+v", err, f.fake.Calls)
	}
	// Aucune : ~/.nvm supprimé sous le compte du site, jamais en root.
	if err := f.ops.UpdatePHPNodejs(ctx, f.site, "/r", "22", ""); err != nil {
		t.Fatal(err)
	}
	c = f.fake.Calls[0]
	if c.Program != system.ProgRm || c.As != "example" || c.Args[len(c.Args)-1] != "/home/example/.nvm" {
		t.Fatalf("suppression : %+v", c)
	}
	if version() != "" {
		t.Fatalf("base après suppression : %q", version())
	}
	// Version hors liste : refus, rien lancé.
	f.fake.Calls = nil
	if err := f.ops.UpdatePHPNodejs(ctx, f.site, "/r", "", "21; rm -rf ~"); !errors.Is(err, ErrNodejsVersion) || len(f.fake.Calls) != 0 {
		t.Fatalf("version hors liste : %v %+v", err, f.fake.Calls)
	}
	// Échec de nvm : base inchangée.
	f.fake.Responses["nvm install"] = system.FakeResponse{Err: errors.New("téléchargement impossible")}
	if err := f.ops.UpdatePHPNodejs(ctx, f.site, "/r", "", "24"); err == nil || version() != "" {
		t.Fatalf("échec de nvm : %v, base %q", err, version())
	}
}
