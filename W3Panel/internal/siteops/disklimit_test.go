package siteops

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// quotaArgs : arguments des commandes « w3panel-root quota set » reçues.
func quotaArgs(f fixture) []string {
	var out []string
	for _, c := range f.fake.Snapshot() {
		if len(c.Args) > 1 && c.Args[0] == "quota" && c.Args[1] == "set" {
			out = append(out, strings.Join(c.Args, " "))
		}
	}
	return out
}

// G-301 : seuil de disque enregistré avec les autres limites, posé seulement s'il change ;
// hors bornes refusé ; retour au défaut et défaut changé posent le nouveau seuil.
func TestDiskLimit(t *testing.T) {
	f := setup(t, false)
	if err := f.ops.SetSiteLimits(ctx, f.site, Limits{MemoryMiB: 1024, CPUPercent: 100, Tasks: 200, DiskMiB: 10240}); err != nil {
		t.Fatal(err)
	}
	if l, _ := f.ops.SiteLimits(ctx, f.site.ID); l.DiskMiB != 10240 || l.HardDiskMiB() != 11264 {
		t.Fatalf("enregistré : %+v", l)
	}
	if got := quotaArgs(f); !slices.Equal(got, []string{"quota set example 10240"}) {
		t.Fatalf("seuil posé : %q", got)
	}
	// Mémoire seule changée : seuil de disque pas reposé.
	f.fake.Calls = nil
	f.ops.SetSiteLimits(ctx, f.site, Limits{MemoryMiB: 2048, CPUPercent: 100, Tasks: 200, DiskMiB: 10240})
	if got := quotaArgs(f); len(got) != 0 {
		t.Fatalf("seuil reposé sans changement : %q", got)
	}
	// Hors bornes : rien.
	for _, d := range []int{-1, 100, MaxDiskMiB + 1} {
		f.fake.Calls = nil
		if err := f.ops.SetSiteLimits(ctx, f.site, Limits{MemoryMiB: 1024, CPUPercent: 100, Tasks: 200, DiskMiB: d}); !errors.Is(err, ErrLimits) || len(f.fake.Calls) != 0 {
			t.Fatalf("%d : %v %q", d, err, f.fake.Names())
		}
	}
	// Retour au défaut (illimité) : seuil retiré.
	f.fake.Calls = nil
	if _, err := f.ops.ResetSiteLimits(ctx, f.site); err != nil {
		t.Fatal(err)
	}
	if got := quotaArgs(f); !slices.Equal(got, []string{"quota set example 0"}) {
		t.Fatalf("retour au défaut : %q", got)
	}
	// Défaut changé : posé au site qui le suit ; inchangé ensuite : pas reposé.
	f.fake.Calls = nil
	if _, err := f.ops.SetDefaultLimits(ctx, Limits{MemoryMiB: 1024, CPUPercent: 100, Tasks: 200, DiskMiB: 2048}); err != nil {
		t.Fatal(err)
	}
	if l, _ := f.ops.DefaultLimits(ctx); l.DiskMiB != 2048 {
		t.Fatalf("défaut : %+v", l)
	}
	if got := quotaArgs(f); !slices.Equal(got, []string{"quota set example 2048"}) {
		t.Fatalf("défaut posé : %q", got)
	}
	f.fake.Calls = nil
	f.ops.SetDefaultLimits(ctx, Limits{MemoryMiB: 768, CPUPercent: 100, Tasks: 200, DiskMiB: 2048})
	if got := quotaArgs(f); len(got) != 0 {
		t.Fatalf("défaut reposé sans changement : %q", got)
	}
	// Après l'activation des quotas : tous les sites limités.
	f.fake.Calls = nil
	applied, err := f.ops.ApplyDiskQuotas(ctx)
	if err != nil || !slices.Equal(applied, []string{"www.example.com"}) || !slices.Equal(quotaArgs(f), []string{"quota set example 2048"}) {
		t.Fatalf("réapplication : %q %v %q", applied, err, quotaArgs(f))
	}
	// Remise en état des pools : seuil reposé.
	f.fake.Calls = nil
	if _, err := f.ops.SyncPools(ctx); err != nil {
		t.Fatal(err)
	}
	if got := quotaArgs(f); !slices.Equal(got, []string{"quota set example 2048"}) {
		t.Fatalf("remise en état : %q", got)
	}
}

// Suppression d'un site limité : seuil remis à zéro avant la suppression du compte ; site
// illimité : aucune commande de quota.
func TestDeleteSiteResetsDiskQuota(t *testing.T) {
	f := setup(t, false)
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got := quotaArgs(f); len(got) != 0 {
		t.Fatalf("site illimité : %q", got)
	}

	f = setup(t, false)
	f.ops.SetSiteLimits(ctx, f.site, Limits{MemoryMiB: 1024, CPUPercent: 100, Tasks: 200, DiskMiB: 4096})
	f.fake.Calls = nil
	if err := f.ops.DeleteSite(ctx, f.site, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	names := f.fake.Names()
	q, del := slices.Index(names, "quota de example"), slices.IndexFunc(f.fake.Snapshot(), func(c system.Cmd) bool { return strings.HasPrefix(strings.Join(c.Args, " "), "account delete") })
	if q < 0 || del < 0 || q > del || !slices.Equal(quotaArgs(f), []string{"quota set example 0"}) {
		t.Fatalf("seuil non remis à zéro avant la suppression du compte : %q", names)
	}
}
