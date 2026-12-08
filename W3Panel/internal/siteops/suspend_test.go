package siteops

import (
	"database/sql"
	"strings"
	"testing"

	"w3panel/internal/site"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
)

// written : contenu du dernier vhost écrit par les commandes simulées.
func written(t *testing.T, f fixture) string {
	t.Helper()
	for i := len(f.fake.Calls) - 1; i >= 0; i-- {
		if strings.HasPrefix(f.fake.Calls[i].Name, "écriture de") {
			return string(f.fake.Calls[i].Stdin)
		}
	}
	t.Fatalf("aucun vhost écrit : %v", f.fake.Names())
	return ""
}

func suspendedState(t *testing.T, f fixture) (at, by sql.NullString) {
	t.Helper()
	if err := f.ops.DB.QueryRow(`SELECT suspended_at || '', suspended_by FROM site WHERE id = ?`, f.site.ID).Scan(&at, &by); err != nil {
		t.Fatal(err)
	}
	return at, by
}

// Contrat (G-412) : suspendre réécrit le vhost avec le bloc 503 (nginx -t, rechargement) puis
// enregistre l'état ; recommencer ne fait rien ; toute réécriture du vhost d'un site suspendu,
// même par un site chargé avant la suspension, garde le bloc ; réactiver rend le vhost du site
// actif et efface l'état ; le modèle enregistré n'est jamais modifié.
func TestSuspendReactivate(t *testing.T) {
	f := setup(t, false)
	stale := *f.site // chargé avant la suspension
	template := f.site.VhostTemplate
	changed, err := f.ops.Suspend(ctx, f.site, "admin")
	if err != nil || !changed || !f.site.Suspended {
		t.Fatal(changed, err)
	}
	if names := strings.Join(f.fake.Names(), " | "); names != "écriture de www.example.com.conf | nginx -t | systemctl reload nginx" {
		t.Fatalf("commandes : %s", names)
	}
	suspended := written(t, f)
	if strings.Count(suspended, vhost.SuspendedBlock) != 1 {
		t.Fatalf("bloc 503 absent :\n%s", suspended)
	}
	if at, by := suspendedState(t, f); at.String != "2026-11-13 12:00:00" || by.String != "admin" {
		t.Fatalf("état : %v %v", at, by)
	}
	// Déjà suspendu : rien.
	f.fake.Calls = nil
	if changed, err := f.ops.Suspend(ctx, f.site, "other"); err != nil || changed || len(f.fake.Calls) != 0 {
		t.Fatal("suspension répétée", changed, err, f.fake.Names())
	}
	if _, by := suspendedState(t, f); by.String != "admin" {
		t.Fatal("auteur remplacé")
	}
	// Réécriture par un autre chemin, avec un site chargé avant la suspension.
	if _, err := f.ops.UpdateVhostTemplate(ctx, &stale, template+"# edited\n"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(written(t, f), vhost.SuspendedBlock) {
		t.Fatal("réécriture : suspension levée")
	}
	var stored string
	f.ops.DB.QueryRow(`SELECT vhost_template FROM site`).Scan(&stored)
	if strings.Contains(stored, "503") {
		t.Fatal("bloc 503 enregistré dans le modèle")
	}
	// Réactivation (site relu, comme le fait chaque requête du panneau).
	f.site, _ = site.Repo{DB: f.ops.DB}.ByID(ctx, f.site.ID)
	f.fake.Calls = nil
	if changed, err := f.ops.Reactivate(ctx, f.site); err != nil || !changed || f.site.Suspended {
		t.Fatal(changed, err)
	}
	if active := written(t, f); strings.Contains(active, "503") || !strings.Contains(active, "# edited") {
		t.Fatalf("vhost réactivé :\n%s", active)
	}
	if at, by := suspendedState(t, f); at.Valid || by.Valid {
		t.Fatalf("état non effacé : %v %v", at, by)
	}
	f.fake.Calls = nil
	if changed, err := f.ops.Reactivate(ctx, f.site); err != nil || changed || len(f.fake.Calls) != 0 {
		t.Fatal("réactivation répétée", changed, err)
	}
}

// Contrat : nginx -t refuse le vhost suspendu : ancien vhost remis, état inchangé.
func TestSuspendNginxFailure(t *testing.T) {
	f := setup(t, false)
	f.fake.Responses["nginx -t"] = system.FakeResponse{Err: &system.Error{Name: "nginx -t", Code: 1, Stderr: "invalid"}}
	if changed, err := f.ops.Suspend(ctx, f.site, "admin"); err == nil || changed || f.site.Suspended {
		t.Fatal("erreur attendue", changed, err)
	}
	if names := strings.Join(f.fake.Names(), " | "); names != "écriture de www.example.com.conf | nginx -t | écriture de www.example.com.conf" ||
		written(t, f) != "ancien vhost\n" {
		t.Fatalf("ancien vhost non remis : %s", names)
	}
	if at, _ := suspendedState(t, f); at.Valid {
		t.Fatal("état enregistré malgré l'échec")
	}
}

// Contrat : vhost suspendu en place mais enregistrement en échec : le vhost du site actif est
// remis (fichier et base ne divergent pas).
func TestSuspendDatabaseFailure(t *testing.T) {
	f := setup(t, false)
	f.fake.OnRun = func(c system.Cmd) {
		if c.Name == "systemctl reload nginx" {
			f.ops.DB.Exec(`CREATE TRIGGER IF NOT EXISTS w3panel_test_block BEFORE UPDATE ON site BEGIN SELECT RAISE(ABORT, 'base indisponible'); END`)
		}
	}
	if changed, err := f.ops.Suspend(ctx, f.site, "admin"); err == nil || changed || !strings.Contains(err.Error(), "base indisponible") {
		t.Fatal("erreur attendue", changed, err)
	}
	f.ops.DB.Exec(`DROP TRIGGER w3panel_test_block`)
	if last := written(t, f); strings.Contains(last, "503") {
		t.Fatalf("vhost suspendu laissé en place :\n%s", last)
	}
	if at, _ := suspendedState(t, f); at.Valid || f.site.Suspended {
		t.Fatal("état enregistré malgré l'échec")
	}
}
