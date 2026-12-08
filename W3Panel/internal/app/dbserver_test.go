package app

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"w3panel/internal/mysqladmin"
	"w3panel/internal/secret"
	"w3panel/internal/store"
)

// TestDBRegisterServer : le MariaDB local est enregistré chiffré, actif et par défaut ; le
// mot de passe vient de l'entrée standard ; une relance ne change rien ; un mot de passe
// refusé par le serveur ne crée rien.
func TestDBRegisterServer(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	var probed []mysqladmin.Server
	probe := func(_ context.Context, s mysqladmin.Server) (string, string, error) {
		probed = append(probed, s)
		if s.Password != "Secret-42" {
			return "", "", context.DeadlineExceeded
		}
		return "MariaDB", "11.8.9", nil
	}
	var out, errw bytes.Buffer
	if code := DBRegisterServer(ctx, f.cfg, []string{"--user", "w3panel", "--check"}, strings.NewReader(""), &out, &errw, probe); code != 1 {
		t.Fatalf("--check avant enregistrement : %d", code)
	}
	if code := DBRegisterServer(ctx, f.cfg, []string{"--user", "w3panel"}, strings.NewReader("mauvais\n"), &out, &errw, probe); code != 1 || !strings.Contains(errw.String(), "host :") {
		t.Fatalf("mot de passe refusé : %d %q", code, errw.String())
	}
	out.Reset()
	if code := DBRegisterServer(ctx, f.cfg, []string{"--user", "w3panel"}, strings.NewReader("Secret-42\n"), &out, &errw, probe); code != 0 {
		t.Fatalf("enregistrement : %d %s", code, errw.String())
	}
	if last := probed[len(probed)-1]; last.Host != "127.0.0.1" || last.Port != 3306 || last.User != "w3panel" {
		t.Fatalf("connexion d'essai : %+v", last)
	}
	db, err := store.Open(ctx, store.Options{Path: f.cfg.Database.Path})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count, active, isDefault int
	var engine, version, enc string
	if err := db.QueryRow(`SELECT COUNT(*), MAX(is_active), MAX(is_default), MAX(engine), MAX(version), MAX(password) FROM database_server`).Scan(&count, &active, &isDefault, &engine, &version, &enc); err != nil {
		t.Fatal(err)
	}
	if count != 1 || active != 1 || isDefault != 1 || engine != "MariaDB" || version != "11.8.9" || strings.Contains(enc, "Secret-42") {
		t.Fatalf("serveur : %d %d %d %s %s", count, active, isDefault, engine, version)
	}
	appSecret, _ := f.cfg.LoadSecret()
	cipher, _ := secret.New(appSecret)
	if plain, err := cipher.Decrypt(enc); err != nil || plain != "Secret-42" {
		t.Fatalf("mot de passe déchiffré : %q %v", plain, err)
	}
	if code := DBRegisterServer(ctx, f.cfg, []string{"--user", "w3panel", "--check"}, strings.NewReader(""), &out, &errw, probe); code != 0 {
		t.Fatalf("--check après enregistrement : %d", code)
	}
	out.Reset()
	if code := DBRegisterServer(ctx, f.cfg, []string{"--user", "w3panel"}, strings.NewReader("autre\n"), &out, &errw, probe); code != 0 || !strings.Contains(out.String(), "déjà enregistré") {
		t.Fatalf("relance : %d %s", code, out.String())
	}
	if code := DBRegisterServer(ctx, f.cfg, nil, strings.NewReader(""), &out, &errw, probe); code != 2 {
		t.Fatalf("sans --user : %d", code)
	}
	// LP-AUDIT-181 : --update remplace le mot de passe de l'enregistrement existant (même
	// identifiant, connexion d'essai faite avec le nouveau mot de passe).
	var id0 int64
	db.QueryRow(`SELECT id FROM database_server`).Scan(&id0)
	probeNew := func(_ context.Context, s mysqladmin.Server) (string, string, error) {
		if s.Password != "Nouveau-77" {
			return "", "", context.DeadlineExceeded
		}
		return "MariaDB", "11.8.9", nil
	}
	if code := DBRegisterServer(ctx, f.cfg, []string{"--user", "w3panel", "--update"}, strings.NewReader("Nouveau-77\n"), &out, &errw, probeNew); code != 0 {
		t.Fatalf("--update : %d %s", code, errw.String())
	}
	var id1 int64
	db.QueryRow(`SELECT COUNT(*), MAX(id), MAX(password) FROM database_server`).Scan(&count, &id1, &enc)
	if plain, _ := cipher.Decrypt(enc); count != 1 || id1 != id0 || plain != "Nouveau-77" {
		t.Fatalf("--update : %d serveur(s), id %d (avant %d), mot de passe %q", count, id1, id0, plain)
	}
}

// TestDBPurgeEvents : les événements de plus de N jours sont supprimés, les autres gardés ;
// l'index sur la date existe après migration (audit AM-8).
func TestDBPurgeEvents(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: f.cfg.Database.Path})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	for _, when := range []time.Time{now.AddDate(0, 0, -400), now.AddDate(0, 0, -10)} {
		db.Exec(`INSERT INTO event (created_at, user_name, user_role, event_name) VALUES (?, 'admin', 'ROLE_ADMIN', 'LOGIN')`, store.FormatTime(when))
	}
	// LP-AUDIT-214 : notifications lues depuis plus de 90 jours ou vieilles de plus de N jours.
	for i, n := range []struct {
		days int
		read bool
	}{{100, true}, {100, false}, {400, false}, {10, true}} {
		when := store.FormatTime(now.AddDate(0, 0, -n.days))
		db.Exec(`INSERT INTO notification (created_at, updated_at, hash, severity, subject, message, is_read) VALUES (?, ?, ?, 2, 's', 'm', ?)`, when, when, fmt.Sprint(i), n.read)
	}
	var idx int
	db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'w3panel_idx_event_created_at'`).Scan(&idx)
	db.Close()
	if idx != 1 {
		t.Fatal("index sur event.created_at absent")
	}
	var out, errw bytes.Buffer
	if code := DBPurgeEvents(ctx, f.cfg, 365, now, &out, &errw); code != 0 || !strings.HasPrefix(out.String(), "1 événement") {
		t.Fatalf("%d %q %q", code, out.String(), errw.String())
	}
	if !strings.Contains(out.String(), "2 notification(s) supprimée(s)") {
		t.Fatalf("notifications : %q", out.String())
	}
	if code := DBPurgeEvents(ctx, f.cfg, 0, now, &out, &errw); code != 2 {
		t.Fatalf("durée nulle acceptée : %d", code)
	}
}
