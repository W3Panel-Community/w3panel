package databases

import (
	"testing"

	"context"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/sqlserver"
)

// Deux familles de moteurs (G-052) : un serveur actif par famille ; une base PostgreSQL est
// créée sur le serveur PostgreSQL actif, avec son moteur (donc son pilote) ; les bases
// MySQL restent sur le serveur MySQL.
func TestEngineFamilies(t *testing.T) {
	s, fa, seen := setup(t)
	var probed []string
	s.Probe = func(_ context.Context, sv mysqladmin.Server) (string, string, error) {
		probed = append(probed, sv.Engine)
		if sv.Family() == sqlserver.FamilyPostgreSQL {
			return sqlserver.EnginePostgreSQL, "18.4", nil
		}
		return sqlserver.EngineMariaDB, "11.8", nil
	}
	// Même hôte et même utilisateur que le serveur MySQL, port différent : accepté.
	v, pg, err := s.SaveServer(ctx, 0, ServerInput{Engine: sqlserver.FamilyPostgreSQL, Host: "127.0.0.1", Port: "5432", User: "root", Password: "pg-pass"})
	if err != nil || len(v) != 0 || pg.Engine != sqlserver.EnginePostgreSQL || pg.Version != "18.4" {
		t.Fatalf("serveur PostgreSQL : %v %+v %v", v, pg, err)
	}
	if len(probed) != 1 || probed[0] != sqlserver.EnginePostgreSQL {
		t.Fatalf("connexion d'essai avec le pilote PostgreSQL attendue : %v", probed)
	}
	// Même hôte, port et utilisateur : refusé.
	if v, _, _ := s.SaveServer(ctx, 0, ServerInput{Engine: sqlserver.FamilyPostgreSQL, Host: "127.0.0.1", Port: "5432", User: "root", Password: "x"}); v["host"][0] != MsgExists {
		t.Fatalf("doublon (hôte, port, utilisateur) : %v", v)
	}
	if v, _, _ := s.SaveServer(ctx, 0, ServerInput{Engine: "oracle", Host: "127.0.0.2", Port: "1521", User: "u", Password: "x"}); len(v["engine"]) == 0 {
		t.Fatalf("moteur inconnu accepté : %v", v)
	}
	// Activation du serveur PostgreSQL : le serveur MySQL reste actif.
	old, next, err := s.SetActiveServer(ctx, pg.ID)
	if err != nil || next == nil || old != nil {
		t.Fatalf("activation : %+v %+v %v", old, next, err)
	}
	my, err := s.ActiveServer(ctx)
	if err != nil || my.Engine != sqlserver.EngineMySQL {
		t.Fatalf("serveur MySQL actif : %+v %v", my, err)
	}
	p, err := s.ActiveServerFor(ctx, sqlserver.FamilyPostgreSQL)
	if err != nil || p.ID != pg.ID || p.Password != "pg-pass" || p.Port != 5432 {
		t.Fatalf("serveur PostgreSQL actif : %+v %v", p, err)
	}
	// Base PostgreSQL : ouverte avec le moteur PostgreSQL, rattachée à son serveur.
	if v, err := s.AddDatabaseOn(ctx, sqlserver.FamilyPostgreSQL, 1, "shoppg", "shoppu", "secret123456"); err != nil || len(v) != 0 {
		t.Fatalf("base PostgreSQL : %v %v", v, err)
	}
	if seen.Engine != sqlserver.EnginePostgreSQL || seen.Port != 5432 {
		t.Fatalf("pilote : %+v", *seen)
	}
	var serverID int64
	s.DB.QueryRow(`SELECT database_server_id FROM "database" WHERE name = 'shoppg'`).Scan(&serverID)
	if serverID != pg.ID {
		t.Fatalf("base rattachée au serveur %d, attendu %d", serverID, pg.ID)
	}
	// Base MySQL : toujours sur le serveur MySQL.
	if v, err := s.AddDatabase(ctx, 1, "shopmy", "shopmu", "secret123456"); err != nil || len(v) != 0 {
		t.Fatalf("base MySQL : %v %v", v, err)
	}
	if seen.Engine != sqlserver.EngineMySQL || seen.Port != 3306 {
		t.Fatalf("pilote : %+v", *seen)
	}
	// Suppression : chaque base sur son serveur ; l'utilisateur supprimé avec sa base.
	fa.ops = nil
	if err := s.DeleteDatabase(ctx, 1, "shoppg"); err != nil || seen.Engine != sqlserver.EnginePostgreSQL {
		t.Fatalf("suppression : %v %+v", err, *seen)
	}
	if v, _ := s.AddDatabaseOn(ctx, "oracle", 1, "x-db", "x-user", "secret123456"); len(v["engine"]) == 0 {
		t.Fatalf("famille inconnue acceptée : %v", v)
	}
}
