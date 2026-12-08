package databases

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"

	"w3panel/internal/mysqladmin"
	"w3panel/internal/sqlserver"
	"w3panel/internal/store"
)

// Plafond de connexions simultanées des utilisateurs SQL des sites (ARC-17 de l'audit du
// 3 déc. 2026) : tous les sites partagent un seul serveur MySQL/MariaDB et ses max_connections
// (151 par défaut) ; sans plafond par utilisateur, un site attaqué ou en boucle les prenait toutes
// et les bases des autres sites ne répondaient plus. Le plafond est posé à la création de chaque
// utilisateur, réglé dans Paramètres > Resources et réappliqué à tous les utilisateurs existants
// quand il change et à chaque mise à jour du paquet (« wpanelctl database:users:connections »).
// PostgreSQL n'est pas concerné.

// ConfigMaxUserConnections : clé de la table config ; absente : mysqladmin.DefaultMaxUserConnections.
const ConfigMaxUserConnections = "database_max_user_connections"

// connectionLimiter : moteurs qui savent plafonner les connexions d'un utilisateur (MySQL/MariaDB).
type connectionLimiter interface {
	SetMaxUserConnections(n int)
	LimitUserConnections(ctx context.Context, user string, n int) error
}

// MaxUserConnections renvoie le plafond réglé (0 : sans plafond) ; valeur absente ou illisible :
// le défaut.
func (s *Service) MaxUserConnections(ctx context.Context) int {
	v, err := store.ConfigValue(ctx, s.DB, ConfigMaxUserConnections)
	if err != nil || strings.TrimSpace(v) == "" {
		return mysqladmin.DefaultMaxUserConnections
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 || n > mysqladmin.MaxUserConnectionsLimit {
		return mysqladmin.DefaultMaxUserConnections
	}
	return n
}

// SetMaxUserConnections enregistre le plafond (0 : sans plafond), puis l'applique à tous les
// utilisateurs existants ; renvoie le nombre d'utilisateurs mis à jour.
func (s *Service) SetMaxUserConnections(ctx context.Context, n int) (int, error) {
	if n < 0 || n > mysqladmin.MaxUserConnectionsLimit {
		return 0, fmt.Errorf("plafond de connexions hors des bornes (0 à %d) : %d", mysqladmin.MaxUserConnectionsLimit, n)
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`,
		ConfigMaxUserConnections, strconv.Itoa(n)); err != nil {
		return 0, err
	}
	return s.ApplyMaxUserConnections(ctx)
}

// ApplyMaxUserConnections pose le plafond réglé sur chaque utilisateur SQL des sites, serveur par
// serveur (MySQL/MariaDB seulement) ; un serveur injoignable n'arrête pas les autres : la première
// erreur est rendue après le tour complet.
func (s *Service) ApplyMaxUserConnections(ctx context.Context) (int, error) {
	n := s.MaxUserConnections(ctx)
	rows, err := s.DB.QueryContext(ctx, `SELECT d.database_server_id, u.user_name FROM database_user u
		JOIN "database" d ON d.id = u.database_id
		JOIN database_server sv ON sv.id = d.database_server_id
		WHERE sv.`+familyCondition(sqlserver.FamilyMySQL)+` ORDER BY d.database_server_id, u.user_name`)
	if err != nil {
		return 0, err
	}
	users := map[int64][]string{}
	var order []int64
	for rows.Next() {
		var id sql.NullInt64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return 0, err
		}
		if !id.Valid {
			continue
		}
		if _, ok := users[id.Int64]; !ok {
			order = append(order, id.Int64)
		}
		users[id.Int64] = append(users[id.Int64], name)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	done := 0
	var first error
	keep := func(err error) {
		if first == nil {
			first = err
		}
	}
	for _, id := range order {
		sv, err := s.server(ctx, `id = ?`, id)
		if err != nil {
			keep(fmt.Errorf("serveur SQL %d : %w", id, err))
			continue
		}
		a, err := s.admin(ctx, sv)
		if err != nil {
			keep(err)
			continue
		}
		l, ok := a.(connectionLimiter)
		if !ok {
			a.Close()
			continue
		}
		for _, u := range users[id] {
			if err := l.LimitUserConnections(ctx, u, n); err != nil {
				keep(fmt.Errorf("utilisateur %s : %w", u, err))
				continue
			}
			done++
		}
		a.Close()
	}
	return done, first
}
