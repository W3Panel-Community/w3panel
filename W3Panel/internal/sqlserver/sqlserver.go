// Package sqlserver décrit un serveur de bases de données des sites, quel que soit son
// moteur : MySQL ou MariaDB (internal/mysqladmin), PostgreSQL (internal/pgadmin). Décision
// G-052.
package sqlserver

import (
	"encoding/hex"
	"fmt"
	"time"
	"unicode/utf8"
)

// Moteurs, tels qu'enregistrés dans database_server.engine.
const (
	EngineMySQL      = "MySQL"
	EngineMariaDB    = "MariaDB"
	EnginePostgreSQL = "PostgreSQL"
)

// Familles de moteurs : un pilote par famille, et un serveur actif par famille (celui des
// nouvelles bases de ce moteur).
const (
	FamilyMySQL      = "mysql"
	FamilyPostgreSQL = "postgresql"
)

// Family renvoie la famille d'un moteur. Un moteur inconnu ou vide (serveurs enregistrés
// avant G-052) est de la famille MySQL.
func Family(engine string) string {
	if engine == EnginePostgreSQL {
		return FamilyPostgreSQL
	}
	return FamilyMySQL
}

// ValidFamily indique si la famille est connue.
func ValidFamily(f string) bool { return f == FamilyMySQL || f == FamilyPostgreSQL }

// DefaultPort : port par défaut d'une famille.
func DefaultPort(family string) int {
	if family == FamilyPostgreSQL {
		return 5432
	}
	return 3306
}

// Label : nom affiché d'une famille.
func Label(family string) string {
	if family == FamilyPostgreSQL {
		return "PostgreSQL"
	}
	return "MySQL / MariaDB"
}

// Permissions d'un utilisateur (DatabaseUser::PERMISSIONS_*), communes aux moteurs.
const (
	PermReadWrite = "rw"
	PermReadOnly  = "ro"
	// PermData : SELECT, INSERT, UPDATE et DELETE seulement, ni structure ni procédures ;
	// réservé aux comptes temporaires du module MCP (G-425), jamais proposé aux sites.
	PermData = "data"
	// PermTables : PermData, plus créer, modifier et supprimer des tables et des index ; jamais plus
	// qu'un utilisateur du site en lecture et écriture. Même usage que PermData (G-462).
	PermTables = "tables"
)

// QueryResult : résultat d'une lecture SQL ; valeurs en texte, nil pour NULL.
type QueryResult struct {
	Columns   []string
	Rows      [][]any
	Truncated bool
}

// Server : paramètres de connexion d'un serveur (table database_server, mot de passe
// déchiffré). Engine choisit le pilote (Family).
type Server struct {
	Engine   string
	Host     string
	Port     int
	User     string
	Password string
	CA       string // PEM, facultatif
}

// Family renvoie la famille du moteur du serveur.
func (s Server) Family() string { return Family(s.Engine) }

// TextValue : valeur SQL en texte pour QueryResult (nil pour NULL ; octets non UTF-8 en
// hexadécimal « \x… », comme psql ; dates en RFC 3339).
func TextValue(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case []byte:
		if utf8.Valid(x) {
			return string(x)
		}
		return `\x` + hex.EncodeToString(x)
	case string:
		return x
	case time.Time:
		return x.Format(time.RFC3339Nano)
	case fmt.Stringer:
		return x.String()
	}
	return fmt.Sprint(v)
}

// AddRow ajoute une ligne à r si les plafonds le permettent (maxRows lignes, maxBytes octets
// de valeurs en tout, *used compris) ; sinon marque r tronqué et renvoie faux.
func (r *QueryResult) AddRow(values []any, maxRows, maxBytes int, used *int) bool {
	if len(r.Rows) >= maxRows {
		r.Truncated = true
		return false
	}
	row := make([]any, len(values))
	size := 0
	for i, v := range values {
		row[i] = TextValue(v)
		if s, ok := row[i].(string); ok {
			size += len(s)
		}
		size += 4
	}
	if *used+size > maxBytes {
		r.Truncated = true
		return false
	}
	*used += size
	r.Rows = append(r.Rows, row)
	return true
}
