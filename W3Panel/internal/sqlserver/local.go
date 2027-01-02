package sqlserver

import (
	"os"
	"path/filepath"
)

// Sockets des serveurs SQL de la machine (G-508). Leurs dossiers appartiennent à mysql et à
// postgres : un site ne peut rien y créer.
const (
	mysqlSocket         = "/run/mysqld/mysqld.sock"
	postgreSQLSocketDir = "/run/postgresql"
)

// LocalRoot préfixe les programmes cherchés par Local et les sockets (tests) ; vide : la machine.
var LocalRoot = ""

// MySQLSocket : socket de MariaDB (ou de MySQL) de la machine.
func MySQLSocket() string { return LocalRoot + mysqlSocket }

// PostgreSQLSocketDir : dossier du socket de PostgreSQL de la machine.
func PostgreSQLSocketDir() string { return LocalRoot + postgreSQLSocketDir }

// Local indique que le serveur est celui de la machine, à joindre par son socket Unix et jamais
// par le port (SEC2-03) : pendant un redémarrage, un site peut ouvrir le port 3306 ou 5432 à la
// place du serveur, et recevait alors le mot de passe d'administration. Pour PostgreSQL, exiger
// SCRAM n'aurait pas suffi : un faux serveur peut relayer l'échange vers le vrai.
//
// Est local : adresse de bouclage, port par défaut du moteur, sans certificat d'autorité, et
// serveur installé sur la machine. Le dernier point se lit sur le programme, pas sur le socket : le
// socket manque justement pendant un redémarrage, et revenir au port rouvrirait la faille. Les
// autres serveurs (distants, en conteneur, sur un autre port) restent joints par TCP.
func (s Server) Local() bool {
	switch s.Host {
	case "127.0.0.1", "::1", "localhost":
	default:
		return false
	}
	if s.CA != "" || s.Port != DefaultPort(s.Family()) {
		return false
	}
	if s.Family() == FamilyPostgreSQL {
		found, _ := filepath.Glob(LocalRoot + "/usr/lib/postgresql/*/bin/postgres")
		return len(found) > 0
	}
	for _, p := range []string{"/usr/sbin/mariadbd", "/usr/sbin/mysqld"} {
		if _, err := os.Stat(LocalRoot + p); err == nil {
			return true
		}
	}
	return false
}
