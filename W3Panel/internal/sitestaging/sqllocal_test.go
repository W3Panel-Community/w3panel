package sitestaging

import "w3panel/internal/sqlserver"

// Serveurs SQL joints par TCP dans les tests, même si la machine a un MariaDB ou un PostgreSQL
// (conteneurs de la CI, poste de développement) ; voir sqlserver.Server.Local.
func init() { sqlserver.LocalRoot = "/nonexistent" }
