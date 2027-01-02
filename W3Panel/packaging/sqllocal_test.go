package packaging

import "w3panel/internal/sqlserver"

// Serveurs SQL joints par TCP dans les tests, quelle que soit la machine (sqlserver.Server.Local).
func init() { sqlserver.LocalRoot = "/nonexistent" }
