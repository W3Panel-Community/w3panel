//go:build !w3panel_nostaging

// Module Staging (todo_deploiement-git-staging.md, lot C2) ; « go build -tags w3panel_nostaging »
// l'exclut.
package main

import _ "w3panel/internal/modules/staging"
