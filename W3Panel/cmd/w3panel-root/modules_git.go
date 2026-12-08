//go:build !w3panel_nogit

// Module Git (docs/todo_module-git.md) ; « go build -tags w3panel_nogit » l'exclut.
package main

import _ "w3panel/internal/modules/git"
