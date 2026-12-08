//go:build !w3panel_noconsole

// Module Console (docs/todo_console.md) ; « go build -tags w3panel_noconsole » l'exclut.
package main

import _ "w3panel/internal/modules/console"
