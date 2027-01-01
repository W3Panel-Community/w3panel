//go:build !w3panel_noadvproxy

// Module Advanced Proxy (todo_advanced-proxy.md, lot P4, G-484) : ses routes d'API et ses
// portées ; « go build -tags w3panel_noadvproxy » l'exclut.
package main

import _ "w3panel/internal/modules/advproxy"
