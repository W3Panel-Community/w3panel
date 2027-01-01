//go:build !w3panel_noadvproxy

// Module Advanced Proxy (todo_advanced-proxy.md, lot P0) ; « go build -tags w3panel_noadvproxy »
// l'exclut.
package main

import _ "w3panel/internal/modules/advproxy"
