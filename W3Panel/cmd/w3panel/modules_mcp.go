//go:build !w3panel_nomcp

// Module MCP (docs/todo_module-mcp.md) ; « go build -tags w3panel_nomcp » l'exclut.
package main

import _ "w3panel/internal/modules/mcp"
