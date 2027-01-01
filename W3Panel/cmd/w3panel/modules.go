// Modules compilés dans ce binaire (docs/todo_module-git.md, lot M0, G-332).
//
// Le cœur de W3Panel n'importe jamais un module : chaque binaire les assemble ici, un fichier
// par module, modules_<nom>.go, avec une étiquette de construction pour pouvoir l'exclure :
//
//	//go:build !w3panel_nogit
//
//	package main
//
//	import _ "w3panel/internal/modules/git"
//
// Modules de cette version : git (modules_git.go), console (modules_console.go), mcp
// (modules_mcp.go), staging (modules_staging.go), advproxy (modules_advproxy.go) ; ces trois
// derniers : panneau seulement, ni API ni opération root.
package main
