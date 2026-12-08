package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"w3panel/internal/legacyname"
)

// migrateName exécute « w3panel migrate-name » : passage d'un serveur installé avant 0.40.0 sous
// les nouveaux noms (todo_renommage-w3panel.md). Lancé en root par w3panel-setup ; sans effet
// sur un serveur déjà migré ou neuf. --prepare : contrôles et relevé des services du panneau,
// lancés par le script de mise à jour avant qu'apt ne retire l'ancien paquet (rien n'est
// modifié). Essai sans root : W3PANEL_TEST_ROOT préfixe les chemins, W3PANEL_TEST_BIN fournit
// les commandes simulées.
func migrateName(args []string, stdout, stderr io.Writer) int {
	prepare := len(args) == 1 && args[0] == "--prepare"
	if len(args) > 0 && !prepare {
		fmt.Fprintln(stderr, "Usage : w3panel migrate-name [--prepare]")
		return 2
	}
	root := os.Getenv("W3PANEL_TEST_ROOT")
	if root == "" && os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "w3panel migrate-name : à lancer en root")
		return 1
	}
	path := "/usr/sbin:/usr/bin:/sbin:/bin"
	if bin := os.Getenv("W3PANEL_TEST_BIN"); root != "" && bin != "" {
		path = bin + ":" + path
	}
	m := &legacyname.Migrator{
		Root: root,
		Out:  stdout,
		Run: func(ctx context.Context, name string, args ...string) (string, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Env = []string{"PATH=" + path, "LANG=C.UTF-8", "LC_ALL=C.UTF-8"}
			if root != "" {
				cmd.Env = append(cmd.Env, "W3PANEL_TEST_ROOT="+root)
			}
			for _, dir := range strings.Split(path, ":") {
				if _, err := os.Stat(dir + "/" + name); err == nil {
					cmd.Path = dir + "/" + name
					break
				}
			}
			out, err := cmd.CombinedOutput()
			return string(out), err
		},
	}
	run := m.Migrate
	if prepare {
		run = m.Prepare
	}
	if err := run(context.Background()); err != nil {
		fmt.Fprintf(stderr, "w3panel migrate-name : %v\n", err)
		return 1
	}
	return 0
}
