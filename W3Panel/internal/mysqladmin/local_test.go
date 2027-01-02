package mysqladmin

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"w3panel/internal/sqlserver"
)

// SEC2-03 (G-508) : le serveur de la machine n'est joint que par son socket. Socket absent
// (MariaDB redémarre) : échec, sans essayer le port, où un site peut avoir pris la place du serveur.
func TestLocalServerUsesItsSocketOnly(t *testing.T) {
	old := sqlserver.LocalRoot
	t.Cleanup(func() { sqlserver.LocalRoot = old })
	root, err := os.MkdirTemp("", "my") // chemin court : un socket Unix tient en 108 octets
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	sqlserver.LocalRoot = root
	for _, d := range []string{"usr/sbin", "run/mysqld"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	os.WriteFile(filepath.Join(root, "usr/sbin/mariadbd"), nil, 0o755)
	s := Server{Engine: sqlserver.EngineMariaDB, Host: "127.0.0.1", Port: 3306, User: "essai-g508", Password: "jamais-envoye"}
	for name, open := range map[string]func() error{
		"Open":     func() error { _, err := Open(context.Background(), s); return err },
		"OpenData": func() error { _, err := OpenData(context.Background(), s, "base1", false); return err },
	} {
		if err := open(); err == nil || !strings.Contains(err.Error(), sqlserver.MySQLSocket()) || strings.Contains(err.Error(), "3306") {
			t.Errorf("%s, socket absent : %v", name, err)
		}
	}
	ln, err := net.Listen("unix", sqlserver.MySQLSocket())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan bool, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- true
			c.Close()
		}
	}()
	if _, err := Open(context.Background(), s); err == nil {
		t.Fatal("faux serveur accepté")
	}
	if len(accepted) == 0 {
		t.Fatal("socket du serveur de la machine non utilisé")
	}
}
