package sqlserver

import (
	"os"
	"path/filepath"
	"testing"
)

// SEC2-03 (G-508) : le serveur de la machine est joint par son socket Unix, les autres par TCP. Le
// socket absent (redémarrage) ne change pas la réponse : revenir au port donnerait le mot de passe
// d'administration à qui l'a ouvert.
func TestLocal(t *testing.T) {
	old := LocalRoot
	t.Cleanup(func() { LocalRoot = old })
	LocalRoot = t.TempDir()
	my := Server{Engine: EngineMariaDB, Host: "127.0.0.1", Port: 3306}
	pg := Server{Engine: EnginePostgreSQL, Host: "127.0.0.1", Port: 5432}
	if my.Local() || pg.Local() {
		t.Fatal("aucun serveur installé : TCP attendu (serveur en conteneur)")
	}
	for _, p := range []string{"usr/sbin/mariadbd", "usr/lib/postgresql/18/bin/postgres"} {
		f := filepath.Join(LocalRoot, p)
		os.MkdirAll(filepath.Dir(f), 0o755)
		os.WriteFile(f, nil, 0o755)
	}
	with := func(s Server, f func(*Server)) Server { f(&s); return s }
	for name, c := range map[string]struct {
		s    Server
		want bool
	}{
		"mariadb":                {my, true},
		"postgresql":             {pg, true},
		"moteur inconnu (G-052)": {with(my, func(s *Server) { s.Engine = "" }), true},
		"localhost":              {with(my, func(s *Server) { s.Host = "localhost" }), true},
		"::1":                    {with(pg, func(s *Server) { s.Host = "::1" }), true},
		"distant":                {with(my, func(s *Server) { s.Host = "192.0.2.10" }), false},
		"autre port":             {with(my, func(s *Server) { s.Port = 3307 }), false},
		"port de l'autre moteur": {with(pg, func(s *Server) { s.Port = 3306 }), false},
		"certificat (TLS)":       {with(my, func(s *Server) { s.CA = "PEM" }), false},
	} {
		if got := c.s.Local(); got != c.want {
			t.Errorf("%s : %v", name, got)
		}
	}
}
