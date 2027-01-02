// Package sitemcp : accès MCP d'un site par son propre domaine, https://<domaine>/mcp (G-504,
// todo_mcp-domaine-site.md). nginx confie cette adresse au panneau par un socket Unix (socket.go) ;
// le réglage de chaque site écrit le bloc correspondant de son vhost (service.go). Coupé par
// défaut ; le module MCP fait ensuite les mêmes contrôles que pour l'adresse du panneau.
package sitemcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"

	"w3panel/internal/httpserver"
	"w3panel/internal/system"
)

// Listen ouvre le socket. Ses droits laissent tout compte se connecter (nginx n'est pas dans le
// groupe du panneau) : c'est Serve qui ne garde que celui de nginx.
func Listen(path string) (net.Listener, error) {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s existe et n'est pas un socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// WebServerUID : compte des processus de nginx.
func WebServerUID() (int, error) {
	u, err := user.Lookup(system.WebServerUser)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}

// onlyUID : connexions du seul compte uid, lu par le noyau ; les autres sont fermées sans réponse.
type onlyUID struct {
	net.Listener
	uid int
}

func (l onlyUID) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if cred, err := system.PeerCredentials(c); err != nil || int(cred.Uid) != l.uid {
			c.Close()
			continue
		}
		return c, nil
	}
}

// Serve sert h sur ln, aux seuls processus du compte uid, jusqu'à la fin de ctx. Mêmes délais que
// le panneau, et requêtes comptées dans s.Tasks : l'arrêt du panneau les attend.
func Serve(ctx context.Context, ln net.Listener, uid int, h http.Handler, s httpserver.Settings, log *slog.Logger) error {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: s.ReadHeaderTimeout, ReadTimeout: s.RequestTimeout, WriteTimeout: s.RequestTimeout,
		IdleTimeout: s.IdleTimeout, MaxHeaderBytes: s.MaxHeaderBytes, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		BaseContext: func(net.Listener) context.Context { return context.WithoutCancel(ctx) }}
	if tasks := s.Tasks; tasks != nil {
		srv.BaseContext = func(net.Listener) context.Context { return tasks.Context() }
		srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer tasks.Track()()
			h.ServeHTTP(w, r)
		})
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		grace, cancel := context.WithTimeout(context.Background(), s.ShutdownTimeout)
		defer cancel()
		_ = srv.Shutdown(grace)
	})
	err := srv.Serve(onlyUID{ln, uid})
	if errors.Is(err, http.ErrServerClosed) {
		<-stopped
		return nil
	}
	stop()
	return err
}
