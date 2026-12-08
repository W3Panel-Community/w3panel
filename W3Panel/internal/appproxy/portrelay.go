// Package appproxy : relais de la porte d'une application Node.js ou Python en mode port
// (G-266, LP-AUDIT-151, décision 2 de l'utilisateur : le mode port passe lui aussi par la porte
// de root).
//
// En mode port, nginx joignait 127.0.0.1:<port> en direct : quand l'application du site A était
// arrêtée, le site B pouvait écouter ce port et recevoir les visiteurs de A, sous son domaine et
// avec ses cookies. nginx joint maintenant la porte du site (/run/w3panel-app/<compte>.sock,
// ouverte par systemd dans un dossier de root, comme en mode socket, G-217) ; ce relais, lancé
// sous le compte du site, transmet chaque connexion vers 127.0.0.1:<port>, mais seulement si la
// connexion a été acceptée par un processus du site : la socket acceptée, visible dans
// /proc/net/tcp (ou tcp6 pour une écoute double pile), doit appartenir à l'UID du relais. Sinon
// la connexion est fermée et nginx répond 502.
package appproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// IdleExit : arrêt du relais sans connexion (relancé par la porte à la suivante).
const IdleExit = 5 * time.Minute

// PortRelay : relais vers l'application d'un site qui écoute sur 127.0.0.1:Port.
type PortRelay struct {
	Port int
	// UID : compte du site (celui du relais, os.Getuid si 0).
	UID int
	// Owner rend l'UID du processus qui a accepté la connexion de local (port local du relais)
	// vers Port (tests ; /proc/net/tcp et tcp6 si nil).
	Owner func(localPort, appPort int) (int, error)
	// Idle : arrêt sans connexion (IdleExit si 0).
	Idle time.Duration
	// Log : refus et erreurs (nil : rien).
	Log func(string)
}

func (r *PortRelay) logf(format string, a ...any) {
	if r.Log != nil {
		r.Log(fmt.Sprintf(format, a...))
	}
}

// Serve accepte les connexions de ln jusqu'à la fin de ctx ou après Idle sans connexion.
func (r *PortRelay) Serve(ctx context.Context, ln net.Listener) error {
	idle := r.Idle
	if idle <= 0 {
		idle = IdleExit
	}
	var active atomic.Int64
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		t := time.NewTicker(idle / 10)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				ln.Close()
				return
			case <-t.C:
				if active.Load() == 0 && time.Since(time.Unix(0, last.Load())) >= idle {
					cancel()
				}
			}
		}
	}()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		active.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { active.Add(-1); last.Store(time.Now().UnixNano()) }()
			r.handle(c)
		}()
	}
}

// handle relaie une connexion de nginx vers l'application, après le contrôle du propriétaire.
func (r *PortRelay) handle(c net.Conn) {
	defer c.Close()
	up, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(r.Port)), 5*time.Second)
	if err != nil {
		r.logf("application injoignable sur 127.0.0.1:%d : %v", r.Port, err)
		return
	}
	defer up.Close()
	local := up.LocalAddr().(*net.TCPAddr).Port
	owner := r.Owner
	if owner == nil {
		owner = ProcOwner
	}
	uid := r.UID
	if uid == 0 {
		uid = os.Getuid()
	}
	got, err := owner(local, r.Port)
	if err != nil || got != uid {
		r.logf("connexion refusée : 127.0.0.1:%d n'est pas tenu par le compte du site (UID %d, trouvé %d, %v)", r.Port, uid, got, err)
		return
	}
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(up, c)
	go pipe(c, up)
	<-done
	<-done
}

// ProcFiles : tables des sockets TCP du noyau lues par ProcOwner.
var ProcFiles = []string{"/proc/net/tcp", "/proc/net/tcp6"}

// ProcOwner cherche, dans /proc/net/tcp puis tcp6, la socket établie dont le port local est
// appPort et le port distant localPort (la connexion du relais, côté application), et rend son
// UID : celui du compte qui écoute, dont la socket acceptée hérite.
func ProcOwner(localPort, appPort int) (int, error) {
	for _, path := range ProcFiles {
		uid, err := ownerIn(path, localPort, appPort)
		if err == nil {
			return uid, nil
		}
		if !errors.Is(err, errNotFound) && !errors.Is(err, os.ErrNotExist) {
			return -1, err
		}
	}
	return -1, errNotFound
}

var errNotFound = errors.New("socket de l'application introuvable")

// ownerIn lit une table : « sl local_address rem_address st tx:rx tr:when retrnsmt uid … »,
// adresses en hexadécimal « IP:PORT ». État 01 : établie.
func ownerIn(path string, localPort, appPort int) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return -1, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // en-tête
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 || fields[3] != "01" {
			continue
		}
		lp, ok1 := hexPort(fields[1])
		rp, ok2 := hexPort(fields[2])
		if !ok1 || !ok2 || lp != appPort || rp != localPort || !loopback(fields[1]) || !loopback(fields[2]) {
			continue
		}
		uid, err := strconv.Atoi(fields[7])
		if err != nil {
			return -1, err
		}
		return uid, nil
	}
	if err := sc.Err(); err != nil {
		return -1, err
	}
	return -1, errNotFound
}

// hexPort : port d'une adresse « IP:PORT » en hexadécimal.
func hexPort(addr string) (int, bool) {
	_, p, ok := strings.Cut(addr, ":")
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseUint(p, 16, 16)
	return int(v), err == nil
}

// loopback : adresse 127.0.0.1 (IPv4, « 0100007F ») ou ::ffff:127.0.0.1 (IPv6, écoute double
// pile).
func loopback(addr string) bool {
	ip, _, _ := strings.Cut(addr, ":")
	return ip == "0100007F" || ip == "0000000000000000FFFF00000100007F"
}
