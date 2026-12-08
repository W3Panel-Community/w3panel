// Package clamrelay : relais entre les comptes des sites et le démon ClamAV (G-264,
// LP-AUDIT-143).
//
// Les analyses tournent sous l'identité du site (clamdscan --fdpass, envois du gestionnaire de
// fichiers par INSTREAM, mod_clamav de ProFTPD) : le démon ne lit jamais /home. Le socket qu'ils
// joignent devait donc être ouvert à tous les sites, et clamd ne sait pas refuser une commande :
// le PHP d'un site pouvait envoyer SHUTDOWN (antivirus coupé pour tous, envois acceptés sans
// analyse) ou RELOAD en boucle. Le démon écoute maintenant sur un socket réservé à son compte ;
// ce relais, sous le même compte, garde l'ancien chemin (ouvert au groupe w3panel-sites) et
// ne transmet que les commandes d'analyse : PING, VERSION, VERSIONCOMMANDS, INSTREAM, FILDES
// (descripteur repassé au démon), IDSESSION et END. Toute autre commande (SHUTDOWN, RELOAD,
// STATS, SCAN par chemin…) reçoit un refus et la connexion est fermée, sans rien envoyer au
// démon.
//
// Protocole de clamd : une commande préfixée par « z » se termine par un octet nul, par « n »
// par une fin de ligne ; sans préfixe (forme ancienne), par une fin de ligne. INSTREAM est suivi
// de blocs « longueur sur 4 octets (gros-boutiste), données », jusqu'à un bloc de longueur 0.
// FILDES est suivi d'un octet accompagné du descripteur (SCM_RIGHTS). Les réponses du démon sont
// recopiées telles quelles.
//
// Partage entre les sites (LP-AUDIT-192) : un compte (identifiant lu par SO_PEERCRED) tient au
// plus MaxPerUID connexions ; au-delà, refus immédiat. Une commande commencée doit finir dans
// commandTimeout (avant, le délai d'inactivité, réarmé à chaque octet, laissait un site tenir
// les 32 places en envoyant un octet toutes les 4 minutes : antivirus neutralisé pour tous).
// Un seul descripteur peut attendre, et jamais pendant un INSTREAM : un site ne peut plus
// épuiser les descripteurs du relais.
package clamrelay

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Allowed : commandes transmises au démon.
var Allowed = map[string]bool{"PING": true, "VERSION": true, "VERSIONCOMMANDS": true, "INSTREAM": true, "FILDES": true, "IDSESSION": true, "END": true}

const (
	// maxCommand : longueur maximale d'une commande (la plus longue permise en fait 16).
	maxCommand = 64
	// maxChunk : taille maximale d'un bloc INSTREAM (clamdscan envoie des blocs de quelques Ko ;
	// le démon borne le total par StreamMaxLength).
	maxChunk = 32 << 20
	// idleTimeout : attente de la commande suivante.
	idleTimeout = 5 * time.Minute
	// commandTimeout : durée maximale d'une commande commencée, flux INSTREAM compris (le démon
	// borne la taille d'un flux par StreamMaxLength).
	commandTimeout = 2 * time.Minute
	// defaultMaxPerUID : connexions simultanées d'un même compte.
	defaultMaxPerUID = 4
	// maxPendingFDs : descripteurs reçus en attente de leur FILDES.
	maxPendingFDs = 1
)

// TooMany : réponse quand un compte a déjà MaxPerUID connexions.
const TooMany = "TOO MANY CONNECTIONS"

// Refused : réponse à une commande refusée.
const Refused = "COMMAND NOT ALLOWED"

// Unavailable : réponse quand le démon est injoignable (encore en chargement des signatures,
// ou arrêté). Sans réponse, « clamdscan --ping » affiche PONG et sort avec le code 0 : le
// script attendait alors un démon absent (essai VM G-269).
const Unavailable = "DAEMON UNAVAILABLE"

// Relay : relais d'un socket public vers le socket du démon.
type Relay struct {
	// Upstream : socket du démon.
	Upstream string
	// MaxConns : connexions simultanées au plus (les suivantes attendent) ; 0 : 32.
	MaxConns int
	// MaxPerUID : connexions simultanées d'un même compte (les suivantes sont refusées) ; 0 : 4.
	MaxPerUID int
	// Log : journal des refus (nil : rien).
	Log func(string)
}

func (r *Relay) logf(format string, a ...any) {
	if r.Log != nil {
		r.Log(fmt.Sprintf(format, a...))
	}
}

// Serve accepte les connexions de ln jusqu'à la fin de ctx.
func (r *Relay) Serve(ctx context.Context, ln *net.UnixListener) error {
	max := r.MaxConns
	if max <= 0 {
		max = 32
	}
	perUID := r.MaxPerUID
	if perUID <= 0 {
		perUID = defaultMaxPerUID
	}
	slots := make(chan struct{}, max)
	var mu sync.Mutex
	byUID := map[uint32]int{}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		uid, err := peerUID(c)
		if err != nil {
			r.logf("compte du client illisible : %v", err)
			c.Close()
			continue
		}
		mu.Lock()
		if byUID[uid] >= perUID {
			mu.Unlock()
			r.logf("compte %d : plus de %d connexions, refusée", uid, perUID)
			c.Write([]byte(TooMany + "\n"))
			c.Close()
			continue
		}
		byUID[uid]++
		mu.Unlock()
		release := func() {
			mu.Lock()
			if byUID[uid]--; byUID[uid] <= 0 {
				delete(byUID, uid)
			}
			mu.Unlock()
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			release()
			c.Close()
			return nil
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			defer release()
			r.handle(c)
		}()
	}
}

// Listen ouvre le socket public path (ancien fichier retiré), en mode 0660, groupe group (vide :
// groupe du processus).
func Listen(path, group string) (*net.UnixListener, error) {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s existe et n'est pas un socket", path)
		}
		os.Remove(path)
	}
	old := syscall.Umask(0o117)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if group != "" {
		gid, err := lookupGroup(group)
		if err != nil {
			ln.Close()
			return nil, err
		}
		// Déjà dans le groupe (groupe principal du service) : pas de chown, interdit par le
		// filtre d'appels système de l'unité.
		if st, err := os.Stat(path); err != nil || st.Sys().(*syscall.Stat_t).Gid != uint32(gid) {
			if err := os.Chown(path, -1, gid); err != nil {
				ln.Close()
				return nil, err
			}
		}
	}
	return ln, nil
}

// peerUID : identifiant du compte à l'autre bout du socket (SO_PEERCRED).
func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return cred.Uid, nil
}

// errTooManyFDs : plus de descripteurs reçus que permis.
var errTooManyFDs = errors.New("trop de descripteurs reçus")

// client : lecture du client par recvmsg, descripteurs reçus gardés dans l'ordre.
type client struct {
	c        *net.UnixConn
	buf      []byte
	fds      []int
	deadline time.Time // fin permise de la lecture en cours (attente ou commande)
}

// fill lit au moins un octet de plus (ou rend l'erreur du client).
func (cl *client) fill() error {
	data := make([]byte, 64<<10)
	oob := make([]byte, syscall.CmsgSpace(4*4))
	if cl.deadline.IsZero() {
		cl.deadline = time.Now().Add(idleTimeout)
	}
	cl.c.SetReadDeadline(cl.deadline)
	n, oobn, _, _, err := cl.c.ReadMsgUnix(data, oob)
	if oobn > 0 {
		if msgs, perr := syscall.ParseSocketControlMessage(oob[:oobn]); perr == nil {
			for _, m := range msgs {
				if fds, ferr := syscall.ParseUnixRights(&m); ferr == nil {
					cl.fds = append(cl.fds, fds...)
				}
			}
		}
		if len(cl.fds) > maxPendingFDs {
			cl.closeFDs()
			return errTooManyFDs
		}
	}
	cl.buf = append(cl.buf, data[:n]...)
	if n == 0 && err == nil {
		return io.EOF
	}
	if n > 0 {
		return nil
	}
	return err
}

// need garde au moins n octets dans le tampon.
func (cl *client) need(n int) error {
	for len(cl.buf) < n {
		if err := cl.fill(); err != nil {
			return err
		}
	}
	return nil
}

// take retire et rend les n premiers octets du tampon.
func (cl *client) take(n int) []byte {
	out := append([]byte(nil), cl.buf[:n]...)
	cl.buf = cl.buf[n:]
	return out
}

// closeFDs ferme les descripteurs reçus et pas transmis.
func (cl *client) closeFDs() {
	for _, fd := range cl.fds {
		syscall.Close(fd)
	}
	cl.fds = nil
}

// command lit une commande : octets bruts (préfixe et fin compris), nom, et terminaison.
func (cl *client) command() (raw []byte, name string, end byte, err error) {
	// Attente de la commande : idleTimeout ; dès son premier octet, commandTimeout pour la
	// commande entière, flux compris (LP-AUDIT-192).
	cl.deadline = time.Now().Add(idleTimeout)
	if err := cl.need(1); err != nil {
		return nil, "", 0, err
	}
	cl.deadline = time.Now().Add(commandTimeout)
	end = '\n'
	switch cl.buf[0] {
	case 'z':
		end = 0
	case 'n':
	default:
		end = '\n'
	}
	for {
		for i, b := range cl.buf {
			if b == end {
				raw = cl.take(i + 1)
				name = strings.TrimSpace(string(raw[:len(raw)-1]))
				if raw[0] == 'z' || raw[0] == 'n' {
					name = name[1:]
				}
				return raw, name, end, nil
			}
			if i >= maxCommand {
				return nil, "", end, errors.New("commande trop longue")
			}
		}
		if err := cl.fill(); err != nil {
			return nil, "", end, err
		}
	}
}

// handle relaie une connexion.
func (r *Relay) handle(c *net.UnixConn) {
	defer c.Close()
	cl := &client{c: c}
	defer cl.closeFDs()
	var up *net.UnixConn
	var copied sync.WaitGroup
	defer func() {
		if up != nil {
			up.CloseWrite()
			copied.Wait()
			up.Close()
		}
	}()
	refuse := func(name string, end byte) {
		r.logf("commande refusée : %q", name)
		c.Write(append([]byte(Refused), end))
	}
	for {
		raw, name, end, err := cl.command()
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				var ne net.Error
				if !errors.As(err, &ne) || !ne.Timeout() {
					r.logf("connexion fermée : %v", err)
				}
			}
			return
		}
		if !Allowed[name] {
			refuse(name, end)
			return
		}
		if up == nil {
			conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: r.Upstream, Net: "unix"})
			if err != nil {
				r.logf("démon injoignable : %v", err)
				c.Write(append([]byte(Unavailable), end))
				return
			}
			up = conn
			copied.Add(1)
			go func() {
				defer copied.Done()
				io.Copy(c, up)
				// Le démon a fermé (fin de la commande, ou erreur) : le client aussi.
				c.CloseWrite()
			}()
		}
		if _, err := up.Write(raw); err != nil {
			return
		}
		switch name {
		case "INSTREAM":
			if err := cl.stream(up); err != nil {
				r.logf("INSTREAM : %v", err)
				return
			}
		case "FILDES":
			if err := cl.fdpass(up); err != nil {
				r.logf("FILDES : %v", err)
				return
			}
		}
	}
}

// stream recopie les blocs INSTREAM jusqu'au bloc de longueur 0. Aucun descripteur ne doit
// arriver pendant un flux (LP-AUDIT-192).
func (cl *client) stream(up *net.UnixConn) error {
	for {
		if err := cl.need(4); err != nil {
			return err
		}
		if len(cl.fds) > 0 {
			cl.closeFDs()
			return errors.New("descripteur reçu pendant INSTREAM")
		}
		size := binary.BigEndian.Uint32(cl.buf[:4])
		if size > maxChunk {
			return fmt.Errorf("bloc de %d octets", size)
		}
		if _, err := up.Write(cl.take(4)); err != nil {
			return err
		}
		if size == 0 {
			return nil
		}
		left := int(size)
		for left > 0 {
			if len(cl.buf) == 0 {
				if err := cl.fill(); err != nil {
					return err
				}
			}
			n := min(left, len(cl.buf))
			if _, err := up.Write(cl.take(n)); err != nil {
				return err
			}
			left -= n
		}
	}
}

// fdpass transmet l'octet qui suit FILDES avec son descripteur.
func (cl *client) fdpass(up *net.UnixConn) error {
	if err := cl.need(1); err != nil {
		return err
	}
	for len(cl.fds) == 0 {
		if err := cl.fill(); err != nil {
			return errors.New("aucun descripteur reçu")
		}
	}
	fd := cl.fds[0]
	cl.fds = cl.fds[1:]
	defer syscall.Close(fd)
	b := cl.take(1)
	_, _, err := up.WriteMsgUnix(b, syscall.UnixRights(fd), nil)
	return err
}

// lookupGroup : identifiant d'un groupe du système.
func lookupGroup(name string) (int, error) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(g.Gid)
}
