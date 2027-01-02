package system

import (
	"errors"
	"net"
	"syscall"
)

// Accès MCP par le domaine d'un site (G-504) : ce que le vhost d'un site et le panneau doivent
// écrire de la même façon.
const (
	// SiteMCPPath : adresse exacte servie sur le domaine du site.
	SiteMCPPath = "/mcp"
	// SiteMCPSocket : socket du panneau où nginx confie SiteMCPPath, et rien d'autre.
	SiteMCPSocket = "/run/w3panel/site-mcp.sock"
	// SiteMCPHeader : identifiant du site, posé par nginx (celui que le client enverrait est
	// remplacé).
	SiteMCPHeader = "X-W3Panel-Site"
)

// PeerCredentials : compte et processus à l'autre bout d'un socket Unix, donnés par le noyau
// (SO_PEERCRED).
func PeerCredentials(c net.Conn) (*syscall.Ucred, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return nil, errors.New("socket Unix attendu")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return cred, cerr
}
