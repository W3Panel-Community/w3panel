// Package addrkey : adresse d'un client telle qu'elle entre dans la clé d'un limiteur. Paquet
// feuille (bibliothèque standard seule), commun à l'API, aux comptes, au panneau et aux modules.
package addrkey

import "net/netip"

// Of renvoie la clé de l'adresse ip : une adresse IPv6 compte pour son /64 (AX-38), car un client
// en a d'ordinaire un entier et contournait la limite en faisant tourner ses adresses. Une adresse
// IPv4, même écrite en IPv6 (« ::ffff:203.0.113.9 »), et une chaîne illisible sont rendues telles
// quelles.
//
// Pour la clé d'un limiteur seulement : journaux, messages et exceptions de Login Protection
// gardent l'adresse réelle.
func Of(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	return netip.PrefixFrom(a, 64).Masked().String()
}
