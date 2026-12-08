// Package legacyname réunit les noms d'avant W3Panel 0.40.0 : l'ancien nom du produit et
// l'abréviation de son compte système, et la migration d'un serveur installé sous ces noms
// (« w3panel migrate-name », todo_renommage-w3panel.md). C'est le seul paquet du code où ils
// figurent (TestNoLegacyNames). Il disparaît avec la fin de la compatibilité (D8).
package legacyname

import (
	"regexp"
	"strings"
)

// Product : ancien nom technique du produit (paquet, programmes, chemins, unités, tables).
const Product = "lightpanel"

// Account : ancien nom du compte système du panneau (et préfixe de la commande).
const Account = "lpanel"

// MigrationsTable : table de suivi des migrations d'une base d'avant 0.40.0. Sa présence dit
// que la base n'a pas encore été migrée.
const MigrationsTable = Product + "_schema_migrations"

// productReplacer : ancien nom du produit sous toutes ses casses, et préfixes courts des clés
// du cache de pages et du groupe de hidepid.
var productReplacer = strings.NewReplacer(
	"lightpanel", "w3panel", "LightPanel", "W3Panel", "LIGHTPANEL", "W3PANEL",
	"lightPanel", "w3Panel", "Lightpanel", "W3panel",
	"lpcache", "w3cache", "lpsite_", "w3site_", "lpproc", "w3proc", "LPPROC", "W3PROC",
)

// accountPattern : abréviation de l'ancien compte, en début de mot seulement (« Kontrolpanel »
// n'est pas touché).
var accountPattern = regexp.MustCompile(`(^|[^A-Za-z0-9])(lpanel|Lpanel|LPANEL)`)

var accountNew = map[string]string{"lpanel": "wpanel", "Lpanel": "Wpanel", "LPANEL": "WPANEL"}

// Map remplace tous les anciens noms par les nouveaux : à réserver aux textes écrits en entier
// par le panneau (configuration, unités, fichiers de nginx, de PHP, d'apt…), jamais aux données
// de l'utilisateur.
func Map(s string) string {
	s = productReplacer.Replace(s)
	return accountPattern.ReplaceAllStringFunc(s, func(m string) string {
		i := len(m) - len("lpanel")
		return m[:i] + accountNew[m[i:]]
	})
}

// tokenReplacer : motifs précis des anciens noms dans un vhost, que l'utilisateur peut avoir
// modifié : chemins, sockets, unités, variables et zones de nginx, dossier du cache de pages,
// marqueurs. Un domaine qui contient l'ancien nom (« lightpanel.example.com ») reste intact.
var tokenReplacer = strings.NewReplacer(
	"/run/lightpanel", "/run/w3panel", "/opt/lightpanel", "/opt/w3panel",
	"/etc/lightpanel", "/etc/w3panel", "/usr/share/lightpanel", "/usr/share/w3panel",
	"/usr/lib/lightpanel", "/usr/lib/w3panel", "/var/lib/lightpanel", "/var/lib/w3panel",
	"/var/log/lightpanel", "/var/log/w3panel", "/home/lpanel/", "/home/wpanel/",
	"lightpanel-", "w3panel-", "lightpanel_", "w3panel_",
	".lpanel-cache", ".wpanel-cache", "lpanel_", "wpanel_", "lpcache_", "w3cache_", "lpsite_", "w3site_",
	"X-Lpanel-", "X-Wpanel-", "Écrit par LightPanel", "Écrit par W3Panel",
	// Format du journal d'accès, seul en fin de ligne (« access_log …/access.log lightpanel; ») :
	// nginx refuse la configuration si le nom n'est plus défini (R6, 8 déc. 2026). Commentaire
	// du bloc des domaines associés.
	"access.log lightpanel;", "access.log w3panel;", "access.log lightpanel ", "access.log w3panel ",
	"(LightPanel)", "(W3Panel)",
)

// MapTokens remplace les anciens noms d'un texte que l'utilisateur peut avoir modifié (vhost) :
// motifs précis seulement.
func MapTokens(s string) string { return tokenReplacer.Replace(s) }

// legacyPattern : un ancien nom, sans tenir compte de la casse pour le produit, en début de mot
// pour l'abréviation du compte et les préfixes courts.
var legacyPattern = regexp.MustCompile(`(?i:lightpanel)|(^|[^A-Za-z0-9])(lpanel|Lpanel|LPANEL|lpcache|lpsite_|lpproc)`)

// Has dit si un texte ou un nom contient un ancien nom.
func Has(s string) bool { return legacyPattern.MatchString(s) }
