// Package extmodule : modules externes officiels (docs/fr/modules/doc_modules-externes.md).
//
// Fonctions pures, sans accès au système : lecture stricte du manifeste (module.json),
// contrôle d'un paquet tar.gz, vérification du catalogue signé ed25519, versions et noms
// dérivés de l'identifiant. L'installation (w3panel-root extmodule), le socket des capacités et
// les pages viennent dans les lots suivants ; ils s'appuient sur ce paquet et ne refont aucun
// de ces contrôles à leur façon.
//
// N'importe que la bibliothèque standard.
package extmodule

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
)

// ErrInvalid : manifeste, paquet ou catalogue refusé. Les erreurs renvoyées l'enveloppent
// (errors.Is) et nomment le champ ou le fichier en cause.
var ErrInvalid = errors.New("module externe invalide")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w : %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// idRe : identifiant d'un module externe, 20 caractères au plus (w3panel-mod-<id> tient dans
// les 32 caractères d'un nom de compte Linux).
var idRe = regexp.MustCompile(`^[a-z][a-z0-9]{1,19}$`)

// ReservedIDs : identifiants refusés aux modules externes. Les modules intégrés (mêmes
// adresses /api/v1/modules/<id>, /admin/modules/<id>), et les pages de création du cœur
// (/site/new/<id>). La liste des modules intégrés enregistrés est ajoutée par l'appelant
// (ValidID).
var ReservedIDs = []string{"git", "console", "mcp", "staging", "wordpress", "php", "static", "nodejs", "python", "new", "installed", "modules", "external",
	// Portées du cœur (« sites:read ») : un module de ce nom ouvrirait ses routes à leurs clés.
	"admin", "sites", "users", "databases", "jobs", "host", "vhosts", "backups", "events", "snapshots", "reverse-proxy"}

// ValidID : identifiant bien formé, ni réservé, ni pris par un module intégré (builtin).
func ValidID(id string, builtin ...string) error {
	if !idRe.MatchString(id) {
		return invalid("identifiant %q : 2 à 20 caractères, minuscules et chiffres, une lettre en tête", id)
	}
	if slices.Contains(ReservedIDs, id) || slices.Contains(builtin, id) {
		return invalid("identifiant %q réservé", id)
	}
	return nil
}

// Noms dérivés de l'identifiant (§4 de la spécification) : un seul nom par module, sur le
// modèle de w3panel-acmedns.

// AccountName : compte système du module.
func AccountName(id string) string { return "w3panel-mod-" + id }

// UnitName : unité systemd du module (suffixe .service ou .socket).
func UnitName(id, suffix string) string { return AccountName(id) + "." + suffix }

// SocketPath : socket du module, créé par systemd.
func SocketPath(id string) string { return "/run/" + AccountName(id) + "/api.sock" }

// CodeDir : dossier du code d'une version (root, lecture seule).
func CodeDir(id, version string) string { return "/usr/lib/w3panel/modules/" + id + "/" + version }

// CurrentLink : lien vers la version active.
func CurrentLink(id string) string { return "/usr/lib/w3panel/modules/" + id + "/current" }

// StateDir : données du module (StateDirectory).
func StateDir(id string) string { return "/var/lib/" + AccountName(id) }

// BackupDir : sauvegardes d'avant mise à jour.
func BackupDir(id string) string { return "/var/backups/" + AccountName(id) }

// PackageFileName : nom du paquet d'une version pour une architecture.
func PackageFileName(id, version, arch string) string {
	return AccountName(id) + "_" + version + "_" + arch + ".tar.gz"
}

// CapabilitiesSocket : socket des capacités du panneau.
const CapabilitiesSocket = "/run/w3panel/modcore.sock"

// APISocket : socket privé du panneau, où w3panel-api confie les appels des routes de modules.
const APISocket = "/run/w3panel/extapi.sock"

// Catalogues du site de distribution : l'officiel, et celui d'essai, signé par la même clé, que
// ce serveur lit à la place si TestCatalogFile existe (fichier de root posé à la main).
const (
	CatalogURL      = "https://w3panel.siladel.fr/modules"
	TestCatalogURL  = "https://w3panel.siladel.fr/modules-test"
	TestCatalogFile = "/etc/w3panel/extmodule-test-catalog"
)

// FrameMagic : premier mot de l'entrée de « w3panel-root extmodule install|update ».
const FrameMagic = "W3PMOD1"

// EncodeFrame : entrée de « w3panel-root extmodule install|update » : « W3PMOD1 <taille du
// catalogue> <taille de la signature> », fin de ligne, le catalogue, sa signature, puis le
// paquet. Sans catalogue (développement), les deux tailles sont nulles.
func EncodeFrame(index, signature, pkg []byte) []byte {
	head := fmt.Sprintf("%s %d %d\n", FrameMagic, len(index), len(signature))
	out := make([]byte, 0, len(head)+len(index)+len(signature)+len(pkg))
	out = append(out, head...)
	out = append(out, index...)
	out = append(out, signature...)
	return append(out, pkg...)
}
