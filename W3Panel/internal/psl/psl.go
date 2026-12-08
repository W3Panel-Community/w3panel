// Package psl découpe un nom de domaine en domaine enregistrable et sous-domaine avec la
// Public Suffix List, comme Rules::resolve() de php-domain-parser (sections ICANN et
// privée, règle implicite « * »).
//
// Écart : la liste est intégrée au binaire (version officielle du 2025-07-16), au lieu
// d'être téléchargée chaque semaine depuis publicsuffix.org sans vérification TLS (ADR-010) ;
// un suffixe ajouté depuis n'est connu qu'à la mise à jour du binaire.
package psl

import (
	_ "embed"
	"errors"
	"strings"
	"sync"
)

//go:embed public_suffix_list.dat
var listData string

// Version de la liste intégrée.
const Version = "2025-07-16_21-41-22_UTC"

// rules réunit les règles de la liste publique des suffixes.
type rules struct {
	normal, wildcard, exception map[string]bool
}

var (
	once sync.Once
	list rules
)

// load lit la liste publique des suffixes intégrée (une seule fois).
func load() {
	list = rules{map[string]bool{}, map[string]bool{}, map[string]bool{}}
	for _, line := range strings.Split(listData, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			line = line[:i]
		}
		line = strings.ToLower(line)
		switch {
		case strings.HasPrefix(line, "!"):
			list.exception[line[1:]] = true
		case strings.HasPrefix(line, "*."):
			list.wildcard[line[2:]] = true
		default:
			list.normal[line] = true
		}
	}
}

// ErrInvalid : nom vide ou mal formé.
var ErrInvalid = errors.New("nom de domaine invalide")

// Result est le découpage d'un nom.
type Result struct {
	Suffix            string
	RegistrableDomain string // vide (comme Suffix) si le nom est lui-même un suffixe
	Subdomain         string // vide s'il n'y en a pas
}

// Resolve découpe domain, sans tenir compte de la casse ni d'un point final (ASCII ; les
// noms internationalisés doivent être convertis en punycode par l'appelant, L24). Renvoie
// ErrInvalid pour un nom vide, commençant par un point ou contenant « .. ».
func Resolve(domain string) (Result, error) {
	once.Do(load)
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	if d == "" || strings.Contains(d, "..") || strings.HasPrefix(d, ".") {
		return Result{}, ErrInvalid
	}
	labels := strings.Split(d, ".")
	// Longueur (en étiquettes) du suffixe public : règle la plus longue ; une exception
	// l'emporte et retire son étiquette de gauche ; sans règle : « * » (dernière étiquette).
	suffixLen := 1
	for i := 0; i < len(labels); i++ {
		cand := strings.Join(labels[i:], ".")
		n := len(labels) - i
		if list.exception[cand] {
			suffixLen = n - 1
			break
		}
		if list.normal[cand] && n > suffixLen {
			suffixLen = n
		}
		if i+1 < len(labels) && list.wildcard[strings.Join(labels[i+1:], ".")] && n > suffixLen {
			suffixLen = n
		}
	}
	// Un nom qui est lui-même un suffixe public n'a ni suffixe, ni domaine enregistrable,
	// ni sous-domaine (résultat vide de php-domain-parser).
	if len(labels) <= suffixLen {
		return Result{}, nil
	}
	return Result{
		Suffix:            strings.Join(labels[len(labels)-suffixLen:], "."),
		RegistrableDomain: strings.Join(labels[len(labels)-suffixLen-1:], "."),
		Subdomain:         strings.Join(labels[:len(labels)-suffixLen-1], "."),
	}, nil
}
