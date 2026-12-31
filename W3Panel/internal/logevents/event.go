// Package logevents : modèle commun des journaux (page Logs, todo_logs-structures.md, lot J1).
//
// Il transforme une entrée brute (ligne de fichier, entrée de journald) en Event : niveau, service,
// catégorie, message, métadonnées. Fonctions pures : ce paquet n'ouvre aucun fichier et ne lance
// aucune commande ; la lecture est faite ailleurs (lot J2).
//
// Une source = une entrée du registre (sources.go). Le seul passage du brut à l'événement est
// Source.Event : il masque les secrets avant l'analyse, puis nettoie, masque de nouveau et borne
// le résultat. Un analyseur ne peut donc pas oublier de le faire.
package logevents

import (
	"strings"
	"time"
)

// Level : niveau d'un événement, commun à toutes les sources.
type Level string

const (
	Debug    Level = "DEBUG"
	Info     Level = "INFO"
	Warning  Level = "WARNING"
	Error    Level = "ERROR"
	Critical Level = "CRITICAL"
)

// Levels : niveaux du moins grave au plus grave.
var Levels = []Level{Debug, Info, Warning, Error, Critical}

// Rank : rang du niveau (0 à 4) ; -1 pour un niveau inconnu.
func (l Level) Rank() int {
	for i, k := range Levels {
		if k == l {
			return i
		}
	}
	return -1
}

// Catégories (liste fermée).
const (
	CategoryPanel    = "panel"
	CategoryWeb      = "web"
	CategoryRuntime  = "runtime"
	CategoryDatabase = "database"
	CategoryAuth     = "auth"
	CategoryFirewall = "firewall"
	CategorySecurity = "security"
	CategorySystem   = "system"
	CategoryModule   = "module"
)

// Categories : liste pour les filtres.
var Categories = []string{CategoryPanel, CategoryWeb, CategoryRuntime, CategoryDatabase, CategoryAuth, CategoryFirewall, CategorySecurity, CategorySystem, CategoryModule}

// Bornes d'un événement.
const (
	MaxMessage   = 8 << 10
	MaxStack     = 32 << 10
	MaxMetadata  = 32
	MaxMetaKey   = 64
	MaxMetaValue = 1 << 10
	// MaxRaw : texte brut pris en compte, le reste est ignoré (Truncated).
	MaxRaw = 64 << 10
)

// Event : événement normalisé. ID et Source sont posés par la lecture (position, emplacement).
type Event struct {
	ID        string    `json:"id,omitempty"`
	Timestamp time.Time `json:"timestamp"`
	Level     Level     `json:"level"`
	Service   string    `json:"service"`
	Category  string    `json:"category"`
	Message   string    `json:"message"`
	Source    string    `json:"source"`
	// Line : ligne du code citée par le message (PHP), jamais un numéro de ligne du journal : la
	// lecture se fait par position, sans compter les lignes.
	Line int `json:"line,omitempty"`
	// Site : pour une source de site, posé par la lecture ; pour une source système, déduit du
	// texte. Il sert au filtre de l'administrateur, jamais aux droits.
	Site      string            `json:"site,omitempty"`
	RequestID string            `json:"request_id,omitempty"`
	PID       int               `json:"pid,omitempty"`
	Process   string            `json:"process,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	Stack     string            `json:"stack,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
}

// set ajoute une métadonnée (valeur vide ignorée).
func (e *Event) set(key, value string) {
	if value == "" {
		return
	}
	if e.Metadata == nil {
		e.Metadata = map[string]string{}
	}
	e.Metadata[key] = value
}

// Raw : entrée brute.
type Raw struct {
	// Text : ligne, ou lignes d'une même entrée (Source.NewEntry), sans le saut de ligne final.
	Text string
	// Loc : fuseau du serveur, pour les dates écrites sans fuseau (nil : UTC).
	Loc *time.Location

	// Champs de journald seulement. Unit, Transport et UID sont posés par journald lui-même ;
	// Identifier est choisi par le programme qui écrit : « logger -t nginx » suffit à n'importe
	// quel compte pour prendre le nom d'un service.
	Journal    bool
	Time       time.Time
	Priority   int // 0 à 7
	Unit       string
	Identifier string
	Transport  string
	UID        int // -1 : inconnu
	PID        int
}

func (r Raw) loc() *time.Location {
	if r.Loc == nil {
		return time.UTC
	}
	return r.Loc
}

// PriorityLevel : niveau d'une priorité syslog.
func PriorityLevel(p int) Level {
	switch {
	case p >= 0 && p <= 2:
		return Critical
	case p == 3:
		return Error
	case p == 4:
		return Warning
	case p == 7:
		return Debug
	}
	return Info
}

// levelNames : mots de niveau écrits dans les textes, en minuscules.
var levelNames = map[string]Level{
	"emerg": Critical, "alert": Critical, "crit": Critical, "critical": Critical, "panic": Critical,
	"error": Error, "err": Error, "fatal": Error,
	"warn": Warning, "warning": Warning,
	"notice": Info, "note": Info, "info": Info, "log": Info, "information": Info,
	"debug": Debug, "trace": Debug,
	"debug1": Debug, "debug2": Debug, "debug3": Debug, "debug4": Debug, "debug5": Debug,
}

// ParseLevel : niveau d'un mot (« ERROR », « warn », « Note »…). slog écrit aussi « ERROR+2 ».
func ParseLevel(s string) (Level, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexAny(s, "+-"); i > 0 {
		s = s[:i]
	}
	l, ok := levelNames[s]
	return l, ok
}
