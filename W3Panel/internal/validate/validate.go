// Package validate reprend les contraintes de validation utilisées par
// les entités du panneau, avec leurs messages anglais (traduits au rendu).
// MinLength, MaxLength, Matches et Email ignorent une valeur absente (Set=false), et
// Matches et Email aussi une chaîne vide ; seules NotBlank et NotNull la refusent.
package validate

import (
	"fmt"
	"regexp"
	"unicode/utf8"
)

// Messages anglais des contraintes (clés des traductions).
const (
	MsgNotBlank      = "This value should not be blank."
	MsgNotNull       = "This value should not be null."
	MsgNotValid      = "This value is not valid."
	MsgEmail         = "This value is not a valid email address."
	MsgChoice        = "The selected choice is invalid."
	MsgUsed          = "This value is already used."
	MsgExists        = "This value already exists." // unicité des comptes utilisateurs
	tooShortSingular = "This value is too short. It should have %d character or more."
	tooShortPlural   = "This value is too short. It should have %d characters or more."
	tooLongSingular  = "This value is too long. It should have %d character or less."
	tooLongPlural    = "This value is too long. It should have %d characters or less."
)

// emailHTML5 : motif « html5 » du validateur d'adresses.
var emailHTML5 = regexp.MustCompile(`^[a-zA-Z0-9.!#$%&'*+\/=?^_` + "`" + `{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)

// Value est une valeur de formulaire : Set=false équivaut à null (champ vide).
type Value struct {
	S   string
	Set bool
}

// Of renvoie la valeur d'un champ texte : une chaîne vide devient null (empty_data).
func Of(s string) Value { return Value{S: s, Set: s != ""} }

// Rule contrôle une valeur et renvoie un message ou "".
type Rule func(Value) string

// Check applique les règles dans l'ordre et renvoie toutes les violations.
func Check(v Value, rules ...Rule) []string {
	var out []string
	for _, r := range rules {
		if m := r(v); m != "" {
			out = append(out, m)
		}
	}
	return out
}

// NotBlank : valeur présente et non vide.
func NotBlank(v Value) string {
	if !v.Set || v.S == "" {
		return MsgNotBlank
	}
	return ""
}

// NotNull : valeur présente.
func NotNull(v Value) string {
	if !v.Set {
		return MsgNotNull
	}
	return ""
}

// MinLength : longueur en caractères (mb_strlen).
func MinLength(n int) Rule {
	return func(v Value) string {
		if v.Set && utf8.RuneCountInString(v.S) < n {
			return plural(n, tooShortSingular, tooShortPlural)
		}
		return ""
	}
}

// MaxLength : longueur en caractères (mb_strlen).
func MaxLength(n int) Rule {
	return func(v Value) string {
		if v.Set && utf8.RuneCountInString(v.S) > n {
			return plural(n, tooLongSingular, tooLongPlural)
		}
		return ""
	}
}

// MaxBytes : comme MaxLength, compté en octets (limite d'un format, par exemple les 72 octets
// que bcrypt lit d'un mot de passe) ; même message.
func MaxBytes(n int) Rule {
	return func(v Value) string {
		if v.Set && len(v.S) > n {
			return plural(n, tooLongSingular, tooLongPlural)
		}
		return ""
	}
}

// Matches : contrainte Regex (le motif doit correspondre).
func Matches(re *regexp.Regexp) Rule {
	return func(v Value) string {
		if v.Set && v.S != "" && !re.MatchString(v.S) {
			return MsgNotValid
		}
		return ""
	}
}

// Email : contrainte Email en mode html5.
func Email(v Value) string {
	if v.Set && v.S != "" && !emailHTML5.MatchString(v.S) {
		return MsgEmail
	}
	return ""
}

// plural : règle anglaise (1 → singulier).
func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf(one, n)
	}
	return fmt.Sprintf(many, n)
}
