package secret

// HintMinLength : longueur (en caractères) à partir de laquelle un rappel montre la fin du
// secret ; en dessous, montrer 3 caractères en livrerait une trop grande part.
const HintMinLength = 8

// HintTail : nombre de derniers caractères montrés par Hint.
const HintTail = 3

// Hint : rappel d'un secret enregistré pour un champ laissé vide (demande de l'utilisateur,
// 18 nov. 2026) : huit points suivis des 3 derniers caractères ; points seuls pour un secret
// de moins de HintMinLength caractères ; vide sans secret.
func Hint(v string) string {
	if v == "" {
		return ""
	}
	return "••••••••" + Tail(v)
}

// Tail : 3 derniers caractères d'un secret de HintMinLength caractères au moins, vide sinon.
func Tail(v string) string {
	r := []rune(v)
	if len(r) < HintMinLength {
		return ""
	}
	return string(r[len(r)-HintTail:])
}
