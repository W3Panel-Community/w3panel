package logevents

import (
	"regexp"
	"strings"
)

// Masked remplace la valeur d'un secret reconnu.
const Masked = "[masked]"

// Noms de champs dont la valeur est un secret. Les mots courts (« pass », « pwd ») doivent être un
// mot entier ou suivre un séparateur : « bypass=1 » n'est pas un mot de passe.
const (
	longSecretNames  = `password|passwd|passphrase|mot_de_passe|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|encryption[_-]?key|authorization|cookie|credentials?`
	shortSecretNames = `pass|pwd|mdp`
	secretKey        = `\b(?:[A-Za-z0-9_.\-]*(?:` + longSecretNames + `)|(?:[A-Za-z0-9_.\-]*[_.\-])?(?:` + shortSecretNames + `))`
	// escapedKey : nom court collé à un saut de ligne échappé (« \npwd=… » dans une chaîne).
	escapedKey = `\\[nrt](?:` + shortSecretNames + `)`
)

var (
	pemRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)`)
	// headerRe : en-têtes HTTP sans guillemets ; toute la valeur, jusqu'à la fin de la ligne.
	headerRe = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|(?:set-)?cookie)([ \t]*[:=][ \t]*)[^\s"'\\][^\r\n"']*`)
	bearerRe = regexp.MustCompile(`(?i)\b(bearer[ \t]+)[A-Za-z0-9._~+/=\-]{8,}`)
	// pairRe : nom, séparateur, valeur. Valeur : liste ou objet JSON, \"…\" (JSON dans une chaîne),
	// "…", '…', guillemet jamais refermé (ligne coupée), ou mot sans guillemets.
	pairRe = regexp.MustCompile(`(?i)(` + secretKey + `|` + escapedKey + `)(\\?["']?[ \t]*(?:=>|=|:)[ \t]*)(\[[^\]\r\n]*\]?|\{[^}\r\n]*\}?|\\"(?:[^"\\]|\\[^"])*\\"|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\\?["'][^\r\n]*|[^\s&"'<]+)`)
	// optionRe : « --password valeur » d'une ligne de commande.
	optionRe = regexp.MustCompile(`(?i)(--(?:` + longSecretNames + `|` + shortSecretNames + `)[ \t]+)([^\s\-]\S*)`)
	// sqlRe : IDENTIFIED BY '…', PASSWORD '…', PASSWORD('…').
	sqlRe = regexp.MustCompile(`(?i)\b(identified[ \t]+(?:by|via|with)\b[^'\r\n]{0,80}|password[ \t]*\(?[ \t]*)'(?:[^'\\]|\\.|'')*(?:'|\z)`)
	// userinfoRe : mot de passe d'une URL ; va jusqu'au dernier @ avant le chemin.
	userinfoRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://[^\s/:@]*:)[^\s/]+@`)
	// paramRe : paramètres d'URL sensibles que leur nom seul ne trahit pas ailleurs.
	paramRe = regexp.MustCompile(`(?i)([?&](?:code|key|sig|signature|x-amz-signature|x-amz-credential|auth|session|sid|state|nonce|otp)=)[^\s&"'<]+`)
	// formatRe : jetons reconnus à leur forme, où qu'ils soient (W3Panel, GitHub, GitLab, Slack,
	// Stripe, AWS, JWT) ; valeurs chiffrées de la base du panneau (« enc: »).
	formatRe = regexp.MustCompile(`\blpmcp_[0-9a-f]{12}_[A-Za-z0-9_\-]{20,}|\blpk_[A-Za-z0-9_\-]{16,}|\b(?:gh[pousr]_|github_pat_|glpat-|xox[abeprs]-|sk-|sk_live_|rk_live_)[A-Za-z0-9_\-]{16,}|\bAKIA[A-Z0-9]{16}\b|\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*|\benc:[A-Za-z0-9+/=_\-]{16,}`)
	keyRe    = regexp.MustCompile(`(?i)^` + strings.TrimPrefix(secretKey, `\b`) + `$`)
)

// hints : sans aucun de ces mots, les motifs « nom = valeur » ne sont pas essayés.
var hints = []string{"pass", "pwd", "mdp", "secret", "token", "key", "authorization", "cookie", "credential", "bearer", "identified"}

// formatHints : débuts des jetons de formatRe.
var formatHints = []string{"lpmcp_", "lpk_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox", "sk-", "sk_live_", "rk_live_", "AKIA", "eyJ", "enc:"}

// containsAny : filtre rapide avant une expression régulière, bien plus lente.
func containsAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// Mask remplace les secrets reconnus par [masked]. C'est une réduction du risque : un secret écrit
// sous une forme inattendue passe.
func Mask(s string) string {
	if low := strings.ToLower(s); containsAny(low, hints) {
		s = maskNamed(s, low)
	}
	if strings.Contains(s, "://") {
		s = userinfoRe.ReplaceAllString(s, "${1}"+Masked+"@")
	}
	if strings.ContainsAny(s, "?&") {
		s = paramRe.ReplaceAllString(s, "${1}"+Masked)
	}
	if !containsAny(s, formatHints) {
		return s
	}
	return formatRe.ReplaceAllStringFunc(s, func(m string) string {
		// L'identifiant public d'un jeton MCP est gardé : il dit quel jeton révoquer.
		if strings.HasPrefix(m, "lpmcp_") {
			return m[:len("lpmcp_")+13] + Masked
		}
		return Masked
	})
}

// maskNamed : low est s en minuscules, pour n'essayer que les motifs dont le mot est présent.
func maskNamed(s, low string) string {
	if strings.Contains(s, "-----BEGIN ") {
		s = pemRe.ReplaceAllString(s, Masked)
	}
	if strings.Contains(low, "authorization") || strings.Contains(low, "cookie") {
		s = headerRe.ReplaceAllString(s, "${1}${2}"+Masked)
	}
	if strings.Contains(low, "bearer") {
		s = bearerRe.ReplaceAllString(s, "${1}"+Masked)
	}
	if strings.Contains(s, "'") && (strings.Contains(low, "identified") || strings.Contains(low, "password")) {
		s = sqlRe.ReplaceAllString(s, "${1}'"+Masked+"'")
	}
	if strings.Contains(s, "--") {
		s = optionRe.ReplaceAllString(s, "${1}"+Masked)
	}
	if !strings.ContainsAny(s, "=:") {
		return s
	}
	return pairRe.ReplaceAllStringFunc(s, func(m string) string {
		p := pairRe.FindStringSubmatch(m)
		if p == nil {
			return Masked
		}
		// Dossier courant, écrit par sudo à chaque commande : pas un mot de passe.
		if (p[1] == "PWD" || p[1] == "OLDPWD") && strings.HasPrefix(p[3], "/") {
			return m
		}
		return p[1] + p[2] + maskValue(p[3])
	})
}

// maskValue garde les guillemets (un objet JSON reste lisible) et les réponses qui ne sont pas un
// secret : « (using password: YES) » de MariaDB aide au diagnostic.
func maskValue(v string) string {
	switch strings.ToLower(strings.TrimRight(v, ").,;")) {
	case "yes", "no", "true", "false", "null", `""`, "''":
		return v
	}
	for _, q := range []string{`\"`, `"`, `'`} {
		if strings.HasPrefix(v, q) {
			if len(v) >= 2*len(q) && strings.HasSuffix(v, q) {
				return q + Masked + q
			}
			return q + Masked
		}
	}
	return Masked
}

// secretName indique si la valeur d'un champ de ce nom doit être masquée.
func secretName(key string) bool {
	return containsAny(strings.ToLower(key), hints) && keyRe.MatchString(key)
}
