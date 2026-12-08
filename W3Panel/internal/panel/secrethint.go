package panel

import (
	"encoding/json"

	"w3panel/internal/form"
	"w3panel/internal/secret"
)

// hintPlaceholder : le champ laissé vide montre le rappel du secret enregistré (huit points et
// ses 3 derniers caractères, voir secret.Hint) au lieu de son exemple ; sans secret : inchangé.
// Les attributs sont recopiés (ils peuvent être partagés entre formulaires).
func hintPlaceholder(fd *form.Field, stored string) {
	setHint(fd, secret.Hint(stored))
}

// setHint : place le rappel h (déjà calculé) comme exemple du champ ; h vide : inchangé.
func setHint(fd *form.Field, h string) {
	if fd == nil || h == "" {
		return
	}
	attrs := make([]form.Attr, 0, len(fd.Attr)+1)
	for _, a := range fd.Attr {
		if a.Key != "placeholder" {
			attrs = append(attrs, a)
		}
	}
	fd.Attr = append(attrs, form.Attr{Key: "placeholder", Value: h})
}

// serviceAccountKeyID : identifiant de clé (private_key_id) d'un compte de service JSON, vide
// s'il est illisible ; rappel de la clé enregistrée sans montrer la clé privée.
func serviceAccountKeyID(raw string) string {
	var m struct {
		ID string `json:"private_key_id"`
	}
	if json.Unmarshal([]byte(raw), &m) != nil {
		return ""
	}
	return m.ID
}
