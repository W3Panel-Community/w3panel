// Package form fournit ce dont les gabarits ont besoin pour les formulaires :
// noms et identifiants des champs (le JavaScript des pages en dépend), rendu HTML du
// thème form_div_layout (vecteurs de référence dans testdata/forms.json),
// lecture des valeurs postées et jeton CSRF « _token ».
package form

import (
	"net/http"
	"regexp"
	"strings"
)

// Kinds : types de champs utilisés par le panneau.
const (
	Text     = "text"
	Password = "password"
	Email    = "email"
	Integer  = "integer" // <input type="number">
	Number   = "number"  // NumberType : <input type="text">
	URL      = "url"
	Textarea = "textarea"
	Checkbox = "checkbox"
	Choice   = "choice"
	Hidden   = "hidden"
	Submit   = "submit"
	Button   = "button" // ButtonType : <button type="button">
)

// Attr est un attribut HTML ; l'ordre est conservé (comme les tableaux PHP).
type Attr struct {
	Key   string
	Value string
}

// Option est un choix d'un champ Choice.
type Option struct {
	Value string
	Label string
	Attr  []Attr // choice_attr (rendus après value, avant selected)
}

// Field est un champ d'un formulaire.
type Field struct {
	Name        string
	Kind        string
	Label       string // texte source (traduit au rendu) ; vide : nom « humanisé »
	NoLabel     bool   // label => false
	Required    bool
	Disabled    bool
	Attr        []Attr
	Options     []Option
	Multiple    bool
	Placeholder *string // Choice : option vide
	Value       string
	Values      []string // Choice multiple
	Checked     bool     // Checkbox
	Errors      []string
	Mapped      bool // indicatif (mapped => false du PHP) : sans effet sur la lecture ni le rendu
	form        *Form
	rendered    bool
}

// ID renvoie l'identifiant HTML du champ (« formulaire_champ », par exemple
// « site_new_php_domainName »).
func (f *Field) ID() string { return f.form.Name + "_" + f.Name }

// FullName renvoie le nom HTML du champ (« formulaire[champ] »).
func (f *Field) FullName() string { return f.form.Name + "[" + f.Name + "]" }

// Form est un formulaire nommé par son préfixe de bloc (nom du type sans
// « Type », en snake_case : SiteNewPhpType → « site_new_php »).
type Form struct {
	Name   string
	Action string
	Method string // POST par défaut
	Attr   []Attr // attributs de la balise <form>
	Fields []*Field
	Errors []string // erreurs globales
	// CSRFID : identifiant du jeton (nom du formulaire) ; vide = pas de jeton.
	CSRFID string
	token  string
}

// New crée un formulaire avec protection CSRF (champ « _token », identifiant = nom).
func New(name, action string) *Form {
	return &Form{Name: name, Action: action, Method: "POST", CSRFID: name}
}

// Add ajoute un champ et le renvoie.
func (f *Form) Add(field *Field) *Field {
	field.form = f
	f.Fields = append(f.Fields, field)
	return field
}

// Field renvoie un champ par son nom (nil s'il n'existe pas).
func (f *Form) Field(name string) *Field {
	for _, fd := range f.Fields {
		if fd.Name == name {
			return fd
		}
	}
	return nil
}

// SetToken pose la valeur du jeton CSRF à rendre (calculée par la session).
func (f *Form) SetToken(token string) { f.token = token }

// Valid indique l'absence d'erreur.
func (f *Form) Valid() bool {
	if len(f.Errors) > 0 {
		return false
	}
	for _, fd := range f.Fields {
		if len(fd.Errors) > 0 {
			return false
		}
	}
	return true
}

// Submitted indique si la requête soumet ce formulaire (méthode et présence du nom).
func (f *Form) Submitted(r *http.Request) bool {
	if r.Method != f.Method {
		return false
	}
	if err := r.ParseForm(); err != nil {
		return false
	}
	for k := range r.PostForm {
		if strings.HasPrefix(k, f.Name+"[") {
			return true
		}
	}
	return false
}

// trimRe : nettoyage des champs (espaces Unicode, caractères de contrôle et de
// format en tête et en fin), appliqué aux champs texte, pas aux mots de passe ni choix.
var trimRe = regexp.MustCompile(`^[\pZ\p{Cc}\p{Cf}]+|[\pZ\p{Cc}\p{Cf}]+$`)

// Bind lit les valeurs postées dans les champs (champs désactivés et boutons ignorés) et
// vérifie le jeton CSRF. valid reçoit l'identifiant et la valeur du jeton. Renvoie false si le jeton est invalide (message
// d'erreur global ajouté).
func (f *Form) Bind(r *http.Request, valid func(id, token string) bool) bool {
	_ = r.ParseForm()
	get := func(name string) []string { return r.PostForm[f.Name+"["+name+"]"] }
	for _, fd := range f.Fields {
		if fd.Disabled || fd.Kind == Submit || fd.Kind == Button {
			continue
		}
		vals := get(fd.Name)
		switch fd.Kind {
		case Checkbox:
			fd.Checked = len(vals) > 0
		case Choice:
			if fd.Multiple {
				fd.Values = vals
			} else if len(vals) > 0 {
				fd.Value = vals[0]
			} else {
				fd.Value = ""
			}
		case Password:
			fd.Value = firstValue(vals)
		default:
			fd.Value = trimRe.ReplaceAllString(firstValue(vals), "")
		}
	}
	if f.CSRFID != "" {
		token := firstValue(r.PostForm[f.Name+"[_token]"])
		if !valid(f.CSRFID, token) {
			f.Errors = append(f.Errors, "The CSRF token is invalid. Please try to resubmit the form.")
			return false
		}
	}
	return true
}

// firstValue renvoie la première valeur soumise (vide sinon).
func firstValue(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// --- Rendu (form_div_layout.html.twig) -----------------------------------------------

// Translator traduit un texte source (libellés, placeholders, choix).
type Translator func(string) string

// escaper : htmlspecialchars(ENT_QUOTES) comme l'échappement de Twig (&quot;, &#039;).
var escaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#039;")

// escapeHTML échappe une chaîne pour le HTML (htmlspecialchars).
func escapeHTML(s string) string { return escaper.Replace(s) }

// writeAttrs écrit les attributs HTML du champ (valeurs traduites si besoin, échappées).
func writeAttrs(b *strings.Builder, attrs []Attr, tr Translator) {
	for _, a := range attrs {
		v := a.Value
		if a.Key == "placeholder" || a.Key == "title" {
			v = tr(v)
		}
		b.WriteString(" " + a.Key + `="` + escapeHTML(v) + `"`)
	}
}

// humanize : FormRenderer::humanize (« siteUser » → « Site user »).
func humanize(s string) string {
	var b strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' && i > 0 {
			b.WriteByte('_')
		}
		b.WriteRune(r)
	}
	t := strings.TrimSpace(regexp.MustCompile(`[_\s]+`).ReplaceAllString(b.String(), " "))
	t = strings.ToLower(t)
	if t == "" {
		return t
	}
	return strings.ToUpper(t[:1]) + t[1:]
}

// labelText renvoie le libellé traduit (nom du champ mis en forme à défaut).
func (f *Field) labelText(tr Translator) string {
	if f.Label == "" {
		return tr(humanize(f.Name))
	}
	return tr(f.Label)
}

// Widget : form_widget(champ).
func (f *Field) Widget(tr Translator) string {
	f.rendered = true
	var b strings.Builder
	common := func(required bool) {
		b.WriteString(`id="` + escapeHTML(f.ID()) + `" name="` + escapeHTML(f.FullName()) + `"`)
		if f.Multiple {
			b.Reset()
			b.WriteString(`id="` + escapeHTML(f.ID()) + `" name="` + escapeHTML(f.FullName()) + `[]"`)
		}
		if f.Disabled {
			b.WriteString(` disabled="disabled"`)
		}
		if required {
			b.WriteString(` required="required"`)
		}
		writeAttrs(&b, f.Attr, tr)
	}
	switch f.Kind {
	case Textarea:
		var inner strings.Builder
		b.WriteString("<textarea ")
		common(f.Required)
		inner.WriteString(b.String())
		return inner.String() + ">" + escapeHTML(f.Value) + "</textarea>"
	case Checkbox:
		b.WriteString(`<input type="checkbox" `)
		common(f.Required)
		b.WriteString(` value="1"`)
		if f.Checked {
			b.WriteString(` checked="checked"`)
		}
		b.WriteString(" />")
		return b.String()
	case Submit, Button:
		b.WriteString(`<button type="` + f.Kind + `" id="` + escapeHTML(f.ID()) + `" name="` + escapeHTML(f.FullName()) + `"`)
		if f.Disabled {
			b.WriteString(` disabled="disabled"`)
		}
		writeAttrs(&b, f.Attr, tr)
		b.WriteString(">" + escapeHTML(f.labelText(tr)) + "</button>")
		return b.String()
	case Choice:
		// Select obligatoire sans option vide : l'attribut required est retiré
		// (choice_widget_collapsed).
		required := f.Required && (f.Placeholder != nil || f.Multiple)
		var sel strings.Builder
		sel.WriteString("<select ")
		b.Reset()
		common(required)
		sel.WriteString(b.String())
		if f.Multiple {
			sel.WriteString(` multiple="multiple"`)
		}
		sel.WriteString(">")
		if f.Placeholder != nil {
			sel.WriteString(`<option value=""`)
			if required && f.Value == "" {
				sel.WriteString(` selected="selected"`)
			}
			label := ""
			if *f.Placeholder != "" {
				label = tr(*f.Placeholder)
			}
			sel.WriteString(">" + escapeHTML(label) + "</option>")
		}
		for _, o := range f.Options {
			sel.WriteString(`<option value="` + escapeHTML(o.Value) + `"`)
			writeAttrs(&sel, o.Attr, tr)
			if f.selected(o.Value) {
				sel.WriteString(` selected="selected"`)
			}
			sel.WriteString(">" + escapeHTML(tr(o.Label)) + "</option>")
		}
		sel.WriteString("</select>")
		return sel.String()
	}
	typ := map[string]string{Text: "text", Password: "password", Email: "email", Integer: "number", Number: "text", URL: "url", Hidden: "hidden"}[f.Kind]
	if typ == "" {
		typ = "text"
	}
	b.WriteString(`<input type="` + typ + `" `)
	common(f.Required)
	b.WriteString(" ")
	// Un mot de passe n'est jamais réaffiché.
	if f.Value != "" && f.Kind != Password {
		b.WriteString(`value="` + escapeHTML(f.Value) + `" `)
	}
	b.WriteString("/>")
	return b.String()
}

// HasOption indique si v fait partie des choix (ChoiceType refuse toute autre valeur).
func (f *Field) HasOption(v string) bool {
	for _, o := range f.Options {
		if o.Value == v {
			return true
		}
	}
	return false
}

// selected indique si l'option v est choisie.
func (f *Field) selected(v string) bool {
	if f.Multiple {
		for _, x := range f.Values {
			if x == v {
				return true
			}
		}
		return false
	}
	return f.Value == v
}

// LabelHTML : form_label(champ, null, {'label_attr': labelAttr}) ; vide pour un champ
// sans libellé, caché ou bouton.
func (f *Field) LabelHTML(labelAttr []Attr, tr Translator) string {
	if f.NoLabel || f.Kind == Submit || f.Kind == Button || f.Kind == Hidden {
		return ""
	}
	attrs := append([]Attr(nil), labelAttr...)
	hasFor := false
	for _, a := range attrs {
		if a.Key == "for" {
			hasFor = true
		}
	}
	if !hasFor {
		attrs = append(attrs, Attr{"for", f.ID()})
	}
	if f.Required {
		found := false
		for i, a := range attrs {
			if a.Key == "class" {
				attrs[i].Value = strings.TrimSpace(a.Value + " required")
				found = true
			}
		}
		if !found {
			attrs = append(attrs, Attr{"class", "required"})
		}
	}
	var b strings.Builder
	b.WriteString("<label")
	for _, a := range attrs {
		b.WriteString(" " + a.Key + `="` + escapeHTML(a.Value) + `"`)
	}
	b.WriteString(">" + escapeHTML(f.labelText(tr)) + "</label>")
	return b.String()
}

// ErrorsHTML : form_errors(champ).
func (f *Field) ErrorsHTML(tr Translator) string {
	if len(f.Errors) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("<ul>")
	for _, e := range f.Errors {
		if tr != nil {
			e = tr(e) // G-210 (AG-55) : erreurs traduites (jamais jusque-là)
		}
		b.WriteString("<li>" + escapeHTML(e) + "</li>")
	}
	b.WriteString("</ul>")
	return b.String()
}

// Start : form_start(form).
func (f *Form) Start() string {
	method := strings.ToLower(f.Method)
	if method == "" {
		method = "post"
	}
	s := `<form name="` + escapeHTML(f.Name) + `" method="` + method + `"`
	if f.Action != "" {
		s += ` action="` + escapeHTML(f.Action) + `"`
	}
	var b strings.Builder
	writeAttrs(&b, f.Attr, func(s string) string { return s })
	return s + b.String() + ">"
}

// End : form_end(form) — champs non rendus (form_rest), jeton CSRF compris, puis </form>.
func (f *Form) End(tr Translator) string {
	var b strings.Builder
	for _, fd := range f.Fields {
		if fd.rendered {
			continue
		}
		switch fd.Kind {
		case Hidden:
			b.WriteString(fd.Widget(tr))
		case Submit, Button:
			b.WriteString("<div>" + fd.Widget(tr) + "</div>")
		default:
			b.WriteString("<div>" + fd.LabelHTML(nil, tr) + fd.ErrorsHTML(tr) + fd.Widget(tr) + "</div>")
		}
	}
	if f.CSRFID != "" {
		b.WriteString(`<input type="hidden" id="` + escapeHTML(f.Name) + `__token" name="` + escapeHTML(f.Name) + `[_token]" value="` + escapeHTML(f.token) + `" />`)
	}
	b.WriteString("</form>")
	return b.String()
}

// ErrorMessages : Controller::getErrorMessages du PHP (erreurs globales, puis
// « Libellé: message » pour chaque champ), affiché par UI/form-errors.html.twig.
func (f *Form) ErrorMessages(tr Translator) []string {
	var out []string
	for _, e := range f.Errors {
		if tr != nil {
			e = tr(e)
		}
		out = append(out, e)
	}
	for _, fd := range f.Fields {
		if fd.Kind == Submit || fd.Kind == Button {
			continue
		}
		for _, e := range fd.Errors {
			if tr != nil {
				e = tr(e) // G-210 (AG-55) : erreurs traduites (jamais jusque-là)
			}
			label := ""
			if !fd.NoLabel {
				label = fd.labelText(tr)
			}
			if label != "" {
				out = append(out, label+": "+e)
			} else {
				out = append(out, e)
			}
		}
	}
	return out
}
