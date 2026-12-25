// Package extpage lit les pages décrites en JSON par les modules externes
// (doc_modules-externes-protocole.md, §4), signe la définition de leurs formulaires et de leurs
// boutons, et relit ce que le navigateur renvoie. Fonctions pures : le dessin est dans
// internal/panel, l'appel au module dans internal/extmanage.
package extpage

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"unicode"
	"unicode/utf8"

	"w3panel/internal/extmodule"
)

// Bornes d'une page.
const (
	MaxSize    = 1 << 20
	maxBlocks  = 200
	maxRows    = 1000
	maxColumns = 20
	maxFields  = 100
	maxOptions = 500
	maxItems   = 200
	maxButtons = 5 // par ligne de tableau
	// DefaultMax, DefaultTextareaMax : longueur d'un champ sans « max » ; MaxText : plafond.
	DefaultMax         = 1000
	DefaultTextareaMax = 20000
	MaxText            = 100000
)

// ErrPage : réponse du module qui ne peut pas être dessinée.
var ErrPage = errors.New("page de module invalide")

func bad(format string, args ...any) error {
	return fmt.Errorf("%w : %s", ErrPage, fmt.Sprintf(format, args...))
}

// Types de champs.
const (
	FieldText     = "text"
	FieldEmail    = "email"
	FieldPassword = "password"
	FieldNumber   = "number"
	FieldTextarea = "textarea"
	FieldSelect   = "select"
	FieldCheckbox = "checkbox"
	FieldToggle   = "toggle"
)

var (
	fieldTypes = []string{FieldText, FieldEmail, FieldPassword, FieldNumber, FieldTextarea, FieldSelect, FieldCheckbox, FieldToggle}
	levels     = []string{"info", "success", "warning", "danger"}

	nameRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`)
	// PageRe : nom d'une page ; JobRe : identifiant d'une tâche.
	PageRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	JobRe  = regexp.MustCompile(`^j_[A-Za-z0-9_-]{1,64}$`)
)

// Page : page lue et vérifiée.
type Page struct {
	UI     int                 `json:"ui"`
	Title  string              `json:"title"`
	Blocks []Block             `json:"-"`
	Errors map[string][]string `json:"errors"`
	// Warnings : blocs et champs inconnus, ignorés (journal du panneau).
	Warnings []string `json:"-"`
}

// Item : libellé et valeur d'un bloc keyvalue.
type Item struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// Button : bouton seul ou d'une ligne de tableau ; Value est rendue telle quelle au module.
type Button struct {
	Action  string `json:"action"`
	Label   string `json:"label"`
	Value   string `json:"value"`
	Confirm string `json:"confirm"`
}

// Row : ligne d'un tableau.
type Row struct {
	Cells   []string `json:"cells"`
	Actions []Button `json:"actions"`
}

// Option : choix d'un select.
type Option struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// Block : bloc d'une page ; les champs remplis dépendent de Type.
type Block struct {
	Type    string            `json:"type"`
	Text    string            `json:"text"`
	Level   json.RawMessage   `json:"level"`
	Items   []Item            `json:"items"`
	Columns []string          `json:"columns"`
	Rows    []Row             `json:"rows"`
	ID      string            `json:"id"`
	Submit  string            `json:"submit"`
	Raw     []json.RawMessage `json:"fields"`
	Fields  []Field           `json:"-"`
	Page    string            `json:"page"`
	Job     string            `json:"job"`
	Name    string            `json:"name"`
	Button
}

// Tone : niveau d'une alerte ou d'une pastille.
func (b *Block) Tone() string {
	var s string
	if json.Unmarshal(b.Level, &s) == nil && slices.Contains(levels, s) {
		return s
	}
	return "info"
}

// Heading : niveau d'un titre (2 ou 3).
func (b *Block) Heading() int {
	if string(b.Level) == "3" {
		return 3
	}
	return 2
}

// Field : champ d'un formulaire.
type Field struct {
	Type     string          `json:"type"`
	Name     string          `json:"name"`
	Label    string          `json:"label"`
	Help     string          `json:"help"`
	Required bool            `json:"required"`
	Min      *int64          `json:"min"`
	Max      *int64          `json:"max"`
	Options  []Option        `json:"options"`
	Shows    []string        `json:"shows"`
	Default  json.RawMessage `json:"value"`

	// Value, Checked : valeur montrée (tirée de Default, puis de la saisie après une erreur).
	Value   string   `json:"-"`
	Checked bool     `json:"-"`
	Errors  []string `json:"-"`
	// ShownBy : case qui montre ce champ (vide : toujours montré).
	ShownBy string `json:"-"`
}

// Boolean : case à cocher ou bascule.
func (f *Field) Boolean() bool { return f.Type == FieldCheckbox || f.Type == FieldToggle }

// clean : UTF-8 valide, sans caractère de contrôle hors fin de ligne et tabulation.
func clean(texts ...string) error {
	for _, s := range texts {
		if !utf8.ValidString(s) {
			return bad("UTF-8 invalide")
		}
		for _, r := range s {
			if unicode.IsControl(r) && r != '\n' && r != '\t' {
				return bad("caractère de contrôle U+%04X", r)
			}
		}
	}
	return nil
}

// Parse lit une page. Un type de bloc ou de champ inconnu est ignoré et noté dans Warnings ; un
// bloc connu mais mal formé fait refuser la page.
func Parse(data []byte) (*Page, error) {
	if len(data) > MaxSize {
		return nil, bad("plus de %d octets", MaxSize)
	}
	if !utf8.Valid(data) {
		return nil, bad("UTF-8 invalide")
	}
	var in struct {
		Page
		Raw []json.RawMessage `json:"blocks"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, bad("%v", err)
	}
	p := &in.Page
	if p.UI != extmodule.UIVersion {
		return nil, bad("ui %d : le panneau dessine la version %d", p.UI, extmodule.UIVersion)
	}
	if p.Title == "" {
		return nil, bad("title absent")
	}
	if len(in.Raw) > maxBlocks {
		return nil, bad("plus de %d blocs", maxBlocks)
	}
	if err := clean(p.Title); err != nil {
		return nil, err
	}
	for name, errs := range p.Errors {
		if err := clean(append([]string{name}, errs...)...); err != nil {
			return nil, err
		}
	}
	rows, forms := 0, map[string]bool{}
	for i, raw := range in.Raw {
		var kind struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(raw, &kind); err != nil {
			return nil, bad("bloc %d : %v", i+1, err)
		}
		if !slices.Contains(blockTypes, kind.Type) {
			p.Warnings = append(p.Warnings, fmt.Sprintf("bloc %d : type %q inconnu, ignoré", i+1, kind.Type))
			continue
		}
		var b Block
		if err := json.Unmarshal(raw, &b); err != nil {
			return nil, bad("bloc %d : %v", i+1, err)
		}
		if err := p.check(&b); err != nil {
			return nil, fmt.Errorf("bloc %d (%s) : %w", i+1, b.Type, err)
		}
		if rows += len(b.Rows); rows > maxRows {
			return nil, bad("plus de %d lignes de tableau", maxRows)
		}
		if b.Type == "form" {
			if forms[b.ID] {
				return nil, bad("formulaire %q en double", b.ID)
			}
			forms[b.ID] = true
		}
		p.Blocks = append(p.Blocks, b)
	}
	return p, nil
}

var blockTypes = []string{"heading", "text", "alert", "badge", "code", "keyvalue", "table", "form", "button", "link", "progress", "secret"}

func (p *Page) check(b *Block) error {
	if err := clean(b.Text, b.Submit, b.Label, b.Value, b.Confirm); err != nil {
		return err
	}
	switch b.Type {
	case "heading", "text", "alert", "badge", "code":
		if b.Text == "" {
			return bad("text absent")
		}
	case "keyvalue":
		if len(b.Items) > maxItems {
			return bad("plus de %d éléments", maxItems)
		}
		for _, it := range b.Items {
			if err := clean(it.Label, it.Value); err != nil {
				return err
			}
		}
	case "table":
		if len(b.Columns) == 0 || len(b.Columns) > maxColumns {
			return bad("de 1 à %d colonnes", maxColumns)
		}
		if err := clean(b.Columns...); err != nil {
			return err
		}
		for _, r := range b.Rows {
			if len(r.Cells) != len(b.Columns) {
				return bad("ligne de %d cellules pour %d colonnes", len(r.Cells), len(b.Columns))
			}
			if len(r.Actions) > maxButtons {
				return bad("plus de %d boutons par ligne", maxButtons)
			}
			if err := clean(r.Cells...); err != nil {
				return err
			}
			for i := range r.Actions {
				if err := r.Actions[i].check(); err != nil {
					return err
				}
			}
		}
	case "form":
		return p.checkForm(b)
	case "button":
		return b.Button.check()
	case "link":
		if !PageRe.MatchString(b.Page) || b.Label == "" {
			return bad("page ou label invalide")
		}
	case "progress", "secret":
		if !JobRe.MatchString(b.Job) {
			return bad("job %q invalide", b.Job)
		}
		if b.Type == "secret" && !nameRe.MatchString(b.Name) {
			return bad("name %q invalide", b.Name)
		}
	}
	return nil
}

func (b *Button) check() error {
	if !nameRe.MatchString(b.Action) || b.Label == "" {
		return bad("action ou label invalide")
	}
	return clean(b.Label, b.Value, b.Confirm)
}

func (p *Page) checkForm(b *Block) error {
	if !nameRe.MatchString(b.ID) || b.Submit == "" {
		return bad("id ou submit invalide")
	}
	if len(b.Raw) > maxFields {
		return bad("plus de %d champs", maxFields)
	}
	index := map[string]int{}
	for _, raw := range b.Raw {
		var f Field
		if err := json.Unmarshal(raw, &f); err != nil {
			return bad("champ : %v", err)
		}
		if !slices.Contains(fieldTypes, f.Type) {
			p.Warnings = append(p.Warnings, fmt.Sprintf("formulaire %q : champ %q de type %q inconnu, ignoré", b.ID, f.Name, f.Type))
			continue
		}
		if !nameRe.MatchString(f.Name) {
			return bad("nom de champ %q", f.Name)
		}
		if _, dup := index[f.Name]; dup {
			return bad("champ %q en double", f.Name)
		}
		if err := f.check(); err != nil {
			return fmt.Errorf("champ %q : %w", f.Name, err)
		}
		f.Errors = p.Errors[f.Name]
		index[f.Name] = len(b.Fields)
		b.Fields = append(b.Fields, f)
	}
	for i := range b.Fields {
		t := &b.Fields[i]
		for _, name := range t.Shows {
			j, ok := index[name]
			if !ok { // champ de type inconnu, donc ignoré, ou nom faux
				p.Warnings = append(p.Warnings, fmt.Sprintf("formulaire %q : %q montre %q, absent", b.ID, t.Name, name))
				continue
			}
			// Un seul niveau : ni bascule montrée par une autre, ni champ montré par deux.
			if s := &b.Fields[j]; s.Type == FieldToggle || s.ShownBy != "" {
				return bad("%q ne peut pas montrer %q", t.Name, name)
			}
			b.Fields[j].ShownBy = t.Name
		}
	}
	return nil
}

func (f *Field) check() error {
	if f.Label == "" {
		return bad("label absent")
	}
	if err := clean(f.Label, f.Help); err != nil {
		return err
	}
	if len(f.Shows) > 0 && f.Type != FieldToggle {
		return bad("shows : réservé à toggle")
	}
	if f.Type == FieldSelect {
		if len(f.Options) > maxOptions {
			return bad("plus de %d choix", maxOptions)
		}
		seen := map[string]bool{}
		for _, o := range f.Options {
			if err := clean(o.Value, o.Label); err != nil {
				return err
			}
			if seen[o.Value] {
				return bad("choix %q en double", o.Value)
			}
			seen[o.Value] = true
		}
	} else if len(f.Options) > 0 {
		return bad("options : réservé à select")
	}
	switch f.Type {
	case FieldText, FieldEmail, FieldPassword, FieldTextarea:
		if f.Max == nil {
			n := int64(DefaultMax)
			if f.Type == FieldTextarea {
				n = DefaultTextareaMax
			}
			f.Max = &n
		}
		if *f.Max < 1 || *f.Max > MaxText || f.Min != nil && (*f.Min < 0 || *f.Min > *f.Max) {
			return bad("min ou max hors bornes")
		}
	case FieldNumber:
		if f.Min != nil && f.Max != nil && *f.Min > *f.Max {
			return bad("min plus grand que max")
		}
	}
	return f.setDefault()
}

// setDefault : valeur de départ, du type du champ ; un mot de passe n'en a jamais.
func (f *Field) setDefault() error {
	if len(f.Default) == 0 || string(f.Default) == "null" || f.Type == FieldPassword {
		return nil
	}
	switch {
	case f.Boolean():
		if json.Unmarshal(f.Default, &f.Checked) != nil {
			return bad("value : booléen attendu")
		}
	case f.Type == FieldNumber:
		var n int64
		if json.Unmarshal(f.Default, &n) != nil {
			return bad("value : entier attendu")
		}
		f.Value = strconv.FormatInt(n, 10)
	default:
		if json.Unmarshal(f.Default, &f.Value) != nil {
			return bad("value : texte attendu")
		}
		return clean(f.Value)
	}
	return nil
}

// Form : formulaire d'identifiant id, ou nil.
func (p *Page) Form(id string) *Block {
	for i := range p.Blocks {
		if b := &p.Blocks[i]; b.Type == "form" && b.ID == id {
			return b
		}
	}
	return nil
}

// Refill remet la saisie dans le formulaire id après une erreur : jamais les mots de passe.
func (p *Page) Refill(id string, in *Input) {
	b := p.Form(id)
	if b == nil {
		return
	}
	for i := range b.Fields {
		f := &b.Fields[i]
		d := in.def.field(f.Name)
		if d == nil || d.Type != f.Type || f.Type == FieldPassword {
			continue
		}
		raw, sent := in.raw[f.Name]
		if f.Boolean() {
			f.Checked = sent
		} else if f.Type != FieldSelect || slices.ContainsFunc(f.Options, func(o Option) bool { return o.Value == raw }) {
			f.Value = raw
		}
	}
}

// AddErrors ajoute au formulaire id les refus du panneau.
func (p *Page) AddErrors(id string, errs map[string][]string) {
	if b := p.Form(id); b != nil {
		for i := range b.Fields {
			b.Fields[i].Errors = append(b.Fields[i].Errors, errs[b.Fields[i].Name]...)
		}
	}
}

// Reply : réponse d'un module à une action : une page, ou une redirection vers une de ses pages.
type Reply struct {
	Page     *Page
	Redirect string
	Job      string
	Flash    *Flash
}

// Flash : message montré une fois après une redirection.
type Flash struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

// ParseReply lit la réponse d'une action.
func ParseReply(data []byte) (*Reply, error) {
	var in struct {
		Redirect *string `json:"redirect"`
		Job      string  `json:"job"`
		Flash    *Flash  `json:"flash"`
	}
	if len(data) > MaxSize {
		return nil, bad("plus de %d octets", MaxSize)
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, bad("%v", err)
	}
	if in.Redirect == nil {
		p, err := Parse(data)
		if err != nil {
			return nil, err
		}
		return &Reply{Page: p}, nil
	}
	if !PageRe.MatchString(*in.Redirect) {
		return nil, bad("redirect %q invalide", *in.Redirect)
	}
	if in.Job != "" && !JobRe.MatchString(in.Job) {
		return nil, bad("job %q invalide", in.Job)
	}
	if in.Flash != nil {
		if err := clean(in.Flash.Text); err != nil {
			return nil, err
		}
		if !slices.Contains(levels, in.Flash.Level) {
			in.Flash.Level = "info"
		}
		if in.Flash.Text == "" {
			in.Flash = nil
		}
	}
	return &Reply{Redirect: *in.Redirect, Job: in.Job, Flash: in.Flash}, nil
}
