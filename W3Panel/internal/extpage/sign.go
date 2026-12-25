package extpage

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/validate"
)

// Lifetime : durée d'une définition signée ; au-delà, la page est à recharger.
const Lifetime = 12 * time.Hour

var (
	// ErrDefinition : définition absente, modifiée, périmée ou faite pour un autre contexte.
	ErrDefinition = errors.New("définition de formulaire refusée")
	// ErrUndeclared : le navigateur a envoyé un champ que le module n'a pas déclaré.
	ErrUndeclared = errors.New("champ non déclaré")
)

// Key tire du secret de l'application la clé de signature des définitions (nil sans secret).
func Key(appSecret []byte) []byte {
	if len(appSecret) == 0 {
		return nil
	}
	m := hmac.New(sha256.New, appSecret)
	m.Write([]byte("w3panel-extpage-v1"))
	return m.Sum(nil)
}

// Context : ce à quoi une définition est liée.
type Context struct {
	Module  string `json:"m"`
	Version string `json:"v"`
	Page    string `json:"p"`
	User    int64  `json:"u"`
}

// Definition : action telle que le panneau l'a dessinée.
type Definition struct {
	Context
	Expires int64      `json:"e"`
	Action  string     `json:"a"`
	Form    bool       `json:"f,omitempty"`
	Value   string     `json:"x,omitempty"` // valeur fixe d'un bouton
	Fields  []fieldDef `json:"d,omitempty"`
}

type fieldDef struct {
	Name     string   `json:"n"`
	Type     string   `json:"t"`
	Required bool     `json:"r,omitempty"`
	Min      *int64   `json:"i,omitempty"`
	Max      *int64   `json:"j,omitempty"`
	Options  []string `json:"o,omitempty"`
	ShownBy  string   `json:"s,omitempty"`
}

func (d *Definition) field(name string) *fieldDef {
	for i := range d.Fields {
		if d.Fields[i].Name == name {
			return &d.Fields[i]
		}
	}
	return nil
}

// Signer signe et vérifie les définitions.
type Signer struct {
	Key []byte
	Now func() time.Time
}

// Form signe la définition d'un formulaire.
func (s Signer) Form(c Context, b *Block) (string, error) {
	d := Definition{Context: c, Action: b.ID, Form: true}
	for _, f := range b.Fields {
		fd := fieldDef{Name: f.Name, Type: f.Type, Required: f.Required, Min: f.Min, Max: f.Max, ShownBy: f.ShownBy}
		for _, o := range f.Options {
			fd.Options = append(fd.Options, o.Value)
		}
		d.Fields = append(d.Fields, fd)
	}
	return s.sign(d)
}

// Button signe la définition d'un bouton.
func (s Signer) Button(c Context, b *Button) (string, error) {
	return s.sign(Definition{Context: c, Action: b.Action, Value: b.Value})
}

func (s Signer) mac(payload string) []byte {
	m := hmac.New(sha256.New, s.Key)
	m.Write([]byte(payload))
	return m.Sum(nil)
}

func (s Signer) sign(d Definition) (string, error) {
	if len(s.Key) == 0 {
		return "", errors.New("clé de signature des formulaires absente")
	}
	d.Expires = s.Now().Add(Lifetime).Unix()
	b, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(b)
	return payload + "." + base64.RawURLEncoding.EncodeToString(s.mac(payload)), nil
}

// Verify rend la définition signée si elle est intacte, en cours et faite pour ce contexte.
func (s Signer) Verify(c Context, token string) (*Definition, error) {
	payload, sig, ok := strings.Cut(token, ".")
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if !ok || err != nil || len(s.Key) == 0 || !hmac.Equal(got, s.mac(payload)) {
		return nil, ErrDefinition
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, ErrDefinition
	}
	var d Definition
	if json.Unmarshal(b, &d) != nil || d.Context != c || s.Now().Unix() >= d.Expires {
		return nil, ErrDefinition
	}
	return &d, nil
}

// FieldName : nom HTML d'un champ du module, distinct de ceux du panneau (_token, _definition).
func FieldName(name string) string { return "v[" + name + "]" }

// Input : saisie relue selon la définition.
type Input struct {
	Action string
	// Values : valeurs converties, transmises au module ; sans les champs masqués par une case.
	Values map[string]any
	// Errors : refus du panneau par champ (messages en anglais, à traduire).
	Errors map[string][]string

	def *Definition
	raw map[string]string
}

// Read convertit les valeurs envoyées selon la définition.
func (d *Definition) Read(form url.Values) (*Input, error) {
	in := &Input{Action: d.Action, Values: map[string]any{}, Errors: map[string][]string{}, def: d, raw: map[string]string{}}
	for k, v := range form {
		name, ok := strings.CutPrefix(k, "v[")
		if !ok {
			continue
		}
		name = strings.TrimSuffix(name, "]")
		if FieldName(name) != k || d.field(name) == nil || len(v) != 1 {
			return nil, ErrUndeclared
		}
		in.raw[name] = strings.ReplaceAll(v[0], "\r\n", "\n")
	}
	if !d.Form {
		if d.Value != "" {
			in.Values["value"] = d.Value
		}
		return in, nil
	}
	for i := range d.Fields {
		f := &d.Fields[i]
		if _, on := in.raw[f.ShownBy]; f.ShownBy != "" && !on {
			continue // masqué : ni exigé, ni transmis
		}
		v, errs := f.convert(in.raw)
		if len(errs) > 0 {
			in.Errors[f.Name] = errs
			continue
		}
		in.Values[f.Name] = v
	}
	return in, nil
}

func (f *fieldDef) convert(raw map[string]string) (any, []string) {
	s, sent := raw[f.Name]
	switch f.Type {
	case FieldCheckbox, FieldToggle:
		if f.Required && !sent {
			return nil, []string{validate.MsgNotBlank}
		}
		return sent, nil
	case FieldSelect:
		if !sent && len(f.Options) == 0 && !f.Required {
			return "", nil
		}
		if !slices.Contains(f.Options, s) || !sent {
			return nil, []string{validate.MsgChoice}
		}
		if s == "" && f.Required {
			return nil, []string{validate.MsgNotBlank}
		}
		return s, nil
	}
	if f.Type != FieldPassword {
		s = strings.TrimSpace(s)
	}
	if s == "" {
		if f.Required {
			return nil, []string{validate.MsgNotBlank}
		}
		if f.Type == FieldNumber {
			return nil, nil
		}
		return "", nil
	}
	if f.Type == FieldNumber {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || f.Min != nil && n < *f.Min || f.Max != nil && n > *f.Max {
			return nil, []string{validate.MsgNotValid}
		}
		return n, nil
	}
	if clean(s) != nil || f.Type != FieldTextarea && strings.ContainsAny(s, "\n\t") {
		return nil, []string{validate.MsgNotValid}
	}
	var rules []validate.Rule
	if f.Min != nil {
		rules = append(rules, validate.MinLength(int(*f.Min)))
	}
	if f.Max != nil {
		rules = append(rules, validate.MaxLength(int(*f.Max)))
	}
	if f.Type == FieldEmail {
		rules = append(rules, validate.Email)
	}
	if errs := validate.Check(validate.Of(s), rules...); len(errs) > 0 {
		return nil, errs
	}
	return s, nil
}
