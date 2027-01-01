// Package view rend avec gonja (décision G-009) les gabarits de web/templates, compilés
// par Vite et intégrés par internal/frontend (G-038), et fournit l'équivalent des
// fonctions, filtres et variables Twig que les gabarits utilisent.
//
// Règle pour les données passées aux gabarits : types identiques aux constantes PHP
// comparées dans les gabarits (Twig compare avec « == » laxiste de PHP, gonja non :
// certificate.type doit être un entier comme Certificate::TYPE_*), et aucune valeur nil
// imbriquée (gonja échoue sur l'attribut d'une valeur absente, Twig renvoyait null).
package view

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nikolalohinski/gonja/v2"
	"github.com/nikolalohinski/gonja/v2/config"
	"github.com/nikolalohinski/gonja/v2/exec"

	"w3panel/internal/form"
	"w3panel/internal/i18n"
	"w3panel/internal/qrcode"
	"w3panel/internal/routes"
)

// Constants : valeurs des constantes PHP appelées par constant() dans les gabarits ; une
// constante absente est une erreur de rendu.
var Constants = map[string]any{
	`App\Aws\Ami::STATE_AVAILABLE`:                                                "available",
	`App\Aws\Ami::STATE_PENDING`:                                                  "pending",
	`App\Aws\Ami::STATE_FAILED`:                                                   "failed",
	`App\Environment::CLOUD_PROVIDER_AWS`:                                         "aws",
	`App\Environment::CLOUD_PROVIDER_DO`:                                          "do",
	`App\Environment::CLOUD_PROVIDER_GCE`:                                         "gce",
	`App\Environment::CLOUD_PROVIDER_HETZNER`:                                     "hetzner",
	`App\Environment::CLOUD_PROVIDER_VULTR`:                                       "vultr",
	`App\Controller\Frontend\DashboardController::TIME_RANGE_LAST_THIRTY_MINUTES`: 1,
	`App\Controller\Frontend\DashboardController::TIME_RANGE_LAST_HOUR`:           2,
	`App\Controller\Frontend\DashboardController::TIME_RANGE_LAST_THREE_HOURS`:    3,
	`App\Controller\Frontend\DashboardController::TIME_RANGE_LAST_SIX_HOURS`:      4,
	`App\Controller\Frontend\DashboardController::TIME_RANGE_LAST_TWELVE_HOURS`:   5,
	`App\Entity\Certificate::TYPE_SELF_SIGNED`:                                    1,
	`App\Entity\Certificate::TYPE_LETS_ENCRYPT`:                                   2,
	`App\Entity\Certificate::TYPE_IMPORTED`:                                       3,
	`App\Entity\DatabaseUser::PERMISSIONS_READ_WRITE`:                             "rw",
	`App\Entity\Notification::SEVERITY_INFO`:                                      1,
	`App\Entity\Notification::SEVERITY_WARNING`:                                   2,
	`App\Entity\Notification::SEVERITY_CRITICAL`:                                  3,
	`App\Entity\Site::TYPE_PHP`:                                                   "php",
	`App\Entity\Site::TYPE_STATIC`:                                                "static",
	`App\Entity\User::ROLE_USER`:                                                  "ROLE_USER",
	`App\Hetzner\Snapshot::STATUS_AVAILABLE`:                                      "available",
	`App\Hetzner\Snapshot::STATUS_CREATING`:                                       "creating",
	`App\Vultr\Snapshot::STATUS_PENDING`:                                          "pending",
}

// Request regroupe ce qui dépend de la requête courante.
type Request struct {
	Locale     string
	CSRFToken  func(id string) string
	Role       string            // rôle de l'utilisateur connecté ("" si anonyme)
	User       map[string]any    // app.user (nil si anonyme)
	Cookies    map[string]string // app.request.cookies
	Flashes    [][]any           // app.session.flashbag.all : paires [type, [messages]], dans l'ordre
	DarkMode   bool              // isDarkMode (cookie theme=dark)
	Skin       string            // uiSkin : thème du compte connecté (G-112) ; vide : par défaut
	Instance   map[string]any    // instance
	AdminArea  bool              // pied de page : version affichée en zone admin
	Controller func(name string) (string, error)
	// WAFAllowed : wafAllowed() des gabarits, onglet du pare-feu applicatif d'un site affiché
	// (G-102) ; nil : faux. Le droit est contrôlé à nouveau par chaque route.
	WAFAllowed func() bool
	// WAFGlobalAllowed : wafGlobalAllowed() des gabarits, lien de la page du pare-feu (G-104).
	WAFGlobalAllowed func() bool
	// ModuleTabs : moduleSiteTabs(domaine, type) des gabarits, onglets des modules activés d'un
	// site (lot M0, G-332) ; nil : aucun.
	ModuleTabs func(domain, typ string) [][]any
	// HiddenTabs : hiddenSiteTabs(domaine, type) des gabarits, onglets cachés d'un site (reverse
	// proxy, G-478) ; nil : aucun.
	HiddenTabs func(domain, typ string) []string
	// SiteActions : siteActions(domaine) des gabarits, actions personnalisées d'un site (menu
	// burger et tuiles de sa page, G-404) ; nil : aucune.
	SiteActions func(domain string) []map[string]any
}

// Engine rend les gabarits.
type Engine struct {
	Version string // APP_VERSION (assets ?v=…, pied de page)
	MGT     bool   // isMGT()
	// ZFSAvailable : zfsAvailable() des gabarits (menu « ZFS Snapshot » actif ou grisé) ; nil : faux.
	ZFSAvailable func() bool
	catalog      *i18n.Catalog
	cfg          *config.Config
	env          *exec.Environment
	loader       rootLoader
	mu           sync.Mutex
	cache        map[string]*exec.Template
	modern       map[string]bool // IsModern
}

// New prépare le moteur avec les gabarits intégrés au binaire (frontend.ErrNotBuilt si le
// binaire a été compilé sans le front).
func New(version string) (*Engine, error) {
	cat, err := i18n.Default()
	if err != nil {
		return nil, err
	}
	cfg := config.New()
	cfg.AutoEscape = true
	env := *gonja.DefaultEnvironment // copie superficielle : filtres et tests remplacés ci-dessous
	// Nouveaux ensembles (copies des intégrés) : l'environnement par défaut de gonja,
	// partagé au niveau du paquet, n'est pas modifié.
	filters := exec.NewFilterSet(map[string]exec.FilterFunction{}).Update(gonja.DefaultEnvironment.Filters)
	for name, fn := range map[string]exec.FilterFunction{"date": filterDate, "json_encode": filterJSONEncode, "json_attr": filterJSONAttr, "trans": filterTrans} {
		var err error
		if filters.Exists(name) {
			err = filters.Replace(name, fn)
		} else {
			err = filters.Register(name, fn)
		}
		if err != nil {
			return nil, fmt.Errorf("filtre %s : %w", name, err)
		}
	}
	env.Filters = filters
	tests := exec.NewTestSet(map[string]exec.TestFunction{}).Update(gonja.DefaultEnvironment.Tests)
	if err := tests.Register("empty", func(_ *exec.Context, in *exec.Value, _ *exec.VarArgs) (bool, error) { return !in.IsTrue(), nil }); err != nil {
		return nil, fmt.Errorf("test empty : %w", err)
	}
	env.Tests = tests
	tpl, err := templates()
	if err != nil {
		return nil, err
	}
	e := &Engine{Version: version, catalog: cat, cfg: cfg, env: &env, loader: rootLoader{tpl}, cache: map[string]*exec.Template{}}
	return e, nil
}

// template renvoie le gabarit compilé, depuis le cache ou après compilation.
func (e *Engine) template(name string) (*exec.Template, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t, ok := e.cache[name]; ok {
		return t, nil
	}
	t, err := exec.NewTemplate(name, e.cfg, e.loader, e.env)
	if err != nil {
		return nil, fmt.Errorf("gabarit %s : %w", name, err)
	}
	e.cache[name] = t
	return t, nil
}

// Render écrit le gabarit name avec les données data dans w.
func (e *Engine) Render(w io.Writer, name string, r *Request, data map[string]any) error {
	tpl, err := e.template(name)
	if err != nil {
		return err
	}
	ctx := exec.NewContext(e.globals(r))
	wrapped := make(map[string]any, len(data))
	for k, v := range data {
		wrapped[k] = wrapForms(v, 0)
	}
	ctx = ctx.Update(exec.NewContext(wrapped))
	out, err := tpl.ExecuteToString(ctx)
	if err != nil {
		return fmt.Errorf("rendu de %s : %w", name, err)
	}
	_, err = io.WriteString(w, out)
	return err
}

// globals construit les variables et fonctions communes à tous les gabarits pour la requête.
func (e *Engine) globals(r *Request) map[string]any {
	locale := r.Locale
	if locale == "" {
		locale = i18n.DefaultLocale
	}
	cookies := r.Cookies
	locales := make([][]any, 0, len(i18n.Locales))
	for _, l := range i18n.Locales {
		locales = append(locales, []any{l.Code, l.Name})
	}
	app := map[string]any{
		"user": r.User,
		"request": map[string]any{
			"locale":     locale,
			"cookies":    map[string]any{"get": func(k string) string { return cookies[k] }},
			"attributes": map[string]any{"get": func(k string) any { return map[string]any{"locales": locales}[k] }},
		},
		"session": map[string]any{"flashbag": map[string]any{"all": r.Flashes}},
	}
	tr := func(msg string, domain string, params map[string]string) string {
		return e.catalog.Trans(msg, domain, locale, params)
	}
	// Champs des formulaires (libellés, erreurs) : erreurs de validation traduites aussi (G-210).
	ftr := func(msg string) string { return e.catalog.TransValidation(msg, locale) }
	return map[string]any{
		"app":         app,
		"app_version": e.Version,
		"instance":    r.Instance,
		"isDarkMode":  r.DarkMode,
		"uiSkin":      r.Skin,
		// t() remplace la balise {% trans %} : le texte traduit (de confiance, il contient
		// parfois du HTML voulu) n'est pas échappé, mais les paramètres le sont (le PHP ne
		// les échappait pas : XSS possible via un message d'erreur d'API).
		"t": func(_ *exec.Evaluator, a *exec.VarArgs) *exec.Value {
			if len(a.Args) == 0 {
				return exec.AsValue(fmt.Errorf("t() sans message"))
			}
			params := map[string]string{}
			for _, d := range a.Args[1:] {
				for k, v := range toStringMap(d) {
					params[k] = html.EscapeString(v)
				}
			}
			return exec.AsSafeValue(tr(a.Args[0].String(), "messages", params))
		},
		// Utilisée par le filtre |trans (enregistré une fois pour le moteur) pour traduire
		// dans la locale de la requête.
		transKey: tr,
		"path": func(_ *exec.Evaluator, a *exec.VarArgs) *exec.Value {
			if len(a.Args) == 0 {
				return exec.AsValue(fmt.Errorf("path() sans route"))
			}
			var params map[string]any
			if len(a.Args) > 1 {
				params, _ = a.Args[1].ToGoSimpleType(false).(map[string]any)
			}
			p, err := routes.Path(a.Args[0].String(), params)
			if err != nil {
				return exec.AsValue(err)
			}
			return exec.AsValue(p)
		},
		"asset": func(p string) string { return p + "?v=" + e.Version },
		// absolute_url : le chemin est rendu tel quel (relatif à l'origine de la page) ; Twig
		// le préfixait du schéma et de l'en-tête Host, valeur fournie par le client.
		"absolute_url": func(p string) string { return p },
		"csrf_token":   func(id string) string { return r.CSRFToken(id) },
		// Pas de hiérarchie de rôles : comparaison exacte du rôle.
		"is_granted": func(role string) bool { return r.Role != "" && r.Role == role },
		"constant": func(_ *exec.Evaluator, a *exec.VarArgs) *exec.Value {
			v, ok := Constants[a.Args[0].String()]
			if !ok {
				return exec.AsValue(fmt.Errorf("constante inconnue : %s", a.Args[0].String()))
			}
			return exec.AsValue(v)
		},
		// qr_code_data_uri (endroid/qr-code-bundle, PNG) : SVG produit par internal/qrcode.
		"qr_code_data_uri": func(text string) *exec.Value {
			uri, err := qrcode.DataURI(text)
			if err != nil {
				return exec.AsValue(err)
			}
			return exec.AsValue(uri)
		},
		"isMGT":            func() bool { return e.MGT },
		"zfsAvailable":     func() bool { return e.ZFSAvailable != nil && e.ZFSAvailable() },
		"wafAllowed":       func() bool { return r.WAFAllowed != nil && r.WAFAllowed() },
		"wafGlobalAllowed": func() bool { return r.WAFGlobalAllowed != nil && r.WAFGlobalAllowed() },
		"moduleSiteTabs": func(domain, typ string) [][]any {
			if r.ModuleTabs == nil {
				return [][]any{}
			}
			return r.ModuleTabs(domain, typ)
		},
		"hiddenSiteTabs": func(domain, typ string) []string {
			if r.HiddenTabs == nil {
				return []string{}
			}
			return r.HiddenTabs(domain, typ)
		},
		"siteActions": func(domain string) []map[string]any {
			if r.SiteActions == nil {
				return []map[string]any{}
			}
			return r.SiteActions(domain)
		},
		"formatEventData": formatEventData,
		"iif": func(_ *exec.Evaluator, a *exec.VarArgs) *exec.Value {
			if len(a.Args) != 3 {
				return exec.AsValue(fmt.Errorf("iif() attend 3 arguments"))
			}
			if a.Args[0].IsTrue() {
				return a.Args[1]
			}
			return a.Args[2]
		},
		"form_start": func(f formValue) *exec.Value { return exec.AsSafeValue(f.Start()) },
		"form_end": func(f formValue) *exec.Value {
			if r.CSRFToken != nil && f.CSRFID != "" {
				f.SetToken(r.CSRFToken(f.CSRFID))
			}
			return exec.AsSafeValue(f.End(ftr))
		},
		"form_widget": func(fd *form.Field) *exec.Value { return exec.AsSafeValue(fd.Widget(ftr)) },
		"form_errors": func(fd *form.Field) *exec.Value { return exec.AsSafeValue(fd.ErrorsHTML(ftr)) },
		// form_label(champ, none, {'label_attr': {...}}) : seule forme utilisée.
		"form_label": func(_ *exec.Evaluator, a *exec.VarArgs) *exec.Value {
			fd, ok := a.Args[0].Interface().(*form.Field)
			if !ok {
				return exec.AsValue(fmt.Errorf("form_label : champ attendu"))
			}
			var attrs []form.Attr
			if len(a.Args) > 2 {
				if opts, ok := a.Args[2].ToGoSimpleType(false).(map[string]any); ok {
					if la, ok := opts["label_attr"].(map[string]any); ok {
						for _, k := range sortedKeys(la) { // une seule clé (« class ») dans les gabarits
							attrs = append(attrs, form.Attr{Key: k, Value: fmt.Sprint(la[k])})
						}
					}
				}
			}
			return exec.AsSafeValue(fd.LabelHTML(attrs, ftr))
		},
		"render_controller": func(name string) *exec.Value {
			if r.Controller == nil {
				return exec.AsValue(fmt.Errorf("render_controller(%s) : aucun rendu fourni", name))
			}
			out, err := r.Controller(name)
			if err != nil {
				return exec.AsValue(err)
			}
			return exec.AsSafeValue(out)
		},
	}
}

// toStringMap convertit une table de gabarit en table de chaînes.
func toStringMap(v *exec.Value) map[string]string {
	out := map[string]string{}
	m, ok := v.ToGoSimpleType(false).(map[string]any)
	if !ok {
		return out
	}
	for k, val := range m {
		if val == nil {
			out[k] = ""
		} else {
			out[k] = fmt.Sprint(val)
		}
	}
	return out
}

const transKey = "__w3panel_trans"

// filterTrans : value|trans([params[, domain]]) des gabarits. Le
// résultat est échappé par l'auto-échappement (filtre non marqué sûr dans Twig).
func filterTrans(e *exec.Evaluator, in *exec.Value, a *exec.VarArgs) *exec.Value {
	v, ok := e.Environment.Context.Get(transKey)
	tr, _ := v.(func(string, string, map[string]string) string)
	if !ok || tr == nil {
		return exec.AsValue(fmt.Errorf("trans : traducteur absent du contexte"))
	}
	params := map[string]string{}
	domain := "messages"
	if len(a.Args) > 0 {
		params = toStringMap(a.Args[0])
	}
	if len(a.Args) > 1 && a.Args[1].String() != "" {
		domain = a.Args[1].String()
	}
	return exec.AsValue(tr(in.String(), domain, params))
}

// formatEventData : données d'un événement en JSON indenté. Plus appelée par aucun
// gabarit : le journal d'audit affiche event.eventDataText, au format de print_r (C138).
func formatEventData(v any) string {
	b, err := json.MarshalIndent(v, "", "    ")
	if err != nil {
		return ""
	}
	return string(b)
}

// filterJSONEncode : json_encode de PHP (barres obliques échappées), avec en plus < > &
// en \u003c… (échappement de json.Marshal) pour rester sûr dans un <script> ; résultat
// marqué sûr, à ne pas placer dans un attribut HTML (voir filterJSONAttr).
func filterJSONEncode(_ *exec.Evaluator, in *exec.Value, _ *exec.VarArgs) *exec.Value {
	b, err := json.Marshal(in.ToGoSimpleType(false))
	if err != nil {
		return exec.AsValue(err)
	}
	return exec.AsSafeValue(strings.ReplaceAll(string(b), "/", `\/`))
}

// filterJSONAttr : JSON destiné à un attribut HTML (data-*, nouvelle interface) : valeur
// non marquée sûre, donc échappée par l'auto-échappement (json_encode, marqué sûr comme
// dans Twig, casserait l'attribut).
func filterJSONAttr(_ *exec.Evaluator, in *exec.Value, _ *exec.VarArgs) *exec.Value {
	b, err := json.Marshal(in.ToGoSimpleType(false))
	if err != nil {
		return exec.AsValue(err)
	}
	return exec.AsValue(string(b))
}

// filterDate : filtre date de Twig avec le format PHP date() ; second argument
// facultatif : fuseau horaire (nom IANA). Valeur : time.Time, chaîne « now » ou
// date au format de la base.
func filterDate(_ *exec.Evaluator, in *exec.Value, a *exec.VarArgs) *exec.Value {
	if len(a.Args) == 0 {
		return exec.AsValue(fmt.Errorf("date : format manquant"))
	}
	var t time.Time
	switch v := in.Interface().(type) {
	case time.Time:
		t = v
	case string:
		if v == "now" {
			t = time.Now()
		} else if p, err := time.ParseInLocation("2006-01-02 15:04:05", v, time.UTC); err == nil {
			t = p
		} else if p, err := time.ParseInLocation("2006/01/02 15:04:05", v, time.UTC); err == nil {
			t = p // bornes du journal d'audit (heure déjà dans le fuseau de l'utilisateur)
		} else {
			return exec.AsValue(fmt.Errorf("date : valeur illisible %q", v))
		}
	default:
		return exec.AsValue(fmt.Errorf("date : type %T non pris en charge", v))
	}
	if len(a.Args) > 1 && a.Args[1].String() != "" {
		loc, err := time.LoadLocation(a.Args[1].String())
		if err != nil {
			return exec.AsValue(fmt.Errorf("date : fuseau %q inconnu", a.Args[1].String()))
		}
		t = t.In(loc)
	}
	s, err := PHPDate(a.Args[0].String(), t)
	if err != nil {
		return exec.AsValue(err)
	}
	return exec.AsValue(s)
}

// PHPDate formate t comme date() de PHP pour les lettres utilisées par le panneau ;
// une lettre non prise en charge est une erreur (jamais de sortie fausse en silence).
func PHPDate(format string, t time.Time) (string, error) {
	var b strings.Builder
	for i := 0; i < len(format); i++ {
		c := format[i]
		switch c {
		case 'Y':
			fmt.Fprintf(&b, "%d", t.Year())
		case 'y':
			fmt.Fprintf(&b, "%02d", t.Year()%100)
		case 'm':
			fmt.Fprintf(&b, "%02d", int(t.Month()))
		case 'n':
			fmt.Fprintf(&b, "%d", int(t.Month()))
		case 'M':
			b.WriteString(t.Month().String()[:3])
		case 'F':
			b.WriteString(t.Month().String())
		case 'd':
			fmt.Fprintf(&b, "%02d", t.Day())
		case 'j':
			fmt.Fprintf(&b, "%d", t.Day())
		case 'D':
			b.WriteString(t.Weekday().String()[:3])
		case 'l':
			b.WriteString(t.Weekday().String())
		case 'H':
			fmt.Fprintf(&b, "%02d", t.Hour())
		case 'G':
			fmt.Fprintf(&b, "%d", t.Hour())
		case 'i':
			fmt.Fprintf(&b, "%02d", t.Minute())
		case 's':
			fmt.Fprintf(&b, "%02d", t.Second())
		case '\\':
			if i+1 < len(format) {
				i++
				b.WriteByte(format[i])
			}
		default:
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
				return "", fmt.Errorf("date : lettre de format %q non prise en charge", c)
			}
			b.WriteByte(c)
		}
	}
	return b.String(), nil
}

// LocalePairs renvoie les locales sous forme de paires ordonnées (tests, sélecteurs).
func LocalePairs() [][]any {
	out := make([][]any, 0, len(i18n.Locales))
	for _, l := range i18n.Locales {
		out = append(out, []any{l.Code, l.Name})
	}
	return out
}

// sortedKeys renvoie les clés de m triées (form_label, tests).
func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// wrapForms rend les formulaires utilisables par les gabarits (formValue), y compris dans des
// tables et des listes (formulaires par ligne d'un tableau, G-247), sur quelques niveaux.
func wrapForms(v any, depth int) any {
	if depth > 4 {
		return v
	}
	switch x := v.(type) {
	case *form.Form:
		return formValue{x}
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = wrapForms(e, depth+1)
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(x))
		for i, e := range x {
			out[i] = wrapForms(e, depth+1).(map[string]any)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = wrapForms(e, depth+1)
		}
		return out
	}
	return v
}

// formValue expose un formulaire aux gabarits : form.champ renvoie le champ.
type formValue struct{ *form.Form }

// GetItem donne accès aux champs du formulaire depuis les gabarits (form.nom).
func (f formValue) GetItem(key any) (*exec.Value, bool) {
	name, _ := key.(string)
	if fd := f.Field(name); fd != nil {
		return exec.AsValue(fd), true
	}
	return exec.AsValue(nil), false
}
