// Package i18n charge les traductions XLIFF 1.2 du panneau, intégrées au binaire
// (translations/ : domaines « messages », « validators » et « security » pour les messages
// de connexion) : la clé est le texte source anglais ; repli sur les locales parentes puis
// sur « en » ; paramètres remplacés comme par strtr.
package i18n

import (
	"embed"
	"encoding/xml"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed translations/*.xlf
var files embed.FS

// Locale décrit une langue proposée (code et nom affiché).
type Locale struct {
	Code string
	Name string
}

// Locales : liste blanche et ordre d'affichage du sélecteur.
var Locales = []Locale{
	{"ar", "Arabic"}, {"bs", "Bosnian"}, {"bg", "Bulgarian"}, {"zh_HANS", "Chinese (Simplified)"},
	{"zh_TW", "Chinese (Taiwan)"}, {"cs", "Czech"}, {"en", "English"}, {"fi_fi", "Finnish"},
	{"fr", "French"}, {"de", "German"}, {"da", "Danish"}, {"nl", "Dutch"}, {"ka_ge", "Georgian"},
	{"gr", "Greek"}, {"he", "Hebrew"}, {"hu_hu", "Hungarian"}, {"ko", "Korean"}, {"lt", "Lithuanian"},
	{"id", "Indonesian"}, {"it", "Italian"}, {"ja_JP", "Japanese"}, {"es", "Spanish"}, {"fa", "Persian"},
	{"pl", "Polish"}, {"pt_BR", "Portuguese (Brasil)"}, {"ro", "Romanian"}, {"ru", "Russian"},
	{"sk", "Slovak"}, {"sr_rs", "Serbian"}, {"th", "Thai"}, {"tr", "Turkish"}, {"uk", "Ukrainian"},
	{"vi", "Vietnamese"},
}

// DefaultLocale est la locale par défaut, dernier repli des traductions.
const DefaultLocale = "en"

// Known indique si code fait partie de la liste blanche.
func Known(code string) bool {
	for _, l := range Locales {
		if l.Code == code {
			return true
		}
	}
	return false
}

// RTL : locales écrites de droite à gauche (même liste que l'attribut dir de
// Layout/base.html.twig, qui ne l'appelle pas).
func RTL(code string) bool { return code == "ar" || code == "fa" || code == "he" }

// xliff est la structure d'un fichier de traduction XLIFF.
type xliff struct {
	Units []struct {
		Source string `xml:"source"`
		Target string `xml:"target"`
	} `xml:"file>body>trans-unit"`
}

// Catalog regroupe toutes les traductions chargées.
type Catalog struct {
	mu   sync.RWMutex
	msgs map[string]map[string]map[string]string // domaine → locale → source → cible
}

var (
	defaultCatalog *Catalog
	loadOnce       sync.Once
	loadErr        error
)

// Default renvoie le catalogue intégré au binaire (chargé une fois).
func Default() (*Catalog, error) {
	loadOnce.Do(func() { defaultCatalog, loadErr = Load(files, "translations") })
	return defaultCatalog, loadErr
}

// Load lit tous les fichiers <domaine>.<locale>.xlf d'un dossier.
func Load(fsys fs.FS, dir string) (*Catalog, error) {
	c := &Catalog{msgs: map[string]map[string]map[string]string{}}
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		parts := strings.Split(strings.TrimSuffix(name, ".xlf"), ".")
		if len(parts) != 2 || !strings.HasSuffix(name, ".xlf") {
			continue
		}
		domain, locale := parts[0], parts[1]
		data, err := fs.ReadFile(fsys, dir+"/"+name)
		if err != nil {
			return nil, err
		}
		var doc xliff
		if err := xml.Unmarshal(data, &doc); err != nil {
			return nil, fmt.Errorf("traductions %s : %w", name, err)
		}
		if c.msgs[domain] == nil {
			c.msgs[domain] = map[string]map[string]string{}
		}
		m := map[string]string{}
		for _, u := range doc.Units {
			if u.Source != "" {
				m[u.Source] = u.Target
			}
		}
		c.msgs[domain][locale] = m
	}
	return c, nil
}

// fallbacks : la locale, ses parents (« pt_BR » → « pt »), puis « en ».
func fallbacks(locale string) []string {
	out := []string{locale}
	for {
		i := strings.LastIndexByte(locale, '_')
		if i < 0 {
			break
		}
		locale = locale[:i]
		out = append(out, locale)
	}
	if out[len(out)-1] != DefaultLocale {
		out = append(out, DefaultLocale)
	}
	return out
}

// Trans traduit id dans domain pour locale, puis remplace les paramètres (clés exactes,
// par exemple « %name% »). Un texte absent de tous les catalogues est renvoyé tel quel.
func (c *Catalog) Trans(id, domain, locale string, params map[string]string) string {
	if domain == "" {
		domain = "messages"
	}
	msg := id
	c.mu.RLock()
	for _, l := range fallbacks(locale) {
		if t, ok := c.msgs[domain][l][id]; ok && t != "" {
			msg = t
			break
		}
	}
	c.mu.RUnlock()
	if n, err := strconv.Atoi(params["%count%"]); err == nil && strings.Contains(msg, "|") {
		msg = choosePlural(msg, n, locale)
	}
	if len(params) == 0 {
		return msg
	}
	// strtr : les clés les plus longues d'abord, sans remplacer dans le texte inséré.
	keys := make([]string, 0, len(params))
	for k := range params {
		if k != "" {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	pairs := make([]string, 0, 2*len(keys))
	for _, k := range keys {
		pairs = append(pairs, k, params[k])
	}
	return strings.NewReplacer(pairs...).Replace(msg)
}

// Has indique si un catalogue existe pour le domaine et la locale (tests).
func (c *Catalog) Has(domain, locale string) bool {
	_, ok := c.msgs[domain][locale]
	return ok
}

// choosePlural garde la forme plurielle de msg (formes séparées par « | ») qui convient à n
// dans la langue locale, quand %count% est fourni.
// Aucun catalogue n'utilise d'intervalle ({0}, ]1,Inf[) : seules les formes positionnelles
// sont prises en charge. Forme absente : la dernière.
func choosePlural(msg string, n int, locale string) string {
	parts := strings.Split(msg, "|")
	i := pluralIndex(n, locale)
	if i >= len(parts) {
		i = len(parts) - 1
	}
	return strings.TrimSpace(parts[i])
}

// pluralIndex : rang de la forme plurielle de n (TranslatorTrait::getPluralizationRule).
func pluralIndex(n int, locale string) int {
	if locale != "pt_BR" && len(locale) > 3 {
		if i := strings.IndexByte(locale, '_'); i > 0 {
			locale = locale[:i]
		}
	}
	b := func(c bool) int {
		if c {
			return 1
		}
		return 0
	}
	switch locale {
	case "af", "bn", "bg", "ca", "da", "de", "el", "en", "eo", "es", "et", "eu", "fa", "fi", "fo", "fur", "fy",
		"gl", "gu", "ha", "he", "hu", "is", "it", "ku", "lb", "ml", "mn", "mr", "nah", "nb", "ne", "nl", "nn", "no",
		"oc", "om", "or", "pa", "pap", "ps", "pt", "so", "sq", "sv", "sw", "ta", "te", "tk", "ur", "zu":
		return b(n != 1)
	case "am", "bh", "fil", "fr", "gun", "hi", "hy", "ln", "mg", "nso", "pt_BR", "ti", "wa":
		return b(n >= 2)
	case "be", "bs", "hr", "ru", "sh", "sr", "uk":
		if n%10 == 1 && n%100 != 11 {
			return 0
		}
		if n%10 >= 2 && n%10 <= 4 && (n%100 < 10 || n%100 >= 20) {
			return 1
		}
		return 2
	case "cs", "sk":
		if n == 1 {
			return 0
		}
		if n >= 2 && n <= 4 {
			return 1
		}
		return 2
	case "ga":
		if n == 1 {
			return 0
		}
		if n == 2 {
			return 1
		}
		return 2
	case "lt":
		if n%10 == 1 && n%100 != 11 {
			return 0
		}
		if n%10 >= 2 && (n%100 < 10 || n%100 >= 20) {
			return 1
		}
		return 2
	case "sl":
		switch n % 100 {
		case 1:
			return 0
		case 2:
			return 1
		case 3, 4:
			return 2
		}
		return 3
	case "mk":
		return b(n%10 != 1)
	case "mt":
		if n == 1 {
			return 0
		}
		if n == 0 || (n%100 > 1 && n%100 < 11) {
			return 1
		}
		if n%100 > 10 && n%100 < 20 {
			return 2
		}
		return 3
	case "lv":
		if n == 0 {
			return 0
		}
		if n%10 == 1 && n%100 != 11 {
			return 1
		}
		return 2
	case "pl":
		if n == 1 {
			return 0
		}
		if n%10 >= 2 && n%10 <= 4 && (n%100 < 12 || n%100 > 14) {
			return 1
		}
		return 2
	case "cy":
		switch n {
		case 1:
			return 0
		case 2:
			return 1
		case 8, 11:
			return 2
		}
		return 3
	case "ro":
		if n == 1 {
			return 0
		}
		if n == 0 || (n%100 > 0 && n%100 < 20) {
			return 1
		}
		return 2
	case "ar":
		switch {
		case n == 0:
			return 0
		case n == 1:
			return 1
		case n == 2:
			return 2
		case n%100 >= 3 && n%100 <= 10:
			return 3
		case n%100 >= 11 && n%100 <= 99:
			return 4
		}
		return 5
	}
	return 0
}

// lengthMsgRe : messages de longueur de internal/validate (« This value is too short. It
// should have 8 characters or more. »), nombre compris : le catalogue les porte sous une clé à
// %count% avec pluriel.
var lengthMsgRe = regexp.MustCompile(`^This value is too (short|long)\. It should have (\d+) characters? or (more|less)\.$`)

// TransValidation traduit un message de validation ou un libellé (G-210, AG-55) : catalogue
// messages, puis validators (messages propres à l'application), puis messages de longueur par
// leur forme. Message inconnu : rendu tel quel.
func (c *Catalog) TransValidation(msg, locale string) string {
	if t := c.Trans(msg, "messages", locale, nil); t != msg {
		return t
	}
	if t := c.Trans(msg, "validators", locale, nil); t != msg {
		return t
	}
	if m := lengthMsgRe.FindStringSubmatch(msg); m != nil {
		key := "This value is too " + m[1] + ". It should have %count% character or " + m[3] + ".|This value is too " + m[1] + ". It should have %count% characters or " + m[3] + "."
		if t := c.Trans(key, "messages", locale, map[string]string{"%count%": m[2]}); !strings.Contains(t, "|") && t != "" {
			return t
		}
	}
	return msg
}
