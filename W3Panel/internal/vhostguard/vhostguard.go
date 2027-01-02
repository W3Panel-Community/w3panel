// Package vhostguard contrôle le vhost qu'un jeton MCP veut enregistrer (G-506).
//
// Règle voulue par l'utilisateur (2 janv. 2027) : tout jeton d'un site, du client comme du
// gestionnaire de sites ou de l'administrateur, peut modifier le vhost de ce site, et rien de ce
// qu'il y écrit ne doit atteindre un autre site ni le serveur, ni lever ce que le panneau impose
// au site (suspension, adresses et robots bloqués, « Cloudflare seulement », pare-feu applicatif,
// mot de passe HTTP, accès MCP).
//
// Le contrôle d'avant (G-425) lisait le modèle avant son rendu, avec un autre motif que celui du
// rendu, et ne refusait qu'une liste de directives : « al{{ }}ias », « fastcgi{{ }}_pass »,
// upstream, rewrite, listen et server_name passaient (audit du 2 janv. 2027, SEC2-01). Celui-ci :
//
//  1. lit les jetons {{…}} avec le motif du rendu (vhost.RawPlaceholders) : mêmes jetons, même
//     ordre, tous bien formés ; un jeton qui produit des directives ({{settings}}, {{root}}…)
//     garde sa place exacte, un jeton écrit dans une directive garde cette directive et son bloc
//     server ;
//  2. compare le vhost rendu, celui que nginx lira, à celui d'avant : listen et server_name
//     identiques, rien de nouveau hors d'un bloc server ;
//  3. passe chaque directive nouvelle par une liste fermée (allowed) : tout nom absent est refusé ;
//  4. garde l'ordre de ce qui s'exécute avant le choix de la location, et tel quel tout bloc server
//     sans {{settings}} (port 80) : ce bloc n'a aucune des protections du site (checkOrder) ;
//  5. vérifie que la suspension prendrait toujours sur chaque bloc server (checkSuspend).
//
// Les points 4 et 5 viennent d'une relecture faite pour trouver des contournements : ils jugent
// le modèle et non son seul rendu, parce qu'une protection peut être activée plus tard.
//
// Les contrôles de w3panel-root (rootop) et de « nginx -t » viennent ensuite, inchangés.
package vhostguard

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"w3panel/internal/rootop"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
)

// Codes de refus (repris par le module MCP dans son journal).
const (
	CodePlaceholders = "placeholders_changed"
	CodeInvalid      = "invalid_vhost"
)

// Refusal : vhost refusé ; Message est montré au client MCP, en anglais.
type Refusal struct {
	Code, Message string
}

func (r *Refusal) Error() string { return r.Message }

func refuse(code, format string, a ...any) error {
	return &Refusal{Code: code, Message: fmt.Sprintf(format, a...)}
}

// marker : mot mis à la place d'un jeton pour lire le modèle comme une configuration nginx.
const marker = "w3pph_"

// strictRe : jeton bien formé, tel que les modèles l'écrivent.
var strictRe = regexp.MustCompile(`^\{\{[A-Za-z0-9_]+\}\}$`)

// strictAnyRe : le même, où qu'il soit.
var strictAnyRe = regexp.MustCompile(`\{\{[A-Za-z0-9_]+\}\}`)

// checkPlaceholders : mêmes jetons, dans le même ordre, tous bien formés.
func checkPlaceholders(old, next string) error {
	const rule = " The placeholders {{…}} must stay unchanged and in the same order."
	a, b := vhost.RawPlaceholders(old), vhost.RawPlaceholders(next)
	for _, ph := range b {
		if !strictRe.MatchString(ph) {
			return refuse(CodePlaceholders, "%q is not a placeholder of the panel: a placeholder is written {{name}}, without space.%s", ph, rule)
		}
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		switch {
		case i >= len(b):
			return refuse(CodePlaceholders, "The placeholder %s is missing.%s", a[i], rule)
		case i >= len(a):
			return refuse(CodePlaceholders, "The placeholder %s was added.%s", b[i], rule)
		case a[i] != b[i]:
			return refuse(CodePlaceholders, "The placeholder %s was replaced by %s.%s", a[i], b[i], rule)
		}
	}
	return nil
}

// aloneRe : jeton seul sur sa ligne, suivi au plus d'un commentaire.
var aloneRe = regexp.MustCompile(`^\s*\{\{[A-Za-z0-9_]+\}\}\s*(#.*)?$`)

// marked : modèle où chaque jeton est un mot ordinaire ; un jeton seul sur sa ligne devient une
// directive (il en produit au rendu).
func marked(template string) string {
	lines := strings.Split(template, "\n")
	for i, l := range lines {
		l = strings.TrimRight(l, "\r")
		if aloneRe.MatchString(l) {
			lines[i] = strictAnyRe.ReplaceAllStringFunc(l, func(m string) string { return marker + m[2:len(m)-2] + ";" })
			continue
		}
		lines[i] = strictAnyRe.ReplaceAllStringFunc(l, func(m string) string { return marker + m[2:len(m)-2] })
	}
	return strings.Join(lines, "\n")
}

// held : directive du modèle qui porte un jeton.
type held struct {
	key, path, server string
	// produces : le jeton tient la place du nom de la directive : il produit des directives
	// entières au rendu.
	produces bool
}

// holders : directives du modèle qui portent un jeton, dans l'ordre.
func holders(template string) ([]held, error) {
	ds, err := rootop.Placement([]byte(marked(template)))
	if err != nil {
		return nil, err
	}
	var out []held
	for _, d := range ds {
		if !strings.Contains(d.Key(), marker) {
			continue
		}
		h := held{key: d.Key(), path: strings.Join(d.Path, "\x01"), produces: strings.Contains(d.Name, marker)}
		if len(d.Path) > 0 {
			h.server = d.Path[0]
		}
		out = append(out, h)
	}
	return out, nil
}

// checkPlaces : chaque jeton reste où il était. Un jeton qui produit des directives garde son
// bloc exact : {{settings}} porte les protections du site, et le déplacer dans un bloc location
// jamais servi les lèverait. Un jeton écrit dans une directive (« fastcgi_pass
// unix:{{php_fpm_socket}}; ») garde cette directive telle quelle, dans le même bloc server.
func checkPlaces(old, next string) error {
	if strings.Contains(next, marker) {
		return refuse(CodeInvalid, "The vhost cannot contain the word %q.", marker)
	}
	b, err := holders(next)
	if err != nil {
		return refuse(CodeInvalid, "The vhost cannot be read: %v", err)
	}
	a, err := holders(old)
	if err != nil {
		// Modèle d'avant illisible : rien ne permet de dire où étaient ses jetons.
		return refuse(CodeInvalid, "The current vhost cannot be read (%v): an administrator must correct it in the Vhost page of the panel first.", err)
	}
	const rule = "The placeholders {{…}} must stay where they are: one that stands alone on its line keeps its block, and a directive that contains one stays as it is, in the same server block."
	if len(a) != len(b) {
		return refuse(CodePlaceholders, "%s", rule)
	}
	for i := range a {
		same := a[i].key == b[i].key && a[i].produces == b[i].produces && a[i].server == b[i].server
		if same && a[i].produces {
			same = a[i].path == b[i].path
		}
		if !same {
			return refuse(CodePlaceholders, "%s Changed: %s", rule, strings.ReplaceAll(strings.ReplaceAll(a[i].key, "\x00", " "), marker, "…"))
		}
	}
	return nil
}

// checkOrder juge le modèle, jetons compris, et non son rendu : {{settings}} peut être vide
// aujourd'hui et porter un mot de passe demain.
//
//   - Un bloc server sans {{settings}}, à côté d'un bloc qui l'a (port 80 des modèles livrés), reste
//     tel quel : servir le site de là le montrerait sans mot de passe, sans pare-feu applicatif et
//     sans les adresses bloquées. Retirer sa redirection aurait le même effet.
//   - Au niveau d'un bloc server, if, rewrite, return, set et break s'exécutent dans l'ordre : ce qui
//     reste garde son ordre, entre eux et avec les jetons. Un « rewrite … last » du modèle remonté
//     au-dessus de {{settings}} ferait sauter les robots et les adresses bloqués.
func checkOrder(old, next string) error {
	a, err := rootop.Placement([]byte(marked(old)))
	if err != nil {
		return refuse(CodeInvalid, "The current vhost cannot be read: %v", err)
	}
	b, err := rootop.Placement([]byte(marked(next)))
	if err != nil {
		return refuse(CodeInvalid, "The vhost cannot be read: %v", err)
	}
	protected := map[string]bool{}
	for _, d := range a {
		if d.Name == marker+"settings" && len(d.Path) > 0 {
			protected[d.Path[0]] = true
		}
	}
	// split : lignes des blocs à garder tels quels, et suite des directives dont l'ordre compte.
	split := func(ds []rootop.Placed) (frozen, order []string) {
		for _, d := range ds {
			if len(d.Path) == 0 || !strings.HasPrefix(d.Path[0], "server#") {
				continue
			}
			k := strings.Join(d.Path, "\x01") + "\x02" + d.Key()
			if len(protected) > 0 && !protected[d.Path[0]] {
				frozen = append(frozen, k)
				continue
			}
			inLocation := slices.ContainsFunc(d.Path[1:], func(p string) bool { return strings.HasPrefix(p, "location\x00") })
			if !inLocation && (rewriteModule[d.Name] || strings.HasPrefix(d.Name, marker)) {
				order = append(order, k)
			}
		}
		return frozen, order
	}
	blocks := func(ds []rootop.Placed) (n int) {
		for _, d := range ds {
			if d.Name == "server" && d.Block && len(d.Path) == 0 {
				n++
			}
		}
		return n
	}
	if blocks(a) != blocks(b) {
		return refuse(CodeInvalid, "No server block can be added nor removed: nothing can be added outside the server blocks of the site.")
	}
	af, ao := split(a)
	bf, bo := split(b)
	if !slices.Equal(af, bf) {
		return refuse(CodeInvalid, "The server block without {{settings}} (port 80) must stay as it is: the protections of the site are not written there. Make the change in the block that contains {{settings}}.")
	}
	i := 0
	for _, k := range bo {
		for i < len(ao) && ao[i] != k {
			i++
		}
		if i == len(ao) {
			return refuse(CodeInvalid, "At the level of the server block, if, rewrite, return, set, break and the placeholders {{…}} run in order: a line added or moved there would run before the protections of the site. Put the change inside a location block.")
		}
		i++
	}
	return nil
}

// checkSuspend : la suspension du site s'écrit en tête de chaque bloc server, que vhost.Suspend
// trouve par son texte. Le vhost suspendu doit être celui d'ici, plus les lignes de la suspension au
// début de chaque bloc server et nulle part ailleurs. Un bloc ouvert autrement (« "server" { »,
// « server # x ») resterait servi ; « location », puis « server { » à la ligne, recevrait ces lignes
// dans une location : nginx refuserait le vhost, et le site ne serait pas suspendu.
func checkSuspend(rendered string) error {
	plain, err := rootop.Placement([]byte(rendered))
	if err != nil {
		return refuse(CodeInvalid, "The vhost cannot be read: %v", err)
	}
	lines, err := rootop.Placement([]byte("server {\n" + vhost.SuspendedBlock + "}\n"))
	if err != nil {
		return err
	}
	key := func(server string, d rootop.Placed) string {
		path := slices.Clone(d.Path)
		if server != "" {
			path[0] = server
		}
		return strings.Join(path, "\x01") + "\x02" + d.Key()
	}
	var want, got []string
	servers := 0
	for _, d := range plain {
		want = append(want, key("", d))
		if d.Name == "server" && d.Block && len(d.Path) == 0 {
			for _, l := range lines[1:] {
				want = append(want, key(fmt.Sprintf("server#%d", servers), l))
			}
			servers++
		}
	}
	suspended, err := rootop.Placement([]byte(vhost.Suspend(rendered, false)))
	for _, d := range suspended {
		got = append(got, key("", d))
	}
	if err != nil || !slices.Equal(want, got) {
		return refuse(CodeInvalid, "Each server block must open with \"server {\" alone at the start of its line, and nothing else can be written that way.")
	}
	return nil
}

// withoutProducers : modèle sans les jetons seuls sur leur ligne. Son rendu ne contient que ce
// que le modèle du site écrit lui-même, sans ce que {{settings}} y ajoute.
func withoutProducers(template string) string {
	lines := strings.Split(template, "\n")
	out := lines[:0]
	for _, l := range lines {
		if !aloneRe.MatchString(strings.TrimRight(l, "\r")) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// locked : directives qui restent exactement celles d'avant, ni ajoutées ni retirées : le site ne
// prend ni le nom ni l'écoute d'un autre.
var locked = map[string]bool{"listen": true, "server_name": true}

// show : directive telle qu'on la cite dans un refus.
func show(d rootop.Placed) string {
	s := d.Name + " " + strings.Join(d.Args, " ")
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return strings.TrimSpace(s)
}

// Check contrôle le modèle next, destiné à remplacer old pour le site du compte Linux account.
// render rend un modèle comme le panneau l'écrira (vhost.Render avec les données du site). Erreur
// de refus : *Refusal.
func Check(old, next, account string, render func(template string) string) error {
	if err := checkPlaceholders(old, next); err != nil {
		return err
	}
	if err := checkPlaces(old, next); err != nil {
		return err
	}
	if err := checkOrder(old, next); err != nil {
		return err
	}
	rendered := render(next)
	if err := checkSuspend(rendered); err != nil {
		return err
	}
	after, err := rootop.Placement([]byte(rendered))
	if err != nil {
		return refuse(CodeInvalid, "The vhost cannot be read: %v", err)
	}
	before, _ := rootop.Placement([]byte(render(old)))
	own, _ := rootop.Placement([]byte(render(withoutProducers(old))))
	r := rules{home: "/home/" + account, own: map[string]bool{}, ownSet: map[string]bool{}, vars: map[string]bool{}, targets: map[string][]string{}}
	for _, d := range own {
		r.own[d.Key()] = true
		if d.Name == "set" && len(d.Args) > 0 {
			r.ownSet[d.Args[0]] = true
		}
		if passes[d.Name] && len(d.Args) == 1 {
			r.targets[d.Name] = append(r.targets[d.Name], d.Args[0])
		}
	}
	left := map[string]int{}
	place := func(d rootop.Placed) string { return strings.Join(d.Path, "\x01") + "\x02" + d.Key() }
	for _, d := range before {
		left[place(d)]++
		for _, a := range d.Args {
			for _, m := range varRe.FindAllStringSubmatch(a, -1) {
				r.vars["$"+m[1]] = true
			}
		}
	}
	for _, d := range after {
		if k := place(d); left[k] > 0 {
			left[k]--
			continue
		}
		if err := r.added(d); err != nil {
			return err
		}
	}
	for _, d := range before {
		if locked[d.Name] && left[place(d)] > 0 {
			return refuse(CodeInvalid, "%q cannot be removed or changed: listen and server_name are set by the panel.", show(d))
		}
	}
	return nil
}

// varRe : variable de nginx dans un argument.
var varRe = regexp.MustCompile(`\$\{?([A-Za-z0-9_]+)`)

// rules : ce que le vhost d'avant permet de reprendre.
type rules struct {
	home string
	// own : directives (nom et arguments) que le modèle du site écrit lui-même, une fois rendu.
	own map[string]bool
	// ownSet : variables que le modèle du site règle déjà lui-même par « set ».
	ownSet map[string]bool
	// vars : variables citées par le vhost d'avant, protections du panneau comprises.
	vars map[string]bool
	// targets : cibles de fastcgi_pass, proxy_pass… du modèle du site.
	targets map[string][]string
}

// passes : directives qui envoient les requêtes à un autre programme (pool PHP, application,
// socket) : celui d'un autre site exécuterait du code sous un autre compte.
var passes = map[string]bool{"fastcgi_pass": true, "proxy_pass": true, "uwsgi_pass": true, "scgi_pass": true, "grpc_pass": true}

// reusable : directives qu'un vhost peut répéter ailleurs telles que son modèle les écrit déjà
// (nouveau bloc location pour PHP, bloc renommé). root et alias n'en sont pas : un alias hors du
// site, écrit par l'administrateur dans la page Vhost, reste où il l'a mis.
var reusable = map[string]bool{"fastcgi_pass": true, "proxy_pass": true, "uwsgi_pass": true, "scgi_pass": true, "grpc_pass": true,
	"include": true, "fastcgi_param": true, "access_log": true, "error_log": true}

// rewriteModule : directives du module de réécriture. Au niveau du bloc server, elles
// s'exécutent dans l'ordre, avant le choix de la location : une ligne ajoutée là passerait avant
// les adresses et les robots bloqués, ou arrêterait leur lecture (« break »).
var rewriteModule = map[string]bool{"if": true, "rewrite": true, "return": true, "set": true, "break": true}

// allowed : directives qu'un jeton peut ajouter sans autre condition que sa place. Liste fermée :
// tout nom absent d'ici et des cas traités dans added est refusé.
var allowed = toSet(
	"location", "deny", "internal",
	"add_header", "expires", "etag", "if_modified_since", "max_ranges", "charset", "default_type",
	"autoindex", "autoindex_exact_size", "autoindex_format", "autoindex_localtime",
	"recursive_error_pages", "log_not_found", "absolute_redirect", "port_in_redirect", "server_name_in_redirect",
	"client_max_body_size", "client_body_buffer_size", "client_body_timeout", "send_timeout", "keepalive_timeout",
	"limit_rate", "limit_rate_after", "chunked_transfer_encoding",
	"gzip", "gzip_types", "gzip_comp_level", "gzip_min_length", "gzip_vary", "gzip_proxied", "gzip_static", "gzip_disable",
	"gzip_buffers", "gzip_http_version", "gunzip",
	"fastcgi_split_path_info", "fastcgi_read_timeout", "fastcgi_send_timeout", "fastcgi_connect_timeout",
	"fastcgi_buffers", "fastcgi_buffer_size", "fastcgi_busy_buffers_size", "fastcgi_buffering", "fastcgi_request_buffering",
	"fastcgi_intercept_errors", "fastcgi_hide_header", "fastcgi_pass_header", "fastcgi_keep_conn",
	"proxy_set_header", "proxy_http_version", "proxy_read_timeout", "proxy_send_timeout", "proxy_connect_timeout",
	"proxy_buffering", "proxy_request_buffering", "proxy_buffers", "proxy_buffer_size", "proxy_busy_buffers_size",
	"proxy_redirect", "proxy_hide_header", "proxy_pass_header", "proxy_intercept_errors", "proxy_cookie_path", "proxy_cookie_domain",
)

func toSet(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, i := range items {
		m[i] = true
	}
	return m
}

// includable : fichiers de paramètres livrés avec nginx.
var includable = map[string]bool{"fastcgi_params": true, "scgi_params": true, "uwsgi_params": true}

// added juge une directive que le vhost d'avant n'avait pas à cette place.
func (r rules) added(d rootop.Placed) error {
	no := func(why string) error {
		return refuse(CodeInvalid, "%q is refused: %s", show(d), why)
	}
	if locked[d.Name] {
		return no("listen and server_name are set by the panel and cannot be added or changed.")
	}
	if len(d.Path) == 0 || !strings.HasPrefix(d.Path[0], "server#") {
		return no("nothing can be added outside the server blocks of the site (no new server, upstream or map block).")
	}
	inLocation := false
	for _, b := range d.Path[1:] {
		switch {
		case strings.HasPrefix(b, "location\x00"):
			inLocation = true
		case strings.HasPrefix(b, "if\x00"):
		default:
			return no("a directive can only be added in a server, location or if block.")
		}
	}
	if rewriteModule[d.Name] && !inLocation {
		return no("at the level of the server block, if, rewrite, return, set and break would run before the protections of the site: put them inside a location block.")
	}
	arg := ""
	if len(d.Args) > 0 {
		arg = d.Args[0]
	}
	for _, a := range d.Args {
		if groupRe.MatchString(a) {
			return no("a regular expression cannot name its captures: a name can take the place of a variable of the whole server.")
		}
	}
	// Adresses dont le panneau écrit lui-même la location : nginx refuse deux fois la même. Le vhost
	// d'un site suspendu serait refusé, et le site resterait ouvert.
	if d.Name == "location" {
		name := strings.TrimPrefix(strings.Join(d.Args, ""), "=")
		if strings.Contains(name, "__w3panel") || name == system.SiteMCPPath && strings.HasPrefix(strings.Join(d.Args, ""), "=") {
			return no("this address is used by the panel.")
		}
	}
	if !inLocation && (strings.HasPrefix(d.Name, "proxy_") || d.Name == "access_log") {
		return no("at the level of the server block, it would also apply to what the panel writes: put it inside a location block.")
	}
	if reusable[d.Name] && r.own[d.Key()] {
		return nil
	}
	if max, ok := sizes[d.Name]; ok && !fits(d.Args, max) {
		return no(fmt.Sprintf("its size must be between 1 and %d MB in total: nginx and its memory are shared by all the sites.", max>>20))
	}
	switch {
	case allowed[d.Name]:
		return nil
	case d.Name == "break":
		return nil
	case d.Name == "return":
		return nil
	case d.Name == "if":
		return r.condition(d, no)
	case d.Name == "set":
		if !strings.HasPrefix(arg, "$") || strings.HasPrefix(strings.ToLower(arg), "$wpanel") || strings.HasPrefix(strings.ToLower(arg), "$w3panel") || (r.vars[arg] && !r.ownSet[arg]) {
			return no("this variable is used by the panel.")
		}
		return nil
	case d.Name == "rewrite":
		if len(d.Args) < 2 {
			return no("a rewrite needs a pattern and a replacement.")
		}
		flag := ""
		if len(d.Args) > 2 {
			flag = d.Args[2]
		}
		if flag == "redirect" || flag == "permanent" || externalRe.MatchString(d.Args[1]) {
			return nil
		}
		if !safeURI(d.Args[1]) {
			return no("the replacement of an internal rewrite must be a path that starts with \"/\" or $uri, without segment made of dots, and can use $uri or $document_uri only once. The captures $1 to $9 can be used after \"?\", or with redirect or permanent.")
		}
		return nil
	case d.Name == "try_files":
		for i, a := range d.Args {
			last := i == len(d.Args)-1
			if last && (strings.HasPrefix(a, "=") || strings.HasPrefix(a, "@")) {
				continue
			}
			if last && !safeURI(a) || !last && !safePath(a) {
				return no("a path of try_files must start with \"/\" or $uri, without segment made of dots, and can use $uri or $document_uri only once.")
			}
		}
		return nil
	case d.Name == "index" || d.Name == "fastcgi_index":
		for _, a := range d.Args {
			if strings.Contains(a, "$") || !safePath("/"+strings.TrimPrefix(a, "/")) {
				return no("its file names cannot contain a variable nor a segment made of dots.")
			}
		}
		return nil
	case d.Name == "error_page":
		for i, a := range d.Args {
			if externalRe.MatchString(a) || codeRe.MatchString(a) {
				continue
			}
			// Une location nommée reprend la requête après les « if » du bloc server : un refus 403
			// (adresse bloquée, « Cloudflare seulement ») y serait servi.
			if strings.HasPrefix(a, "@") && i == len(d.Args)-1 && !slices.ContainsFunc(d.Args[:i], func(c string) bool { return c != "404" && !strings.HasPrefix(c, "=") }) {
				continue
			}
			if strings.HasPrefix(a, "@") {
				return no("only the code 404 can be sent to a named location: for another code, give the address of a page.")
			}
			if strings.Contains(a, "$") || !safeURI(a) {
				return no("its address must start with \"/\", without variable nor segment made of dots.")
			}
		}
		return nil
	case d.Name == "root" || d.Name == "alias":
		// alias : sous htdocs, pas htdocs même. « location /f { alias …/htdocs/; } » sans « / » final
		// donne « /f../logs » : un dossier plus haut, les journaux et les sauvegardes du compte.
		if len(d.Args) != 1 || !within(arg, r.home+"/htdocs") || d.Name == "alias" && strings.TrimRight(arg, "/") == r.home+"/htdocs" {
			return no("root and alias must stay inside " + r.home + "/htdocs, without variable nor \"..\".")
		}
		return nil
	case passes[d.Name]:
		if d.Name == "proxy_pass" && len(d.Args) == 1 {
			for _, t := range r.targets[d.Name] {
				if sameBackend(t, arg) {
					return nil
				}
			}
		}
		return no("the requests can only be sent where the vhost already sends them: a new target is chosen in the panel.")
	case d.Name == "include":
		if len(d.Args) == 1 && includable[arg] {
			return nil
		}
		return no("only fastcgi_params, scgi_params and uwsgi_params can be included.")
	case d.Name == "fastcgi_param":
		if n := strings.ToUpper(arg); n == "PHP_VALUE" || n == "PHP_ADMIN_VALUE" {
			return no("the PHP settings of the site are changed in the panel.")
		}
		return nil
	case d.Name == "access_log":
		if len(d.Args) == 1 && arg == "off" {
			return nil
		}
		return no("a new access_log can only be \"off\".")
	}
	return no("this directive is not in the list of those a token may add. A site manager or an administrator can add it in the Vhost page of the panel.")
}

// testRe : test de fichier d'un « if » (« -f », « !-e »…), avec la parenthèse ouvrante que le
// découpage de nginx laisse collée.
var testRe = regexp.MustCompile(`^\(?!?-[fdex]$`)

// condition : un « if » ne teste l'existence que du fichier demandé. « if (-f /home/autre/… ) »
// dirait à un site si un fichier d'un autre existe.
func (r rules) condition(d rootop.Placed, no func(string) error) error {
	for i, a := range d.Args {
		if !testRe.MatchString(a) {
			continue
		}
		if i+1 >= len(d.Args) || (d.Args[i+1] != "$request_filename)" && d.Args[i+1] != "$request_filename") {
			return no("a file test of if (-f, -d, -e, -x) can only test $request_filename.")
		}
	}
	return nil
}

// externalRe : adresse complète (redirection vers un navigateur, jamais un fichier du serveur).
var externalRe = regexp.MustCompile(`^(https?://|\$scheme://)`)

// pathRe : forme d'un chemin interne. Des segments ordinaires, et une seule variable, $uri ou
// $document_uri, qui commence toujours par « / ». Ni capture ($1 : « a(\.\.)b » prend « .. » dans une
// adresse ordinaire, et un « if » remplace les captures par celles du texte qu'il compare, $arg_f
// compris), ni deux variables, ni point collé à la variable sans lettre après lui : rewrite garde
// l'adresse telle qu'il l'écrit, et « $uri.$uri. » vaut « /../.. » quand elle est « /. ».
// TestPathsNeverLeave essaie toutes les compositions courtes.
var pathRe = regexp.MustCompile(`^(?:` + segs + `(?:\$(?:uri|document_uri)(?:[.~+=,:-][A-Za-z0-9]` + word + `)?|\$\{(?:uri|document_uri)\}(?:[.~+=,:-]?[A-Za-z0-9]` + word + `)?))?` + segs + `$`)

// word, segs : suite de caractères ordinaires, segments qui en sont faits. « $uria » est une autre
// variable pour nginx : sans accolades, un signe sépare $uri de la lettre qui suit.
const (
	word = `[A-Za-z0-9_.~@+=,:-]*`
	segs = `(?:/` + word + `)*`
)

// groupRe : groupe d'une expression régulière autre que (?:, (?i, (?=, (?!, (?<= et (?<!. nginx
// fait d'une capture nommée une variable de tout le serveur : « (?<wpanel_cloudflare>x) » viderait
// celle que tous les sites lisent.
var groupRe = regexp.MustCompile(`\(\?(?:[^:i=!<]|<[^=!]|<?$)`)

// codeRe : code d'erreur, ou code de réponse (« =200 », « = »), dans error_page.
var codeRe = regexp.MustCompile(`^(?:[0-9]{3}|=[0-9]{0,3})$`)

// sizes : total permis, en octets, aux directives qui réservent de la mémoire ou du disque.
var sizes = map[string]int64{
	"client_max_body_size": 4 << 30, "client_body_buffer_size": 1 << 20,
	"fastcgi_buffers": 16 << 20, "fastcgi_buffer_size": 1 << 20, "fastcgi_busy_buffers_size": 16 << 20,
	"proxy_buffers": 16 << 20, "proxy_buffer_size": 1 << 20, "proxy_busy_buffers_size": 16 << 20,
	"gzip_buffers": 1 << 20,
}

// sizeRe : taille écrite comme nginx la lit.
var sizeRe = regexp.MustCompile(`^([0-9]{1,10})([kKmMgG]?)$`)

// fits : produit des arguments (« 16 128k ») entre 1 et max octets.
func fits(args []string, max int64) bool {
	total := int64(1)
	for _, a := range args {
		m := sizeRe.FindStringSubmatch(a)
		if m == nil {
			return false
		}
		n, _ := strconv.ParseInt(m[1], 10, 64)
		n <<= map[string]uint{"k": 10, "m": 20, "g": 30}[strings.ToLower(m[2])]
		if n < 1 || n > max || total > max/n {
			return false
		}
		total *= n
	}
	return len(args) > 0
}

func hasDotDot(s string) bool { return strings.Contains(s, "..") }

// dotSegment : segment vide de toute lettre (« . », « .. », « ... »), variables mises à part.
func dotSegment(p string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(p, func(c rune) bool { return c == '/' || c == '$' }), func(seg string) bool {
		return strings.Trim(seg, ".") == ""
	})
}

// safePath : chemin que nginx ouvrira sous la racine du site. nginx ne normalise ni les chemins
// de try_files ni l'adresse écrite par rewrite : « /../../autre/htdocs/x » ou « /$arg_f » sortirait
// du site, et nginx lit les fichiers de tous les sites.
func safePath(p string) bool {
	return p != "" && pathRe.MatchString(p) && !hasDotDot(p) && !dotSegment(p)
}

// safeURI : adresse interne ; la partie après « ? » est libre (paramètres passés à l'application).
func safeURI(u string) bool {
	path, _, _ := strings.Cut(u, "?")
	return safePath(path)
}

// within : chemin sans variable ni « .. », égal à base ou dessous.
func within(p, base string) bool {
	if strings.Contains(p, "$") || hasDotDot(p) || !strings.HasPrefix(p, "/") {
		return false
	}
	p = strings.TrimRight(p, "/")
	return p == base || strings.HasPrefix(p, base+"/")
}

// sameBackend : next vise le même programme que known, avec au plus un chemin en plus
// (« http://127.0.0.1:3000 » → « http://127.0.0.1:3000/api/ »). Un socket Unix ou une cible à
// variable ne se reprend qu'à l'identique.
func sameBackend(known, next string) bool {
	if known == next {
		return true
	}
	if strings.Contains(known, "unix:") || strings.Contains(known, "$") || !externalRe.MatchString(known) {
		return false
	}
	base := strings.TrimRight(known, "/")
	if slices.Contains([]string{"http:", "https:"}, base) || strings.Count(base, "/") != 2 {
		return false // cible qui porte déjà un chemin : à l'identique seulement
	}
	rest, ok := strings.CutPrefix(next, base+"/")
	return ok && !strings.ContainsAny(rest, "$@ \t") && !hasDotDot(rest)
}
