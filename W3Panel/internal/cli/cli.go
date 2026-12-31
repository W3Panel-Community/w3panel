// Package cli implémente la CLI wpanelctl : noms de commandes, options et messages,
// filtrage selon l'appelant (SUDO_USER), et cas d'usage partagés avec le web.
package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
	"w3panel/internal/acmedns"
	"w3panel/internal/backup"
	"w3panel/internal/certs"
	"w3panel/internal/cloud"
	"w3panel/internal/customdomain"
	"w3panel/internal/hostadmin"
	"w3panel/internal/logview"
	"w3panel/internal/pagecache"
	"w3panel/internal/remotebackup"
	"w3panel/internal/siteops"
	"w3panel/internal/sitesecurity"

	"w3panel/internal/alerts"
	"w3panel/internal/databases"
	"w3panel/internal/extmanage"
	"w3panel/internal/module"
	"w3panel/internal/monitor"
	"w3panel/internal/sitecreate"
	"w3panel/internal/store"
	"w3panel/internal/webaccess"
)

// Profils d'appelants, déduits de SUDO_USER.
const (
	ProfileRoot   = "root"   // SUDO_USER=root : administration
	ProfileWpanel = "wpanel" // SUDO_USER=wpanel : cron et interface web
	ProfileUser   = "user"   // tout autre appelant : utilisateur de site
)

// ProfileFor renvoie le profil d'après SUDO_USER. Le mode « dev » du PHP (toutes les
// commandes pour tout appelant, activable par un fichier .env.custom) n'existe pas (S19).
func ProfileFor(sudoUser string) string {
	switch sudoUser {
	case "root":
		return ProfileRoot
	case "wpanel":
		return ProfileWpanel
	}
	return ProfileUser
}

// Option déclare une option --nom.
type Option struct {
	Name     string
	Required bool   // valeur obligatoire (vide après trim → erreur) ; « --nom valeur » accepté
	Flag     bool   // option sans valeur (--force)
	Default  string // valeur si l'option est absente
	HasDef   bool
}

// Command est une commande wpanelctl.
type Command struct {
	Name        string
	Description string   // exemple d'usage affiché par app:list
	Comment     string   // ligne « // … » affichée par app:list avant l'exemple
	Profiles    []string // profils autorisés ; pour les autres, la commande n'existe pas
	Options     []Option
	Args        []string // arguments positionnels obligatoires
	Run         func(ctx context.Context, e *Env, in *Input) int
}

// group renvoie le groupe de la commande (partie avant le premier « : »), pour la liste.
func (c *Command) group() string {
	n := strings.ToLower(c.Name)
	if i := strings.IndexByte(n, ':'); i >= 0 {
		return n[:i]
	}
	return ""
}

// allowed indique si le profil appelant peut lancer la commande.
func (c *Command) allowed(profile string) bool {
	for _, p := range c.Profiles {
		if p == profile {
			return true
		}
	}
	return false
}

// Input contient les arguments analysés.
type Input struct {
	Args        map[string]string
	opts        map[string]string
	set         map[string]bool
	cmd         *Command
	Interactive bool
}

// Opt renvoie la valeur d'une option, sa valeur par défaut si elle est absente, ou "".
func (in *Input) Opt(name string) string {
	if v, ok := in.opts[name]; ok {
		return v
	}
	for _, o := range in.cmd.Options {
		if o.Name == name {
			return o.Default
		}
	}
	return ""
}

// Has indique si une option a été donnée.
func (in *Input) Has(name string) bool { return in.set[name] }

// Env donne aux commandes leurs dépendances.
type Env struct {
	Out, Err io.Writer
	In       io.Reader
	IsTTY    bool
	DB       *store.DB
	Secret   []byte
	Caller   string // SUDO_USER
	Now      func() time.Time
	Registry []*Command
	AppName  string
	// Databases : cas d'usage des bases SQL (nil si APP_SECRET est illisible).
	Databases *databases.Service
	// Sites : création de sites (site:add:*).
	Sites *sitecreate.Creator
	// VhostTemplatesDir : dossier lu par vhost-templates:import.
	VhostTemplatesDir string
	// Certs : certificats des sites (lets-encrypt:*, site:install:certificate).
	Certs *certs.Manager
	// ACMEDNS : comptes ACME-DNS des sites (G-191) ; ménage au renouvellement quotidien.
	ACMEDNS *acmedns.Service
	// Cloudflare : liste blanche des IP de Cloudflare (cloudflare:update:ips).
	Cloudflare *sitesecurity.Cloudflare
	// Backup : sauvegardes locales des bases (db:backup).
	Backup *backup.Databases
	// Monitor : seuils et services (monitor:check, G-267) ; nil : lecteurs du serveur.
	Monitor *monitor.Checker
	// Alerts : envoi des alertes et signal de vie par monitor:check (LP-AUDIT-188) ; nil : rien.
	Alerts *alerts.Service
	// CustomDomain : domaine personnalisé du panneau (expiration du certificat importé,
	// notifiée par lets-encrypt:renew:certificates).
	CustomDomain *customdomain.Service
	// Sleep remplace time.Sleep (tests de --delay).
	Sleep func(time.Duration)
	// Ops : opérations système des sites (site:delete, system:permissions:reset).
	Ops *siteops.Ops
	// WebAccess : accès de nginx aux sites par ACL (site:web-access:* ; nil : construit sur Ops).
	WebAccess *webaccess.Service
	// PasswdFile : fichier des comptes lu pour le masque des comptes de sites
	// (site:single-account:* ; vide : /etc/passwd).
	PasswdFile string
	// Host : basic auth du panneau (wpanel:{enable,disable}:basic-auth).
	Host *hostadmin.Service
	// Dumps : export et import d'une base (db:export, db:import).
	Dumps *backup.Dumps
	// PageCache : cache de pages de nginx (todo_cache-nginx.md) : contrôleurs, zones, purge du
	// cache du site de l'appelant (cache:purge).
	PageCache *pagecache.Service
	// Cloud et CloudSpecs : instantanés cloud (<fournisseur>:snapshot:create).
	Cloud      *cloud.Service
	CloudSpecs []*cloud.Spec
	// RemoteBackup : sauvegarde distante (remote-backup:create).
	RemoteBackup *remotebackup.Service
	// Getwd : dossier courant de l'appelant (nil : os.Getwd), base des chemins relatifs.
	Getwd func() (string, error)
	// APIDatabase et BusyTimeout : base de l'API, ouverte par user:delete seulement pour
	// révoquer les clés du compte supprimé (G-211, AG-62) ; vide : rien à révoquer.
	APIDatabase string
	BusyTimeout time.Duration
	// Modules : modules compilés (nil : module.Default ; lot M0, G-332). ModuleExecutable :
	// programme requis présent (nil : os.Stat) ; essais.
	Modules          *module.Registry
	ModuleExecutable func(path string) bool
	// ExtModules : modules externes (nil : construit sur DB et Ops ; lot O3) ; essais.
	ExtModules *extmanage.Manager
	// Logs : lecture des journaux (logs:query ; nil : construit sur DB et Ops).
	Logs *logview.Service
}

// Println écrit une ligne sur la sortie standard (les balises de mise en forme sont
// retirées : sortie sans couleur, comme sur un flux non interactif).
func (e *Env) Println(s string) { fmt.Fprintln(e.Out, stripTags(s)) }

var tagRe = regexp.MustCompile(`</?(info|comment|error|question)>|<fg=[a-z]+>|</>`)

// stripTags retire les balises de mise en forme (<info>…</info>) des messages.
func stripTags(s string) string { return tagRe.ReplaceAllString(s, "") }

// Error écrit un message d'erreur sur la sortie standard et renvoie le code 1.
func (e *Env) Error(msg string) int {
	e.Println(msg)
	return 1
}

// Confirm pose une question oui/non lue sur e.In : vrai seulement si la réponse commence
// par « yes » (casse indifférente) ; tout le reste vaut « non ».
func (e *Env) Confirm(question string) bool {
	fmt.Fprint(e.Out, stripTags(question))
	line, _ := bufio.NewReader(e.In).ReadString('\n')
	return regexp.MustCompile(`(?i)^(yes)`).MatchString(strings.TrimSpace(line))
}

// symfonyError écrit le bloc d'erreur de la CLI sur w (stderr) et renvoie le code 1.
func symfonyError(w io.Writer, msg string) int {
	fmt.Fprintf(w, "\n  %s\n\n", msg)
	return 1
}

// Run analyse args et exécute la commande demandée pour le profil de l'appelant (app:list
// sans nom de commande). Renvoie le code de sortie : 1 si la commande est inconnue ou
// interdite au profil, si une option ou un argument est invalide, ou si une option
// obligatoire est vide.
func Run(ctx context.Context, e *Env, args []string) int {
	profile := ProfileFor(e.Caller)
	interactive := e.IsTTY
	var rest []string
	for _, a := range args {
		if a == "-n" || a == "--no-interaction" {
			interactive = false
			continue
		}
		rest = append(rest, a)
	}
	name := "app:list"
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		name, rest = rest[0], rest[1:]
	}
	var cmd *Command
	for _, c := range e.Registry {
		if c.Name == name && c.allowed(profile) {
			cmd = c
		}
	}
	if cmd == nil {
		return symfonyError(e.Err, fmt.Sprintf("Command \"%s\" is not defined.", name))
	}
	in := &Input{Args: map[string]string{}, opts: map[string]string{}, set: map[string]bool{}, cmd: cmd, Interactive: interactive}
	var positional []string
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if !strings.HasPrefix(a, "--") {
			positional = append(positional, a)
			continue
		}
		key, val, hasVal := strings.Cut(a[2:], "=")
		var opt *Option
		for k := range cmd.Options {
			if cmd.Options[k].Name == key {
				opt = &cmd.Options[k]
			}
		}
		if opt == nil {
			return symfonyError(e.Err, fmt.Sprintf("The \"--%s\" option does not exist.", key))
		}
		if opt.Flag {
			if hasVal {
				return symfonyError(e.Err, fmt.Sprintf("The \"--%s\" option does not accept a value.", key))
			}
			in.set[key] = true
			continue
		}
		if !hasVal && opt.Required && i+1 < len(rest) && !strings.HasPrefix(rest[i+1], "-") {
			i++
			val, hasVal = rest[i], true
		}
		in.opts[key], in.set[key] = val, true
	}
	if len(positional) > len(cmd.Args) {
		return symfonyError(e.Err, "Too many arguments.")
	}
	if len(positional) < len(cmd.Args) {
		return symfonyError(e.Err, fmt.Sprintf("Not enough arguments (missing: \"%s\").", strings.Join(cmd.Args[len(positional):], ", ")))
	}
	for i, n := range cmd.Args {
		in.Args[n] = positional[i]
	}
	// Options obligatoires non vides après trim (message sur la sortie standard).
	for _, o := range cmd.Options {
		if o.Required && strings.TrimSpace(in.opts[o.Name]) == "" {
			return e.Error(fmt.Sprintf("The \"--%s\" option requires a value.", o.Name))
		}
	}
	return cmd.Run(ctx, e, in)
}

// listCommand : app:list, commandes du profil groupées par préfixe et triées par nom.
func listCommand(ctx context.Context, e *Env, _ *Input) int {
	profile := ProfileFor(e.Caller)
	groups := map[string][]*Command{}
	for _, c := range e.Registry {
		if c.allowed(profile) {
			groups[c.group()] = append(groups[c.group()], c)
		}
	}
	names := make([]string, 0, len(groups))
	for g := range groups {
		names = append(names, g)
	}
	sort.Strings(names)
	e.Println(e.AppName)
	e.Println("")
	for _, g := range names {
		e.Println(g)
		cmds := groups[g]
		sort.Slice(cmds, func(i, j int) bool { return cmds[i].Name < cmds[j].Name })
		for _, c := range cmds {
			if c.Comment != "" {
				e.Println(" // " + c.Comment)
			}
			e.Println(" " + c.Description)
		}
		e.Println("")
	}
	return 0
}

// Table rend un tableau encadré (bordures +---+, colonnes alignées).
func Table(w io.Writer, headers []string, rows [][]string) {
	widths := make([]int, len(headers))
	measure := func(cells []string) {
		for i, c := range cells {
			if n := utf8.RuneCountInString(c); n > widths[i] {
				widths[i] = n
			}
		}
	}
	measure(headers)
	for _, r := range rows {
		measure(r)
	}
	sep := "+"
	for _, wd := range widths {
		sep += strings.Repeat("-", wd+2) + "+"
	}
	line := func(cells []string) string {
		s := "|"
		for i, c := range cells {
			s += " " + c + strings.Repeat(" ", widths[i]-utf8.RuneCountInString(c)) + " |"
		}
		return s
	}
	fmt.Fprintln(w, sep)
	fmt.Fprintln(w, line(headers))
	fmt.Fprintln(w, sep)
	for _, r := range rows {
		fmt.Fprintln(w, line(r))
	}
	fmt.Fprintln(w, sep)
}
