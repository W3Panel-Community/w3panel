package cli

import (
	"sort"
	"strings"
	"testing"

	"w3panel/internal/module"
)

// Test anti-régression : les 46 commandes de wpanelctl et leurs profils d'appelants
// (R = root, C = wpanel, U = utilisateur de site). Une commande livrée qui
// disparaît ou change de profil fait échouer le test.
var phpCommands = map[string]string{
	"app:list": "RCU", "announcement:check": "C", "app:clean-up:sessions": "C", "app:get:config-value": "C", "app:set:config-value": "C",
	"aws:image:create": "C", "cloudflare:update:ips": "RC", "wpanel:delete:sites": "C", "wpanel:disable:basic-auth": "R",
	"wpanel:enable:basic-auth": "R", "wpanel:set:release-channel": "R", "db:add": "R", "db:backup": "C", "db:delete": "R",
	"db:export": "RU", "db:import": "RU", "db:show:master-credentials": "R", "do:snapshot:create": "C", "gce:snapshot:create": "C",
	"hetzner:snapshot:create": "C", "lets-encrypt:install:certificate": "R", "lets-encrypt:renew:certificates": "C",
	"monitoring:data:clean": "C", "remote-backup:create": "C",
	"site:add:nodejs": "R", "site:add:php": "R", "site:add:python": "R", "site:add:reverse-proxy": "R", "site:add:static": "R",
	"site:delete": "RC", "site:install:certificate": "R", "system:permissions:reset": "RU", "test:test": "C", "user:add": "R",
	"user:delete": "R", "user:disable:mfa": "R", "user:list": "R", "user:reset:password": "R", "varnish-cache:purge": "U",
	"vhost-template:add": "R", "vhost-template:delete": "R", "vhost-template:view": "R", "vhost-templates:import": "RC",
	"vhost-templates:list": "RC", "vultr:snapshot:create": "C",
}

// removedPHPCommands : commandes du PHP retirées par décision de l'utilisateur (absentes du
// registre), avec la décision.
var removedPHPCommands = map[string]string{
	// Domaine personnalisé du panneau sans Let's Encrypt : rien à renouveler (G-079).
	"lets-encrypt:renew:custom-domain:certificate": "G-079",
}

// pendingCommands : commandes d'un lot à venir (à retirer quand elles sont livrées).
var pendingCommands = map[string]string{}

// w3PanelCommands : commandes propres à W3Panel, sans équivalent dans le PHP, et leurs profils.
var w3PanelCommands = map[string]string{"zfs:snapshot:create": "C", "lets-encrypt:install:custom-domain:certificate": "R", "waf:status": "RC", "waf:mode": "R", "site:security:apply": "R", "sftp:config:apply": "R", "ftps:config:apply": "R", "ftps:certificate:refresh": "C", "ftps:users:sync": "RC", "cron:files:sync": "RC", "remote-backup:key-file": "R", "site:restore:rollback": "R", "site:restore:discard": "R", "tasks:check": "C", "monitor:check": "C", "site:limits": "R", "php:pools:sync": "R", "site:ssh:deny": "R", "site:app:socket:sync": "R", "site:redis:sync": "R", "site:reverse-proxy:sync": "R", "nginx:config:check": "RC", "antivirus:scan": "RC", "antivirus:status": "RC", "antivirus:quarantine:purge": "RC", "antivirus:signatures:update": "RC", "site:web-access:status": "R", "site:web-access:acl": "R", "site:web-access:group": "R", "site:web-access:apply": "RC", "site:single-account:status": "R", "site:single-account:convert": "R", "site:ftp-account:list": "R", "site:ftp-account:add": "R", "site:ftp-account:password": "R", "site:ftp-account:directory": "R", "site:ftp-account:delete": "R", "quota:status": "R", "quota:enable": "R", "quota:disable": "R", "quota:check": "RC", "varnish-cache:controllers:update": "R", "cache:controllers:update": "R", "cache:zones:sync": "R", "cache:purge": "U", "host:rebuild": "R", "module:list": "R", "module:external:install": "R", "module:external:update": "R", "module:external:rollback": "R", "module:external:remove": "R", "module:external:start": "R", "module:external:stop": "R", "module:external:logs": "R", "module:enable": "R", "module:disable": "R", "site:domain:list": "R", "site:domain:add": "R", "site:domain:update": "R", "site:domain:delete": "R", "module:site:list": "R", "module:site:enable": "R", "module:site:disable": "R", "site:names:migrate": "R", "site:domain:primary": "R", "database:users:connections": "RC", "config:permissions:apply": "R", "login-protection:apply": "R", "site:suspend": "R", "site:reactivate": "R", "site:reverse-proxy:show": "R", "site:reverse-proxy:apply": "R", "site:reverse-proxy:reset": "R", "site:reverse-proxy:cache:purge": "R", "logs:query": "R", "logs:watch": "C"}

func profileLetters(c *Command) string {
	var b strings.Builder
	for _, p := range []struct{ name, letter string }{{ProfileRoot, "R"}, {ProfileWpanel, "C"}, {ProfileUser, "U"}} {
		if c.allowed(p.name) {
			b.WriteString(p.letter)
		}
	}
	return b.String()
}

func TestCommandsAndProfilesMatchPHP(t *testing.T) {
	if len(phpCommands)+len(removedPHPCommands) != 46 {
		t.Fatalf("référence : %d commandes et %d retirées", len(phpCommands), len(removedPHPCommands))
	}
	got := map[string]*Command{}
	// Commandes des modules compilés (lot M0, G-332) : confinées à leurs préfixes, vérifiées par
	// les essais de chaque module, hors de cette liste.
	fromModules := map[string]bool{}
	for _, c := range moduleCommands(module.Default) {
		fromModules[c.Name] = true
	}
	for _, c := range Registry() {
		if _, dup := got[c.Name]; dup {
			t.Errorf("commande en double : %s", c.Name)
		}
		if !fromModules[c.Name] {
			got[c.Name] = c
		}
	}
	var problems []string
	for name, want := range phpCommands {
		c, ok := got[name]
		_, isPending := pendingCommands[name]
		switch {
		case !ok && !isPending:
			problems = append(problems, "absente : "+name)
		case ok && isPending:
			problems = append(problems, "livrée mais encore marquée à venir : "+name)
		case ok && profileLetters(c) != want:
			problems = append(problems, name+" : profils "+profileLetters(c)+", attendu "+want)
		}
	}
	for name, decision := range removedPHPCommands {
		if _, ok := got[name]; ok {
			problems = append(problems, "retirée par "+decision+" mais encore livrée : "+name)
		}
	}
	for name, c := range got {
		if _, ok := phpCommands[name]; ok {
			continue
		}
		if want, own := w3PanelCommands[name]; !own {
			problems = append(problems, "commande inconnue du PHP : "+name)
		} else if profileLetters(c) != want {
			problems = append(problems, name+" : profils "+profileLetters(c)+", attendu "+want)
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatal(strings.Join(problems, "\n"))
	}
}

// Les options obligatoires sont contrôlées avant toute action : une commande appelée sans
// ses options ne doit jamais aboutir (code 1, message d'erreur de la CLI ou du PHP).
func TestRequiredOptionsEnforced(t *testing.T) {
	h := newHarness(t)
	for _, c := range Registry() {
		var required []string
		for _, o := range c.Options {
			if o.Required {
				required = append(required, o.Name)
			}
		}
		if len(required) == 0 || len(c.Args) > 0 {
			continue
		}
		caller := map[string]string{"R": "root", "C": "wpanel", "U": "web1"}[profileLetters(c)[:1]]
		code, out, _ := h.run(caller, "", false, c.Name)
		if code != 1 || !strings.Contains(out, `"--`+required[0]+`" option requires a value`) {
			t.Errorf("%s sans options : %d %q", c.Name, code, out)
		}
	}
}
