package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/siteusers"
	"w3panel/internal/validate"
)

// siteOptions : --domainName, options du type, --siteUser ; --sshKey : clé publique du compte du
// site, le seul à se connecter en SSH ou en SFTP (G-241). --siteUserPassword reste accepté et
// ignoré (G-216) : un mot de passe en argument se lit dans la liste des processus ; il se pose
// depuis le panneau ou l'API, si Paramètres > SSH / SFTP le permet.
func siteOptions(extra ...string) []Option {
	opts := []Option{{Name: "domainName", Required: true}}
	for _, n := range extra {
		// appPort et appListen : facultatifs, socket Unix par défaut (G-214, AG-05).
		opts = append(opts, Option{Name: n, Required: n != "appPort" && n != "appListen"})
	}
	// --siteUser obligatoire : compte choisi librement, 6 à 12 caractères (G-341, G-357).
	return append(opts, Option{Name: "siteUser", Required: true}, Option{Name: "siteUserPassword"}, Option{Name: "sshKey"})
}

// siteProperty : champ de la demande → propriété de l'entité citée par renderConstraints.
var siteProperty = map[string]string{"siteUser": "user"}

var siteFieldOrder = []string{"domainName", "siteUser", "phpVersion", "nodejsVersion", "pythonVersion", "port", "reverseProxyUrl", "sshKeys"}

// siteAdd : SiteAdd{Php,Static,Nodejs,Python,ReverseProxy}Command.
func siteAdd(siteType string) func(ctx context.Context, e *Env, in *Input) int {
	return func(ctx context.Context, e *Env, in *Input) int {
		if e.Sites == nil {
			return e.Error("Site creation is not available.")
		}
		opt := func(n string) string { return strings.TrimSpace(in.Opt(n)) }
		req := &sitecreate.Request{Type: siteType, DomainName: opt("domainName"), SiteUser: opt("siteUser"),
			PHPVersion: opt("phpVersion"), ReverseProxyURL: opt("reverseProxyUrl"), AnyTemplate: true,
			Login: siteusers.LoginInput{SSHKeys: opt("sshKey")}}
		tplName := map[string]string{site.TypeStatic: sitecreate.TemplateStatic, site.TypeNodejs: sitecreate.TemplateNodejs,
			site.TypePython: sitecreate.TemplatePython, site.TypeReverseProxy: sitecreate.TemplateReverseProxy}[siteType]
		switch siteType {
		case site.TypePHP:
			tplName = opt("vhostTemplate")
			req.Application = tplName
		case site.TypeNodejs:
			req.AppVersion = opt("nodejsVersion")
		case site.TypePython:
			req.AppVersion = opt("pythonVersion")
		}
		if siteType == site.TypeNodejs || siteType == site.TypePython {
			req.AppPort, _ = strconv.Atoi(opt("appPort"))
			// Socket Unix par défaut ; --appPort seul garde le mode port (G-214, AG-05).
			socket, ok := sitecreate.AppListen(opt("appListen"), opt("appPort") != "")
			if !ok {
				return e.Error(fmt.Sprintf("App Listen \"%s\" is not valid: socket or port.", opt("appListen")))
			}
			req.AppSocket = socket
		}
		// Modèle vérifié avant toute validation, comme le PHP.
		if _, err := e.Sites.Template(ctx, tplName); err != nil {
			var nf sitecreate.ErrTemplateNotFound
			if errors.As(err, &nf) {
				return e.Error(fmt.Sprintf("Vhost Template \"%s\" does not exist.", tplName))
			}
			return e.Error(err.Error())
		}
		v, err := e.Sites.Validate(ctx, req)
		if err != nil {
			return e.Error(err.Error())
		}
		if len(v) > 0 {
			for _, field := range siteFieldOrder {
				prop := field
				if p, ok := siteProperty[field]; ok {
					prop = p
				}
				for _, m := range v[field] {
					if m == validate.MsgChoice { // contraintes d'entité : PhpVersion, PythonVersion…
						m = validate.MsgNotValid
					}
					e.Println(fmt.Sprintf("%s: %s", prop, m))
				}
			}
			return 1
		}
		if _, err := e.Sites.Create(ctx, req); err != nil {
			return e.Error(err.Error())
		}
		e.Println(fmt.Sprintf("<info>Site</info> <comment>%s</comment> <info>has been added.</info>", req.DomainName))
		// Clé donnée alors que SSH et SFTP sont fermés pour les nouveaux sites (accès par défaut
		// enregistré dans Paramètres > SSH / SFTP) : elle est gardée, le compte ne se connecte pas
		// encore. Vu sur VM le 25 nov. 2026 : rien ne le disait.
		if req.Login.SSHKeys != "" {
			svc := &siteusers.Service{DB: e.Sites.Ops.DB, Run: e.Sites.Ops.Run, Now: e.Now}
			if a, err := svc.DefaultSiteAccess(ctx); err == nil && !a.SSH && !a.SFTP {
				e.Println("<comment>SSH and SFTP are closed for new sites (Settings > SSH / FTP): the key is kept, the site account cannot connect until SSH or SFTP is opened for the site.</comment>")
			}
		}
		return 0
	}
}
