package routes

import (
	"context"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/site"
	"w3panel/internal/siteusers"
)

// Connexion du compte d'un site (G-241, docs/todo_compte-unique-par-site.md, lot 2). Un site n'a
// qu'un compte Linux, le sien : c'est lui, et lui seul, qui se connecte en SSH ou en SFTP. Ses
// clés sont tenues par le panneau ; son mot de passe n'est accepté que si le serveur le permet.

// SiteLogin : GET et PUT /sites/{site}/login.
type SiteLogin struct {
	User              string   `json:"user" doc:"compte Linux du site"`
	Mode              string   `json:"mode" enum:"shell,sftp,off" doc:"shell : SSH et SFTP ; off : ni SSH ni SFTP (depuis G-245, plus jamais sftp)"`
	FTP               string   `json:"ftp" enum:"ftps,ftp,off" doc:"FTP du compte du site (G-243) : ftps, ftp (en clair permis aussi, sur un port à part) ou off ; enfermé dans /home/<user>, par mot de passe"`
	Opened            bool     `json:"opened" doc:"faux pour un site créé avant le compte unique, tant que sa connexion n'a pas été enregistrée"`
	SSHKeys           []SSHKey `json:"sshKeys"`
	PasswordSet       bool     `json:"passwordSet" doc:"mot de passe SSH/SFTP posé"`
	PasswordPermitted bool     `json:"passwordPermitted" doc:"le site permet le mot de passe en SSH et SFTP, et l'un des deux est ouvert (Paramètres > SSH / FTP, choix par site)"`
	FTPUser           string   `json:"ftpUser,omitempty" doc:"nom de connexion FTPS du site, distinct de user (G-244) ; absent si le FTP est fermé"`
	FTPPasswordSet    bool     `json:"ftpPasswordSet" doc:"mot de passe FTPS posé (distinct du mot de passe SSH/SFTP)"`
}

// SiteLoginInput : PUT /sites/{site}/login.
type SiteLoginInput struct {
	SSHKeys     []string `json:"sshKeys" doc:"remplace toutes les clés ; liste vide : plus aucune clé"`
	Password    string   `json:"password,omitempty" doc:"nouveau mot de passe SSH/SFTP ; absent : inchangé"`
	FTPPassword string   `json:"ftpPassword,omitempty" doc:"nouveau mot de passe FTPS, différent du mot de passe SSH/SFTP ; absent : inchangé"`
}

// siteLoginView lit la connexion du compte d'un site.
func (d *Deps) siteLoginView(ctx context.Context, st *site.Site) (SiteLogin, error) {
	svc := d.Services.SiteUsers
	l, err := svc.SiteLogin(ctx, st.ID)
	if err != nil {
		return SiteLogin{}, err
	}
	a, err := svc.SiteAccess(ctx, st.ID)
	if err != nil {
		return SiteLogin{}, err
	}
	out := SiteLogin{User: st.User, Mode: siteusers.LoginMode(a, l.Enabled), FTP: siteusers.FTPMode(a, l.Enabled), Opened: l.Enabled, SSHKeys: sshKeysView(l.SSHKeys),
		PasswordSet: l.PasswordSet, PasswordPermitted: siteusers.PasswordUsable(a), FTPPasswordSet: l.FTPPasswordSet}
	if out.FTP != "off" {
		out.FTPUser = siteusers.FTPUserName(st.User)
	}
	return out, nil
}

// registerSiteLogin déclare les routes de la connexion du compte d'un site.
func registerSiteLogin(s *api.Server, d *Deps) {
	const tag = "Comptes SSH, SFTP, FTP"
	s.Add(
		api.Route{Method: "GET", Path: "/sites/{site}/login", Access: api.AccessUser, Tag: tag, Summary: "Connexion du compte du site", Scope: apikey.ScopeSitesRead,
			Description: "Un site n'a qu'un compte, le sien : c'est lui qui se connecte en SSH, en SFTP ou en FTPS. Modes d'après les accès du site, clés avec leur empreinte. Jamais de mot de passe.",
			Response:    SiteLogin{}, Errors: []string{"SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				st, err := d.loadSite(c.R.Context(), c.Param("site"))
				if err != nil {
					return nil, err
				}
				return d.siteLoginView(c.R.Context(), st)
			}},
		api.Route{Method: "PUT", Path: "/sites/{site}/login", Access: api.AccessUser, Tag: tag, Summary: "Changer les clés et le mot de passe du compte du site", Scope: apikey.ScopeSitesWrite,
			Description: "Remplace toutes les clés du compte du site ; pose le mot de passe SSH/SFTP (si le site le permet) et le mot de passe FTPS (si le FTP est ouvert au site) s'ils sont donnés ; ils doivent différer. " +
				"Ouvre la connexion d'un site créé avant le compte unique. Clés sans option, contrôlées de nouveau du côté root.",
			Request: SiteLoginInput{}, Response: SiteLogin{}, Errors: []string{"VALIDATION_FAILED", "SITE_NOT_FOUND"},
			Handle: func(c *api.Ctx) (any, error) {
				var in SiteLoginInput
				if err := c.Decode(&in); err != nil {
					return nil, err
				}
				ctx := c.R.Context()
				st, err := d.loadSite(ctx, c.Param("site"))
				if err != nil {
					return nil, err
				}
				keys, kerr := joinKeys(in.SSHKeys)
				if kerr != nil {
					return nil, kerr
				}
				v, err := d.Services.SiteUsers.SaveSiteLogin(ctx, st, siteusers.LoginInput{SSHKeys: keys, Password: in.Password, FTPPassword: in.FTPPassword})
				if err != nil {
					return nil, err
				}
				if len(v) > 0 {
					return nil, violations("VALIDATION_FAILED", v, nil)
				}
				d.audit(ctx, c, "SITE_LOGIN_EDIT", map[string]any{"site": st.DomainName, "siteUser": st.User, "sshKeys": siteusers.NormalizeKeys(keys), "passwordChanged": in.Password != "",
					"ftpPasswordChanged": in.FTPPassword != ""})
				return d.siteLoginView(ctx, st)
			}},
	)
}
