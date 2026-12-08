package panel

import (
	"net/http"
	"strings"

	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/siteusers"
	"w3panel/internal/system"
)

// Onglet SSH / FTP du compte du site (G-241, G-243, G-244). Un site n'a qu'un compte Linux, le sien,
// créé avec lui : c'est ce compte, et lui seul, qui se connecte en SSH ou en SFTP ; le FTPS passe
// par le nom distinct <compte>.ftp, avec son propre mot de passe (consigne de l'utilisateur : pas
// le même mot de passe en SFTP et en FTPS). L'onglet montre le bloc « Compte UNIX », les
// paramètres de connexion, et deux blocs d'authentification séparés (consigne du 25 nov. 2026) :
// « Authentification SSH/SFTP » si SSH ou SFTP est ouvert au site, « Authentification FTPS » si
// le FTP l'est ; un accès fermé n'a pas de bloc.

// siteLoginKind : type de connexion du compte du site d'après son mode (pour les informations
// de connexion) ; vide : fermé.
func siteLoginKind(mode string) string {
	switch mode {
	case system.SiteLoginShell:
		return siteusers.SSH
	case system.SiteLoginSFTP:
		return siteusers.SFTP
	}
	return ""
}

// keyCount : nombre de clés enregistrées (une par ligne).
func keyCount(keys string) int {
	n := 0
	for _, l := range strings.Split(keys, "\n") {
		if strings.TrimSpace(l) != "" {
			n++
		}
	}
	return n
}

// revealKind : type des informations de connexion à montrer une fois après un enregistrement :
// SSH ou SFTP si l'un est ouvert au site, sinon FTP s'il l'est ; vide : tout est fermé.
func revealKind(a siteusers.Access) string {
	if kind := siteLoginKind(siteusers.LoginMode(a, true)); kind != "" {
		return kind
	}
	if siteusers.FTPMode(a, true) != system.SiteFTPOff {
		return siteusers.FTP
	}
	return ""
}

// siteLoginCard prépare l'onglet SSH / FTP du compte du site. Envoi de l'un des deux formulaires :
// enregistre et redirige ; rend vrai si la réponse est écrite.
func (p *Panel) siteLoginCard(w http.ResponseWriter, r *http.Request, s *site.Site, data map[string]any) bool {
	svc := p.siteUsersService()
	ctx := r.Context()
	tr := p.translator(r)
	login, err := svc.SiteLogin(ctx, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return true
	}
	access, err := svc.SiteAccess(ctx, s.ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return true
	}
	settings := p.accountSettings(r)
	// Modes qu'aura le compte une fois un formulaire enregistré (l'enregistrement ouvre la
	// connexion d'un site créé avant G-241) : ils décident des blocs d'authentification.
	mode, ftp := siteusers.LoginMode(access, true), siteusers.FTPMode(access, true)
	sshForm := form.New("site_login", usersURL(s))
	sshForm.Add(&form.Field{Name: "sshKeys", Kind: form.Textarea, Label: "SSH Keys", Value: login.SSHKeys,
		Attr: append(largeInputAttributes(), form.Attr{Key: "rows", Value: "3"}, form.Attr{Key: "placeholder", Value: "ssh-ed25519 AAAA... name@computer"})})
	if siteusers.PasswordUsable(access) {
		sshForm.Add(largeTextField("password", "Password", false))
	}
	sshForm.Add(saveButton())
	// FTPS ou FTP en clair : un seul des deux est proposé au site (demande du 25 nov. 2026), les
	// libellés le disent.
	ftpProto := "FTPS"
	if ftp == system.SiteFTPPlain {
		ftpProto = "FTP"
	}
	ftpForm := form.New("site_login_ftp", usersURL(s))
	ftpForm.Add(largeTextField("ftpPassword", ftpProto+" Password", true))
	ftpForm.Add(saveButton())
	if r.Method == http.MethodPost {
		var f *form.Form
		var save func() (siteusers.Violations, error)
		var audit map[string]any
		var reveal accountReveal
		switch {
		case sshForm.Submitted(r) && mode != system.SiteLoginOff:
			f = sshForm
			save = func() (siteusers.Violations, error) {
				in := siteusers.LoginInput{SSHKeys: submittedValue(sshForm, "sshKeys"), Password: submittedValue(sshForm, "password")}
				audit = map[string]any{"site": s.DomainName, "siteUser": s.User, "sshKeys": siteusers.NormalizeKeys(in.SSHKeys), "passwordChanged": in.Password != ""}
				reveal = accountReveal{Site: s.DomainName, Kind: siteLoginKind(mode), UserName: s.User, Password: in.Password}
				return svc.SaveSiteLogin(ctx, s, in)
			}
		case ftpForm.Submitted(r) && ftp != system.SiteFTPOff:
			f = ftpForm
			save = func() (siteusers.Violations, error) {
				pw := submittedValue(ftpForm, "ftpPassword")
				audit = map[string]any{"site": s.DomainName, "siteUser": s.User, "ftpUser": siteusers.FTPUserName(s.User), "ftpPasswordChanged": true}
				reveal = accountReveal{Site: s.DomainName, Kind: siteusers.FTP, UserName: s.User, FTPPassword: pw}
				return svc.SaveFTPPassword(ctx, s, pw)
			}
		}
		if f != nil && f.Bind(r, session.From(ctx).ValidCSRF) && f.Valid() {
			v, err := save()
			switch {
			case err != nil:
				p.actionFailed(r, err)
			case len(v) > 0:
				applyAccountViolations(f, v, tr)
			default:
				p.audit(r, "SITE_LOGIN_EDIT", audit)
				session.From(ctx).AddFlash("success", tr("The site account has been saved."))
				p.rememberAccount(r, reveal)
				http.Redirect(w, r, usersURL(s), http.StatusFound)
				return true
			}
		}
		for _, fm := range []*form.Form{sshForm, ftpForm} {
			for _, name := range []string{"password", "ftpPassword"} {
				if fd := fm.Field(name); fd != nil {
					fd.Value = "" // jamais renvoyé dans la page
				}
			}
		}
		if f != nil {
			data["formErrors"] = f.ErrorMessages(tr)
		}
	}
	current, currentFTP := siteusers.LoginMode(access, login.Enabled), siteusers.FTPMode(access, login.Enabled)
	hasKeys := login.SSHKeys != ""
	data["loginForm"] = sshForm
	data["ftpLoginForm"] = ftpForm
	data["siteLoginPasswordId"] = sshForm.Name + "_password"
	data["ftpPasswordId"] = ftpForm.Name + "_ftpPassword"
	data["minPasswordLength"] = settings.MinPasswordLength
	data["login"] = map[string]any{
		// opened : le site a déjà sa connexion (créé depuis G-241, ou enregistrée ici).
		"opened": login.Enabled, "mode": current, "ftp": currentFTP,
		// sshAvailable, ftpAvailable : accès ouverts au site (blocs d'authentification).
		"sshAvailable": mode != system.SiteLoginOff, "ftpAvailable": ftp != system.SiteFTPOff,
		"closedByAccess": mode == system.SiteLoginOff && ftp == system.SiteFTPOff,
		"sshClosed":      mode == system.SiteLoginOff,
		"keyCount":       keyCount(login.SSHKeys), "hasKeys": hasKeys,
		"passwordSet": login.PasswordSet, "passwordAllowed": access.Password, "ftpPasswordSet": login.FTPPasswordSet,
		"ftpUser": siteusers.FTPUserName(s.User), "ftpProto": ftpProto,
		// usable : quelqu'un peut se connecter en SSH ou en SFTP (connexion ouverte, et une clé ou
		// un mot de passe permis).
		"usable": current != system.SiteLoginOff && (hasKeys || (login.PasswordSet && access.Password)),
	}
	// Paramètres de connexion, toujours montrés quand le compte peut se connecter ; les mots de
	// passe n'y figurent qu'une fois, juste après leur enregistrement.
	if r.Method != http.MethodGet {
		return false
	}
	// Paramètres de connexion : sans mot de passe, sauf juste après un enregistrement (plus bas).
	sshConn := func(password string) map[string]any {
		v := accountReveal{Site: s.DomainName, Kind: siteLoginKind(current), UserName: s.User, Password: password}
		if !access.Password {
			v.Password = ""
		}
		// « SSH key only » si le site ne permet pas le mot de passe ; sinon « Unchanged ».
		conn := p.accountConnection(r, s, v, "/home/"+s.User, !(login.PasswordSet && access.Password))
		// L'avertissement « sshd refuse les mots de passe » lit le réglage général de sshd ; pour
		// le compte du site c'est le bloc Match de W3Panel qui décide, et la carte le dit déjà.
		conn["warning"] = ""
		return conn
	}
	ftpConn := func(password string) map[string]any {
		v := accountReveal{Site: s.DomainName, Kind: siteusers.FTP, UserName: siteusers.FTPUserName(s.User), Password: password}
		conn := p.accountConnection(r, s, v, "/home/"+s.User, false)
		if !login.FTPPasswordSet && password == "" {
			// Sans mot de passe FTP, personne n'entre : à donner dans le bloc FTP/FTPS. La ligne du
			// mot de passe le dit aussi (et non « inchangé »).
			conn["warning"] = strings.ReplaceAll(tr("No %proto% password is set: set one in the %proto% Authentication block to connect."), "%proto%", ftpProto)
			if rows, ok := conn["lines"].([]map[string]any); ok {
				for _, row := range rows {
					if row["label"] == tr("Password") {
						conn["copyAll"] = strings.Replace(conn["copyAll"].(string), tr("Password")+": "+row["value"].(string), tr("Password")+": "+tr("Not set"), 1)
						row["value"] = tr("Not set")
					}
				}
			}
		}
		if ftps := siteusers.ReadFTPSState(""); !ftps.Module || !ftps.Configured {
			conn["note"] = tr("FTP is not encrypted on this server: prefer SFTP.")
		}
		return conn
	}
	sshOpen := siteLoginKind(current) != "" && (hasKeys || login.PasswordSet)
	if sshOpen {
		data["sshConnection"] = sshConn("")
	}
	if currentFTP != system.SiteFTPOff {
		data["ftpConnection"] = ftpConn("")
	}
	// Fenêtres des paramètres de connexion, ouvertes par les icônes de la carte « Compte UNIX »
	// (SSH/SFTP) et du bloc FTP/FTPS (demande du 25 nov. 2026). Juste après un enregistrement, la
	// fenêtre du bloc enregistré s'ouvre d'office avec le mot de passe, une seule fois ; après la
	// création d'un site avec les deux mots de passe, les deux.
	if reveal, ok := p.takeSiteReveal(r, s); ok {
		// Compte FTPS autre que le principal (G-247) : sa fenêtre est rendue par ftpAccountsCard.
		if reveal.FTPAccount != "" {
			data["ftpAccountReveal"] = reveal
			return false
		}
		if reveal.Kind != siteusers.FTP && sshOpen {
			data["sshConnection"], data["sshSaved"] = sshConn(reveal.Password), true
		}
		if (reveal.Kind == siteusers.FTP || reveal.FTPPassword != "") && currentFTP != system.SiteFTPOff {
			data["ftpConnection"], data["ftpSaved"] = ftpConn(reveal.FTPPassword), true
		}
	}
	return false
}
