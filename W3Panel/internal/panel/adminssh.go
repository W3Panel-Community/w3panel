package panel

import (
	"net/http"
	"strconv"
	"strings"

	"w3panel/internal/firewall"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/siteusers"
)

// Onglet « SSH / FTP » de la page Paramètres (G-130, G-188, G-244) : longueurs minimales du
// nom et du mot de passe, et accès de chaque site (SSH, SFTP, mot de passe SSH/SFTP permis ou
// non, FTP en FTPS, en clair ou fermé). Le réglage global du mot de passe SFTP est retiré depuis
// G-244 : le choix est propre à chaque site. Zone /admin : administrateurs seulement.

// EventSSHSettings : événement d'audit de l'enregistrement de l'onglet.
const (
	EventSSHSettings = "ADMIN_SSH_SETTINGS_UPDATE"
	EventSiteAccess  = "ADMIN_SITE_ACCESS_UPDATE"
	// EventSiteAccessDefault : accès par défaut des nouveaux sites changé.
	EventSiteAccessDefault = "ADMIN_SITE_ACCESS_DEFAULT_UPDATE"
)

const (
	sshSettingsPage = "/admin/settings/ssh"
	sshSettingsCSRF = "settings-ssh"
)

// adminSSHSettings affiche et enregistre les réglages des comptes des sites.
func (p *Panel) adminSSHSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	svc := p.siteUsersService()
	tr := p.translator(r)
	cur, err := svc.Settings(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	form := map[string]any{"minPasswordLength": cur.MinPasswordLength}
	errs := map[string][]string{}
	if r.Method == http.MethodPost {
		s := session.From(ctx)
		if !s.ValidCSRF(sshSettingsCSRF, r.PostFormValue("_token")) {
			http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
			return
		}
		in, v := siteusers.ParseSettings(r.PostFormValue("min_password_length"))
		form = map[string]any{"minPasswordLength": strings.TrimSpace(r.PostFormValue("min_password_length"))}
		if len(v) == 0 {
			switch err := svc.SaveSettings(ctx, in); {
			case err != nil:
				p.actionFailed(r, err)
			default:
				p.audit(r, EventSSHSettings, map[string]any{"minPasswordLength": in.MinPasswordLength})
				s.AddFlash("success", tr("The SSH / FTP settings have been saved."))
				http.Redirect(w, r, sshSettingsPage, http.StatusFound)
				return
			}
		}
		for f, msgs := range v {
			for _, m := range msgs {
				errs[f] = append(errs[f], tr(m))
			}
		}
	}
	p.render(w, r, "Admin/Settings/ssh.html.twig", map[string]any{"form": form, "errors": errs,
		"passwordLow": siteusers.MinPasswordLengthLow, "passwordHigh": siteusers.MinPasswordLengthHigh,
		"maxPasswordLength": siteusers.MaxPasswordLength, "ftps": ftpsView(siteusers.ReadFTPSState("")), "ftpPlainPort": firewall.PlainFTPPort, "access": p.accessView(r), "defaultAccess": p.defaultAccessView(r), "ftpPorts": p.ftpPortsView(r)})
}

// ftpsView : état du FTPS pour le gabarit.
func ftpsView(st siteusers.FTPSState) map[string]bool {
	return map[string]bool{"module": st.Module, "configured": st.Configured, "required": st.Required, "mixed": st.Mixed}
}

// ftpPortsView : ports du FTP fermés par UFW (24 nov. 2026) : alerte du bloc des accès par
// défaut, icône des lignes des sites et alerte de l'onglet pare-feu. Pare-feu absent ou
// illisible : rien.
func (p *Panel) ftpPortsView(r *http.Request) map[string]any {
	view := map[string]any{"ftps": "", "plain": "", "inactiveRisk": ""}
	if p.Firewall == nil {
		return view
	}
	st, err := p.Firewall.FTPPortsState(r.Context())
	if err != nil {
		return view
	}
	view["ftps"] = strings.Join(st.Blocked(false), ", ")
	view["plain"] = strings.Join(st.Blocked(true), ", ")
	// UFW inactif avec des règles : la prochaine modification du pare-feu par le panneau
	// l'active sans les ports du FTP (L303).
	if !st.Active && st.Rules && len(st.MissingFTPS) > 0 {
		view["inactiveRisk"] = strings.Join(st.MissingFTPS, ", ")
	}
	return view
}

// accessView : tableau des accès des sites (G-188).
func (p *Panel) accessView(r *http.Request) []map[string]any {
	rows, err := p.siteUsersService().AccessRows(r.Context())
	if err != nil {
		return nil
	}
	// Nombre de comptes FTPS par site, principal compris (G-247, demande du 25 nov. 2026).
	counts, err := p.siteUsersService().FTPAccountCounts(r.Context())
	if err != nil {
		counts = map[int64]int{}
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{"id": row.SiteID, "domain": row.Domain, "user": row.User, "ssh": row.Access.SSH, "sftp": row.Access.SFTP,
			"password": row.Access.Password, "ftp": row.Access.FTP, "sshCount": row.SSH, "sftpCount": row.SFTP, "ftpCount": row.FTPCt, "ftpsAccounts": counts[row.SiteID]})
	}
	return out
}

// adminSiteAccess enregistre les accès des sites (G-188) : seuls les sites dont un accès change
// sont appliqués (comptes bloqués ou débloqués, FTP en clair), chacun inscrit au journal.
func (p *Panel) adminSiteAccess(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := session.From(ctx)
	if !s.ValidCSRF(sshSettingsCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	svc := p.siteUsersService()
	rows, err := svc.AccessRows(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	tr := p.translator(r)
	changed := 0
	for _, row := range rows {
		id := strconv.FormatInt(row.SiteID, 10)
		if r.PostFormValue("present_"+id) != "1" {
			continue // site absent du formulaire (créé entre-temps, ou page filtrée)
		}
		want := siteusers.Access{FTP: r.PostFormValue("ftp_" + id)}
		want.SSH, want.SFTP = sshSFTPChoice(r.PostFormValue("sshsftp_"+id) == "1", row.Access)
		// SSH/SFTP désactivé : mot de passe désactivé aussi (demande du 25 nov. 2026).
		want.Password = want.SSH && r.PostFormValue("password_"+id) == "1"
		if !siteusers.ValidFTPMode(want.FTP) {
			s.AddFlash("danger", strings.ReplaceAll(tr("Unknown FTP mode for %site%."), "%site%", row.Domain))
			continue
		}
		if want == row.Access {
			continue
		}
		// Mot de passe retiré, SSH/SFTP gardé : les comptes sans clé perdent la connexion. Appliqué
		// quand même (demande de l'utilisateur du 25 nov. 2026), et ces comptes sont nommés.
		var keyless []string
		if row.Access.Password && !want.Password && want.SSH {
			var err error
			if keyless, err = svc.KeylessAccounts(ctx, row.SiteID); err != nil {
				p.actionFailed(r, err)
				continue
			}
		}
		if err := svc.SetAccess(ctx, &site.Site{ID: row.SiteID, DomainName: row.Domain, User: row.User}, want); err != nil {
			p.actionFailed(r, err)
			continue
		}
		if len(keyless) > 0 {
			s.AddFlash("warning", strings.NewReplacer("%site%", row.Domain, "%accounts%", strings.Join(keyless, ", ")).Replace(
				tr("%site%: password login turned off: these accounts have no SSH key and can no longer connect: %accounts%. Add a key to restore access.")))
		}
		changed++
		p.audit(r, EventSiteAccess, map[string]any{"site": row.Domain, "ssh": want.SSH, "sftp": want.SFTP, "password": want.Password, "ftp": want.FTP,
			"previousSsh": row.Access.SSH, "previousSftp": row.Access.SFTP, "previousPassword": row.Access.Password, "previousFtp": row.Access.FTP})
	}
	// Configuration FTPS pas encore écrite (module installé après coup) : écrite maintenant.
	if st := siteusers.ReadFTPSState(""); st.Module && !st.Configured {
		if _, err := svc.ApplyFTPS(ctx); err != nil {
			p.actionFailed(r, err)
		}
	}
	if changed > 0 {
		p.openPlainFTPPort(r)
		s.AddFlash("success", tr("Site access has been saved."))
	}
	http.Redirect(w, r, sshSettingsPage, http.StatusFound)
}

// sshSFTPChoice : SSH et SFTP d'après la case unique « SSH/SFTP » du tableau et du bloc des accès
// par défaut (demandes de l'utilisateur du 25 nov. 2026 : une seule case, activé ou non, jamais
// entre les deux) : cochée, SSH et SFTP ; décochée, aucun des deux.
func sshSFTPChoice(checked bool, _ siteusers.Access) (ssh, sftp bool) {
	return checked, checked
}

// defaultAccessView : accès par défaut des nouveaux sites, pour le gabarit.
func (p *Panel) defaultAccessView(r *http.Request) map[string]any {
	a, _ := p.siteUsersService().DefaultSiteAccess(r.Context())
	return map[string]any{"ssh": a.SSH, "sftp": a.SFTP, "password": a.Password, "ftp": a.FTP}
}

// adminSiteAccessDefault enregistre l'accès par défaut des nouveaux sites (demande du 22 nov.
// 2026) ; les sites existants gardent le leur.
func (p *Panel) adminSiteAccessDefault(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := session.From(ctx)
	if !s.ValidCSRF(sshSettingsCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	tr := p.translator(r)
	svc := p.siteUsersService()
	cur, err := svc.DefaultSiteAccess(ctx)
	want := siteusers.Access{FTP: r.PostFormValue("default_ftp")}
	want.SSH, want.SFTP = sshSFTPChoice(r.PostFormValue("default_sshsftp") == "1", cur)
	want.Password = want.SSH && r.PostFormValue("default_password") == "1"
	switch {
	case err != nil:
		p.actionFailed(r, err)
	case !siteusers.ValidFTPMode(want.FTP):
		s.AddFlash("danger", tr("Unknown FTP mode."))
	case want == cur:
	default:
		if err := svc.SaveDefaultSiteAccess(ctx, want); err != nil {
			p.actionFailed(r, err)
			break
		}
		p.audit(r, EventSiteAccessDefault, map[string]any{"ssh": want.SSH, "sftp": want.SFTP, "password": want.Password, "ftp": want.FTP,
			"previousSsh": cur.SSH, "previousSftp": cur.SFTP, "previousPassword": cur.Password, "previousFtp": cur.FTP})
		s.AddFlash("success", tr("The default access of new sites has been saved."))
	}
	http.Redirect(w, r, sshSettingsPage, http.StatusFound)
}

// openPlainFTPPort (G-201) : tant qu'un site est en FTP en clair, son port à part
// (firewall.PlainFTPPort) est ouvert dans le pare-feu de W3Panel s'il a des règles ; le port 21
// reste réservé au FTPS. La règle n'est pas retirée quand plus aucun site n'est en clair :
// ProFTPD n'écoute alors plus sur ce port. Échec : signalé, l'enregistrement est gardé.
func (p *Panel) openPlainFTPPort(r *http.Request) {
	plain, err := p.siteUsersService().AnyPlainFTP(r.Context())
	if err == nil && plain {
		err = p.openFirewallPort(r.Context(), requestClient(r).IP, firewall.PlainFTPPort, "FTP (unencrypted)")
	}
	if err != nil {
		p.actionFailed(r, err)
	}
}
