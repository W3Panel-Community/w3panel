package panel

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"w3panel/internal/siteusers"

	"w3panel/internal/addrkey"
	"w3panel/internal/loginprotection"
	"w3panel/internal/session"
	"w3panel/internal/web"
)

// Sécurité > Login Protection (G-397, docs/todo_connexions.md) : protections natives des
// services contre les essais de mots de passe répétés, administrateur seulement (préfixe
// /admin). Trois sous-onglets : Services (un service par ligne, sa configuration dans une
// fenêtre), Exceptions (adresses jamais bloquées, communes à tous les services) et Adresses
// bloquées (les plus récentes d'abord, 20 par page). Lot K1 : le limiteur du panneau ; K2 : SSH ;
// K3 : FTPS et FTP. Pas de ligne nginx : lot K4 mis de côté (décision du 5 déc. 2026).
const (
	loginProtectionPage = "/admin/security/login-protection"
	loginProtectionCSRF = "login-protection"
	// blockedPageSize : adresses bloquées affichées d'abord, puis par « afficher plus ».
	blockedPageSize = 20
	// blockedMaxShown : plafond de la liste affichée (le reste se trouve par la recherche).
	blockedMaxShown = 1000
)

// Événements du journal d'audit.
const (
	EventLoginProtectionPanel           = "LOGIN_PROTECTION_PANEL"            // réglages du panneau ; données : valeurs
	EventLoginProtectionExceptionAdd    = "LOGIN_PROTECTION_EXCEPTION_ADD"    // données : address
	EventLoginProtectionExceptionDelete = "LOGIN_PROTECTION_EXCEPTION_DELETE" // données : address
	EventLoginProtectionUnblock         = "LOGIN_PROTECTION_UNBLOCK"          // données : service, address
	EventLoginProtectionSSH             = "LOGIN_PROTECTION_SSH"              // réglages SSH ; données : valeurs
	EventLoginProtectionSSHClear        = "LOGIN_PROTECTION_SSH_CLEAR"        // pénalités SSH effacées
	EventLoginProtectionFTP             = "LOGIN_PROTECTION_FTP"              // réglages FTP et FTPS ; données : valeurs
)

// Services de la page (clé du formulaire).
const (
	lpServicePanel = "panel"
	lpServiceSSH   = "ssh"
	lpServiceFTPS  = "ftps" // port 21
	lpServiceFTP   = "ftp"  // FTP en clair, port 2121
)

func (p *Panel) registerLoginProtectionPages(mux *http.ServeMux) {
	// Exceptions partagées avec le service de connexion (app.go les pose ; essais : créées ici).
	if p.LoginExceptions == nil {
		p.LoginExceptions = &loginprotection.Set{}
	}
	if p.Accounts != nil && p.Accounts.Exempt == nil {
		p.Accounts.Exempt = p.LoginExceptions.Contains
	}
	mux.HandleFunc("GET "+loginProtectionPage, p.lpServices)
	mux.HandleFunc("POST "+loginProtectionPage+"/panel", p.lpPanelSave)
	mux.HandleFunc("POST "+loginProtectionPage+"/ssh", p.lpSSHSave)
	mux.HandleFunc("POST "+loginProtectionPage+"/ftp", p.lpFTPSave)
	mux.HandleFunc("POST "+loginProtectionPage+"/blocked/clear-ssh", p.lpSSHClear)
	mux.HandleFunc("GET "+loginProtectionPage+"/exceptions", p.lpExceptions)
	mux.HandleFunc("POST "+loginProtectionPage+"/exceptions/add", p.lpExceptionAdd)
	mux.HandleFunc("POST "+loginProtectionPage+"/exceptions/delete", p.lpExceptionDelete)
	mux.HandleFunc("GET "+loginProtectionPage+"/blocked", p.lpBlocked)
	mux.HandleFunc("POST "+loginProtectionPage+"/blocked/unblock", p.lpUnblock)
}

// lpNav : sous-onglets [rubrique, adresse, libellé, icône] (gabarit UI/protection-nav).
func lpNav(section string) map[string]any {
	nav := [][4]string{
		{"services", loginProtectionPage, "Services", "list"},
		{"exceptions", loginProtectionPage + "/exceptions", "Exceptions", "shield"},
		{"blocked", loginProtectionPage + "/blocked", "Blocked Addresses", "ban"},
	}
	cur := nav[0]
	for _, n := range nav {
		if n[0] == section {
			cur = n
		}
	}
	return map[string]any{"protectionNav": nav, "protectionSection": section, "protectionCurrent": cur}
}

// lpBase : données communes des trois pages (sous-onglets, adresse du client et si elle est
// une exception, exceptions en vigueur).
func (p *Panel) lpBase(r *http.Request, section string) (map[string]any, []loginprotection.Exception) {
	list, err := loginprotection.LoadExceptions(r.Context(), p.DB)
	if err != nil {
		web.LoggerFrom(r.Context()).Error("exceptions de Login Protection", "erreur", err)
	}
	ip := web.ClientIP(r.Context())
	data := lpNav(section)
	data["clientIP"] = ip
	data["clientExempt"] = loginprotection.Covers(list, ip)
	// Client vu en 127.0.0.1 (tunnel SSH, proxy local non déclaré) : ni bandeau ni icône
	// « mon adresse », la boucle locale ne peut pas être une exception (G-401).
	data["clientLocal"] = loginprotection.IsLocal(ip)
	data["csrfID"] = loginProtectionCSRF
	return data, list
}

// lpServices : sous-onglet Services. SSH : état d'après les valeurs en vigueur (sshd -T) ;
// « manual » si elles diffèrent des réglages (fichier lu avant celui du panneau) ; « unknown »
// si sshd n'a pas pu être lu.
func (p *Panel) lpServices(w http.ResponseWriter, r *http.Request) {
	data, list := p.lpBase(r, "services")
	log := web.LoggerFrom(r.Context())
	cfg, err := loginprotection.LoadPanel(r.Context(), p.DB)
	if err != nil {
		log.Error("réglages du limiteur du panneau", "erreur", err)
	}
	ssh := p.lpLoadSSH(r)
	sshRow := map[string]any{"key": lpServiceSSH, "name": "SSH / SFTP", "dialog": "lp-ssh-dialog", "blocked": -1}
	switch eff, err := loginprotection.ReadSSHEffective(r.Context(), p.System); {
	case err != nil:
		log.Error("réglages en vigueur de sshd", "erreur", err)
		sshRow["state"] = "unknown"
	case !ssh.Matches(eff, list):
		sshRow["state"] = "manual"
	case ssh.Enabled:
		sshRow["state"] = "active"
	default:
		sshRow["state"] = "disabled"
	}
	if blocks, err := loginprotection.ReadSSHBlocks(r.Context(), p.System, p.Now(), ssh, list); err != nil {
		log.Error("pénalités de sshd", "erreur", err)
	} else {
		sshRow["blocked"] = len(blocks)
	}
	ftp := p.lpLoadFTP(r)
	ftpsRow := map[string]any{"key": lpServiceFTPS, "name": "FTPS", "dialog": "lp-ftp-dialog", "blocked": -1}
	ftpRow := map[string]any{"key": lpServiceFTP, "name": "FTP", "dialog": "lp-ftp-dialog", "blocked": -1}
	installed, plain := p.lpProFTPD()
	ftpState := "disabled"
	switch {
	case !installed:
		ftpState = "absent"
	case ftp.Enabled:
		switch bans, ok, err := loginprotection.ReadFTPBans(r.Context(), p.System, p.Now()); {
		case err != nil:
			log.Error("bannissements de ProFTPD", "erreur", err)
			ftpState = "unknown"
		case !ok:
			ftpState = "absent"
		default:
			ftpState = "active"
			nFTP := 0
			for _, b := range bans {
				if b.Port == loginprotection.FTPPlainPort {
					nFTP++
				}
			}
			ftpsRow["blocked"], ftpRow["blocked"] = len(bans)-nFTP, nFTP
		}
	default:
		ftpsRow["blocked"], ftpRow["blocked"] = 0, 0
	}
	ftpsRow["state"], ftpRow["state"] = ftpState, ftpState
	if installed && !plain {
		// Aucun site en FTP en clair : le serveur du port 2121 n'existe pas.
		ftpRow["state"], ftpRow["blocked"] = "unused", 0
	}
	data["ftp"] = map[string]any{"enabled": ftp.Enabled, "attempts": ftp.Attempts, "window": ftp.WindowMinutes, "block": ftp.BlockMinutes}
	data["ftpDefault"] = loginprotection.DefaultFTP
	data["ftpPlainPort"] = loginprotection.FTPPlainPort
	data["services"] = []map[string]any{sshRow, ftpsRow, ftpRow, {
		"key": lpServicePanel, "name": "W3Panel", "state": "active",
		"blocked": len(p.Accounts.BlockedAddresses(p.Now())), "dialog": "lp-panel-dialog",
	}}
	data["ssh"] = map[string]any{"enabled": ssh.Enabled, "tries": ssh.MaxAuthTries, "penalty": ssh.PenaltyMinutes, "max": ssh.MaxMinutes,
		"triesMin": loginprotection.SSHTriesMin, "triesMax": loginprotection.SSHTriesMax, "penaltyMax": loginprotection.SSHPenaltyMax}
	data["sshDefault"] = loginprotection.DefaultSSH
	data["panel"] = map[string]any{"attempts": cfg.Attempts, "window": cfg.WindowMinutes, "block": cfg.BlockMinutes,
		"attemptsMin": loginprotection.PanelAttemptsMin, "attemptsMax": loginprotection.PanelAttemptsMax,
		"minutesMin": loginprotection.MinutesMin, "minutesMax": loginprotection.MinutesMax}
	data["panelDefault"] = loginprotection.DefaultPanel
	p.render(w, r, "Admin/Security/LoginProtection/services.html.twig", data)
}

// lpCheck contrôle le jeton CSRF ; false : réponse 403 déjà écrite.
func lpCheck(w http.ResponseWriter, r *http.Request) bool {
	if !session.From(r.Context()).ValidCSRF(loginProtectionCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return false
	}
	return true
}

// lpFlashError affiche une erreur de saisie (message anglais traduit).
func (p *Panel) lpFlashError(r *http.Request, err error) {
	session.From(r.Context()).AddFlash("danger", p.translator(r)(err.Error()))
}

// lpPanelSave enregistre les réglages du limiteur du panneau et les applique aussitôt.
func (p *Panel) lpPanelSave(w http.ResponseWriter, r *http.Request) {
	if !lpCheck(w, r) {
		return
	}
	cfg := loginprotection.Panel{Attempts: formInt(r, "attempts"), WindowMinutes: formInt(r, "window"), BlockMinutes: formInt(r, "block")}
	if r.PostFormValue("reset") == "1" {
		cfg = loginprotection.DefaultPanel
	}
	switch err := cfg.Validate(); {
	case err != nil:
		p.lpFlashError(r, err)
	default:
		if err := loginprotection.SavePanel(r.Context(), p.DB, cfg); err != nil {
			p.actionFailed(r, err)
			break
		}
		cfg.Apply(p.Accounts.Limiter)
		p.audit(r, EventLoginProtectionPanel, map[string]any{"attempts": cfg.Attempts, "windowMinutes": cfg.WindowMinutes, "blockMinutes": cfg.BlockMinutes})
		session.From(r.Context()).AddFlash("success", p.translator(r)("The settings have been saved."))
	}
	http.Redirect(w, r, loginProtectionPage, http.StatusFound)
}

// lpLoadSSH lit les réglages SSH (erreur : valeurs par défaut, erreur au journal).
func (p *Panel) lpLoadSSH(r *http.Request) loginprotection.SSH {
	ssh, err := loginprotection.LoadSSH(r.Context(), p.DB)
	if err != nil {
		web.LoggerFrom(r.Context()).Error("réglages SSH de Login Protection", "erreur", err)
	}
	return ssh
}

// lpSSHSave applique les réglages SSH (sshd -t, sshd relu) puis les enregistre : un réglage
// refusé par sshd n'est pas gardé.
func (p *Panel) lpSSHSave(w http.ResponseWriter, r *http.Request) {
	if !lpCheck(w, r) {
		return
	}
	ssh := loginprotection.SSH{Enabled: r.PostFormValue("enabled") == "1", MaxAuthTries: formInt(r, "tries"),
		PenaltyMinutes: formInt(r, "penalty"), MaxMinutes: formInt(r, "max")}
	if r.PostFormValue("reset") == "1" {
		ssh = loginprotection.DefaultSSH
	}
	if err := ssh.Validate(); err != nil {
		p.lpFlashError(r, err)
		http.Redirect(w, r, loginProtectionPage, http.StatusFound)
		return
	}
	list, ok := p.lpExceptionsForApply(r)
	if !ok {
		http.Redirect(w, r, loginProtectionPage, http.StatusFound)
		return
	}
	if err := loginprotection.ApplySSH(r.Context(), p.System, ssh, list); err != nil {
		p.actionFailed(r, err)
		http.Redirect(w, r, loginProtectionPage, http.StatusFound)
		return
	}
	if err := loginprotection.SaveSSH(r.Context(), p.DB, ssh); err != nil {
		p.actionFailed(r, err)
		http.Redirect(w, r, loginProtectionPage, http.StatusFound)
		return
	}
	p.audit(r, EventLoginProtectionSSH, map[string]any{"enabled": ssh.Enabled, "maxAuthTries": ssh.MaxAuthTries, "penaltyMinutes": ssh.PenaltyMinutes, "maxMinutes": ssh.MaxMinutes})
	session.From(r.Context()).AddFlash("success", p.translator(r)("The settings have been saved."))
	http.Redirect(w, r, loginProtectionPage, http.StatusFound)
}

// lpExceptionsForApply lit les exceptions à écrire avec des réglages. Liste illisible (base en
// erreur, valeur corrompue) : rien n'est appliqué et l'erreur est affichée ; écrire les
// réglages sans elle retirait toutes les exceptions de sshd ou de ProFTPD sous un message de
// réussite (G-401). Une entrée invalide parmi d'autres est seulement ignorée, comme au
// démarrage.
func (p *Panel) lpExceptionsForApply(r *http.Request) ([]loginprotection.Exception, bool) {
	list, err := loginprotection.LoadExceptions(r.Context(), p.DB)
	if err != nil {
		web.LoggerFrom(r.Context()).Error("exceptions de Login Protection", "erreur", err)
		if list == nil {
			p.actionFailed(r, err)
			return nil, false
		}
	}
	return list, true
}

// lpApplyExceptions fait suivre une nouvelle liste d'exceptions aux services : panneau
// aussitôt, sshd (relu) et ProFTPD (redémarré) par w3panel-root (échec : avertissement, la
// liste reste enregistrée et « wpanelctl login-protection:apply » la repose).
func (p *Panel) lpApplyExceptions(r *http.Request, list []loginprotection.Exception) {
	p.LoginExceptions.Replace(list)
	if err := loginprotection.ApplySSH(r.Context(), p.System, p.lpLoadSSH(r), list); err != nil {
		web.LoggerFrom(r.Context()).Error("exceptions de Login Protection pour sshd", "erreur", err)
		session.From(r.Context()).AddFlash("warning", p.translator(r)("The exceptions have been saved, but SSH could not be updated:")+" "+err.Error())
	}
	if err := loginprotection.ApplyFTP(r.Context(), p.System, p.lpLoadFTP(r), list); err != nil {
		web.LoggerFrom(r.Context()).Error("exceptions de Login Protection pour ProFTPD", "erreur", err)
		session.From(r.Context()).AddFlash("warning", p.translator(r)("The exceptions have been saved, but FTP could not be updated:")+" "+err.Error())
	}
}

// lpProFTPD : ProFTPD installé, et serveur du FTP en clair en place (un site au moins en FTP
// en clair). Fichiers lisibles de tous ; p.ProFTPDState les remplace dans les essais.
func (p *Panel) lpProFTPD() (installed, plain bool) {
	if p.ProFTPDState != nil {
		return p.ProFTPDState()
	}
	if _, err := os.Stat("/etc/proftpd/conf.d"); err != nil {
		return false, false
	}
	return true, siteusers.ReadFTPSState("").Mixed
}

// lpLoadFTP lit les réglages FTP (erreur : valeurs par défaut, erreur au journal).
func (p *Panel) lpLoadFTP(r *http.Request) loginprotection.FTP {
	ftp, err := loginprotection.LoadFTP(r.Context(), p.DB)
	if err != nil {
		web.LoggerFrom(r.Context()).Error("réglages FTP de Login Protection", "erreur", err)
	}
	return ftp
}

// lpFTPSave applique les réglages FTP et FTPS (proftpd -t, ProFTPD redémarré) puis les
// enregistre : un réglage refusé par ProFTPD n'est pas gardé.
func (p *Panel) lpFTPSave(w http.ResponseWriter, r *http.Request) {
	if !lpCheck(w, r) {
		return
	}
	ftp := loginprotection.FTP{Enabled: r.PostFormValue("enabled") == "1", Attempts: formInt(r, "attempts"),
		WindowMinutes: formInt(r, "window"), BlockMinutes: formInt(r, "block")}
	if r.PostFormValue("reset") == "1" {
		ftp = loginprotection.DefaultFTP
	}
	if err := ftp.Validate(); err != nil {
		p.lpFlashError(r, err)
		http.Redirect(w, r, loginProtectionPage, http.StatusFound)
		return
	}
	list, ok := p.lpExceptionsForApply(r)
	if !ok {
		http.Redirect(w, r, loginProtectionPage, http.StatusFound)
		return
	}
	if err := loginprotection.ApplyFTP(r.Context(), p.System, ftp, list); err != nil {
		p.actionFailed(r, err)
		http.Redirect(w, r, loginProtectionPage, http.StatusFound)
		return
	}
	if err := loginprotection.SaveFTP(r.Context(), p.DB, ftp); err != nil {
		p.actionFailed(r, err)
		http.Redirect(w, r, loginProtectionPage, http.StatusFound)
		return
	}
	p.audit(r, EventLoginProtectionFTP, map[string]any{"enabled": ftp.Enabled, "attempts": ftp.Attempts, "windowMinutes": ftp.WindowMinutes, "blockMinutes": ftp.BlockMinutes})
	session.From(r.Context()).AddFlash("success", p.translator(r)("The settings have been saved."))
	http.Redirect(w, r, loginProtectionPage, http.StatusFound)
}

// lpSSHClear efface toutes les pénalités SSH en cours (sshd relu ; OpenSSH ne permet pas d'en
// effacer une seule).
func (p *Panel) lpSSHClear(w http.ResponseWriter, r *http.Request) {
	if !lpCheck(w, r) {
		return
	}
	if err := loginprotection.ClearSSHPenalties(r.Context(), p.System); err != nil {
		p.actionFailed(r, err)
	} else {
		p.audit(r, EventLoginProtectionSSHClear, nil)
		session.From(r.Context()).AddFlash("success", p.translator(r)("The SSH blocks have been cleared."))
	}
	http.Redirect(w, r, loginProtectionPage+"/blocked", http.StatusFound)
}

// formInt lit un entier du formulaire (-1 s'il est absent ou illisible : refusé par les bornes).
func formInt(r *http.Request, name string) int {
	n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(name)))
	if err != nil {
		return -1
	}
	return n
}

// lpExceptions : sous-onglet Exceptions.
func (p *Panel) lpExceptions(w http.ResponseWriter, r *http.Request) {
	data, list := p.lpBase(r, "exceptions")
	ip := data["clientIP"].(string)
	rows := make([]map[string]any, len(list))
	for i, e := range list {
		rows[i] = map[string]any{"address": e.Address(), "value": e.Prefix.String(), "note": e.Note,
			"mine": loginprotection.Covers([]loginprotection.Exception{e}, ip)}
	}
	data["exceptions"] = rows
	data["max"] = loginprotection.MaxExceptions
	p.render(w, r, "Admin/Security/LoginProtection/exceptions.html.twig", data)
}

// lpExceptionAdd ajoute une exception et l'applique aussitôt. back : page où revenir
// (exceptions par défaut ; services ou adresses bloquées depuis leur bandeau).
func (p *Panel) lpExceptionAdd(w http.ResponseWriter, r *http.Request) {
	if !lpCheck(w, r) {
		return
	}
	back := lpBack(r)
	pfx, err := loginprotection.ParseAddress(r.PostFormValue("address"))
	if err != nil {
		p.lpFlashError(r, err)
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	note, err := loginprotection.ParseNote(r.PostFormValue("note"))
	if err != nil {
		p.lpFlashError(r, err)
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	p.lpAddException(r, loginprotection.Exception{Prefix: pfx, Note: note})
	http.Redirect(w, r, back, http.StatusFound)
}

// lpAddException enregistre e, l'applique et le note au journal ; message flash du résultat.
func (p *Panel) lpAddException(r *http.Request, e loginprotection.Exception) bool {
	list, err := loginprotection.UpdateExceptions(r.Context(), p.DB, func(l []loginprotection.Exception) ([]loginprotection.Exception, error) {
		return loginprotection.AddException(l, e)
	})
	switch {
	case errors.Is(err, loginprotection.ErrDuplicate), errors.Is(err, loginprotection.ErrTooMany),
		errors.Is(err, loginprotection.ErrLocal), errors.Is(err, loginprotection.ErrNetworkWide), errors.Is(err, loginprotection.ErrAddress):
		p.lpFlashError(r, err)
		return false
	case err != nil:
		p.actionFailed(r, err)
		return false
	}
	p.lpApplyExceptions(r, list)
	p.audit(r, EventLoginProtectionExceptionAdd, map[string]any{"address": e.Address()})
	session.From(r.Context()).AddFlash("success", p.translator(r)("The exception has been added."))
	return true
}

// lpExceptionDelete retire une exception.
func (p *Panel) lpExceptionDelete(w http.ResponseWriter, r *http.Request) {
	if !lpCheck(w, r) {
		return
	}
	pfx, err := loginprotection.ParseAddress(r.PostFormValue("address"))
	if err != nil {
		p.lpFlashError(r, err)
		http.Redirect(w, r, loginProtectionPage+"/exceptions", http.StatusFound)
		return
	}
	errMissing := errors.New("absente")
	list, err := loginprotection.UpdateExceptions(r.Context(), p.DB, func(l []loginprotection.Exception) ([]loginprotection.Exception, error) {
		next, found := loginprotection.RemoveException(l, pfx)
		if !found {
			return l, errMissing
		}
		return next, nil
	})
	switch {
	case errors.Is(err, errMissing):
		// Déjà retirée (double envoi, autre onglet) : rien à faire.
	case err != nil:
		p.actionFailed(r, err)
	default:
		p.lpApplyExceptions(r, list)
		p.audit(r, EventLoginProtectionExceptionDelete, map[string]any{"address": loginprotection.FormatPrefix(pfx)})
		session.From(r.Context()).AddFlash("success", p.translator(r)("The exception has been deleted."))
	}
	http.Redirect(w, r, loginProtectionPage+"/exceptions", http.StatusFound)
}

// lpBack : page de retour d'un formulaire (champ back), limitée aux sous-onglets.
func lpBack(r *http.Request) string {
	switch r.PostFormValue("back") {
	case "services":
		return loginProtectionPage
	case "blocked":
		return loginProtectionPage + "/blocked"
	}
	return loginProtectionPage + "/exceptions"
}

// lpBlockedEntry : adresse bloquée par un service.
type lpBlockedEntry struct {
	Service, ServiceName string
	Address              string
	Since, Until         time.Time
}

// lpBlockedAll : adresses bloquées de tous les services, les plus récentes d'abord. Journal
// de sshd ou bannissements de ProFTPD illisibles : liste sans eux, erreur au journal, et
// partial vrai (la page le dit : une liste vide ne veut alors pas dire « personne de bloqué »).
func (p *Panel) lpBlockedAll(r *http.Request, list []loginprotection.Exception) (out []lpBlockedEntry, partial bool) {
	if blocks, err := loginprotection.ReadSSHBlocks(r.Context(), p.System, p.Now(), p.lpLoadSSH(r), list); err != nil {
		web.LoggerFrom(r.Context()).Error("pénalités de sshd", "erreur", err)
		partial = true
	} else {
		for _, b := range blocks {
			out = append(out, lpBlockedEntry{Service: lpServiceSSH, ServiceName: "SSH / SFTP", Address: b.Address, Since: b.Since, Until: b.Until})
		}
	}
	if installed, _ := p.lpProFTPD(); installed && p.lpLoadFTP(r).Enabled {
		if bans, _, err := loginprotection.ReadFTPBans(r.Context(), p.System, p.Now()); err != nil {
			web.LoggerFrom(r.Context()).Error("bannissements de ProFTPD", "erreur", err)
			partial = true
		} else {
			for _, b := range bans {
				e := lpBlockedEntry{Service: lpServiceFTPS, ServiceName: "FTPS", Address: b.Address, Since: b.Since, Until: b.Until}
				if b.Port == loginprotection.FTPPlainPort {
					e.Service, e.ServiceName = lpServiceFTP, "FTP"
				}
				out = append(out, e)
			}
		}
	}
	for _, b := range p.Accounts.BlockedAddresses(p.Now()) {
		out = append(out, lpBlockedEntry{Service: lpServicePanel, ServiceName: "W3Panel", Address: b.Address, Since: b.Since, Until: b.Until})
	}
	slices.SortStableFunc(out, func(a, b lpBlockedEntry) int {
		if c := b.Since.Compare(a.Since); c != 0 {
			return c
		}
		return strings.Compare(a.Address, b.Address)
	})
	return out, partial
}

// lpBlocked : sous-onglet Adresses bloquées ; q : recherche (partie de l'adresse) ; n :
// nombre de lignes affichées (20 de plus à chaque « afficher plus »).
func (p *Panel) lpBlocked(w http.ResponseWriter, r *http.Request) {
	data, list := p.lpBase(r, "blocked")
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if len(q) > 64 {
		q = q[:64]
	}
	n, err := strconv.Atoi(r.URL.Query().Get("n"))
	if err != nil || n < blockedPageSize {
		n = blockedPageSize
	}
	n = min(n, blockedMaxShown)
	all, partial := p.lpBlockedAll(r, list)
	data["partial"] = partial
	var found []lpBlockedEntry
	for _, e := range all {
		// Le panneau bloque une adresse IPv6 par son /64 : l'adresse entière le trouve aussi.
		if q == "" || strings.Contains(strings.ToLower(e.Address), q) || e.Address == addrkey.Of(q) {
			found = append(found, e)
		}
	}
	shown := found[:min(n, len(found))]
	rows := make([]map[string]any, len(shown))
	for i, e := range shown {
		rows[i] = map[string]any{"service": e.Service, "serviceName": e.ServiceName, "address": e.Address,
			"since": lpTime(e.Since), "until": lpTime(e.Until), "canExempt": loginprotection.CanExempt(e.Address)}
	}
	data["blocked"] = rows
	data["sshBlocked"] = slices.ContainsFunc(all, func(e lpBlockedEntry) bool { return e.Service == lpServiceSSH })
	data["q"] = q
	data["total"] = len(all)
	data["found"] = len(found)
	if len(found) > len(shown) && n < blockedMaxShown {
		v := url.Values{"n": {strconv.Itoa(n + blockedPageSize)}}
		if q != "" {
			v.Set("q", q)
		}
		data["more"] = loginProtectionPage + "/blocked?" + v.Encode()
	}
	p.render(w, r, "Admin/Security/LoginProtection/blocked.html.twig", data)
}

// lpTime : date d'un blocage (inconnue : tiret).
func lpTime(t time.Time) string {
	if t.IsZero() {
		return "–"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// lpBlockedTarget lit l'adresse à débloquer : une adresse seule, ou, pour le panneau, le /64 qu'il
// bloque en IPv6 (addrkey.Of).
func lpBlockedTarget(service, s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil && service == lpServicePanel && p.Addr().Is6() && p.Bits() == 64 {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, loginprotection.ErrAddress
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// lpUnblock débloque une adresse d'un service ; add=1 : l'ajoute aussi aux exceptions. SSH :
// seulement avec add=1 (l'exception posée relit sshd, ce qui efface ses pénalités). FTP et
// FTPS : ProFTPD lève le bannissement de l'adresse sur ses deux serveurs à la fois.
func (p *Panel) lpUnblock(w http.ResponseWriter, r *http.Request) {
	if !lpCheck(w, r) {
		return
	}
	back := loginProtectionPage + "/blocked"
	service, add := r.PostFormValue("service"), r.PostFormValue("add") == "1"
	target, err := lpBlockedTarget(service, strings.TrimSpace(r.PostFormValue("address")))
	ftp := service == lpServiceFTPS || service == lpServiceFTP
	if err != nil || !(service == lpServicePanel || ftp || (service == lpServiceSSH && add)) {
		p.lpFlashError(r, loginprotection.ErrAddress)
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	// Exception interdite (boucle locale) : refusée avant de débloquer quoi que ce soit.
	if add {
		if err := loginprotection.CheckException(target); err != nil {
			p.lpFlashError(r, err)
			http.Redirect(w, r, back, http.StatusFound)
			return
		}
	}
	address := loginprotection.FormatPrefix(target)
	switch {
	case service == lpServicePanel:
		p.Accounts.UnblockAddress(address)
	case ftp:
		if err := loginprotection.PermitFTP(r.Context(), p.System, address); err != nil {
			p.actionFailed(r, err)
			http.Redirect(w, r, back, http.StatusFound)
			return
		}
	}
	p.audit(r, EventLoginProtectionUnblock, map[string]any{"service": service, "address": address})
	if add {
		p.lpAddException(r, loginprotection.Exception{Prefix: target})
	} else {
		session.From(r.Context()).AddFlash("success", p.translator(r)("The address has been unblocked."))
	}
	http.Redirect(w, r, back, http.StatusFound)
}
