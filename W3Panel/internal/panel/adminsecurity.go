package panel

import (
	"errors"
	"net/http"
	"net/netip"
	"strconv"

	"w3panel/internal/databases"
	"w3panel/internal/firewall"
	"w3panel/internal/form"
	"w3panel/internal/session"
	"w3panel/internal/siteusers"
	"w3panel/internal/sqlserver"
	"w3panel/internal/validate"
	"w3panel/internal/web"
)

// registerAdminSecurityPages : pare-feu UFW et serveurs SQL de l'administration.
func (p *Panel) registerAdminSecurityPages(mux *http.ServeMux) {
	// Repli des tests seulement : le panneau en service reçoit le pare-feu de services.Build
	// (port du panneau, plages de Cloudflare ; G-211, AG-61). Créé une fois : le service
	// sérialise les modifications d'UFW.
	if p.Firewall == nil {
		p.Firewall = &firewall.Service{DB: p.DB, Run: p.System, Now: p.Now}
		if p.Cloudflare != nil {
			p.Firewall.CloudflareRanges = p.Cloudflare.Ranges
		}
	}
	mux.HandleFunc("GET /admin/firewall", p.adminFirewall)
	mux.HandleFunc("POST /admin/firewall/cloudflare", p.adminFirewallCloudflare)
	mux.HandleFunc("GET /admin/firewall/rule/add", p.adminFirewallRule)
	mux.HandleFunc("POST /admin/firewall/rule/add", p.adminFirewallRule)
	mux.HandleFunc("GET /admin/firewall/rule/edit/{id}", p.adminFirewallRule)
	mux.HandleFunc("POST /admin/firewall/rule/edit/{id}", p.adminFirewallRule)
	mux.HandleFunc("POST /admin/firewall/rule/delete/{id}", p.adminFirewallRuleDelete)
	mux.HandleFunc("GET /admin/database-servers", p.adminDatabaseServers)
	mux.HandleFunc("GET /admin/database-server/add", p.adminDatabaseServer)
	mux.HandleFunc("POST /admin/database-server/add", p.adminDatabaseServer)
	mux.HandleFunc("GET /admin/database-server/edit/{id}", p.adminDatabaseServer)
	mux.HandleFunc("POST /admin/database-server/edit/{id}", p.adminDatabaseServer)
	mux.HandleFunc("POST /admin/database-server/delete/{id}", p.adminDatabaseServerDelete)
	mux.HandleFunc("POST /admin/database-server/set-active/{id}", p.adminDatabaseServerSetActive)
}

// --- Pare-feu ---------------------------------------------------------------------------

// adminFirewall affiche les règles du pare-feu UFW, avec le formulaire d'ajout dans une fenêtre.
func (p *Panel) adminFirewall(w http.ResponseWriter, r *http.Request) {
	p.renderFirewallIndex(w, r, firewallForm("admin_firewall_rule_add", "/admin/firewall/rule/add", "Add Rule", requestClient(r).IP, nil), nil, false)
}

// renderFirewallIndex : page des règles. addForm : formulaire d'ajout de la fenêtre « Add Rule »
// (rempli, avec ses erreurs, après un ajout refusé) ; open : fenêtre ouverte au chargement, avec
// les messages de l'ajout refusé dedans.
func (p *Panel) renderFirewallIndex(w http.ResponseWriter, r *http.Request, addForm *form.Form, formErrors []string, open bool) {
	rules, err := p.Firewall.List(r.Context())
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	cfOn, err := p.Firewall.CloudflareOnly(r.Context())
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	list := []any{}
	for _, rule := range rules {
		list = append(list, map[string]any{"id": rule.ID, "type": rule.TypeName(), "portRange": rule.PortRange,
			"ipVersion": rule.IPVersion(), "source": rule.Source, "description": rule.Description, "cloudflareOnly": cfOn && rule.Restricted()})
	}
	ranges := 0
	if p.Cloudflare != nil {
		ranges = len(p.Cloudflare.Ranges())
	}
	p.render(w, r, "Admin/Security/Firewall/index.html.twig", map[string]any{"rules": list,
		"cloudflareOnly": cfOn, "cloudflareRanges": ranges, "cloudflareToken": firewallCloudflareToken,
		"addForm": addForm, "formErrors": nonNil(formErrors), "addDialogOpen": open, "ftpSites": p.ftpSitesView(r)})
}

// ftpSitesView : sites qui ont le FTP (FTPS ou en clair) et ports du FTP fermés par UFW, pour
// l'alerte de l'onglet « Network Firewall » (24 nov. 2026).
func (p *Panel) ftpSitesView(r *http.Request) map[string]any {
	ports := p.ftpPortsView(r)
	ftps, plain := 0, 0
	if rows, err := p.siteUsersService().AccessRows(r.Context()); err == nil {
		for _, row := range rows {
			switch row.Access.FTP {
			case siteusers.FTPModeFTPS:
				ftps++
			case siteusers.FTPModePlain:
				plain++
			}
		}
	}
	view := map[string]any{"ftps": ftps, "plain": plain, "total": ftps + plain, "blockedFTPS": "", "blockedPlain": "", "inactiveRisk": ""}
	if ftps > 0 {
		view["blockedFTPS"] = ports["ftps"]
	}
	if plain > 0 {
		view["blockedPlain"] = ports["plain"]
	}
	if ftps+plain > 0 {
		view["inactiveRisk"] = ports["inactiveRisk"]
	}
	return view
}

// firewallCloudflareToken : jeton du formulaire du filtrage Cloudflare.
const firewallCloudflareToken = "firewall-cloudflare"

// adminFirewallCloudflare active ou coupe le filtrage HTTP et HTTPS sur les plages de
// Cloudflare (G-107). Plages inconnues à l'activation : téléchargées d'abord.
func (p *Panel) adminFirewallCloudflare(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !session.From(ctx).ValidCSRF(firewallCloudflareToken, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	extendForLongOperation(w) // une commande ufw par règle et par plage (ARC2-069)
	on := r.PostFormValue("enable") == "1"
	if on && p.Cloudflare != nil && len(p.Cloudflare.Ranges()) == 0 {
		if _, err := p.Cloudflare.Update(ctx); err != nil {
			web.LoggerFrom(ctx).Error("plages de Cloudflare", "erreur", err)
		}
	}
	var lock *firewall.LockoutError
	switch err := p.Firewall.SetCloudflareOnly(ctx, on, peerAddr(r)); {
	case errors.As(err, &lock):
		session.From(ctx).AddFlash("danger", lock.Error())
	case errors.Is(err, firewall.ErrCloudflareRangesMissing):
		session.From(ctx).AddFlash("danger", err.Error())
	case err != nil:
		p.actionFailed(r, err)
	default:
		p.audit(r, firewall.EventCloudflareOnly, map[string]any{"enabled": boolString(on)})
		session.From(ctx).AddFlash("success", p.translator(r)("Firewall settings have been saved."))
	}
	http.Redirect(w, r, "/admin/firewall", http.StatusFound)
}

// firewallForm construit le formulaire d'ajout (« admin_firewall_rule_add ») ou de modification
// (« admin_firewall_rule_edit ») d'une règle, prérempli par rule s'il est fourni ; clientIP est
// la valeur du choix « My IP ».
func firewallForm(name, action, submit, clientIP string, rule *firewall.Rule) *form.Form {
	f := form.New(name, action)
	sel := []form.Attr{{Key: "class", Value: "form-select form-select-lg"}}
	typ := &form.Field{Name: "type", Kind: form.Choice, Required: true, Label: "Type", Attr: sel, Value: "22"}
	for _, t := range firewall.Types {
		typ.Options = append(typ.Options, form.Option{Value: t.PortRange, Label: t.Name})
	}
	f.Add(typ)
	f.Add(&form.Field{Name: "portRange", Kind: form.Text, Required: true, Label: "Port Range", Value: "22", Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}}})
	f.Add(&form.Field{Name: "sourceChoice", Kind: form.Choice, Label: "Source", Attr: sel, Options: []form.Option{
		{Value: "", Label: "Custom"}, {Value: "0.0.0.0/0", Label: "Anywhere-IPv4"}, {Value: "::/0", Label: "Anywhere-IPv6"}, {Value: clientIP, Label: "My IP"}}})
	f.Add(&form.Field{Name: "source", Kind: form.Text, Required: true, Label: "Source", Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "placeholder", Value: "IP or CIDR"}}})
	f.Add(&form.Field{Name: "description", Kind: form.Text, Label: "Description", Attr: []form.Attr{{Key: "class", Value: "form-control"}, {Key: "placeholder", Value: "John Doe"}}})
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: submit, Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	if rule != nil {
		f.Field("type").Value, f.Field("portRange").Value = rule.PortRange, rule.PortRange
		f.Field("sourceChoice").Value, f.Field("source").Value, f.Field("description").Value = rule.Source, rule.Source, rule.Description
	}
	return f
}

// choiceKnown indique si la valeur soumise fait partie des choix du champ.
func choiceKnown(fd *form.Field) bool {
	for _, o := range fd.Options {
		if o.Value == fd.Value {
			return true
		}
	}
	return false
}

// adminFirewallRule : ajout ou modification d'une règle (règle inconnue : retour à la liste).
// Ajout : envoyé depuis la fenêtre « Add Rule » de la page des règles ; GET : page d'ajout seule.
func (p *Panel) adminFirewallRule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	fw := p.Firewall
	var rule *firewall.Rule
	f := firewallForm("admin_firewall_rule_add", "/admin/firewall/rule/add", "Add Rule", requestClient(r).IP, nil)
	tpl := "Admin/Security/Firewall/add-rule.html.twig"
	if idText := r.PathValue("id"); idText != "" {
		id, _ := strconv.ParseInt(idText, 10, 64)
		var err error
		if rule, err = fw.Get(ctx, id); err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		if rule == nil {
			http.Redirect(w, r, "/admin/firewall", http.StatusFound)
			return
		}
		f = firewallForm("admin_firewall_rule_edit", "/admin/firewall/rule/edit/"+idText, "Save", requestClient(r).IP, rule)
		tpl = "Admin/Security/Firewall/edit-rule.html.twig"
	}
	s := session.From(ctx)
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, s.ValidCSRF) {
		f.Field("portRange").Value = firewall.NormalizePortRange(f.Field("portRange").Value)
		in := firewall.Rule{PortRange: f.Field("portRange").Value, Source: f.Field("source").Value, Description: f.Field("description").Value}
		if rule != nil {
			in.ID = rule.ID
		}
		viol := firewall.Validate(&in)
		for _, name := range []string{"type", "sourceChoice"} {
			if fd := f.Field(name); !choiceKnown(fd) {
				viol[name] = append(viol[name], validate.MsgChoice)
			}
		}
		for field, msgs := range viol {
			f.Field(field).Errors = append(f.Field(field).Errors, msgs...)
		}
		if f.Valid() {
			extendForLongOperation(w)
			var err error
			event, msg := firewall.EventCreate, "Rule has been added."
			if rule == nil {
				err = fw.Add(ctx, in, peerAddr(r))
			} else {
				event, msg = firewall.EventUpdate, "Rule has been updated."
				err = fw.Update(ctx, in, peerAddr(r))
			}
			var lock *firewall.LockoutError
			switch {
			case errors.Is(err, firewall.ErrDuplicate):
				f.Field("portRange").Errors = append(f.Field("portRange").Errors, validate.MsgExists)
			case errors.As(err, &lock):
				s.AddFlash("danger", lock.Error())
			case err != nil:
				p.actionFailed(r, err)
			default:
				p.audit(r, event, map[string]any{"portRange": in.PortRange, "source": in.Source, "description": in.Description})
				s.AddFlash("success", p.translator(r)(msg))
				http.Redirect(w, r, "/admin/firewall", http.StatusFound)
				return
			}
		}
	}
	// Ajout refusé depuis la fenêtre de la page des règles : page des règles, fenêtre rouverte
	// avec la saisie et les messages. La page d'ajout seule reste pour un GET (lien direct, sans
	// JavaScript).
	if rule == nil && r.Method == http.MethodPost {
		p.renderFirewallIndex(w, r, f, f.ErrorMessages(p.translator(r)), true)
		return
	}
	p.render(w, r, tpl, map[string]any{"form": f, "formErrors": f.ErrorMessages(p.translator(r))})
}

// peerAddr : adresse de la connexion TCP de la requête (celle que voit UFW, et non l'adresse
// du client déduite de X-Forwarded-For) ; invalide si illisible.
func peerAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// adminFirewallRuleDelete supprime une règle (jeton « delete-firewall-rule » ; règle inconnue ignorée).
func (p *Panel) adminFirewallRuleDelete(w http.ResponseWriter, r *http.Request) {
	if !p.tokenOK(w, r, "delete-firewall-rule") {
		return
	}
	ctx := r.Context()
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	rule, err := p.Firewall.Get(ctx, id)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if rule != nil {
		extendForLongOperation(w)
		var lock *firewall.LockoutError
		if err := p.Firewall.Delete(ctx, id, peerAddr(r)); errors.As(err, &lock) {
			session.From(ctx).AddFlash("danger", lock.Error())
		} else if err != nil {
			p.actionFailed(r, err)
		} else {
			p.audit(r, firewall.EventDelete, map[string]any{"portRange": rule.PortRange, "source": rule.Source, "description": rule.Description})
			session.From(ctx).AddFlash("success", p.translator(r)("Rule has been deleted."))
		}
	}
	http.Redirect(w, r, "/admin/firewall", http.StatusFound)
}

// --- Serveurs SQL -----------------------------------------------------------------------

// serverView prépare un serveur SQL pour les gabarits.
func serverView(s *databases.ServerRow) map[string]any {
	return map[string]any{"id": s.ID, "host": s.Host, "userName": s.User, "port": s.Port, "engine": s.Engine,
		"version": s.Version, "isActive": s.Active, "isDefault": s.Default}
}

// adminDatabaseServers affiche la liste des serveurs SQL.
func (p *Panel) adminDatabaseServers(w http.ResponseWriter, r *http.Request) {
	p.renderDatabaseServers(w, r, databaseServerForm("admin_database_server", "/admin/database-server/add", "Add Database Server", "admin"), nil, false)
}

// renderDatabaseServers : liste des serveurs SQL, avec le formulaire d'ajout dans une fenêtre
// (addForm : rempli avec ses erreurs après un ajout refusé ; open : fenêtre ouverte au
// chargement, messages du refus dedans).
func (p *Panel) renderDatabaseServers(w http.ResponseWriter, r *http.Request, addForm *form.Form, formErrors []string, open bool) {
	servers, err := p.Databases.ListServers(r.Context())
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	list := []any{}
	for i := range servers {
		list = append(list, serverView(&servers[i]))
	}
	p.render(w, r, "Admin/Settings/Database-Servers/index.html.twig", map[string]any{"databaseServers": list, "postgresql": p.postgreSQLView(r),
		"addForm": addForm, "formErrors": nonNil(formErrors), "addDialogOpen": open})
}

// databaseServerForm construit le formulaire d'ajout (« admin_database_server ») ou de
// modification (« admin_database_server_edit ») d'un serveur SQL.
func databaseServerForm(name, action, submit, userPlaceholder string) *form.Form {
	f := form.New(name, action)
	lg := func(ph string) []form.Attr {
		return []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "placeholder", Value: ph}}
	}
	// Moteur (G-052) : choisit le pilote de la connexion d'essai et des opérations.
	f.Add(selectField("engine", "Engine", sqlserver.FamilyMySQL, [][2]string{
		{sqlserver.FamilyMySQL, sqlserver.Label(sqlserver.FamilyMySQL)}, {sqlserver.FamilyPostgreSQL, sqlserver.Label(sqlserver.FamilyPostgreSQL)}}))
	f.Add(&form.Field{Name: "host", Kind: form.Text, Required: true, Label: "Host", Attr: lg("IP or DNS Name")})
	f.Add(&form.Field{Name: "port", Kind: form.Text, Required: true, Label: "Port", Attr: lg(strconv.Itoa(databases.DefaultPort)), Value: strconv.Itoa(databases.DefaultPort)})
	f.Add(&form.Field{Name: "userName", Kind: form.Text, Required: true, Label: "User Name", Attr: lg(userPlaceholder)})
	f.Add(&form.Field{Name: "password", Kind: form.Password, Required: true, Label: "Password", Attr: lg("****************")})
	f.Add(&form.Field{Name: "certificate", Kind: form.Textarea, Label: "Certificate", Attr: []form.Attr{{Key: "class", Value: "form-control form-control-lg"}, {Key: "rows", Value: "8"}}})
	f.Add(&form.Field{Name: "submit", Kind: form.Submit, Label: submit, Attr: []form.Attr{{Key: "class", Value: "btn btn-blue btn-lg"}}})
	return f
}

// adminDatabaseServer : ajout ou modification d'un serveur SQL (mot de passe à ressaisir ;
// serveur inconnu : retour à la liste).
func (p *Panel) adminDatabaseServer(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var current *databases.ServerRow
	f := databaseServerForm("admin_database_server", "/admin/database-server/add", "Add Database Server", "admin")
	tpl := "Admin/Settings/Database-Servers/add.html.twig"
	data := map[string]any{}
	if idText := r.PathValue("id"); idText != "" {
		id, _ := strconv.ParseInt(idText, 10, 64)
		var err error
		if current, err = p.Databases.GetServer(ctx, id); err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		if current == nil {
			http.Redirect(w, r, "/admin/database-servers", http.StatusFound)
			return
		}
		f = databaseServerForm("admin_database_server_edit", "/admin/database-server/edit/"+idText, "Save", "root")
		f.Field("host").Value, f.Field("port").Value, f.Field("userName").Value = current.Host, strconv.Itoa(current.Port), current.User
		f.Field("engine").Value = sqlserver.Family(current.Engine)
		f.Field("certificate").Value = current.Certificate
		setHint(f.Field("password"), p.Databases.PasswordHint(ctx, "database_server", current.ID))
		tpl = "Admin/Settings/Database-Servers/edit.html.twig"
		data["databaseServer"] = serverView(current)
	}
	s := session.From(ctx)
	if r.Method == http.MethodPost && f.Submitted(r) && f.Bind(r, s.ValidCSRF) {
		var id int64
		if current != nil {
			id = current.ID
		}
		viol, saved, err := p.Databases.SaveServer(ctx, id, databases.ServerInput{
			Engine: f.Field("engine").Value, Host: f.Field("host").Value, Port: f.Field("port").Value, User: f.Field("userName").Value,
			Password: f.Field("password").Value, Certificate: f.Field("certificate").Value,
		})
		for field, msgs := range viol {
			f.Field(field).Errors = append(f.Field(field).Errors, msgs...)
		}
		switch {
		case errors.Is(err, databases.ErrNotFound):
			http.Redirect(w, r, "/admin/database-servers", http.StatusFound)
			return
		case err != nil:
			p.actionFailed(r, err)
		case saved != nil:
			event, msg := databases.EventServerAdd, "Database Server has been added."
			if current != nil {
				event, msg = databases.EventServerEdit, "Database Server has been updated."
			}
			p.audit(r, event, map[string]any{"host": saved.Host, "userName": saved.User, "port": saved.Port, "engine": saved.Engine, "version": saved.Version})
			s.AddFlash("success", p.translator(r)(msg))
			http.Redirect(w, r, "/admin/database-servers", http.StatusFound)
			return
		}
		f.Field("password").Value = ""
	}
	// Ajout refusé depuis la fenêtre de la liste : liste réaffichée, fenêtre rouverte avec la
	// saisie (mot de passe à ressaisir) et les messages ; la page d'ajout seule reste pour un GET.
	if current == nil && r.Method == http.MethodPost {
		p.renderDatabaseServers(w, r, f, f.ErrorMessages(p.translator(r)), true)
		return
	}
	data["form"], data["formErrors"] = f, f.ErrorMessages(p.translator(r))
	p.render(w, r, tpl, data)
}

// adminDatabaseServerSetActive rend un serveur SQL actif (jeton « database-server », absent du PHP).
func (p *Panel) adminDatabaseServerSetActive(w http.ResponseWriter, r *http.Request) {
	if !p.tokenOK(w, r, "database-server") {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	old, next, err := p.Databases.SetActiveServer(r.Context(), id)
	s := session.From(r.Context())
	switch {
	case errors.Is(err, databases.ErrCredentials):
		s.AddFlash("danger", p.translator(r)(databases.MsgCredentials))
	case err != nil:
		p.actionFailed(r, err)
	case next != nil:
		data := map[string]any{"oldHost": "", "oldUserName": "", "newHost": next.Host, "newUserName": next.User}
		if old != nil {
			data["oldHost"], data["oldUserName"] = old.Host, old.User
		}
		p.audit(r, databases.EventServerChange, data)
		s.AddFlash("success", p.translator(r)("Database Server has been changed."))
	}
	http.Redirect(w, r, "/admin/database-servers", http.StatusFound)
}

// adminDatabaseServerDelete supprime un serveur SQL (jeton « database-server », absent du PHP).
func (p *Panel) adminDatabaseServerDelete(w http.ResponseWriter, r *http.Request) {
	if !p.tokenOK(w, r, "database-server") {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	deleted, err := p.Databases.DeleteServer(r.Context(), id)
	if err != nil {
		p.actionFailed(r, err)
	} else if deleted != nil {
		p.audit(r, databases.EventServerDelete, map[string]any{"host": deleted.Host, "userName": deleted.User})
		session.From(r.Context()).AddFlash("success", p.translator(r)("Database Server has been deleted."))
	}
	http.Redirect(w, r, "/admin/database-servers", http.StatusFound)
}
