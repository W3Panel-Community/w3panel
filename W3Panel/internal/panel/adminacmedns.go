package panel

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/acmedns"
	"w3panel/internal/firewall"
	"w3panel/internal/session"
	"w3panel/internal/system"
)

// Onglet Paramètres > ACME-DNS (G-191) : serveur ACME-DNS de la machine, pour le DNS-01
// automatique des sites. L'administrateur choisit la zone déléguée (« auth.goldron.fr »), le
// nom de son serveur de noms et les adresses publiques ; le panneau lance le service
// w3panel-acmedns (w3panel-root), lui donne sa configuration, ouvre le port 53 (TCP et
// UDP) dans le pare-feu de W3Panel s'il est actif, et affiche les enregistrements à créer
// chez le registrar puis l'état de la délégation. Zone /admin : administrateurs seulement.

// EventACMEDNSSettings : réglages ACME-DNS enregistrés.
const EventACMEDNSSettings = "ADMIN_ACMEDNS_SETTINGS_UPDATE"

const (
	acmeDNSPage = "/admin/settings/acme-dns"
	acmeDNSCSRF = "settings-acme-dns"
)

func (p *Panel) registerACMEDNSPages(mux *http.ServeMux) {
	mux.HandleFunc("GET "+acmeDNSPage, p.adminACMEDNS)
	mux.HandleFunc("POST "+acmeDNSPage, p.adminACMEDNSSave)
	mux.HandleFunc("POST "+acmeDNSPage+"/check", p.adminACMEDNSCheck)
}

// acmeDNSService : service ACME-DNS. Repli sans secret (la publication échouera) pour les
// tests seulement : le panneau en service reçoit celui de services.Build (G-211, AG-61).
func (p *Panel) acmeDNSService() *acmedns.Service {
	if p.ACMEDNS != nil {
		return p.ACMEDNS
	}
	return &acmedns.Service{DB: p.DB, Client: acmedns.NewClient(""), Now: p.Now}
}

func (p *Panel) adminACMEDNS(w http.ResponseWriter, r *http.Request) {
	st, err := acmedns.LoadSettings(r.Context(), p.DB)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	p.renderACMEDNS(w, r, st, nil, nil)
}

// renderACMEDNS : page ; form : saisie à réafficher (nil : réglages enregistrés) ; check :
// contrôle de la délégation à afficher.
func (p *Panel) renderACMEDNS(w http.ResponseWriter, r *http.Request, st acmedns.Settings, form map[string]any, check *acmedns.Delegation) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	svc := p.acmeDNSService()
	status := map[string]any{"running": false}
	if err := svc.Client.Health(ctx); err == nil {
		status["running"] = true
		if accts, err := svc.Client.Accounts(ctx); err == nil {
			status["accounts"] = len(accts)
		}
	}
	addrs := st.Addresses
	if len(addrs) == 0 {
		addrs = acmedns.PublicAddresses()
	}
	if form == nil {
		form = map[string]any{"enabled": st.Enabled, "zone": st.Zone, "ns": st.NS, "addresses": strings.Join(addrs, "\n")}
	}
	var records []map[string]string
	if st.Zone != "" {
		records = append(records, map[string]string{"name": st.Zone, "type": "NS", "value": st.NS})
		for _, a := range st.Addresses {
			typ := "A"
			if ip, err := netip.ParseAddr(a); err == nil && ip.Is6() {
				typ = "AAAA"
			}
			records = append(records, map[string]string{"name": st.NS, "type": typ, "value": a})
		}
	}
	data := map[string]any{"form": form, "settings": map[string]any{"enabled": st.Enabled, "zone": st.Zone, "ns": st.NS}, "status": status, "records": records}
	if check != nil {
		data["check"] = map[string]any{"ok": check.OK(), "ns": check.NS, "nsOk": check.NSOK, "nsAddrs": check.NSAddrs, "addrOk": check.AddrOK,
			"serverOk": check.ServerOK, "serverFail": check.ServerFail}
	}
	p.render(w, r, "Admin/Settings/acme-dns.html.twig", data)
}

// adminACMEDNSSave enregistre les réglages et les applique : service activé (ou arrêté),
// configuration transmise au serveur, port 53 ouvert dans le pare-feu de W3Panel s'il a des
// règles, comptes de sites supprimés retirés du serveur.
func (p *Panel) adminACMEDNSSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := session.From(ctx)
	if !s.ValidCSRF(acmeDNSCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	tr := p.translator(r)
	cur, err := acmedns.LoadSettings(ctx, p.DB)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	form := map[string]any{"enabled": r.PostFormValue("enabled") == "1", "zone": strings.TrimSpace(r.PostFormValue("zone")),
		"ns": strings.TrimSpace(r.PostFormValue("ns")), "addresses": r.PostFormValue("addresses")}
	next := acmedns.Settings{Enabled: form["enabled"].(bool), Config: acmedns.Config{Zone: form["zone"].(string), NS: form["ns"].(string),
		Addresses: strings.Fields(strings.ReplaceAll(r.PostFormValue("addresses"), ",", " "))}}
	cfg, err := acmedns.NormalizeConfig(next.Config)
	if err == nil && next.Enabled && cfg.Zone == "" {
		err = errors.New("the delegated zone is required")
	}
	if err != nil {
		s.AddFlash("danger", strings.ReplaceAll(tr("ACME-DNS settings refused: %error%"), "%error%", err.Error()))
		p.renderACMEDNS(w, r, cur, form, nil)
		return
	}
	next.Config = cfg
	// G-208 (AG-35) : désactivation alors que des sites ont des enregistrements délégués : leurs
	// certificats ne se renouvelleraient plus ; confirmation explicite demandée.
	if cur.Enabled && !next.Enabled && r.PostFormValue("confirm_disable") != "1" {
		var n int
		if err := p.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM w3panel_acmedns_account`).Scan(&n); err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		if n > 0 {
			form["confirmDisable"] = n
			s.AddFlash("warning", strings.ReplaceAll(tr("%count% ACME-DNS record(s) of sites depend on this server: their certificates will no longer be renewed automatically. Tick the confirmation to disable it."), "%count%", strconv.Itoa(n)))
			p.renderACMEDNS(w, r, cur, form, nil)
			return
		}
	}
	if err := p.applyACMEDNS(ctx, next, requestClient(r).IP); err != nil {
		p.actionFailed(r, err)
		p.renderACMEDNS(w, r, cur, form, nil)
		return
	}
	if err := acmedns.SaveSettings(ctx, p.DB, next); err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	p.audit(r, EventACMEDNSSettings, map[string]any{"enabled": next.Enabled, "zone": next.Zone, "ns": next.NS, "addresses": next.Addresses,
		"previousEnabled": cur.Enabled, "previousZone": cur.Zone})
	s.AddFlash("success", tr("The ACME-DNS settings have been saved."))
	http.Redirect(w, r, acmeDNSPage, http.StatusFound)
}

// applyACMEDNS : service, configuration, pare-feu.
func (p *Panel) applyACMEDNS(ctx context.Context, st acmedns.Settings, from string) error {
	if !st.Enabled {
		c, err := system.ServiceDisableNow(acmedns.Unit)
		if err != nil {
			return err
		}
		if _, err := p.System.Run(ctx, c); err != nil {
			return err
		}
		// Règles du port 53 posées pour ACME-DNS retirées (G-208, AG-35 : le port restait ouvert
		// alors que la page dit qu'il ne l'est que serveur activé).
		return p.closeDNSPort(ctx, from)
	}
	c, err := system.ServiceEnableNow(acmedns.Unit)
	if err != nil {
		return err
	}
	if _, err := p.System.Run(ctx, c); err != nil {
		return err
	}
	svc := p.acmeDNSService()
	// Le service vient peut-être de démarrer : socket attendu quelques secondes.
	var herr error
	for i := 0; i < 20; i++ {
		if herr = svc.Client.Health(ctx); herr == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	if herr != nil {
		return herr
	}
	if _, err := svc.Client.SetConfig(ctx, st.Config); err != nil {
		return err
	}
	if err := p.openDNSPort(ctx, from); err != nil {
		return err
	}
	_, err = svc.Prune(ctx)
	return err
}

// openDNSPort ajoute au pare-feu de W3Panel le port 53 ouvert à tous (IPv4 et IPv6), s'il a
// des règles (UFW actif) et que le port n'y est pas déjà ; sans règle, UFW est inactif et le
// port déjà joignable.
func (p *Panel) openDNSPort(ctx context.Context, from string) error {
	return p.openFirewallPort(ctx, from, firewall.DNSPort, "ACME-DNS")
}

// closeDNSPort retire du pare-feu de W3Panel les règles du port 53 posées pour ACME-DNS
// (description « ACME-DNS ») ; une règle du port 53 posée à la main reste.
func (p *Panel) closeDNSPort(ctx context.Context, from string) error {
	fw := p.Firewall
	if fw == nil {
		return nil
	}
	rules, err := fw.List(ctx)
	if err != nil {
		return err
	}
	admin, _ := netip.ParseAddr(from)
	for _, r := range rules {
		if r.PortRange == firewall.DNSPort && r.Description == "ACME-DNS" {
			if err := fw.Delete(ctx, r.ID, admin); err != nil {
				return err
			}
		}
	}
	return nil
}

// openFirewallPort ajoute au pare-feu de W3Panel le port ouvert à tous (IPv4 et IPv6), comme
// openDNSPort (ACME-DNS, G-191, et FTP en clair, G-201).
func (p *Panel) openFirewallPort(ctx context.Context, from, port, description string) error {
	fw := p.Firewall
	if fw == nil {
		return nil
	}
	rules, err := fw.List(ctx)
	if err != nil || len(rules) == 0 {
		return err
	}
	admin, _ := netip.ParseAddr(from)
	for _, src := range []string{"0.0.0.0/0", "::/0"} {
		rule := firewall.Rule{PortRange: port, Source: src, Description: description}
		if err := fw.Add(ctx, rule, admin); err != nil && !errors.Is(err, firewall.ErrDuplicate) {
			return err
		}
	}
	return nil
}

// adminACMEDNSCheck contrôle la délégation de la zone enregistrée.
func (p *Panel) adminACMEDNSCheck(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !session.From(ctx).ValidCSRF(acmeDNSCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	st, err := acmedns.LoadSettings(ctx, p.DB)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if st.Zone == "" {
		http.Redirect(w, r, acmeDNSPage, http.StatusFound)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	d := p.acmeDNSService().CheckDelegation(cctx, st.Config)
	p.renderACMEDNS(w, r, st, nil, &d)
}
