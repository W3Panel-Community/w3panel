package panel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"w3panel/internal/api/apikey"
	"w3panel/internal/firewall"
	"w3panel/internal/psl"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/siteusers"
)

// Informations de connexion d'un compte SSH, SFTP ou FTP, montrées sous le formulaire du
// compte juste après son enregistrement (demande de l'utilisateur, 24 nov. 2026). Le mot de
// passe saisi n'est gardé qu'en mémoire du panneau, jamais en base ni dans la session (qui
// ne porte qu'un jeton aléatoire), et il est effacé à la première lecture : la page suivante
// le montre une fois, une actualisation ne le montre plus. Un redémarrage du panneau entre
// l'enregistrement et l'affichage le perd (rien n'est montré).

// accountRevealKey : clé de session du jeton des informations à montrer.
const accountRevealKey = "account_reveal"

// accountRevealTTL : durée de vie d'informations jamais lues (redirection non suivie).
const accountRevealTTL = 10 * time.Minute

// accountReveal : compte qui vient d'être enregistré.
type accountReveal struct {
	Site, Kind, UserName string
	Password             string // vide : mot de passe inchangé ou absent
	// FTPPassword : mot de passe FTPS du compte du site (G-244), distinct de Password.
	FTPPassword string
	// FTPAccount : nom d'un compte FTPS autre que le principal (G-247) dont FTPPassword est le
	// mot de passe ; vide : compte principal.
	FTPAccount string
	Created    bool
	expires    time.Time
}

// accountReveals : informations en attente, par jeton.
type accountReveals struct {
	mu sync.Mutex
	m  map[string]accountReveal
}

// put garde les informations et renvoie leur jeton.
func (a *accountReveals) put(v accountReveal, now time.Time) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	tok := hex.EncodeToString(b)
	v.expires = now.Add(accountRevealTTL)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m == nil {
		a.m = map[string]accountReveal{}
	}
	for k, old := range a.m {
		if now.After(old.expires) {
			delete(a.m, k)
		}
	}
	a.m[tok] = v
	return tok
}

// take renvoie et efface les informations du jeton (absentes ou expirées : faux).
func (a *accountReveals) take(tok string, now time.Time) (accountReveal, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, ok := a.m[tok]
	delete(a.m, tok)
	if !ok || now.After(v.expires) {
		return accountReveal{}, false
	}
	return v, true
}

// rememberAccount garde les informations du compte enregistré pour la page suivante.
func (p *Panel) rememberAccount(r *http.Request, v accountReveal) {
	tok := p.reveals.put(v, p.now())
	if tok == "" {
		return
	}
	sess := session.From(r.Context())
	if sess.Values == nil {
		sess.Values = map[string]string{}
	}
	sess.Values[accountRevealKey] = tok
	sess.MarkDirty()
}

// takeAccountReveal lit (et efface toujours) les informations en attente ; elles ne sont
// rendues que pour ce compte, sinon perdues.
func (p *Panel) takeAccountReveal(r *http.Request, s *site.Site, kind, userName string) (accountReveal, bool) {
	sess := session.From(r.Context())
	tok := sess.Values[accountRevealKey]
	if tok == "" {
		return accountReveal{}, false
	}
	delete(sess.Values, accountRevealKey)
	sess.MarkDirty()
	v, ok := p.reveals.take(tok, p.now())
	if !ok || v.Site != s.DomainName || v.Kind != kind || v.UserName != userName {
		return accountReveal{}, false
	}
	return v, true
}

// takeSiteReveal lit (et efface toujours) les informations en attente pour le compte du site s,
// quel qu'en soit le type (onglet SSH / FTP du site : blocs SSH/SFTP et FTPS, G-244).
func (p *Panel) takeSiteReveal(r *http.Request, s *site.Site) (accountReveal, bool) {
	sess := session.From(r.Context())
	tok := sess.Values[accountRevealKey]
	if tok == "" {
		return accountReveal{}, false
	}
	delete(sess.Values, accountRevealKey)
	sess.MarkDirty()
	v, ok := p.reveals.take(tok, p.now())
	if !ok || v.Site != s.DomainName || v.UserName != s.User {
		return accountReveal{}, false
	}
	return v, true
}

// now : horloge du panneau.
func (p *Panel) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Hôte donné aux clients (règle de l'utilisateur, 24 nov. 2026) : le premier nom qui pointe
// vers ce serveur, sinon l'adresse IP. FTP et FTPS : ftp.<domaine enregistré>, puis le nom du
// site (blog.toto.fr : ftp.toto.fr, blog.toto.fr, IP) ; SSH et SFTP : le nom du site, puis
// l'IP. Un nom pointe vers ce serveur si toutes ses adresses DNS sont les siennes (IPv4
// publique ou adresse d'une interface) ; un nom relayé par Cloudflare ne transporte ni SSH
// ni FTP.
const (
	hostDomain      = "domain"     // nom pointé vers ce serveur
	hostCloudflare  = "cloudflare" // nom derrière le proxy de Cloudflare
	hostElsewhere   = "elsewhere"  // nom vers une autre adresse
	hostUnresolved  = "unresolved" // nom sans réponse DNS
	hostResolveTime = 2 * time.Second
	hostCacheTTL    = 5 * time.Minute
)

// connectionHost : hôte à donner ; Tried : noms essayés en vain (avant l'IP).
type connectionHost struct {
	Host       string
	Name       bool // Host est un nom du site (sinon l'adresse IP)
	Tried      []string
	Cloudflare bool // un des noms essayés passe par Cloudflare
}

// hostCache : résultat de chaque nom, gardé 5 minutes (résolution évitée à chaque page).
type hostCache struct {
	mu sync.Mutex
	m  map[string]hostEntry
}

type hostEntry struct {
	reason string
	at     time.Time
}

// localAddrs : adresses des interfaces de la machine (remplacé dans les tests).
var localAddrs = func() []netip.Addr {
	var out []netip.Addr
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && !ip.Unmap().IsLoopback() {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// hostCandidates : noms à essayer, dans l'ordre, pour un compte de ce type.
func hostCandidates(s *site.Site, kind string) []string {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.DomainName), "."))
	if d == "" {
		return nil
	}
	var out []string
	if kind == siteusers.FTP {
		if res, err := psl.Resolve(d); err == nil && res.RegistrableDomain != "" {
			out = append(out, "ftp."+res.RegistrableDomain)
		}
	}
	return append(out, d)
}

// serverIP : IPv4 publique du serveur, sinon l'hôte de la requête.
func (p *Panel) serverIP(r *http.Request) string {
	if p.Instance != nil {
		if info, err := p.Instance(r.Context()); err == nil && info.IPv4 != "" {
			return info.IPv4
		}
	}
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		return h
	}
	return r.Host
}

// connectionHostFor : premier nom candidat qui pointe vers ce serveur, sinon l'IP. Les noms
// sont résolus en parallèle (2 s au plus).
func (p *Panel) connectionHostFor(r *http.Request, s *site.Site, kind string) connectionHost {
	ip := p.serverIP(r)
	names := hostCandidates(s, kind)
	reasons := make([]string, len(names))
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reasons[i] = p.nameReason(r.Context(), n, ip)
		}()
	}
	wg.Wait()
	out := connectionHost{Host: ip}
	for i, n := range names {
		if reasons[i] == hostDomain {
			out.Host, out.Name = n, true
			return out
		}
		out.Tried = append(out.Tried, n)
		out.Cloudflare = out.Cloudflare || reasons[i] == hostCloudflare
	}
	return out
}

// nameReason : résultat d'un nom (gardé 5 minutes).
func (p *Panel) nameReason(ctx context.Context, name, ip string) string {
	key := name + "|" + ip
	now := p.now()
	c := &p.hosts
	c.mu.Lock()
	if e, ok := c.m[key]; ok && now.Sub(e.at) < hostCacheTTL {
		c.mu.Unlock()
		return e.reason
	}
	c.mu.Unlock()
	reason := p.domainReason(ctx, name, ip)
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]hostEntry{}
	}
	c.m[key] = hostEntry{reason: reason, at: now}
	c.mu.Unlock()
	return reason
}

// domainReason résout le nom (2 s au plus) et le compare aux adresses de la machine.
func (p *Panel) domainReason(ctx context.Context, domain, ip string) string {
	var res apikey.Resolver = net.DefaultResolver
	if p.Resolver != nil {
		res = p.Resolver
	}
	rctx, cancel := context.WithTimeout(ctx, hostResolveTime)
	defer cancel()
	addrs, err := res.LookupIPAddr(rctx, domain)
	if err != nil || len(addrs) == 0 {
		return hostUnresolved
	}
	ours := map[netip.Addr]bool{}
	if a, err := netip.ParseAddr(ip); err == nil {
		ours[a.Unmap()] = true
	}
	for _, a := range localAddrs() {
		ours[a] = true
	}
	var cf []netip.Prefix
	if p.Cloudflare != nil {
		cf = p.Cloudflare.Ranges()
	}
	reason := hostDomain
	for _, a := range addrs {
		addr, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return hostUnresolved
		}
		addr = addr.Unmap()
		if ours[addr] {
			continue
		}
		for _, pfx := range cf {
			if pfx.Contains(addr) {
				return hostCloudflare
			}
		}
		reason = hostElsewhere
	}
	return reason
}

// panelDomain : domaine du panneau (nom du certificat présenté par ProFTPD), vide sinon.
func (p *Panel) panelDomain(r *http.Request) string {
	if p.CustomDomain == nil {
		return ""
	}
	d, _ := p.CustomDomain.Current(r.Context())
	return d
}

// sshConfigPath : configuration de sshd lue pour le port et le mot de passe (tests : SSHConfig).
func (p *Panel) sshConfigPath() string {
	if p.SSHConfig != "" {
		return p.SSHConfig
	}
	return firewall.DefaultSSHConfig
}

// connectionLine : une ligne des informations de connexion (libellé, valeur, à copier).
type connectionLine struct {
	Label, Value string
	Secret       bool // mot de passe : mis en valeur, montré une seule fois
}

// accountConnection : informations de connexion du compte à montrer sous son formulaire.
func (p *Panel) accountConnection(r *http.Request, s *site.Site, v accountReveal, homeDirectory string, hasKeys bool) map[string]any {
	ch := p.connectionHostFor(r, s, v.Kind)
	host := ch.Host
	sshPort := firewall.SSHPorts(p.sshConfigPath())[0]
	tr := p.translator(r)
	var lines []connectionLine
	var command, note string
	warning := ""
	password := func() {
		switch {
		case v.Password != "":
			lines = append(lines, connectionLine{Label: tr("Password"), Value: v.Password, Secret: true})
		case hasKeys && v.Kind != siteusers.FTP:
			lines = append(lines, connectionLine{Label: tr("Password"), Value: tr("SSH key only")})
		default:
			lines = append(lines, connectionLine{Label: tr("Password"), Value: tr("Unchanged (not shown)")})
		}
	}
	portOpt := func(flag string) string {
		if sshPort == 22 {
			return ""
		}
		return " " + flag + " " + strconv.Itoa(sshPort)
	}
	switch v.Kind {
	case siteusers.SSH:
		lines = append(lines, connectionLine{Label: tr("Protocol"), Value: "SSH"},
			connectionLine{Label: tr("Host"), Value: host}, connectionLine{Label: tr("Port"), Value: strconv.Itoa(sshPort)},
			connectionLine{Label: tr("User Name"), Value: v.UserName})
		password()
		lines = append(lines, connectionLine{Label: tr("Site Directory"), Value: "/home/" + s.User + "/htdocs/" + strings.TrimRight(s.RootDirectory, "/")})
		command = "ssh" + portOpt("-p") + " " + v.UserName + "@" + host
		if allowed, known := siteusers.SSHPasswordLogin(p.sshConfigPath()); known && !allowed {
			warning = tr("The SSH server of this machine refuses password logins (PasswordAuthentication no): this account logs in with an SSH key only.")
		}
	case siteusers.SFTP:
		lines = append(lines, connectionLine{Label: tr("Protocol"), Value: "SFTP"},
			connectionLine{Label: tr("Host"), Value: host}, connectionLine{Label: tr("Port"), Value: strconv.Itoa(sshPort)},
			connectionLine{Label: tr("User Name"), Value: v.UserName})
		password()
		lines = append(lines, connectionLine{Label: tr("Start Directory"), Value: "/" + s.User})
		command = "sftp" + portOpt("-P") + " " + v.UserName + "@" + host
	default:
		plain := p.siteAccessView(r, s)["ftpPlain"]
		protocol, port := tr("FTP over explicit TLS (FTPS)"), "21"
		if plain {
			protocol, port = tr("FTP (unencrypted)"), firewall.PlainFTPPort
		}
		lines = append(lines, connectionLine{Label: tr("Protocol"), Value: protocol},
			connectionLine{Label: tr("Host"), Value: host}, connectionLine{Label: tr("Port"), Value: port},
			connectionLine{Label: tr("User Name"), Value: v.UserName})
		password()
		lines = append(lines, connectionLine{Label: tr("Directory"), Value: homeDirectory},
			connectionLine{Label: tr("Transfer Mode"), Value: tr("Passive")})
		// Le certificat de ProFTPD est celui du panneau : un autre nom ou l'IP le fait refuser
		// une première fois par le client.
		if pd := p.panelDomain(r); !plain && (pd == "" || !strings.EqualFold(pd, host)) {
			if pd == "" {
				note = tr("The FTP server presents the certificate of the panel, which does not carry this host name: accept it once in the FTP client.")
			} else {
				note = strings.ReplaceAll(tr("The FTP server presents the certificate of the panel (%domain%), which does not carry this host name: accept it once in the FTP client."), "%domain%", pd)
			}
		}
	}
	var copyAll []string
	rows := make([]map[string]any, 0, len(lines))
	for _, l := range lines {
		copyAll = append(copyAll, l.Label+": "+l.Value)
		rows = append(rows, map[string]any{"label": l.Label, "value": l.Value, "secret": l.Secret})
	}
	if command != "" {
		copyAll = append(copyAll, tr("Command")+": "+command)
	}
	hostNote := ""
	if !ch.Name && len(ch.Tried) > 0 {
		names := strings.Join(ch.Tried, ", ")
		if ch.Cloudflare {
			hostNote = strings.ReplaceAll(tr("%names%: not pointed to this server (Cloudflare proxy, which carries neither SSH nor FTP, or another address): the host is the IP address of the server."), "%names%", names)
		} else {
			hostNote = strings.ReplaceAll(tr("%names%: not pointed to this server: the host is the IP address of the server."), "%names%", names)
		}
	}
	return map[string]any{"hostNote": hostNote, "lines": rows, "command": command, "copyAll": strings.Join(copyAll, "\n"), "created": v.Created,
		"passwordShown": v.Password != "", "warning": warning, "note": note}
}
