// Package adminer relaie /adminer/ vers Adminer (PHP) par FastCGI, sur le port du panneau
// et derrière sa connexion (decisions.md G-036). Il remplace phpMyAdmin et son pont de
// connexion (SitesController::phpMyAdmin) :
//
//   - le serveur SQL autorisé est imposé par le panneau (W3PANEL_ADMINER_SERVER) : Adminer
//     ne peut joindre aucun autre hôte ;
//   - en connexion automatique, les identifiants de l'utilisateur SQL choisi sont transmis
//     à PHP-FPM dans les paramètres FastCGI de chaque requête (W3PANEL_ADMINER_USER,
//     _PASSWORD, _DB) : ils ne passent jamais par le navigateur ni par la session PHP ;
//   - le cookie de session du panneau et les en-têtes de proxy ne sont pas transmis.
//
// L'extension PHP qui lit ces paramètres est packaging/adminer/index.php.
package adminer

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/fastcgi"
	"w3panel/internal/sqlserver"
)

// Prefix : seul chemin relayé (Adminer est un script unique ; ses ressources passent par
// ?file=).
const Prefix = "/adminer/"

// Cookies posés par Adminer (chemin Prefix), effacés par /pma/logout.
var Cookies = []string{"adminer_sid", "adminer_key", "adminer_permanent", "adminer_lang", "adminer_engine", "adminer_schema", "adminer_version"}

// Target : connexion automatique (utilisateur SQL d'un site).
type Target struct {
	User, Password, Database string
}

// Gateway relaie les requêtes vers PHP-FPM.
type Gateway struct {
	Client *fastcgi.Client
	// Script : chemin de index.php sur le serveur (packaging : /usr/share/w3panel/adminer).
	Script string
	// Timeout : durée maximale d'une requête (imports et exports longs). Défaut : 1 h.
	Timeout time.Duration
	// MaxBody : taille maximale d'un envoi (import SQL). Défaut : 64 Mio.
	MaxBody int64
	Log     *slog.Logger
}

// Pilotes d'Adminer (clé de l'URL et champ auth[driver]) : MySQL et MariaDB, PostgreSQL ;
// SQLite seulement pour l'Adminer d'un site (bases SQLite liées, SQLiteSocket).
const (
	DriverMySQL      = "server"
	DriverPostgreSQL = "pgsql"
	DriverSQLite     = "sqlite"
)

// SQLiteUnitPrefix : unité de l'Adminer SQLite d'un site
// (packaging/systemd/w3panel-adminer-sqlite@.service), lancée sous le compte du site.
const SQLiteUnitPrefix = "w3panel-adminer-sqlite@"

// SQLiteRunDir : dossier des sockets des Adminer SQLite (RuntimeDirectory de l'unité ; remplacé
// par les essais).
var SQLiteRunDir = "/run/w3panel-adminer-sqlite"

// SQLiteSocket : socket du PHP-FPM de l'Adminer SQLite du compte d'un site
// (packaging/adminer/sqlite-fpm.conf).
func SQLiteSocket(account string) string {
	return SQLiteRunDir + "/" + account + "/php-fpm.sock"
}

// DriverFor : pilote d'Adminer d'un moteur de database_server (G-052).
func DriverFor(engine string) string {
	if engine == sqlserver.EnginePostgreSQL {
		return DriverPostgreSQL
	}
	return DriverMySQL
}

// Request : contexte d'une requête relayée.
type Request struct {
	Driver   string  // pilote du serveur autorisé (DriverMySQL si vide)
	Server   string  // hôte:port du serveur SQL autorisé
	Connect  string  // socket du serveur de la machine, à joindre à la place de Server (G-508) ; vide : Server
	Target   *Target // nil : formulaire de connexion d'Adminer
	ClientIP string
	HTTPS    bool
	// Socket : PHP-FPM joint à la place de Client (Adminer SQLite d'un site) ; vide : Client.
	Socket string
}

// dropped : en-têtes jamais transmis tels quels : proxy (httpoxy), en-têtes de relais que
// le navigateur pourrait forger (Adminer lit X-Forwarded-Prefix et X-Forwarded-For),
// connexion, Authorization ; Content-Type, Content-Length et Cookie sont repris à part.
var dropped = map[string]bool{
	"Proxy": true, "Forwarded": true, "X-Forwarded-For": true, "X-Forwarded-Host": true,
	"X-Forwarded-Proto": true, "X-Forwarded-Prefix": true, "X-Real-Ip": true,
	"Connection": true, "Keep-Alive": true, "Te": true, "Trailer": true, "Upgrade": true,
	"Authorization": true, "Content-Type": true, "Content-Length": true, "Cookie": true,
}

// Params construit les paramètres CGI ; contentLength est la longueur du corps.
func (g *Gateway) Params(r *http.Request, req Request, contentLength int64) map[string]string {
	host, port := r.Host, "443"
	if h, p, err := net.SplitHostPort(r.Host); err == nil {
		host, port = h, p
	}
	p := map[string]string{
		"GATEWAY_INTERFACE": "CGI/1.1",
		"SERVER_SOFTWARE":   "W3Panel",
		"SERVER_PROTOCOL":   r.Proto,
		"REQUEST_METHOD":    r.Method,
		"REQUEST_URI":       r.URL.RequestURI(),
		"QUERY_STRING":      r.URL.RawQuery,
		"SCRIPT_FILENAME":   g.Script,
		"SCRIPT_NAME":       Prefix + filepath.Base(g.Script),
		"DOCUMENT_URI":      Prefix + filepath.Base(g.Script),
		"DOCUMENT_ROOT":     filepath.Dir(g.Script),
		"SERVER_NAME":       host,
		"SERVER_PORT":       port,
		"REMOTE_ADDR":       req.ClientIP,

		"W3PANEL_ADMINER_SERVER": req.Server,
		"W3PANEL_ADMINER_DRIVER": driverOrDefault(req.Driver),
	}
	if req.Connect != "" {
		p["W3PANEL_ADMINER_CONNECT"] = req.Connect
	}
	if req.HTTPS {
		p["HTTPS"] = "on"
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		p["CONTENT_LENGTH"] = strconv.FormatInt(contentLength, 10)
		if ct := r.Header.Get("Content-Type"); ct != "" {
			p["CONTENT_TYPE"] = ct
		}
	}
	for k, v := range r.Header {
		if dropped[k] {
			continue
		}
		p["HTTP_"+strings.ReplaceAll(strings.ToUpper(k), "-", "_")] = strings.Join(v, ", ")
	}
	// Seuls les cookies d'Adminer lui sont transmis (jamais celui de la session du panneau).
	var cookies []string
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, "adminer_") {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
	}
	if len(cookies) > 0 {
		p["HTTP_COOKIE"] = strings.Join(cookies, "; ")
	}
	if t := req.Target; t != nil {
		p["W3PANEL_ADMINER_USER"] = t.User
		p["W3PANEL_ADMINER_PASSWORD"] = t.Password
		p["W3PANEL_ADMINER_DB"] = t.Database
	}
	return p
}

// driverOrDefault : pilote MySQL si aucun n'est donné.
func driverOrDefault(d string) string {
	if d == "" {
		return DriverMySQL
	}
	return d
}

// AutoLoginURL : adresse d'entrée en connexion automatique (clé de l'URL = pilote).
func AutoLoginURL(driver, server string, t Target) string {
	return Prefix + "?" + driverOrDefault(driver) + "=" + queryEscape(server) + "&username=" + queryEscape(t.User) + "&db=" + queryEscape(t.Database)
}

// LoginURL : formulaire de connexion sur le serveur autorisé.
func LoginURL(driver, server string) string {
	return Prefix + "?" + driverOrDefault(driver) + "=" + queryEscape(server)
}

// queryEscape encode une valeur de chaîne de requête.
func queryEscape(s string) string { return url.QueryEscape(s) }

// logger renvoie le journal de la passerelle (journal par défaut sinon).
func (g *Gateway) logger() *slog.Logger {
	if g.Log == nil {
		return slog.Default()
	}
	return g.Log
}

// Serve relaie la requête. Le chemin doit être exactement Prefix.
func (g *Gateway) Serve(w http.ResponseWriter, r *http.Request, req Request) {
	if r.URL.Path != Prefix {
		http.NotFound(w, r)
		return
	}
	timeout, maxBody := g.Timeout, g.MaxBody
	if timeout <= 0 {
		timeout = time.Hour
	}
	if maxBody <= 0 {
		maxBody = 64 << 20
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(timeout))
	_ = rc.SetWriteDeadline(time.Now().Add(timeout + time.Minute))

	var body io.Reader
	length := r.ContentLength
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if length > maxBody {
			http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
			return
		}
		// Longueur inconnue (HTTP/2 sans Content-Length, envoi par morceaux) : refusée (PERF-02,
		// G-377). PHP exige CONTENT_LENGTH ; le corps était lu en entier en mémoire avant le relais,
		// et une trentaine de requêtes de 64 Mio faisaient tuer le panneau. Un navigateur annonce
		// toujours la longueur d'un formulaire.
		if length < 0 {
			http.Error(w, "Length Required", http.StatusLengthRequired)
			return
		}
		body = http.MaxBytesReader(w, r.Body, maxBody)
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	client := g.Client
	if req.Socket != "" {
		c := *g.Client
		c.Network, c.Addr = "unix", req.Socket
		client = &c
	}
	resp, err := client.Do(ctx, g.Params(r, req, max(length, 0)), body)
	if err != nil {
		g.logger().Error("adminer : PHP-FPM injoignable", "socket", client.Addr, "erreur", err)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		if req.Socket != "" {
			fmt.Fprintln(w, "Adminer SQLite est indisponible pour ce site.")
		} else {
			fmt.Fprintln(w, "Adminer est indisponible (service w3panel-adminer).")
		}
		return
	}
	defer resp.Body.Close()
	h := w.Header()
	for k, v := range resp.Header {
		if k == "Connection" || k == "Transfer-Encoding" || k == "Keep-Alive" || k == "X-Powered-By" {
			continue
		}
		h[k] = v
	}
	w.WriteHeader(resp.Status)
	if r.Method != http.MethodHead {
		buf := make([]byte, 32<<10)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if _, err := w.Write(buf[:n]); err != nil {
					return
				}
				_ = rc.Flush()
			}
			if rerr != nil {
				break
			}
		}
	}
	if msg := strings.TrimSpace(resp.Stderr()); msg != "" {
		g.logger().Warn("adminer : erreur PHP", "message", truncate(msg, 2000))
	}
}

// truncate garde les n premiers octets de s, suivis de « … » s'il a été coupé.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
