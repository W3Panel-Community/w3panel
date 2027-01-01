// Package uptime : sonde de disponibilité des sites (G-306, étape 2 du plan de G-068 ;
// décisions de l'utilisateur du 29 nov. 2026 : dans le panneau, en local par nginx, alerte
// après 5 échecs).
//
// Chaque minute, le panneau demande « / » de chaque site à nginx sur la machine
// (127.0.0.1:443, nom du site en SNI et en en-tête Host), sans suivre de redirection et sans
// contrôler le certificat (un site neuf a un certificat autosigné). Un site est en échec s'il
// ne répond pas (connexion refusée, poignée de main TLS ratée, délai de 10 s dépassé) ou s'il
// répond 500 ou plus ; toute autre réponse (2xx, 3xx, 401, 403, 404…) le compte en ligne.
// Après 5 échecs de suite, une notification critique part (alertes e-mail et webhook
// existantes) ; au premier succès qui suit, une notification de retour.
//
// Limites : la sonde ne voit ni le DNS, ni Cloudflare, ni le pare-feu ; sur un site
// « Cloudflare seulement » ou protégé par mot de passe, nginx répond 403 ou 401 avant PHP,
// donc une panne de PHP n'y est pas vue (L352).
package uptime

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/store"
)

// Réglages de la sonde.
const (
	// Interval : intervalle entre deux passages.
	Interval = time.Minute
	// Timeout : délai d'une sonde, connexion comprise.
	Timeout = 10 * time.Second
	// FailThreshold : échecs de suite avant la notification de panne.
	FailThreshold = 5
	// Workers : sites sondés en même temps.
	Workers = 8
	// UserAgent : en-tête des sondes, reconnaissable dans les journaux de nginx.
	UserAgent = "W3Panel-Uptime/1"
	// maxErrorLen : longueur gardée de la raison d'un échec.
	maxErrorLen = 200
)

// Result : résultat d'une sonde ; Code 0 quand le site n'a pas répondu (Err dit pourquoi).
type Result struct {
	Code int
	Err  error
}

// Down : sonde en échec (pas de réponse, ou réponse 500 ou plus).
func (r Result) Down() bool { return r.Err != nil || r.Code >= 500 }

// Prober sonde un site par son nom de domaine.
type Prober func(ctx context.Context, domain string) Result

// LocalProbe demande « / » du site à nginx sur 127.0.0.1:443.
func LocalProbe(ctx context.Context, domain string) Result {
	return probeAt(ctx, "127.0.0.1:443", domain)
}

// probeAt : LocalProbe vers une adresse donnée (essais).
func probeAt(ctx context.Context, addr, domain string) Result {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	client := &http.Client{
		Timeout: Timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
			TLSClientConfig:   &tls.Config{ServerName: domain, InsecureSkipVerify: true}, //nolint:gosec // boucle locale, certificat autosigné
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+"/", nil)
	if err != nil {
		return Result{Err: err}
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return Result{Err: err}
	}
	resp.Body.Close()
	return Result{Code: resp.StatusCode}
}

// Checker relève la disponibilité de tous les sites.
type Checker struct {
	DB    *store.DB
	Probe Prober
	Now   func() time.Time
	Log   *slog.Logger
}

// Report : bilan d'un passage.
type Report struct {
	Sites    int
	Down     []string // sites en échec à ce passage
	Notified []string // notifications envoyées (« down: » ou « up: » suivi du domaine)
}

type siteRef struct {
	id     int64
	domain string
}

// state : ligne de w3panel_site_uptime d'un site.
type state struct {
	failures  int
	downSince sql.NullTime
	alerted   bool
}

// Check sonde tous les sites (Workers à la fois), met à jour leur état et notifie les pannes
// (FailThreshold échecs de suite) et les retours. Un site suspendu (G-412) répond 503 exprès :
// il n'est pas sondé, son état est effacé à la suspension et à la réactivation.
func (c *Checker) Check(ctx context.Context) (Report, error) {
	var rep Report
	rows, err := c.DB.QueryContext(ctx, `SELECT id, domain_name FROM site WHERE suspended_at IS NULL ORDER BY domain_name`)
	if err != nil {
		return rep, err
	}
	var sites []siteRef
	for rows.Next() {
		var s siteRef
		if err := rows.Scan(&s.id, &s.domain); err != nil {
			rows.Close()
			return rep, err
		}
		sites = append(sites, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return rep, err
	}
	results := c.probeAll(ctx, sites)
	if ctx.Err() != nil {
		return rep, ctx.Err()
	}
	// PERF-05 : états lus en une requête, écrits dans une seule transaction (une validation
	// par passage au lieu d'une par site), notifications envoyées après la validation.
	states, err := c.states(ctx)
	if err != nil {
		return rep, err
	}
	now := c.now().UTC()
	rowsOut := make([]uptimeRow, 0, len(sites))
	var notifications []func() (bool, error)
	for i, s := range sites {
		row, notification := decide(ctx, c.DB, s, results[i], states[s.id], now, &rep)
		rowsOut = append(rowsOut, row)
		if notification != nil {
			notifications = append(notifications, notification)
		}
		rep.Sites++
	}
	if err := c.save(ctx, rowsOut); err != nil {
		return rep, err
	}
	for _, n := range notifications {
		if _, err := n(); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// probeAll sonde les sites avec Workers sondes en parallèle ; résultats dans l'ordre des sites.
func (c *Checker) probeAll(ctx context.Context, sites []siteRef) []Result {
	probe := c.Probe
	if probe == nil {
		probe = LocalProbe
	}
	results := make([]Result, len(sites))
	next := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < min(Workers, len(sites)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				pctx, cancel := context.WithTimeout(ctx, Timeout)
				results[i] = probe(pctx, sites[i].domain)
				cancel()
			}
		}()
	}
	for i := range sites {
		next <- i
	}
	close(next)
	wg.Wait()
	return results
}

// uptimeRow : ligne de w3panel_site_uptime à écrire pour un site.
type uptimeRow struct {
	siteID    int64
	up        int
	failures  int
	code      int
	reason    string
	downSince any
	alerted   int
	checkedAt string
}

// states lit l'état de tous les sites en une requête.
func (c *Checker) states(ctx context.Context) (map[int64]state, error) {
	rows, err := c.DB.QueryContext(ctx, `SELECT site_id, failures, down_since, alerted FROM w3panel_site_uptime`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]state{}
	for rows.Next() {
		var id int64
		var st state
		var alerted int
		if err := rows.Scan(&id, &st.failures, &st.downSince, &alerted); err != nil {
			return nil, err
		}
		st.alerted = alerted == 1
		out[id] = st
	}
	return out, rows.Err()
}

// save écrit les lignes du passage dans une seule transaction.
func (c *Checker) save(ctx context.Context, rows []uptimeRow) error {
	if len(rows) == 0 {
		return nil
	}
	return c.DB.InTx(ctx, func(tx *sql.Tx) error {
		// Site supprimé pendant la sonde : rien n'est écrit pour lui (sa clé étrangère ferait
		// échouer tout le passage).
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO w3panel_site_uptime (site_id, up, failures, last_code, last_error, down_since, alerted, checked_at)
		SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM site WHERE id = ?1) ON CONFLICT (site_id) DO UPDATE SET up = excluded.up, failures = excluded.failures, last_code = excluded.last_code,
		last_error = excluded.last_error, down_since = excluded.down_since, alerted = excluded.alerted, checked_at = excluded.checked_at`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, r := range rows {
			if _, err := stmt.ExecContext(ctx, r.siteID, r.up, r.failures, r.code, r.reason, r.downSince, r.alerted, r.checkedAt); err != nil {
				return err
			}
		}
		return nil
	})
}

// decide calcule le nouvel état d'un site et la notification à envoyer au passage du seuil ou
// au retour (nil sinon).
func decide(ctx context.Context, db *store.DB, s siteRef, r Result, st state, now time.Time, rep *Report) (uptimeRow, func() (bool, error)) {
	reason := ""
	if r.Err != nil {
		reason = trim(r.Err.Error())
	}
	var notification func() (bool, error)
	if r.Down() {
		rep.Down = append(rep.Down, s.domain)
		st.failures++
		if !st.downSince.Valid {
			st.downSince = sql.NullTime{Time: now, Valid: true}
		}
		if st.failures >= FailThreshold && !st.alerted {
			st.alerted = true
			since, failures := st.downSince.Time, st.failures
			notification = func() (bool, error) {
				rep.Notified = append(rep.Notified, "down:"+s.domain)
				return notify.AddTransition(ctx, db, notify.SeverityCritical, "Site down: "+s.domain, downMessage(s.domain, r, failures, since), now)
			}
		}
	} else {
		if st.alerted {
			since := st.downSince.Time
			notification = func() (bool, error) {
				rep.Notified = append(rep.Notified, "up:"+s.domain)
				// Lié à l'alerte « Site down » : envoyé là où elle est partie, même sous le seuil
				// de gravité (G-411, D2).
				return notify.AddResolved(ctx, db, "Site back up: "+s.domain, upMessage(s.domain, r.Code, since, now), "Site down: "+s.domain, now)
			}
		}
		st = state{}
	}
	row := uptimeRow{siteID: s.id, failures: st.failures, code: r.Code, reason: reason, checkedAt: store.FormatTime(now)}
	if !r.Down() {
		row.up = 1
	}
	if st.downSince.Valid {
		row.downSince = store.FormatTime(st.downSince.Time)
	}
	if st.alerted {
		row.alerted = 1
	}
	return row, notification
}

// Run lance un passage toutes les interval jusqu'à l'annulation de ctx (premier passage après
// une interval : nginx et les sites ont le temps de démarrer avec le panneau).
func (c *Checker) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = Interval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := c.Check(ctx); err != nil && ctx.Err() == nil {
			c.logger().Warn("sonde de disponibilité des sites", "erreur", err)
		}
	}
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Checker) logger() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

// Describe : raison lisible d'un échec (« HTTP 502 », « no response: … »).
func Describe(code int, reason string) string {
	if code > 0 {
		return fmt.Sprintf("HTTP %d", code)
	}
	if reason == "" {
		return "no response"
	}
	return "no response: " + reason
}

// Label : texte du badge d'un site en échec dans la liste des sites (G-475). C'est le message
// HTTP normalisé du code reçu (« Service Unavailable » pour 503), jamais traduit ; « HTTP 520 »
// pour un code sans message connu ; « Down » (traduit par le gabarit) sans réponse du site.
func Label(code int) string {
	if code <= 0 {
		return "Down"
	}
	if s := http.StatusText(code); s != "" {
		return s
	}
	return fmt.Sprintf("HTTP %d", code)
}

// downMessage : texte de la notification de panne.
func downMessage(domain string, r Result, failures int, since time.Time) string {
	reason := ""
	if r.Err != nil {
		reason = trim(r.Err.Error())
	}
	return fmt.Sprintf("%s has failed %d checks in a row since %s UTC (%s). Checked every minute from the server itself (nginx on 127.0.0.1).",
		domain, failures, since.UTC().Format("2006-01-02 15:04"), Describe(r.Code, reason))
}

// upMessage : texte de la notification de retour.
func upMessage(domain string, code int, since, now time.Time) string {
	d := now.Sub(since).Round(time.Minute)
	return fmt.Sprintf("%s answers again (HTTP %d) after about %s of failed checks.", domain, code, humanDuration(d))
}

// humanDuration : durée en minutes, heures et minutes, ou jours et heures.
func humanDuration(d time.Duration) string {
	m := int(d.Minutes())
	switch {
	case m < 60:
		return fmt.Sprintf("%d min", max(m, 1))
	case m < 24*60:
		return fmt.Sprintf("%d h %02d min", m/60, m%60)
	}
	return fmt.Sprintf("%d d %d h", m/(24*60), m%(24*60)/60)
}

// trim : raison d'un échec sur une ligne, coupée à maxErrorLen caractères.
func trim(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxErrorLen {
		return string(r[:maxErrorLen]) + "…"
	}
	return s
}
