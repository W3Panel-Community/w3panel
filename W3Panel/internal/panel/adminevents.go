package panel

import (
	"database/sql"
	"net/http"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/phpjson"
	"w3panel/internal/session"
	"w3panel/internal/store"
)

// registerAdminEventPages : journal d'audit et notifications de l'administration.
func (p *Panel) registerAdminEventPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/events", p.adminEvents)
	mux.HandleFunc("GET /admin/notifications", p.adminNotifications)
	mux.HandleFunc("POST /admin/notification/mark/read/{id}", p.adminNotificationMark(true))
	mux.HandleFunc("POST /admin/notification/mark/unread/{id}", p.adminNotificationMark(false))
	mux.HandleFunc("POST /admin/notification/delete/{id}", p.adminNotificationDelete)
}

// eventsLimit : nombre maximal d'événements affichés.
const eventsLimit = 100

// unixParam lit un horodatage UNIX, refusé s'il n'est pas un entier décimal écrit sans zéro
// ni signe superflu.
func unixParam(v string) (int64, bool) {
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil && strconv.FormatInt(n, 10) == v
}

// localMinute : valeur d'un champ datetime-local.
const localMinute = "2006-01-02T15:04"

// adminEvents : journal d'audit (eventsLimit événements au plus, du plus récent au plus
// ancien). Par défaut de -12 h à +1 h ; startTime et endTime (horodatages UNIX non nuls)
// remplacent ces bornes s'ils sont tous deux valides ; start et end (« 2006-01-02T15:04 »,
// champs datetime-local, fin non antérieure au début) l'emportent sur eux, lus dans le
// fuseau de l'utilisateur (comme les heures affichées).
func (p *Panel) adminEvents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	loc := p.userLocation(r)
	now := p.Now().In(loc)
	start, end := now.Add(-12*time.Hour), now.Add(time.Hour)
	q := r.URL.Query()
	if s, ok := unixParam(q.Get("startTime")); ok && s != 0 {
		if e, ok := unixParam(q.Get("endTime")); ok && e != 0 {
			start, end = time.Unix(s, 0).In(loc), time.Unix(e, 0).In(loc)
		}
	}
	if s, err := time.ParseInLocation(localMinute, q.Get("start"), loc); err == nil {
		if e, err := time.ParseInLocation(localMinute, q.Get("end"), loc); err == nil && !e.Before(s) {
			start, end = s, e
		}
	}
	rows, err := p.DB.QueryContext(ctx, `SELECT id, created_at, user_name, event_name, event_data, source_ip_address, user_agent FROM event
		WHERE created_at >= ? AND created_at <= ? ORDER BY created_at DESC, id DESC LIMIT ?`, store.FormatTime(start), store.FormatTime(end), eventsLimit)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	defer rows.Close()
	events := []any{}
	for rows.Next() {
		var id int64
		var created time.Time
		var user, name string
		var data, ip, ua sql.NullString
		if err := rows.Scan(&id, &created, &user, &name, &data, &ip, &ua); err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		// Métadonnées, puis données de l'événement fusionnées par-dessus.
		eventTime := created.In(loc).Format("Jan 2, 2006 15:04:05")
		merged := phpjson.NewOrdered()
		merged.Set("eventTime", eventTime)
		merged.Set("userName", user)
		merged.Set("eventName", name)
		merged.Set("sourceIpAddress", nullable(ip))
		merged.Set("userAgent", nullable(ua))
		if data.Valid && data.String != "" {
			if o, err := phpjson.DecodeOrdered([]byte(data.String)); err == nil {
				for _, k := range o.Keys {
					merged.Set(k, o.Values[k])
				}
			}
		}
		events = append(events, map[string]any{
			"id": id, "userName": user, "eventName": name,
			"eventData": map[string]any{"eventTime": eventTime}, "eventDataText": phpjson.PrintR(merged),
		})
	}
	if err := rows.Err(); err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	p.render(w, r, "Admin/Event/index.html.twig", map[string]any{
		"events": events,
		"datetimePicker": map[string]any{"startTime": start.Format("2006/01/02 15:00:00"), "endTime": end.Format("2006/01/02 15:00:00"),
			"start": start.Format(localMinute), "end": end.Format(localMinute)},
	})
}

// nullable convertit une chaîne SQL facultative en valeur de gabarit (nil si absente).
func nullable(s sql.NullString) any {
	if s.Valid {
		return s.String
	}
	return nil
}

// adminNotifications : les 10 notifications les plus récentes.
func (p *Panel) adminNotifications(w http.ResponseWriter, r *http.Request) {
	rows, err := p.DB.QueryContext(r.Context(), `SELECT id, created_at, severity, subject, message, url, is_read, resolves IS NOT NULL OR subject LIKE 'Resolved: %', local_only FROM notification ORDER BY created_at DESC, id DESC LIMIT 10`)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	defer rows.Close()
	list := []any{}
	for rows.Next() {
		var id, severity int64
		var created time.Time
		var subject, message string
		var link sql.NullString
		var read, resolved, local bool
		if err := rows.Scan(&id, &created, &severity, &subject, &message, &link, &read, &resolved, &local); err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		list = append(list, map[string]any{"id": id, "createdAt": created, "severity": severity, "subject": subject,
			"message": message, "url": safeLink(link.String), "internal": strings.HasPrefix(link.String, logsLink), "isRead": read, "resolved": resolved, "localOnly": local})
	}
	if err := rows.Err(); err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	user := userView(CurrentUser(r.Context()))
	user["timezone"] = p.userLocation(r).String()
	p.render(w, r, "Admin/Notification/index.html.twig", map[string]any{"user": user, "notifications": list})
}

// logsLink : début des adresses internes acceptées dans une notification (surveillance des journaux).
const logsLink = logsPath + "?"

// safeLink : seuls les liens http(s) et ceux de la page Logs sont affichés (le PHP rendait l'URL
// telle quelle dans href, javascript: compris).
func safeLink(s string) string {
	if len(s) >= 8 && (s[:7] == "http://" || s[:8] == "https://") || strings.HasPrefix(s, logsLink) {
		return s
	}
	return ""
}

// adminNotificationMark marque une notification lue (read) ou non lue. Jeton « notification »
// exigé (absent du PHP) ; identifiant inconnu ignoré.
func (p *Panel) adminNotificationMark(read bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.tokenOK(w, r, "notification") {
			return
		}
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if _, err := p.DB.ExecContext(r.Context(), `UPDATE notification SET is_read = ?, updated_at = ? WHERE id = ?`, read, store.FormatTime(p.Now()), id); err != nil {
			p.actionFailed(r, err)
		}
		http.Redirect(w, r, "/admin/notifications", http.StatusFound)
	}
}

// adminNotificationDelete supprime une notification (jeton « notification » exigé) ; message
// de succès seulement si elle existait.
func (p *Panel) adminNotificationDelete(w http.ResponseWriter, r *http.Request) {
	if !p.tokenOK(w, r, "notification") {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	res, err := p.DB.ExecContext(r.Context(), `DELETE FROM notification WHERE id = ?`, id)
	if err != nil {
		p.actionFailed(r, err)
	} else if n, _ := res.RowsAffected(); n > 0 {
		session.From(r.Context()).AddFlash("success", p.translator(r)("Notification has been deleted."))
	}
	http.Redirect(w, r, "/admin/notifications", http.StatusFound)
}

// unreadNotifications renvoie, en texte, le nombre de notifications non lues (en-tête de
// l'administration).
func (p *Panel) unreadNotifications(r *http.Request) (string, error) {
	var n int64
	if err := p.DB.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM notification WHERE is_read = 0`).Scan(&n); err != nil {
		return "", err
	}
	return strconv.FormatInt(n, 10), nil
}
