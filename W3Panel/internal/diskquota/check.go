package diskquota

// Relevé des quotas de disque des sites (lot Q3 de docs/todo_quotas-disque.md, G-303) :
// « wpanelctl quota:check », toutes les 5 minutes (cron, compte wpanel). Avec quotas actifs :
// usage de chaque site lu par « w3panel-root quota report » (repquota, instantané), gardé
// dans w3panel_site_disk_quota (bandeau de la page du site et du tableau de bord du client)
// et dans w3panel_site_disk_usage (graphiques, à la place du du quotidien) ; notification à
// l'administrateur quand un site monte d'un niveau : 90 % du seuil, seuil dépassé (fin de la
// marge datée), plein. Quotas inactifs : table vidée, rien d'autre.

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/sitemetrics"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Niveaux d'un site.
const (
	LevelOK   = 0 // sous 90 % du seuil, ou illimité
	LevelNear = 1 // 90 % du seuil ou plus
	LevelOver = 2 // seuil dépassé, marge de 7 jours en cours
	LevelFull = 3 // limite dure atteinte ou marge écoulée : écriture refusée
)

// Usage : usage du compte d'un site (Kio).
type Usage struct {
	User                      string
	UsedKiB, SoftKiB, HardKiB int64
	GraceUntil                time.Time // zéro : pas de marge en cours
}

// ParseReport lit la sortie de « w3panel-root quota report » ; active faux pour
// « inactive ». Lignes mal formées ignorées.
func ParseReport(out string) (active bool, usages []Usage) {
	if strings.TrimSpace(out) == "inactive" {
		return false, nil
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) != 5 {
			continue
		}
		var n [4]int64
		ok := true
		for i := range n {
			v, err := strconv.ParseInt(f[i+1], 10, 64)
			if err != nil || v < 0 {
				ok = false
				break
			}
			n[i] = v
		}
		if !ok {
			continue
		}
		u := Usage{User: f[0], UsedKiB: n[0], SoftKiB: n[1], HardKiB: n[2]}
		if n[3] > 0 {
			u.GraceUntil = time.Unix(n[3], 0).UTC()
		}
		usages = append(usages, u)
	}
	return true, usages
}

// Level : niveau d'un usage à l'instant now.
func Level(u Usage, now time.Time) int {
	switch {
	case u.HardKiB > 0 && u.UsedKiB >= u.HardKiB:
		return LevelFull
	case u.SoftKiB > 0 && u.UsedKiB > u.SoftKiB:
		if !u.GraceUntil.IsZero() && !now.Before(u.GraceUntil) {
			return LevelFull
		}
		return LevelOver
	case u.SoftKiB > 0 && u.UsedKiB*10 >= u.SoftKiB*9:
		return LevelNear
	}
	return LevelOK
}

// Checker : relevé périodique.
type Checker struct {
	DB  *store.DB
	Run system.Runner
	Now func() time.Time
}

// CheckReport : bilan d'un relevé.
type CheckReport struct {
	Active   bool
	Sites    int      // sites relevés
	Notified []string // domaines notifiés
}

// Check fait un relevé.
func (c *Checker) Check(ctx context.Context) (CheckReport, error) {
	var rep CheckReport
	if c.Run == nil {
		return rep, errNoRunner
	}
	res, err := c.Run.Run(ctx, system.QuotaReport())
	if err != nil {
		return rep, err
	}
	active, usages := ParseReport(string(res.Stdout))
	rep.Active = active
	if !active {
		_, err := c.DB.ExecContext(ctx, `DELETE FROM w3panel_site_disk_quota`)
		return rep, err
	}
	sites := map[string]struct {
		id     int64
		domain string
	}{}
	rows, err := c.DB.QueryContext(ctx, `SELECT id, user, domain_name FROM site`)
	if err != nil {
		return rep, err
	}
	for rows.Next() {
		var id int64
		var user, domain string
		if err := rows.Scan(&id, &user, &domain); err != nil {
			rows.Close()
			return rep, err
		}
		sites[user] = struct {
			id     int64
			domain string
		}{id, domain}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return rep, err
	}
	// PERF-05 : niveaux d'alerte lus en une requête, relevé écrit dans une seule transaction
	// (une validation par relevé au lieu de deux par site), notifications après la validation.
	alertedLevels := map[int64]int{}
	rows, err = c.DB.QueryContext(ctx, `SELECT site_id, alerted_level FROM w3panel_site_disk_quota`)
	if err != nil {
		return rep, err
	}
	for rows.Next() {
		var id int64
		var level int
		if err := rows.Scan(&id, &level); err != nil {
			rows.Close()
			return rep, err
		}
		alertedLevels[id] = level
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return rep, err
	}
	now := c.Now().UTC()
	ts := store.FormatTime(now)
	type pending struct {
		domain string
		usage  Usage
		level  int
	}
	var seen []string
	var toNotify []pending
	err = c.DB.InTx(ctx, func(tx *sql.Tx) error {
		// Site supprimé depuis la lecture : rien n'est écrit pour lui (sa clé étrangère ferait
		// échouer tout le relevé).
		quota, err := tx.PrepareContext(ctx, `INSERT INTO w3panel_site_disk_quota (site_id, used_kib, soft_kib, hard_kib, grace_until, level, alerted_level, updated_at)
			SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM site WHERE id = ?1) ON CONFLICT (site_id) DO UPDATE SET used_kib = excluded.used_kib, soft_kib = excluded.soft_kib,
			hard_kib = excluded.hard_kib, grace_until = excluded.grace_until, level = excluded.level, alerted_level = excluded.alerted_level, updated_at = excluded.updated_at`)
		if err != nil {
			return err
		}
		defer quota.Close()
		disk, err := tx.PrepareContext(ctx, `INSERT INTO w3panel_site_disk_usage (site_id, created_at, value) SELECT ?, ?, ? WHERE EXISTS (SELECT 1 FROM site WHERE id = ?1)`)
		if err != nil {
			return err
		}
		defer disk.Close()
		for _, u := range usages {
			s, ok := sites[u.User]
			if !ok {
				continue
			}
			level := Level(u, now)
			alerted := alertedLevels[s.id]
			notifyNow := level > alerted
			var grace any
			if !u.GraceUntil.IsZero() {
				grace = store.FormatTime(u.GraceUntil)
			}
			if _, err := quota.ExecContext(ctx, s.id, u.UsedKiB, u.SoftKiB, u.HardKiB, grace, level, level, ts); err != nil {
				return err
			}
			if _, err := disk.ExecContext(ctx, s.id, ts, u.UsedKiB*1024); err != nil {
				return err
			}
			if notifyNow {
				toNotify = append(toNotify, pending{s.domain, u, level})
			}
			seen = append(seen, strconv.FormatInt(s.id, 10))
			rep.Sites++
		}
		// Sites absents du relevé (aucun fichier à leur compte) : plus d'état gardé.
		q := `DELETE FROM w3panel_site_disk_quota`
		if len(seen) > 0 {
			q += ` WHERE site_id NOT IN (` + strings.Join(seen, ",") + `)`
		}
		_, err = tx.ExecContext(ctx, q)
		return err
	})
	if err != nil {
		rep.Sites = 0
		return rep, err
	}
	for _, p := range toNotify {
		sev, subject, message := alertText(p.domain, p.usage, p.level)
		// Changement de niveau, gardé par la table des quotas : jamais dédoublonné (G-411).
		if _, err := notify.AddTransition(ctx, c.DB, sev, subject, message, now); err != nil {
			return rep, err
		}
		rep.Notified = append(rep.Notified, p.domain)
	}
	return rep, nil
}

// alertText : gravité, sujet et message de la notification d'un niveau.
func alertText(domain string, u Usage, level int) (int, string, string) {
	used, soft, hard := sitemetrics.HumanBytes(u.UsedKiB*1024), sitemetrics.HumanBytes(u.SoftKiB*1024), sitemetrics.HumanBytes(u.HardKiB*1024)
	switch level {
	case LevelNear:
		return notify.SeverityWarning, "Disk space of " + domain + " at 90 % of its limit",
			fmt.Sprintf("%s uses %s of its %s disk limit.", domain, used, soft)
	case LevelOver:
		return notify.SeverityWarning, "Disk limit exceeded by " + domain,
			fmt.Sprintf("%s uses %s for a disk limit of %s. Its writes will be refused from %s UTC unless it goes back under its limit, and at once above %s.",
				domain, used, soft, u.GraceUntil.Format("2006-01-02 15:04"), hard)
	}
	return notify.SeverityCritical, "Disk full for " + domain,
		fmt.Sprintf("%s uses %s (limit %s, hard limit %s): its writes are refused (uploads, updates, caches, sessions).", domain, used, soft, hard)
}

// SiteState : état gardé du quota d'un site (bandeau).
type SiteState struct {
	Level                     int
	UsedKiB, SoftKiB, HardKiB int64
	GraceUntil                time.Time
}

// SiteStates : état des sites donnés au niveau LevelOver ou plus (bandeau « disque plein »),
// par identifiant ; rien quand les quotas sont inactifs (table vide).
func SiteStates(ctx context.Context, db *store.DB, ids []int64) (map[int64]SiteState, error) {
	out := map[int64]SiteState{}
	if len(ids) == 0 {
		return out, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := db.QueryContext(ctx, `SELECT site_id, level, used_kib, soft_kib, hard_kib, COALESCE(grace_until, '') FROM w3panel_site_disk_quota
		WHERE level >= ? AND site_id IN (`+ph+`)`, append([]any{LevelOver}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var s SiteState
		var grace string
		if err := rows.Scan(&id, &s.Level, &s.UsedKiB, &s.SoftKiB, &s.HardKiB, &grace); err != nil {
			return nil, err
		}
		if grace != "" {
			s.GraceUntil, _ = store.ParseTime(grace)
		}
		out[id] = s
	}
	return out, rows.Err()
}
