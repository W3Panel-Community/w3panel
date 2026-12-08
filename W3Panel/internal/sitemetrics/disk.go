package sitemetrics

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/store"
	"w3panel/internal/system"
)

// DiskCollector mesure chaque jour la place occupée par le dossier de chaque site (G-068).
// Il tourne dans « w3panel metrics site-disk » (cron, compte wpanel), jamais dans
// w3paneld, qui n'a ni sudo ni droit de lecture sur les dossiers des sites.
type DiskCollector struct {
	DB  *store.DB
	Run system.Runner
	Now func() time.Time
	Log *slog.Logger
}

// DiskReport : bilan d'une mesure (sites mesurés, comptes en échec).
type DiskReport struct {
	Measured int
	Failed   []string
}

// logger renvoie le journal (journal par défaut sinon).
func (c *DiskCollector) logger() *slog.Logger {
	if c.Log == nil {
		return slog.Default()
	}
	return c.Log
}

// Collect mesure tous les sites, l'un après l'autre (du est coûteux en lectures disque).
// L'échec d'un site est journalisé et n'arrête pas les suivants.
func (c *DiskCollector) Collect(ctx context.Context) (DiskReport, error) {
	var rep DiskReport
	type siteRow struct {
		id   int64
		user string
	}
	rows, err := c.DB.QueryContext(ctx, `SELECT id, user FROM site ORDER BY id`)
	if err != nil {
		return rep, err
	}
	var sites []siteRow
	for rows.Next() {
		var s siteRow
		if err := rows.Scan(&s.id, &s.user); err != nil {
			rows.Close()
			return rep, err
		}
		sites = append(sites, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return rep, err
	}
	for _, s := range sites {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
		bytes, err := c.measure(ctx, s.user)
		if err == nil {
			// Site supprimé pendant la mesure : rien n'est écrit (clé étrangère).
			_, err = c.DB.ExecContext(ctx, `INSERT INTO w3panel_site_disk_usage (site_id, created_at, value)
				SELECT ?, ?, ? WHERE EXISTS (SELECT 1 FROM site WHERE id = ?)`, s.id, store.FormatTime(c.Now()), bytes, s.id)
		}
		if err != nil {
			c.logger().Warn("mesure du disque d'un site", "compte", s.user, "erreur", err)
			rep.Failed = append(rep.Failed, s.user)
			continue
		}
		rep.Measured++
	}
	return rep, nil
}

// measure lance du sous l'identité du site et renvoie la taille en octets.
func (c *DiskCollector) measure(ctx context.Context, user string) (int64, error) {
	cmd, err := system.SiteDiskUsage(user)
	if err != nil {
		return 0, err
	}
	res, err := c.Run.Run(ctx, cmd)
	if err != nil {
		return 0, err
	}
	return ParseDu(res.Stdout, "/home/"+user)
}

// ParseDu lit la sortie de « du -s -B1 -- <dossier> » : une ligne « <octets>\t<dossier> ».
// Le dossier doit être celui demandé (sortie inattendue refusée).
func ParseDu(out []byte, dir string) (int64, error) {
	line := strings.TrimRight(string(out), "\n")
	if strings.Contains(line, "\n") {
		return 0, errors.New("du : plusieurs lignes")
	}
	size, path, ok := strings.Cut(line, "\t")
	if !ok || path != dir {
		return 0, fmt.Errorf("du : sortie inattendue")
	}
	n, err := strconv.ParseInt(size, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("du : taille %q invalide", size)
	}
	return n, nil
}
