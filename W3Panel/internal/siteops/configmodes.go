package siteops

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"w3panel/internal/cronjobs"
	"w3panel/internal/customdomain"
	"w3panel/internal/site"
	"w3panel/internal/system"
)

// ApplyConfigModes repose les droits des vhosts, des pools et des tâches cron des sites, et du vhost
// du domaine du panneau : 0640 root:wpanel (SEC-07 de l'audit du 3 déc. 2026, SEC2-06). Les fichiers écrits avant cette
// version étaient en 0644, lisibles par tout compte du serveur ; w3panel-root ne change que le
// mode et le groupe, jamais le contenu. Lancé par w3panel-setup à chaque mise à jour
// (« wpanelctl config:permissions:apply »). Renvoie les fichiers traités ; un fichier absent est
// sauté, une erreur n'arrête pas les autres (la première est rendue).
func (o *Ops) ApplyConfigModes(ctx context.Context) ([]string, error) {
	rows, err := o.DB.QueryContext(ctx, `SELECT s.domain_name, s.user, s.names_by_account, s.fpm_by_account, p.php_version
		FROM site s LEFT JOIN php_settings p ON p.site_id = s.id ORDER BY s.domain_name`)
	if err != nil {
		return nil, err
	}
	paths := []string{customdomain.DefaultVhost}
	for rows.Next() {
		var st site.Site
		var version sql.NullString
		if err := rows.Scan(&st.DomainName, &st.User, &st.NamesByAccount, &st.FPMByAccount, &version); err != nil {
			rows.Close()
			return nil, err
		}
		paths = append(paths, o.VhostFile(st.FileKey()), filepath.Join(o.cronDir(), st.User))
		if version.Valid && version.String != "" {
			paths = append(paths, o.PoolPath(version.String, st.FPMKey()))
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var done []string
	var first error
	for _, p := range paths {
		if _, err := os.Lstat(p); err != nil {
			continue // absent (site sans PHP, pool d'une version retirée) : rien à reposer
		}
		c, err := system.FilePerm(p)
		if err == nil {
			_, err = o.Run.Run(ctx, c)
		}
		if err != nil {
			if first == nil {
				first = fmt.Errorf("%s : %w", p, err)
			}
			continue
		}
		done = append(done, p)
	}
	return done, first
}

// cronDir : dossier des tâches cron des sites (Ops.CronDir pour les tests).
func (o *Ops) cronDir() string {
	if o.CronDir != "" {
		return o.CronDir
	}
	return cronjobs.CronDir
}
