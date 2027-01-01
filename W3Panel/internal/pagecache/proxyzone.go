package pagecache

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/store"
)

// Zone de cache d'un reverse proxy dont le vhost est tenu par un module (todo_advanced-proxy.md,
// lot P3, G-483 ; table w3panel_site_proxy_cache, migration 49).
//
// Elle est déclarée avec les zones du cache de pages, par la même commande de root (Zones,
// SyncZones) : même nom, même dossier, même forme de clé, donc même purge. La ligne du site est
// écrite par internal/siteproxy dans la transaction qui enregistre son vhost ; ce paquet ne fait
// que la lire et la ranger. Un reverse proxy n'a pas de cache de pages : un site a une zone de
// l'une ou de l'autre sorte, jamais les deux.

// ProxyZone : zone de cache d'un reverse proxy. SizeMiB : 0 pour la taille par défaut du serveur
// (DefaultSize), qu'elle suit alors quand l'administrateur la change.
type ProxyZone struct{ SizeMiB int }

// ProxyZoneOf : zone enregistrée du site ; nil s'il n'en a pas.
func ProxyZoneOf(ctx context.Context, db *store.DB, siteID int64) (*ProxyZone, error) {
	var size sql.NullInt64
	err := db.QueryRowContext(ctx, `SELECT size_mib FROM w3panel_site_proxy_cache WHERE site_id = ?`, siteID).Scan(&size)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	z := &ProxyZone{}
	if size.Valid && ValidSize(int(size.Int64)) {
		z.SizeMiB = int(size.Int64)
	}
	return z, nil
}

// SetProxyZone enregistre la zone du site (z nil : la retire), dans la transaction du changement
// de vhost.
func SetProxyZone(ctx context.Context, tx execer, siteID int64, z *ProxyZone, now time.Time) error {
	if z == nil {
		_, err := tx.ExecContext(ctx, `DELETE FROM w3panel_site_proxy_cache WHERE site_id = ?`, siteID)
		return err
	}
	var size any
	if z.SizeMiB != 0 {
		size = z.SizeMiB
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO w3panel_site_proxy_cache (site_id, size_mib, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (site_id) DO UPDATE SET size_mib = excluded.size_mib, updated_at = excluded.updated_at`, siteID, size, store.FormatTime(now))
	return err
}

// ProxyCacheZone : zone de nginx d'un reverse proxy, pour la taille demandée (0 : celle par
// défaut). Elle se passe à SyncZonesWith avant que la ligne du site soit enregistrée : la zone
// doit exister avant le vhost qui la cite.
func (s *Service) ProxyCacheZone(ctx context.Context, st *site.Site, sizeMiB int) (rootop.CacheZone, error) {
	if sizeMiB == 0 {
		def, err := s.DefaultSize(ctx)
		if err != nil {
			return rootop.CacheZone{}, err
		}
		sizeMiB = def
	}
	return rootop.CacheZone{Key: st.FileKey(), Domain: "-", SizeMiB: sizeMiB, Proxy: true}, nil
}

// proxyZones : zone de chaque reverse proxy qui a un cache, dans l'ordre des domaines.
func (s *Service) proxyZones(ctx context.Context, def int) ([]rootop.CacheZone, error) {
	rows, err := s.Ops.DB.QueryContext(ctx, `SELECT CASE WHEN s.names_by_account THEN s.user ELSE s.domain_name END, c.size_mib
		FROM w3panel_site_proxy_cache c JOIN site s ON s.id = c.site_id ORDER BY s.domain_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []rootop.CacheZone
	for rows.Next() {
		z := rootop.CacheZone{Domain: "-", SizeMiB: def, Proxy: true}
		var size sql.NullInt64
		if err := rows.Scan(&z.Key, &size); err != nil {
			return nil, err
		}
		if size.Valid && ValidSize(int(size.Int64)) {
			z.SizeMiB = int(size.Int64)
		}
		out = append(out, z)
	}
	return out, rows.Err()
}

// mergeZones : zones de la base, où une zone de extra remplace celle de même clé (taille d'une
// zone qui change avant que la base le dise) ; les autres zones de extra suivent.
func mergeZones(zones, extra []rootop.CacheZone) []rootop.CacheZone {
	at := map[string]int{}
	for i, z := range zones {
		at[z.Key] = i
	}
	for _, z := range extra {
		if i, ok := at[z.Key]; ok {
			zones[i] = z
			continue
		}
		at[z.Key] = len(zones)
		zones = append(zones, z)
	}
	return zones
}
