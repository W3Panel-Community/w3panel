// Package sitenames : migration des fichiers d'un site du nom de son domaine vers celui de son
// compte (docs/todo_identifiant-site.md, lot I2, G-359). Les sites créés depuis G-358 naissent
// sous le nom du compte ; ceux d'avant passent ici, un par un, sans coupure du service web.
//
// Ce qui passe : vhost, certificat actif, basic auth, fichiers du pare-feu applicatif et son
// journal d'audit (renommé : l'historique continue, décision 5), zone et dossier du cache de
// pages (contenu perdu, il se reconstruit), zone de limite de la page de connexion. PHP-FPM ne
// passe pas ici : au prochain changement de version de PHP du site (décision 7, G-358).
package sitenames

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"w3panel/internal/pagecache"
	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
	"w3panel/internal/waf"
)

// Migrator : migration des noms des sites.
type Migrator struct {
	Ops      *siteops.Ops
	Cache    *pagecache.Service
	WAF      *waf.Service
	Security *sitesecurity.Service
}

// ManualVhostError : le vhost enregistré du site cite un ancien nom en dur (vhost modifié à la
// main) ; le site reste sous ses anciens noms, à corriger dans l'éditeur de vhost.
type ManualVhostError struct{ Found string }

func (e *ManualVhostError) Error() string {
	return fmt.Sprintf("the vhost of the site names %q directly: replace it with its placeholder in the vhost editor, then run the migration again", e.Found)
}

// Pending : sites encore sous le nom de leur domaine.
func (m *Migrator) Pending(ctx context.Context) ([]*site.Site, error) {
	rows, err := m.Ops.DB.QueryContext(ctx, `SELECT id FROM site WHERE names_by_account = 0 ORDER BY domain_name`)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []*site.Site
	for _, id := range ids {
		s, err := site.Repo{DB: m.Ops.DB}.ByID(ctx, id)
		if err != nil {
			return nil, err
		}
		if s != nil {
			out = append(out, s)
		}
	}
	return out, nil
}

// Check : le site peut-il passer ? Refus si son vhost enregistré cite un ancien nom en dur.
func Check(s *site.Site) error {
	old := s.DomainName
	for _, name := range []string{
		"/etc/nginx/ssl-certificates/" + old + ".",
		"/etc/nginx/basic-auth/" + old,
		system.WAFActiveFile(old),
		vhost.CacheZoneName(old),
		vhost.LoginLimitZone(old),
	} {
		if strings.Contains(s.VhostTemplate, name) {
			return &ManualVhostError{Found: name}
		}
	}
	return nil
}

// Migrate fait passer un site sous le nom de son compte. Sans effet s'il y est déjà. En cas
// d'échec, le site reste sous ses anciens noms et sert comme avant ; la migration peut être
// relancée (chaque étape se rejoue).
func (m *Migrator) Migrate(ctx context.Context, s *site.Site) error {
	// Verrou porté par ctx : waf.Apply, plus bas, reçoit une copie du site sous son nouveau nom et
	// ne doit ni reprendre le verrou ni la recharger.
	ctx, unlockSite, err := site.Repo{DB: m.Ops.DB}.Lock(ctx, s)
	if err != nil {
		return err
	}
	defer unlockSite()
	if s.NamesByAccount {
		return nil
	}
	if err := Check(s); err != nil {
		return err
	}
	oldKey := s.DomainName
	ns := *s
	ns.NamesByAccount = true
	key := ns.FileKey()
	run := func(c system.Cmd, err error) error {
		if err != nil {
			return err
		}
		_, err = m.Ops.Run.Run(ctx, c)
		return err
	}
	// 1. Copies sous le nouveau nom, avant le vhost qui les cite : certificat, basic auth,
	// pare-feu applicatif (fichier du site, copie incluse par sync).
	if err := m.Ops.WriteCertificateFiles(ctx, &ns, key); err != nil {
		return fmt.Errorf("certificat : %w", err)
	}
	if m.Security != nil {
		if err := m.Security.RewriteBasicAuth(ctx, &ns); err != nil {
			return fmt.Errorf("authentification de base : %w", err)
		}
	}
	// Journal d'audit du pare-feu renommé (décision 5) avant que le pare-feu ne soit écrit sous le
	// nouveau nom : sa synchronisation crée sinon un journal vide au nouveau nom, et le
	// renommage, qui n'écrase rien, serait refusé (vu sur aubuntu). nginx garde l'ancien fichier
	// ouvert jusqu'au rechargement, puis ouvre le même sous son nouveau nom. Journal absent :
	// rien à faire (refus de w3panel-root).
	auditRenamed := run(system.Move(system.WAFAuditLog(oldKey), system.WAFAuditLog(key), system.AsRoot)) == nil
	wafOn := false
	if m.WAF != nil {
		st, err := m.WAF.Get(ctx, s.ID)
		if err != nil {
			return fmt.Errorf("pare-feu applicatif : %w", err)
		}
		if st.Mode != waf.ModeOff {
			wafOn = true
			if err := m.WAF.Apply(ctx, &ns, st); err != nil {
				return fmt.Errorf("pare-feu applicatif : %w", err)
			}
		}
	}
	// Verrou de nginx seulement pour la bascule (zones, vhost) : le script du pare-feu applicatif
	// (sync, étapes 1 et 5) prend le même verrou, et attendrait jusqu'à son délai (vu sur adebian).
	lctx, unlock, err := system.LockNginx(ctx)
	if err != nil {
		return err
	}
	locked := true
	release := func() {
		if locked {
			unlock()
			locked = false
		}
	}
	defer release()
	base := ctx
	ctx = lctx
	// 2. Zone du cache sous le nouveau nom déclarée à côté de l'ancienne (domaine « - »).
	var zone *rootop.CacheZone
	if m.Cache != nil {
		zones, err := m.Cache.Zones(ctx)
		if err != nil {
			return fmt.Errorf("cache de pages : %w", err)
		}
		for _, z := range zones {
			if z.Key == oldKey {
				// Proxy : la zone d'un reverse proxy tenu par un module reste une zone de proxy.
				zone = &rootop.CacheZone{Key: key, Domain: "-", SizeMiB: z.SizeMiB, Token: z.Token, Proxy: z.Proxy}
			}
		}
		if zone != nil {
			if err := m.Cache.SyncZonesWith(ctx, *zone); err != nil {
				return fmt.Errorf("cache de pages : %w", err)
			}
		}
	}
	undo := func(cause error) error {
		undoCtx, cancel := system.UndoContext(ctx)
		defer cancel()
		var errs []error
		if zone != nil {
			errs = append(errs, m.Cache.SyncZones(undoCtx))
		}
		return errors.Join(append([]error{cause}, errs...)...)
	}
	// 3. Vhost : nouveau fichier, ancien retiré, nginx -t, rechargement (retour arrière inclus).
	vs, err := m.Ops.VhostSite(ctx, &ns)
	if err != nil {
		return undo(err)
	}
	if err := m.Ops.RenameVhost(ctx, &ns, vs, oldKey); err != nil {
		return undo(fmt.Errorf("vhost : %w", err))
	}
	// 4. Site marqué : tout le code suit désormais le nouveau nom.
	if _, err := m.Ops.DB.ExecContext(ctx, `UPDATE site SET names_by_account = 1 WHERE id = ?`, s.ID); err != nil {
		return fmt.Errorf("base : %w", err)
	}
	s.NamesByAccount = true
	// 5. Zones du cache depuis la base (l'ancienne part avec son dossier), puis anciens fichiers,
	// verrou de nginx rendu (sync du pare-feu applicatif).
	var errs []error
	if zone != nil {
		errs = append(errs, m.Cache.SyncZones(ctx))
	}
	release()
	ctx = base
	for _, f := range []string{"/etc/nginx/ssl-certificates/" + oldKey + ".crt", "/etc/nginx/ssl-certificates/" + oldKey + ".key",
		"/etc/nginx/basic-auth/" + oldKey, system.WAFSiteFile(oldKey)} {
		errs = append(errs, run(system.Remove(f, false, system.AsRoot)))
	}
	if wafOn {
		_, err := m.Ops.Run.Run(ctx, system.NginxModulesSync())
		errs = append(errs, err)
	}
	errs = append(errs, run(system.Remove(system.WAFActiveFile(oldKey), false, system.AsRoot)))
	// Journal recréé vide sous l'ancien nom par la synchronisation (le vrai est passé sous le
	// nouveau) : retiré. Renommage refusé : l'ancien journal garde l'historique, il reste.
	if auditRenamed {
		errs = append(errs, run(system.Remove(system.WAFAuditLog(oldKey), false, system.AsRoot)))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("site migré, anciens fichiers à retirer à la main : %w", err)
	}
	return nil
}

// PrimaryChanged : suites d'un changement de domaine principal (lot P1, G-361) : réglages du
// contrôleur du cache de pages (nom du site) et table des jetons de purge (indexée par le
// domaine) réécrits. Sans cache de pages : rien. Le certificat est mis à jour par l'appelant
// (certs.Manager.AliasesChanged, en arrière-plan dans le panneau et l'API).
func PrimaryChanged(ctx context.Context, cache *pagecache.Service, s *site.Site) error {
	if cache == nil {
		return nil
	}
	set, err := cache.Get(ctx, s.ID)
	if err != nil || set == nil {
		return err
	}
	if err := cache.WriteFiles(ctx, s, set); err != nil {
		return err
	}
	if !set.Enabled {
		return nil
	}
	return cache.SyncZones(ctx)
}
