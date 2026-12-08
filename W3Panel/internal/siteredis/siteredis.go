// Package siteredis : Redis propre à un site (décision G-083, audit AM-12).
//
// Le Redis commun (redis-server, 127.0.0.1:6379, sans mot de passe) était joignable par tous
// les comptes de la machine : un site lisait et modifiait les données Redis des autres (cache
// objet, sessions). Chaque site peut maintenant avoir son instance : unité systemd
// w3panel-redis@<compte> (packaging/systemd/w3panel-redis@.service), lancée sous le
// compte du site, sans port TCP, joignable seulement par le socket
// /run/w3panel-redis/<compte>/redis.sock (dossier 0750 et socket 0770 du compte et du
// groupe du site). Sans persistance (cache) : les données sont perdues à l'arrêt.
//
// La table w3panel_site_redis dit quels sites l'ont activée et la limite appliquée ; elle
// est écrite dans /etc/w3panel/redis/<compte>.conf (MAXMEMORY, lu par l'unité). La limite
// est fixée par l'administrateur seul (G-089) : maximum par défaut (réglage ConfigDefaultKey),
// ou valeur propre au site (table w3panel_site_redis_limit) ; l'utilisateur du site ne fait
// qu'activer ou désactiver.
package siteredis

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Chemins et bornes.
const (
	ConfDir    = "/etc/w3panel/redis"
	RuntimeDir = "/run/w3panel-redis"
	SharedUnit = "redis-server" // Redis commun de la distribution
	DefaultMB  = 64
	MinMB      = 16
	MaxMB      = 1024
	// ConfigDefaultKey : maximum par défaut de tous les sites (table config ; absent : DefaultMB).
	ConfigDefaultKey = "redis_default_max_memory_mb"
)

// Unit : nom de l'unité systemd de l'instance d'un compte.
func Unit(user string) string { return "w3panel-redis@" + user }

// UnitFile : nom complet de l'unité (unité propre au site, todo_sites-autonomes.md).
func UnitFile(user string) string { return Unit(user) + ".service" }

// Socket : chemin du socket de l'instance d'un compte.
func Socket(user string) string { return RuntimeDir + "/" + user + "/redis.sock" }

// ConfFile : fichier de réglages de l'instance d'un compte.
func ConfFile(user string) string { return ConfDir + "/" + user + ".conf" }

// Settings : réglages enregistrés d'un site.
type Settings struct {
	Enabled     bool
	MaxMemoryMB int
}

// Service : instances Redis des sites.
type Service struct {
	DB  *store.DB
	Run system.Runner
	Now func() time.Time
}

// ErrMaxMemory : limite mémoire hors des bornes (MinMB à MaxMB).
var ErrMaxMemory = fmt.Errorf("the memory limit must be between %d and %d MB", MinMB, MaxMB)

// Get renvoie les réglages d'un site (désactivé, DefaultMB, s'il n'a pas de ligne).
func (s *Service) Get(ctx context.Context, siteID int64) (Settings, error) {
	st := Settings{MaxMemoryMB: DefaultMB}
	err := s.DB.QueryRowContext(ctx, `SELECT max_memory_mb FROM w3panel_site_redis WHERE site_id = ?`, siteID).Scan(&st.MaxMemoryMB)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	st.Enabled = true
	return st, nil
}

// Running : vrai si l'unité est active (systemctl is-active, sans sudo).
func (s *Service) Running(ctx context.Context, unit string) bool {
	c, err := system.ServiceIsActive(unit)
	if err != nil || s.Run == nil { // sans exécuteur (pages rendues dans les tests) : inconnu
		return false
	}
	res, err := s.Run.Run(ctx, c)
	return err == nil && strings.TrimSpace(string(res.Stdout)) == "active"
}

// Enable active l'instance d'un site avec sa limite (Limit), ou la met à jour si la limite a
// changé (relancée, cache perdu ; rien n'est relancé si elle tourne déjà avec cette limite).
func (s *Service) Enable(ctx context.Context, st *site.Site) error {
	mb, _, err := s.Limit(ctx, st.ID)
	if err != nil {
		return err
	}
	return s.apply(ctx, st, mb)
}

// apply : fichier de réglages écrit, puis unité activée et lancée (première activation) ou
// relancée (changement de limite). Enregistré en base seulement après succès ; une première
// activation qui échoue est défaite (unité arrêtée, fichier retiré).
func (s *Service) apply(ctx context.Context, st *site.Site, maxMB int) error {
	if maxMB < MinMB || maxMB > MaxMB {
		return ErrMaxMemory
	}
	cur, err := s.Get(ctx, st.ID)
	if err != nil {
		return err
	}
	if cur.Enabled && cur.MaxMemoryMB == maxMB && s.Running(ctx, Unit(st.User)) {
		return nil
	}
	if err := system.WriteFile(ctx, s.Run, system.File{Path: ConfFile(st.User), Content: system.EchoContent(fmt.Sprintf("MAXMEMORY=%dmb", maxMB)),
		Mode: "644", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
		return err
	}
	// Unité propre au site (todo_sites-autonomes.md), écrite avant l'activation.
	if err := s.do(ctx)(system.SiteUnitWrite(UnitFile(st.User))); err != nil {
		if !cur.Enabled {
			s.teardown(ctx, st.User)
		}
		return err
	}
	start := system.ServiceEnableNow
	if cur.Enabled {
		start = system.ServiceRestart
	}
	if err := s.do(ctx)(start(Unit(st.User))); err != nil {
		if !cur.Enabled {
			s.teardown(ctx, st.User)
		}
		return err
	}
	now := store.FormatTime(s.now())
	_, err = s.DB.ExecContext(ctx, `INSERT INTO w3panel_site_redis (site_id, created_at, updated_at, max_memory_mb) VALUES (?, ?, ?, ?)
		ON CONFLICT (site_id) DO UPDATE SET max_memory_mb = excluded.max_memory_mb, updated_at = excluded.updated_at`, st.ID, now, now, maxMB)
	return err
}

// DefaultLimit : maximum par défaut de tous les sites (DefaultMB si non réglé ou illisible).
func (s *Service) DefaultLimit(ctx context.Context) (int, error) {
	var v string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, ConfigDefaultKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultMB, nil
	}
	if err != nil {
		return DefaultMB, err
	}
	if n, cerr := strconv.Atoi(strings.TrimSpace(v)); cerr == nil && n >= MinMB && n <= MaxMB {
		return n, nil
	}
	return DefaultMB, nil
}

// Limit : limite du site (custom : valeur propre fixée par l'administrateur, sinon maximum par
// défaut).
func (s *Service) Limit(ctx context.Context, siteID int64) (mb int, custom bool, err error) {
	err = s.DB.QueryRowContext(ctx, `SELECT max_memory_mb FROM w3panel_site_redis_limit WHERE site_id = ?`, siteID).Scan(&mb)
	if err == nil {
		return mb, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	mb, err = s.DefaultLimit(ctx)
	return mb, false, err
}

// SetDefaultLimit enregistre le maximum par défaut et l'applique aussitôt aux sites qui ont
// activé Redis et suivent le défaut (instances relancées, cache perdu ; G-089). Un échec sur un
// site n'arrête pas les autres : erreurs réunies. Renvoie le nombre d'instances mises à jour.
func (s *Service) SetDefaultLimit(ctx context.Context, mb int) (int, error) {
	if mb < MinMB || mb > MaxMB {
		return 0, ErrMaxMemory
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, ConfigDefaultKey, strconv.Itoa(mb)); err != nil {
		return 0, err
	}
	rows, err := s.Sites(ctx)
	if err != nil {
		return 0, err
	}
	var errs []error
	updated := 0
	for _, r := range rows {
		if !r.Enabled || r.Custom || r.Applied == mb {
			continue
		}
		st := &site.Site{ID: r.SiteID, User: r.User, DomainName: r.Domain}
		if err := s.apply(ctx, st, mb); err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", r.Domain, err))
			continue
		}
		updated++
	}
	return updated, errors.Join(errs...)
}

// SetSiteLimit fixe la limite propre d'un site (mb = 0 : retour au maximum par défaut) et
// l'applique aussitôt si Redis y est activé (instance relancée).
func (s *Service) SetSiteLimit(ctx context.Context, st *site.Site, mb int) error {
	if mb != 0 && (mb < MinMB || mb > MaxMB) {
		return ErrMaxMemory
	}
	var err error
	if mb == 0 {
		_, err = s.DB.ExecContext(ctx, `DELETE FROM w3panel_site_redis_limit WHERE site_id = ?`, st.ID)
	} else {
		_, err = s.DB.ExecContext(ctx, `INSERT INTO w3panel_site_redis_limit (site_id, updated_at, max_memory_mb) VALUES (?, ?, ?)
			ON CONFLICT (site_id) DO UPDATE SET max_memory_mb = excluded.max_memory_mb, updated_at = excluded.updated_at`, st.ID, store.FormatTime(s.now()), mb)
	}
	if err != nil {
		return err
	}
	cur, err := s.Get(ctx, st.ID)
	if err != nil || !cur.Enabled {
		return err
	}
	return s.Enable(ctx, st)
}

// SiteRow : un site et son Redis, pour la page d'administration.
type SiteRow struct {
	SiteID       int64
	Domain, User string
	Enabled      bool
	Applied      int  // limite de l'instance activée (0 si désactivée)
	Limit        int  // limite du site (propre ou défaut)
	Custom       bool // limite propre au site
}

// Sites : tous les sites, triés par domaine, avec l'état de leur Redis et leur limite.
func (s *Service) Sites(ctx context.Context) ([]SiteRow, error) {
	def, err := s.DefaultLimit(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT s.id, s.domain_name, s.user, r.max_memory_mb, l.max_memory_mb FROM site s
		LEFT JOIN w3panel_site_redis r ON r.site_id = s.id LEFT JOIN w3panel_site_redis_limit l ON l.site_id = s.id ORDER BY s.domain_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteRow
	for rows.Next() {
		var r SiteRow
		var applied, custom sql.NullInt64
		if err := rows.Scan(&r.SiteID, &r.Domain, &r.User, &applied, &custom); err != nil {
			return nil, err
		}
		r.Enabled, r.Applied = applied.Valid, int(applied.Int64)
		r.Limit, r.Custom = def, custom.Valid
		if custom.Valid {
			r.Limit = int(custom.Int64)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Disable arrête l'instance d'un site, la retire du démarrage et efface ses réglages.
func (s *Service) Disable(ctx context.Context, st *site.Site) error {
	if err := s.Teardown(ctx, st.User); err != nil {
		return err
	}
	_, err := s.DB.ExecContext(ctx, `DELETE FROM w3panel_site_redis WHERE site_id = ?`, st.ID)
	return err
}

// Teardown arrête l'instance d'un compte et retire son fichier de réglages (rejouable :
// instance absente ou déjà arrêtée sans erreur). Utilisé aussi à la suppression du site,
// avant celle du compte.
func (s *Service) Teardown(ctx context.Context, user string) error {
	if err := s.do(ctx)(system.ServiceDisableNow(Unit(user))); err != nil {
		return err
	}
	if err := s.do(ctx)(system.SiteUnitRemove(UnitFile(user))); err != nil {
		return err
	}
	return s.do(ctx)(system.Remove(ConfFile(user), false, system.AsRoot))
}

// SyncUnits écrit l'unité propre au site de chaque Redis activé (todo_sites-autonomes.md), à la
// mise à jour (w3panel-setup, wpanelctl site:redis:sync) : jusque-là, ces Redis tournaient
// sur le modèle du paquet et s'arrêtaient avec lui. Ni arrêt ni relance (w3panel-root repointe
// seulement le lien d'activation) ; rejouable. Un échec n'arrête pas les autres sites.
func (s *Service) SyncUnits(ctx context.Context) (written []string, err error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT s.user FROM w3panel_site_redis r JOIN site s ON s.id = r.site_id ORDER BY s.user`)
	if err != nil {
		return nil, err
	}
	var users []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			rows.Close()
			return nil, err
		}
		users = append(users, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var errs []error
	for _, u := range users {
		if err := s.do(ctx)(system.SiteUnitWrite(UnitFile(u))); err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", u, err))
			continue
		}
		written = append(written, u)
	}
	return written, errors.Join(errs...)
}

// teardown : Teardown sans erreur (défaire une activation manquée).
func (s *Service) teardown(ctx context.Context, user string) { _ = s.Teardown(ctx, user) }

// do : s.do(ctx)(system.X(…)) lance une commande construite (erreur de construction comprise).
func (s *Service) do(ctx context.Context) func(system.Cmd, error) error {
	return func(c system.Cmd, err error) error {
		if err != nil {
			return err
		}
		_, err = s.Run.Run(ctx, c)
		return err
	}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// StopShared arrête le Redis commun de la distribution et le retire du démarrage (systemctl
// disable --now redis-server ; G-119) : à faire une fois les sites passés à leur propre Redis.
// Les sites qui s'en servent encore perdent leur cache et leurs sessions Redis.
func (s *Service) StopShared(ctx context.Context) error {
	c, err := system.ServiceDisableNow(SharedUnit)
	if err != nil {
		return err
	}
	_, err = s.Run.Run(ctx, c)
	return err
}
