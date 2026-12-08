package waf

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Réglages globaux du pare-feu (lot W5, G-104), table config :
//   - niveau de paranoïa et seuils d'anomalie de CRS, écrits dans
//     /etc/nginx/modsecurity/settings.conf (inclus par les règles communes) ;
//   - mode des nouveaux sites (Off ou Detection only, jamais Blocking d'office).
// Valeurs absentes ou invalides : valeurs par défaut de CRS, Off. Les droits des gestionnaires
// de sites ont été retirés (G-115) : réglages réservés à l'administrateur.

// Clés de la table config.
const (
	ConfigParanoiaKey    = "waf_paranoia_level"
	ConfigInboundKey     = "waf_inbound_threshold"
	ConfigOutboundKey    = "waf_outbound_threshold"
	ConfigDefaultModeKey = "waf_default_mode"
)

// SettingsFile : réglages globaux lus par les règles (posé par w3panel-nginx-modules depuis
// le modèle du paquet s'il manque, réécrit ensuite par le panneau).
const SettingsFile = "/etc/nginx/modsecurity/settings.conf"

// Valeurs proposées (listes fermées).
var (
	ParanoiaChoices = []int{1, 2, 3, 4}
	InboundChoices  = []int{5, 7, 10, 15, 20, 25, 50, 100}
	OutboundChoices = []int{4, 5, 7, 10, 15, 20, 25, 50, 100}
)

// Global : réglages globaux.
type Global struct {
	Paranoia, Inbound, Outbound int
	DefaultMode                 Mode // ModeOff ou ModeDetection
}

// DefaultGlobal : valeurs de CRS, nouveaux sites coupés, droits coupés.
func DefaultGlobal() Global {
	return Global{Paranoia: 1, Inbound: 5, Outbound: 4, DefaultMode: ModeOff}
}

// ErrGlobal : réglage global hors des valeurs proposées.
var ErrGlobal = errors.New("the firewall setting is not one of the proposed values")

// ValidateGlobal contrôle les réglages globaux.
func ValidateGlobal(g Global) error {
	if !slices.Contains(ParanoiaChoices, g.Paranoia) || !slices.Contains(InboundChoices, g.Inbound) || !slices.Contains(OutboundChoices, g.Outbound) {
		return ErrGlobal
	}
	if g.DefaultMode != ModeOff && g.DefaultMode != ModeDetection {
		return ErrGlobal
	}
	return nil
}

// configValues lit plusieurs clés de la table config.
func configValues(ctx context.Context, db *store.DB, keys ...string) (map[string]string, error) {
	out := map[string]string{}
	for _, k := range keys {
		var v string
		err := db.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, k).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// GetGlobal lit les réglages globaux (valeur absente ou invalide : valeur par défaut).
func GetGlobal(ctx context.Context, db *store.DB) (Global, error) {
	g := DefaultGlobal()
	v, err := configValues(ctx, db, ConfigParanoiaKey, ConfigInboundKey, ConfigOutboundKey, ConfigDefaultModeKey)
	if err != nil {
		return g, err
	}
	pick := func(key string, choices []int, dst *int) {
		if n, err := strconv.Atoi(v[key]); err == nil && slices.Contains(choices, n) {
			*dst = n
		}
	}
	pick(ConfigParanoiaKey, ParanoiaChoices, &g.Paranoia)
	pick(ConfigInboundKey, InboundChoices, &g.Inbound)
	pick(ConfigOutboundKey, OutboundChoices, &g.Outbound)
	if v[ConfigDefaultModeKey] == string(ModeDetection) {
		g.DefaultMode = ModeDetection
	}
	return g, nil
}

// setConfig enregistre des clés de la table config.
func setConfig(ctx context.Context, db *store.DB, values map[string]string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // sans effet après Commit
	for k, v := range values {
		if _, err := tx.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RenderSettings produit /etc/nginx/modsecurity/settings.conf (mêmes règles 900000 et 900110
// que le modèle du paquet).
func RenderSettings(g Global) string {
	var b strings.Builder
	b.WriteString("# Réglages globaux du pare-feu applicatif, écrits par W3Panel (Paramètres du pare-feu).\n")
	b.WriteString("# Ne pas modifier : réécrit à chaque enregistrement des réglages.\n")
	fmt.Fprintf(&b, "SecAction \"id:900000,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.blocking_paranoia_level=%d\"\n", g.Paranoia)
	fmt.Fprintf(&b, "SecAction \"id:900110,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=%d\"", g.Inbound, g.Outbound)
	return b.String()
}

// SaveGlobal enregistre les réglages globaux de l'administrateur. Niveau ou seuils changés :
// settings.conf écrit, nginx -t, rechargement ; refus : ancien fichier remis (depuis la base),
// rien d'enregistré.
func (s *Service) SaveGlobal(ctx context.Context, g Global) error {
	if err := ValidateGlobal(g); err != nil {
		return err
	}
	prev, err := GetGlobal(ctx, s.DB)
	if err != nil {
		return err
	}
	if g.Paranoia != prev.Paranoia || g.Inbound != prev.Inbound || g.Outbound != prev.Outbound {
		if err := s.applySettingsFile(ctx, g, prev); err != nil {
			return err
		}
	}
	return setConfig(ctx, s.DB, map[string]string{
		ConfigParanoiaKey: strconv.Itoa(g.Paranoia), ConfigInboundKey: strconv.Itoa(g.Inbound), ConfigOutboundKey: strconv.Itoa(g.Outbound),
		ConfigDefaultModeKey: string(g.DefaultMode),
	})
}

// SetDefaultMode enregistre seulement le mode des nouveaux sites (rubrique New Sites : les
// autres réglages ne sont pas touchés).
func (s *Service) SetDefaultMode(ctx context.Context, mode Mode) error {
	if mode != ModeOff && mode != ModeDetection {
		return ErrGlobal
	}
	return setConfig(ctx, s.DB, map[string]string{ConfigDefaultModeKey: string(mode)})
}

// applySettingsFile écrit settings.conf, contrôle et recharge nginx ; refus : ancien contenu
// remis et nginx rechargé si besoin.
func (s *Service) applySettingsFile(ctx context.Context, g, prev Global) error {
	mkdir, err := system.Mkdir("/etc/nginx/modsecurity", "755", "root", "root", system.AsRoot)
	if err != nil {
		return err
	}
	if _, err := s.Run.Run(ctx, mkdir); err != nil {
		return err
	}
	write := func(ctx context.Context, g Global) error {
		return system.WriteFile(ctx, s.Run, system.File{Path: SettingsFile, Content: system.EchoContent(RenderSettings(g)), Mode: "644", Owner: "root", Group: "root", As: system.AsRoot})
	}
	// AM-22 : une seule séquence « écrire, nginx -t, recharger » à la fois, tous processus confondus.
	ctx, unlock, err := system.LockNginx(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := write(ctx, g); err != nil {
		return err
	}
	restore := func(cause error, reload bool) error {
		undo, cancel := system.UndoContext(ctx)
		defer cancel()
		if err := write(undo, prev); err != nil {
			return errors.Join(cause, err)
		}
		if reload {
			if c, err := system.ServiceReload("nginx"); err == nil {
				_, _ = s.Run.Run(undo, c)
			}
		}
		return cause
	}
	if _, err := s.Run.Run(ctx, system.NginxTest()); err != nil {
		return restore(errors.Join(ErrRefused, err), false)
	}
	reload, _ := system.ServiceReload("nginx")
	if _, err := s.Run.Run(ctx, reload); err != nil {
		return restore(err, true)
	}
	return nil
}

// ProfileFor : profil d'un nouveau site d'après le modèle de vhost choisi.
func ProfileFor(application string) Profile {
	switch strings.ToLower(application) {
	case "wordpress", "woocommerce":
		return ProfileWordPress
	case "nextcloud":
		return ProfileNextcloud
	case "drupal":
		return ProfileDrupal
	}
	return ProfileNone
}

// ApplyDefault applique le mode des nouveaux sites à un site qui vient d'être créé (rien si
// le mode est Off). Erreur (module absent…) : le site reste coupé ; à l'appelant de la signaler.
func (s *Service) ApplyDefault(ctx context.Context, st *site.Site, application string) error {
	g, err := GetGlobal(ctx, s.DB)
	if err != nil || g.DefaultMode == ModeOff {
		return err
	}
	return s.Apply(ctx, st, Settings{Mode: g.DefaultMode, Profile: ProfileFor(application)})
}

// RecordProfile enregistre le profil d'un site qui vient d'être créé pour une application
// connue (WordPress, Nextcloud, Drupal), pare-feu coupé : la page ModSecurity du site montre
// alors la bonne application, et l'administrateur qui passe en détection ou en blocage n'a pas
// à y penser (G-139). Base seulement : rien n'est écrit pour nginx, le site n'est pas analysé.
// Sans effet pour une autre application, ou si le site a déjà des réglages.
func (s *Service) RecordProfile(ctx context.Context, st *site.Site, application string) error {
	profile := ProfileFor(application)
	if profile == ProfileNone {
		return nil
	}
	cur, err := s.Get(ctx, st.ID)
	if err != nil {
		return err
	}
	if cur.Mode != ModeOff || cur.Profile != ProfileNone || len(cur.Exclusions) > 0 {
		return nil
	}
	return s.save(ctx, st.ID, Settings{Mode: ModeOff, Profile: profile})
}

// Échec du mode des nouveaux sites (G-108, lot R5, choix A de l'utilisateur) : la création d'un
// site n'échoue pas quand le pare-feu ne peut pas s'appliquer (module absent…) ; la dernière
// erreur est gardée dans la table config pour être affichée dans Protection › New Sites, et
// effacée à la prochaine application réussie.

// ConfigDefaultModeErrorKey : dernière erreur, JSON {site, error, time}.
const ConfigDefaultModeErrorKey = "waf_default_mode_last_error"

// maxDefaultModeError : longueur gardée du message d'erreur.
const maxDefaultModeError = 500

// DefaultModeError : dernier échec du mode des nouveaux sites.
type DefaultModeError struct {
	Site  string `json:"site"`
	Error string `json:"error"`
	Time  string `json:"time"`
}

// RecordDefaultMode : résultat de l'application du mode des nouveaux sites à un site ; err nil :
// l'erreur gardée est effacée.
func RecordDefaultMode(ctx context.Context, db *store.DB, domain string, applyErr error, now time.Time) error {
	if applyErr == nil {
		_, err := db.ExecContext(ctx, `DELETE FROM config WHERE "key" = ?`, ConfigDefaultModeErrorKey)
		return err
	}
	msg := applyErr.Error()
	if len(msg) > maxDefaultModeError {
		msg = strings.ToValidUTF8(msg[:maxDefaultModeError], "")
	}
	b, err := json.Marshal(DefaultModeError{Site: domain, Error: msg, Time: store.FormatTime(now.UTC())})
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, ConfigDefaultModeErrorKey, string(b))
	return err
}

// LastDefaultModeError : dernier échec gardé ; nil s'il n'y en a pas (ou s'il est illisible).
func LastDefaultModeError(ctx context.Context, db *store.DB) (*DefaultModeError, error) {
	var v string
	err := db.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, ConfigDefaultModeErrorKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var e DefaultModeError
	if json.Unmarshal([]byte(v), &e) != nil || e.Site == "" {
		return nil, nil
	}
	return &e, nil
}
