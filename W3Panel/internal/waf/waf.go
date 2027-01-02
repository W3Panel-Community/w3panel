// Package waf : pare-feu applicatif d'un site (ModSecurity et OWASP CRS, décisions G-099 à
// G-101). Le module de nginx et les règles communes sont livrés par le paquet et chargés par
// w3panel-nginx-modules ; ce paquet tient les réglages d'un site (tables
// w3panel_site_waf et w3panel_site_waf_exclusion), écrit sa configuration dans
// /etc/nginx/modsecurity/sites/<domaine>.conf et fait inclure sa copie (active/) par le vhost.
//
// Ordre des opérations : rien n'est enregistré en base avant que nginx ait accepté la
// nouvelle configuration ; sur un refus, l'ancienne est réécrite à partir de la base.
//
// La configuration d'un site n'est faite que de valeurs contrôlées (mode, profil, numéros de
// règles, chemins en liste blanche de caractères) : aucune directive libre.
package waf

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Mode : mode du pare-feu d'un site.
type Mode string

const (
	ModeOff       Mode = "off"       // aucune analyse (pas de ligne en base)
	ModeDetection Mode = "detection" // analyse, événements au journal, rien n'est bloqué
	ModeBlocking  Mode = "blocking"  // requêtes au-delà du seuil d'anomalie refusées (403)
)

// Profile : extension d'exclusion de CRS activée pour le site (faux positifs d'une
// application connue).
type Profile string

const (
	ProfileNone      Profile = "none"
	ProfileWordPress Profile = "wordpress"
	ProfileNextcloud Profile = "nextcloud"
	ProfileDrupal    Profile = "drupal"
)

// Exclusion : règle de CRS retirée pour tout le site (Path vide) ou pour les chemins qui
// commencent par Path.
type Exclusion struct {
	RuleID int
	Path   string
	Note   string
}

// Settings : réglages d'un site.
type Settings struct {
	Mode       Mode
	Profile    Profile
	Exclusions []Exclusion
	// MCPDomain : accès MCP par le domaine du site activé (G-504) ; le pare-feu ne juge alors pas
	// cette adresse, où un assistant envoie du PHP et du SQL. Ce n'est pas un réglage du pare-feu :
	// Get le lit en base, Apply garde la valeur enregistrée, SetMCPDomain l'écrit.
	MCPDomain bool
}

// Bornes et numéros des règles écrites pour un site. Les règles globales de W3Panel ont
// les numéros 10000 à 10099 (packaging/waf/conf) ; celles d'un site commencent à firstRuleID,
// chacune unique dans le site (libmodsecurity refuse un numéro en double).
const (
	MaxExclusions = 200
	MaxPathLength = 255
	MaxNoteLength = 255
	firstRuleID   = 11000
	// mcpRuleID : règle de l'accès MCP par le domaine du site, hors des numéros des exclusions.
	mcpRuleID = 10999
)

// Erreurs de saisie (messages affichés tels quels).
var (
	ErrMode        = errors.New("the firewall mode is invalid")
	ErrProfile     = errors.New("the application profile is invalid")
	ErrRuleID      = errors.New("the rule ID must be a rule of the OWASP Core Rule Set (900000 to 999999) or of the base configuration (200000 to 200007)")
	ErrPath        = fmt.Errorf("the path must start with / and contain only letters, digits and the characters . _ ~ %% / - (%d characters at most)", MaxPathLength)
	ErrNote        = fmt.Errorf("the note must be %d characters at most, on one line", MaxNoteLength)
	ErrTooMany     = fmt.Errorf("a site can have %d exclusions at most", MaxExclusions)
	ErrDuplicate   = errors.New("this rule is already excluded for this path")
	ErrUnavailable = errors.New("the application firewall is not available on this server (ModSecurity module or rules not loaded)")
	ErrRefused     = errors.New("nginx refused the firewall configuration of the site; the previous configuration is kept")
)

var (
	// pathRe : caractères d'un chemin d'URL sans espace, guillemet, apostrophe ni antislash
	// (la configuration est écrite entre apostrophes pour nginx et entre guillemets pour
	// ModSecurity).
	pathRe = regexp.MustCompile(`^/[A-Za-z0-9._~%/-]*$`)
	// domainRe : nom des fichiers d'un site, son domaine (site non migré) ou son compte (G-358).
	domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+|[a-z_][a-z0-9_-]{0,31})$`)
)

// Validate contrôle des réglages saisis.
func Validate(st Settings) error {
	switch st.Mode {
	case ModeOff, ModeDetection, ModeBlocking:
	default:
		return ErrMode
	}
	switch st.Profile {
	case ProfileNone, ProfileWordPress, ProfileNextcloud, ProfileDrupal:
	default:
		return ErrProfile
	}
	if len(st.Exclusions) > MaxExclusions {
		return ErrTooMany
	}
	seen := map[string]bool{}
	for _, e := range st.Exclusions {
		if !validRuleID(e.RuleID) {
			return ErrRuleID
		}
		if e.Path != "" && (len(e.Path) > MaxPathLength || !pathRe.MatchString(e.Path)) {
			return ErrPath
		}
		if len(e.Note) > MaxNoteLength || strings.ContainsAny(e.Note, "\r\n\x00") {
			return ErrNote
		}
		key := strconv.Itoa(e.RuleID) + " " + e.Path
		if seen[key] {
			return ErrDuplicate
		}
		seen[key] = true
	}
	return nil
}

// validRuleID : règle de CRS (900000 à 999999) ou de la configuration de base (200000 à
// 200007). Les règles de W3Panel (10000 et suivantes) et des extensions ne s'excluent pas.
func validRuleID(id int) bool {
	return (id >= 900000 && id <= 999999) || (id >= 200000 && id <= 200007)
}

// ParseRuleID lit un numéro de règle saisi (chiffres seulement).
func ParseRuleID(s string) (int, error) {
	if s == "" || len(s) > 6 || strings.TrimLeft(s, "0123456789") != "" {
		return 0, ErrRuleID
	}
	id, _ := strconv.Atoi(s)
	if !validRuleID(id) {
		return 0, ErrRuleID
	}
	return id, nil
}

// Render produit la configuration nginx d'un site (Mode différent de off) : ModSecurity
// activé et règles du site, qui passent avant les règles communes héritées du niveau http
// (constat de G-100) : moteur (Detection ou Blocking), journal d'audit propre au site,
// extension d'exclusion, exclusions de règles.
func Render(domain string, st Settings) (string, error) {
	if !domainRe.MatchString(domain) {
		return "", fmt.Errorf("pare-feu applicatif : domaine %q invalide", domain)
	}
	if st.Mode == ModeOff {
		return "", errors.New("pare-feu applicatif : rien à écrire pour un site coupé")
	}
	if err := Validate(st); err != nil {
		return "", err
	}
	engine := "On"
	if st.Mode == ModeDetection {
		engine = "DetectionOnly"
	}
	rules := []string{
		"SecRuleEngine " + engine,
		"SecAuditLog " + system.WAFAuditLog(domain),
	}
	if st.MCPDomain {
		rules = append(rules, fmt.Sprintf(`SecRule REQUEST_FILENAME "@streq %s" "id:%d,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off,ctl:requestBodyAccess=Off"`, system.SiteMCPPath, mcpRuleID))
	}
	id := firstRuleID
	if st.Profile != ProfileNone {
		rules = append(rules, fmt.Sprintf(`SecAction "id:%d,phase:1,pass,nolog,t:none,setvar:tx.%s-rule-exclusions-plugin_enabled=1"`, id, st.Profile))
	}
	for _, e := range st.Exclusions {
		id++
		if e.Path == "" {
			rules = append(rules, fmt.Sprintf(`SecAction "id:%d,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=%d"`, id, e.RuleID))
		} else {
			rules = append(rules, fmt.Sprintf(`SecRule REQUEST_FILENAME "@beginsWith %s" "id:%d,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=%d"`, e.Path, id, e.RuleID))
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Écrit par W3Panel : pare-feu applicatif de %s (mode %s). Ne pas modifier :\n", domain, st.Mode)
	b.WriteString("# réécrit à chaque changement de ses réglages dans le panneau.\n")
	b.WriteString("modsecurity on;\n")
	b.WriteString("modsecurity_rules '\n")
	for _, r := range rules {
		b.WriteString("  " + r + "\n")
	}
	b.WriteString("';")
	return b.String(), nil
}

// Service : réglages et application du pare-feu des sites.
type Service struct {
	DB  *store.DB
	Run system.Runner
	Ops *siteops.Ops
	Now func() time.Time
}

// Get renvoie les réglages d'un site (coupé, sans profil, s'il n'a pas de ligne).
func (s *Service) Get(ctx context.Context, siteID int64) (Settings, error) {
	st := Settings{Mode: ModeOff, Profile: ProfileNone}
	var mode, profile string
	err := s.DB.QueryRowContext(ctx, `SELECT mode, profile FROM w3panel_site_waf WHERE site_id = ?`, siteID).Scan(&mode, &profile)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return st, err
	}
	if err == nil {
		st.Mode, st.Profile = Mode(mode), Profile(profile)
	}
	if err := s.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM w3panel_site_mcp_domain WHERE site_id = ?)`, siteID).Scan(&st.MCPDomain); err != nil {
		return st, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT rule_id, path, note FROM w3panel_site_waf_exclusion WHERE site_id = ? ORDER BY id ASC`, siteID)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var e Exclusion
		if err := rows.Scan(&e.RuleID, &e.Path, &e.Note); err != nil {
			return st, err
		}
		st.Exclusions = append(st.Exclusions, e)
	}
	return st, rows.Err()
}

// Status : état du pare-feu sur le serveur (ligne de « w3panel-nginx-modules status »).
// Loaded : module chargé ; Rules : règles chargées (au moins un site analysé).
type Status struct {
	Line          string
	Loaded, Rules bool
}

// ServerStatus lit l'état du module et des règles.
func (s *Service) ServerStatus(ctx context.Context) (Status, error) {
	res, err := s.Run.Run(ctx, system.NginxModulesStatus())
	if err != nil {
		return Status{}, err
	}
	line := strings.TrimSpace(string(res.Stdout))
	st := Status{Line: line, Loaded: strings.HasPrefix(line, "loaded ")}
	st.Rules = st.Loaded && strings.Contains(line, " crs=")
	return st, nil
}

// Apply applique de nouveaux réglages au site puis les enregistre. Activation : statut du
// module contrôlé, fichier du site écrit, sync (copie incluse par le vhost, règles chargées,
// nginx -t, rechargement), règles chargées vérifiées, puis vhost réécrit avec l'inclusion.
// Changement : fichier écrit puis sync. Coupure : vhost réécrit sans l'inclusion, fichier
// retiré, sync. Tout refus remet le fichier d'avant (rendu depuis la base) ; la base n'est
// modifiée qu'après réussite.
func (s *Service) Apply(ctx context.Context, st *site.Site, next Settings) error {
	if err := Validate(next); err != nil {
		return err
	}
	ctx, unlock, err := site.Repo{DB: s.DB}.Lock(ctx, st) // ARC2-043
	if err != nil {
		return err
	}
	defer unlock()
	prev, err := s.Get(ctx, st.ID)
	if err != nil {
		return err
	}
	next.MCPDomain = prev.MCPDomain
	if next.Mode != ModeOff {
		if err := s.enable(ctx, st, prev, next); err != nil {
			return err
		}
	} else if prev.Mode != ModeOff {
		if err := s.disable(ctx, st); err != nil {
			return err
		}
	}
	return s.save(ctx, st.ID, next)
}

// SetMCPDomain écrit ou retire la règle qui laisse passer l'accès MCP par le domaine du site (G-504),
// sans rien enregistrer. Pare-feu coupé : rien à écrire, l'activation le fera. En cas de refus, le
// fichier enregistré est remis. L'appelant tient le verrou du site.
func (s *Service) SetMCPDomain(ctx context.Context, st *site.Site, on bool) error {
	prev, err := s.Get(ctx, st.ID)
	if err != nil || prev.Mode == ModeOff {
		return err
	}
	next := prev
	next.MCPDomain = on
	prev.MCPDomain = !on
	return s.enable(ctx, st, prev, next)
}

// enable : activation ou changement des réglages d'un site analysé.
func (s *Service) enable(ctx context.Context, st *site.Site, prev, next Settings) error {
	content, err := Render(st.FileKey(), next)
	if err != nil {
		return err
	}
	status, err := s.ServerStatus(ctx)
	if err != nil {
		return err
	}
	if !status.Loaded {
		return ErrUnavailable
	}
	if err := s.writeSite(ctx, st.FileKey(), content); err != nil {
		return err
	}
	if _, err := s.Run.Run(ctx, system.NginxModulesSync()); err != nil {
		return s.restore(ctx, st, prev, errors.Join(ErrRefused, err))
	}
	if status, err = s.ServerStatus(ctx); err != nil || !status.Rules {
		return s.restore(ctx, st, prev, errors.Join(ErrUnavailable, err))
	}
	if prev.Mode != ModeOff {
		return nil // le vhost inclut déjà la copie du site
	}
	vs, err := s.Ops.VhostSite(ctx, st)
	if err != nil {
		return s.restore(ctx, st, prev, err)
	}
	vs.WAF = true
	if err := s.Ops.ApplyVhost(ctx, st, vs); err != nil {
		return s.restore(ctx, st, prev, err)
	}
	return nil
}

// disable : vhost sans l'inclusion d'abord (nginx contrôlé et rechargé), puis fichier du site
// retiré et sync (règles déchargées si c'était le dernier site analysé). La copie incluse
// reste (commentaire) : un vhost restauré à la main la trouve encore.
func (s *Service) disable(ctx context.Context, st *site.Site) error {
	vs, err := s.Ops.VhostSite(ctx, st)
	if err != nil {
		return err
	}
	vs.WAF = false
	if err := s.Ops.ApplyVhost(ctx, st, vs); err != nil {
		return err
	}
	rm, err := system.Remove(system.WAFSiteFile(st.FileKey()), false, system.AsRoot)
	if err != nil {
		return err
	}
	if _, err := s.Run.Run(ctx, rm); err != nil {
		return err
	}
	_, err = s.Run.Run(ctx, system.NginxModulesSync())
	return err
}

// restore remet le fichier du site d'après les réglages enregistrés (retiré si le site était
// coupé), relance sync, et renvoie la cause (jointe à l'erreur de restauration éventuelle).
func (s *Service) restore(ctx context.Context, st *site.Site, prev Settings, cause error) error {
	undo, cancel := system.UndoContext(ctx)
	defer cancel()
	var err error
	if prev.Mode == ModeOff {
		var rm system.Cmd
		if rm, err = system.Remove(system.WAFSiteFile(st.FileKey()), false, system.AsRoot); err == nil {
			_, err = s.Run.Run(undo, rm)
		}
	} else {
		var content string
		if content, err = Render(st.FileKey(), prev); err == nil {
			err = s.writeSite(undo, st.FileKey(), content)
		}
	}
	if err == nil {
		_, err = s.Run.Run(undo, system.NginxModulesSync())
	}
	if err != nil {
		return errors.Join(cause, fmt.Errorf("restauration du pare-feu applicatif : %w", err))
	}
	return cause
}

// writeSite écrit le fichier d'un site (root, 0644 : sans secret, lu par nginx).
func (s *Service) writeSite(ctx context.Context, domain, content string) error {
	return system.WriteFile(ctx, s.Run, system.File{Path: system.WAFSiteFile(domain), Content: system.EchoContent(content),
		Mode: "644", Owner: "root", Group: "root", As: system.AsRoot})
}

// save enregistre les réglages (ligne retirée pour un site coupé sans profil ni exclusion ;
// mode off gardé sinon, pour ne pas perdre profil et exclusions).
func (s *Service) save(ctx context.Context, siteID int64, st Settings) error {
	clock := s.Now
	if clock == nil {
		clock = time.Now
	}
	now := clock().UTC().Format("2006-01-02 15:04:05")
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // sans effet après Commit
	if st.Mode == ModeOff && st.Profile == ProfileNone && len(st.Exclusions) == 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM w3panel_site_waf WHERE site_id = ?`, siteID); err != nil {
			return err
		}
	} else if _, err := tx.ExecContext(ctx, `INSERT INTO w3panel_site_waf (site_id, created_at, updated_at, mode, profile) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (site_id) DO UPDATE SET updated_at = excluded.updated_at, mode = excluded.mode, profile = excluded.profile`,
		siteID, now, now, string(st.Mode), string(st.Profile)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM w3panel_site_waf_exclusion WHERE site_id = ?`, siteID); err != nil {
		return err
	}
	for _, e := range st.Exclusions {
		if _, err := tx.ExecContext(ctx, `INSERT INTO w3panel_site_waf_exclusion (site_id, created_at, rule_id, path, note) VALUES (?, ?, ?, ?, ?)`,
			siteID, now, e.RuleID, e.Path, e.Note); err != nil {
			return err
		}
	}
	return tx.Commit()
}
