package siteops

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"w3panel/internal/phpfpm"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/validate"
	"w3panel/internal/vhost"
	"w3panel/internal/webaccess"
)

// rootDirRe : caractères admis dans la racine d'un site. Le PHP n'imposait que NotBlank :
// la valeur, insérée telle quelle dans « root /home/<u>/htdocs/<racine>; », permettait
// d'ajouter des directives nginx (« x; alias /etc/; »). Écart de sécurité.
var rootDirRe = regexp.MustCompile(`^[A-Za-z0-9._/-]*$`)

// NormalizeRootDirectory valide et normalise une racine saisie (rtrim « / » comme le
// PHP). Renvoie le message de validation ou "".
func NormalizeRootDirectory(raw string) (string, string) {
	if raw == "" {
		return "", validate.MsgNotNull
	}
	if !rootDirRe.MatchString(raw) {
		return "", validate.MsgNotValid
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", validate.MsgNotValid
		}
	}
	return strings.TrimRight(raw, "/"), ""
}

// Toute opération qui réécrit le vhost prend le verrou du site, puis lit son état (OPS-07, G-376,
// ARC2-042, ARC2-043). Sans lui, un réglage fait pendant la suppression du site pouvait réécrire
// le vhost d'un site disparu (nginx -t en échec pour tous les sites le jour où son certificat
// manque), et deux réglages simultanés s'annulaient : chacun écrivait un vhost sans l'autre, par
// exemple celui d'un site actif juste après sa suspension.

// UpdateRootDirectory : SitesController::handleDomainSettingsForm + Updater::domainSettings.
// Le vhost est appliqué (avec contrôle nginx) avant l'enregistrement en base ; le PHP
// enregistrait d'abord, sans retour arrière.
func (o *Ops) UpdateRootDirectory(ctx context.Context, s *site.Site, root string) error {
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // OPS-07, G-376
	if err != nil {
		return err
	}
	defer unlock()
	vs, err := o.VhostSite(ctx, s)
	if err != nil {
		return err
	}
	vs.RootDirectory = root
	if err := o.ApplyVhost(ctx, s, vs); err != nil {
		return err
	}
	_, err = o.DB.ExecContext(ctx, `UPDATE site SET root_directory = ?, updated_at = ? WHERE id = ?`, root, store.FormatTime(o.Now()), s.ID)
	if err != nil {
		return err
	}
	s.RootDirectory = root
	// Accès de nginx par ACL (G-262, N-08) : la nouvelle racine doit lui être traversable et
	// lisible tout de suite, pas seulement après la passe de nuit (403 en attendant). Sans effet
	// sur un site que nginx lit par son groupe.
	if err := (&webaccess.Service{DB: o.DB, Run: o.Run, GroupFile: o.GroupFile}).Reapply(ctx, s); err != nil {
		return fmt.Errorf("root directory changed, nginx access not applied yet (the nightly pass retries; wpanelctl site:web-access:apply): %w", err)
	}
	return nil
}

// Listes de SitePhpSettingsType (valeur, libellé), communes au panneau et à l'API REST.
var (
	MemoryLimitChoices = [][2]string{{"64M", "64 MB"}, {"128M", "128 MB"}, {"256M", "256 MB"}, {"512M", "512 MB"}, {"768M", "768 MB"}, {"1G", "1 GB"}, {"2G", "2 GB"}, {"3G", "3 GB"}, {"4G", "4 GB"}, {"5G", "5 GB"}}
	DurationChoices    = [][2]string{{"15", "15s"}, {"30", "30s"}, {"60", "1m"}, {"120", "2m"}, {"180", "3m"}, {"300", "5m"}, {"600", "10m"}, {"900", "15m"}, {"1800", "30m"}, {"3600", "1h"}}
	InputVarsChoices   = [][2]string{{"1000", "1000"}, {"2000", "2000"}, {"5000", "5000"}, {"10000", "10000"}, {"20000", "20000"}, {"50000", "50000"}, {"100000", "100000"}}
	SizeChoices        = [][2]string{{"2M", "2 MB"}, {"4M", "4 MB"}, {"8M", "8 MB"}, {"16M", "16 MB"}, {"32M", "32 MB"}, {"64M", "64 MB"}, {"128M", "128 MB"}, {"256M", "256 MB"}, {"512M", "512 MB"}, {"768M", "768 MB"}, {"1G", "1 GB"}, {"2G", "2 GB"}, {"3G", "3 GB"}, {"4G", "4 GB"}, {"5G", "5 GB"}}
)

// ChoiceValues : valeurs d'une liste (valeur, libellé).
func ChoiceValues(pairs [][2]string) []string {
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p[0]
	}
	return out
}

// NormalizeAdditionalConfiguration : écouteur PRE_SUBMIT de SitePhpSettingsType (lignes
// vides retirées, guillemets doubles → apostrophes, « ; » final ajouté). Un texte qui ne
// produit aucune ligne est laissé tel quel, comme dans le PHP.
func NormalizeAdditionalConfiguration(raw string) string {
	trimmed := strings.Trim(raw, " \t\n\r\x00\x0B")
	if trimmed == "" || trimmed == "0" {
		return raw
	}
	var out []string
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.Trim(line, " \t\n\r\x00\x0B")
		line = strings.ReplaceAll(line, `"`, `'`)
		if line == "" || line == "0" {
			continue
		}
		if !strings.HasSuffix(line, ";") {
			line += ";"
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return raw
	}
	return strings.Join(out, "\n")
}

// ErrAdditionalConfiguration : configuration PHP additionnelle refusée (AE-8).
var ErrAdditionalConfiguration = errors.New("additional configuration: one directive per line, as key=value; without backslashes, braces, semicolons or $ in the value; open_basedir, upload_tmp_dir, sys_temp_dir, user_ini.filename, disable_functions and disable_classes are set by the server")

// ValidAdditionalConfiguration indique si la configuration PHP additionnelle, déjà passée par
// NormalizeAdditionalConfiguration, ne contient que des lignes « clé=valeur; » sûres (AE-8 :
// la valeur est insérée dans le vhost). Les apostrophes restent permises : le rendu ne les écrit
// que dans la forme des modèles, entre guillemets doubles (vhost.SafeAdditionalConfiguration).
func ValidAdditionalConfiguration(conf string) bool {
	if strings.Trim(conf, " \t\n\r\x00\x0B") == "" || conf == "0" {
		return true
	}
	_, dropped := vhost.SafeAdditionalConfiguration(conf, false)
	return dropped == 0
}

// UpdatePHPSettings : SitesController::handlePhpSettingsForm et Updater\PhpSite. En cas de
// changement de version : nouveau pool (socket de la nouvelle version, même port) d'abord,
// vhost appliqué, base écrite, puis suppression de l'ancien pool ; si la création du pool, le
// vhost ou la base échoue, le nouveau pool est retiré (et le vhost d'avant remis). Le PHP supprimait l'ancien
// pool en premier (site hors service si une étape échouait ensuite). Un ancien pool resté en
// place est signalé par OldPoolNotRemovedError.
//
// ARC2-041 : dès que le vhost est appliqué, la suite (base, ancien pool) va au bout même si la
// requête est annulée (navigateur fermé pendant le retrait de l'ancien pool, qui dure
// plusieurs secondes). Le vhost visait sinon la nouvelle version et la base l'ancienne : la
// réécriture suivante du vhost rendait l'ancien socket, et la synchronisation des pools de la
// mise à jour suivante retirait le pool en service.
//
// Les réglages en service sont lus ici, sous le verrou (ARC2-042) : lus par l'appelant, ils
// pouvaient dater d'avant un autre changement de version, dont le pool était alors oublié.
func (o *Ops) UpdatePHPSettings(ctx context.Context, s *site.Site, next site.PHPSettings) error {
	if !ValidAdditionalConfiguration(next.AdditionalConfiguration) {
		return ErrAdditionalConfiguration
	}
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // OPS-07, G-376
	if err != nil {
		return err
	}
	defer unlock()
	vs, err := o.VhostSite(ctx, s)
	if err != nil {
		return err
	}
	inService, err := site.Repo{DB: o.DB}.PHPSettingsOf(ctx, s.ID)
	if err != nil {
		return err
	}
	if inService == nil || vs.PHP == nil {
		return fmt.Errorf("site %s : réglages PHP absents", s.DomainName)
	}
	cur := *inService
	changed := cur.PHPVersion != next.PHPVersion
	next.PoolPort = cur.PoolPort
	// Réglages repris dans le pool (memory_limit…) : pool réécrit s'ils changent, même sans
	// changement de version ; remis comme avant si le vhost échoue.
	curLimits, nextLimits := poolLimits(cur), poolLimits(next)
	limitsChanged := !changed && curLimits != nextLimits
	// Changement de version : le nouveau pool prend le nom du compte (G-358, décision 7 de
	// todo_identifiant-site.md). L'ancien et le nouveau tournent ensemble (sockets de versions
	// différentes) : aucune coupure. Un simple rechargement garde le nom (même socket).
	ns := s
	if changed && !s.FPMByAccount {
		renamed := *s
		renamed.FPMByAccount = true
		ns = &renamed
	}
	// undoPool défait le pool de la nouvelle version (ou remet celui d'avant, réglages seuls).
	undoPool := func(c context.Context) error {
		switch {
		case changed:
			return o.RemovePool(c, ns.FPMKey(), next.PHPVersion)
		case limitsChanged:
			return o.CreatePool(c, s, cur.PHPVersion, curLimits)
		}
		return nil
	}
	if changed || limitsChanged {
		if err := o.CreatePool(ctx, ns, next.PHPVersion, nextLimits); err != nil {
			if !changed {
				return err // CreatePool a déjà remis l'ancien pool
			}
			// Requête coupée ou pool refusé pendant la création : le site n'a pas bougé, mais le
			// nouveau service PHP-FPM pouvait rester, inutile, jusqu'à la synchronisation des pools.
			undoCtx, cancel := system.UndoContext(ctx)
			defer cancel()
			return errors.Join(err, undoPool(undoCtx))
		}
	}
	prevPHP := *vs.PHP
	vs.PHP.PoolPort = next.PoolPort
	vs.PHP.PoolSocket = phpfpm.SocketPath(s.User, next.PHPVersion)
	vs.PHP.MemoryLimit, vs.PHP.MaxExecutionTime, vs.PHP.MaxInputTime = next.MemoryLimit, next.MaxExecutionTime, next.MaxInputTime
	vs.PHP.MaxInputVars, vs.PHP.PostMaxSize, vs.PHP.UploadMaxFileSize = next.MaxInputVars, next.PostMaxSize, next.UploadMaxFileSize
	vs.PHP.AdditionalConfiguration = next.AdditionalConfiguration
	if err := o.ApplyVhost(ctx, s, vs); err != nil {
		undoCtx, cancel := system.UndoContext(ctx) // nouveau pool retiré ou remis même après annulation (AE-5)
		defer cancel()
		if rerr := undoPool(undoCtx); rerr != nil {
			return errors.Join(err, rerr)
		}
		return err
	}
	// ARC2-041 : le vhost est appliqué, la suite ne suit plus l'annulation de la requête. Base
	// d'abord, en une seule transaction (nom du pool et réglages ensemble).
	doneCtx, cancel := system.UndoContext(ctx)
	defer cancel()
	oldKey := s.FPMKey() // nom de l'ancien pool, avant le passage au nom du compte
	err = o.DB.InTx(doneCtx, func(tx *sql.Tx) error {
		if ns != s {
			if _, err := tx.ExecContext(doneCtx, `UPDATE site SET fpm_by_account = 1 WHERE id = ?`, s.ID); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(doneCtx, `UPDATE php_settings SET php_version = ?, pool_port = ?, memory_limit = ?, max_execution_time = ?, max_input_time = ?,
			max_input_vars = ?, post_max_size = ?, upload_max_file_size = ?, additional_configuration = ?, updated_at = ? WHERE site_id = ?`,
			next.PHPVersion, next.PoolPort, next.MemoryLimit, next.MaxExecutionTime, next.MaxInputTime, next.MaxInputVars,
			next.PostMaxSize, next.UploadMaxFileSize, next.AdditionalConfiguration, store.FormatTime(o.Now()), s.ID)
		return err
	})
	if err != nil {
		// Base non écrite : vhost d'avant remis (l'ancien pool tourne encore), puis nouveau pool
		// défait, pour que le disque dise la même chose que la base.
		*vs.PHP = prevPHP
		rerr := o.ApplyVhost(doneCtx, s, vs)
		if rerr == nil {
			rerr = undoPool(doneCtx)
		}
		if rerr != nil {
			return errors.Join(err, fmt.Errorf("retour aux réglages PHP précédents : %w", rerr))
		}
		return err
	}
	if ns != s {
		s.FPMByAccount = true
	}
	// Le site tourne déjà sur la nouvelle version et la base le dit : un échec de suppression
	// de l'ancien pool n'est qu'un avertissement (L27) ; la synchronisation des pools le
	// retirera comme orphelin.
	if changed {
		if err := o.RemovePool(doneCtx, oldKey, cur.PHPVersion); err != nil {
			return &OldPoolNotRemovedError{Version: cur.PHPVersion, Err: err}
		}
	}
	return nil
}

// poolLimits : réglages PHP du site repris dans le pool.
func poolLimits(p site.PHPSettings) phpfpm.Limits {
	return phpfpm.Limits{MemoryLimit: p.MemoryLimit, MaxExecutionTime: p.MaxExecutionTime, MaxInputTime: p.MaxInputTime, MaxInputVars: p.MaxInputVars}
}

// OldPoolNotRemovedError : la nouvelle version de PHP est en service et enregistrée, mais
// l'ancien pool n'a pas pu être supprimé (à retirer à la main). Avertissement, pas échec.
type OldPoolNotRemovedError struct {
	Version string
	Err     error
}

// Error décrit l'ancien pool resté en place.
func (e *OldPoolNotRemovedError) Error() string {
	return fmt.Sprintf("ancien pool PHP-FPM %s non supprimé : %v", e.Version, e.Err)
}

// Unwrap renvoie la cause.
func (e *OldPoolNotRemovedError) Unwrap() error { return e.Err }

// OnlyOldPoolLeft dit si err signale seulement l'ancien pool resté en place : les réglages
// sont alors enregistrés et le site tourne sur la nouvelle version.
func OnlyOldPoolLeft(err error) bool {
	_, ok := err.(*OldPoolNotRemovedError)
	return ok
}

// ErrVhostRejected : modèle de vhost refusé avant toute écriture (InvalidVhostException).
type ErrVhostRejected struct{ Reason string }

// Error renvoie la raison du refus du modèle de vhost.
func (e ErrVhostRejected) Error() string { return e.Reason }

// MsgVhostManaged : reverse proxy configuré (G-488) : vhost refusé à l'éditeur (UpdateVhostTemplate).
const MsgVhostManaged = "The vhost of this reverse proxy is generated from the Routing, Load Balancing and Cache tabs: it cannot be edited by hand."

// ErrProxyManaged : adresse d'un reverse proxy configuré, refusée par UpdateReverseProxyURL : son
// vhost ne la lit plus. Elle se change par siteproxy.Service.SetAddress.
var ErrProxyManaged = errors.New("the address of this reverse proxy is set in its configuration")

// VhostRefusal : erreur d'ApplyVhost due au vhost lui-même, refusé par « nginx -t » ou, avant
// nginx, par w3panel-root (AE-7, lot 3 : journal hors du dossier du site, include, certificat
// d'un autre site…) : ErrInvalidVhost avec le motif et la ligne. Toute autre erreur est rendue
// telle quelle.
func VhostRefusal(err error) error {
	var se *system.Error
	if errors.As(err, &se) && se.Name == system.NginxTest().Name {
		return fmt.Errorf("%w : %s", ErrInvalidVhost, se.Stderr)
	}
	if errors.As(err, &se) && se.Code == system.RootRefusedCode && strings.HasPrefix(se.Name, "écriture de ") {
		return fmt.Errorf("%w : %s", ErrInvalidVhost, strings.TrimPrefix(se.Stderr, "w3panel-root : "))
	}
	return err
}

// MaxVhostTemplate : taille maximale d'un modèle de vhost de site.
const MaxVhostTemplate = 256 << 10

// UpdateVhostTemplate : SitesController::handleVhostUpdate (éditeur de vhost). Un modèle
// vide, trop grand (MaxVhostTemplate) ou contenant disable_symlinks est refusé
// (ErrVhostRejected) ; le vhost rendu est contrôlé par nginx -t (refus : ErrInvalidVhost),
// l'ancien remis en cas d'échec (ApplyVhost), et le modèle n'est enregistré qu'après
// succès. Renvoie l'ancien modèle (événement SITE_VHOST_UPDATE). Même règle pour
// l'administrateur et le gestionnaire de sites, dans le panneau comme dans l'API (G-215 :
// la liste blanche du gestionnaire est retirée) ; ce qui ferait agir root reste refusé par
// w3panel-root (G-128).
func (o *Ops) UpdateVhostTemplate(ctx context.Context, s *site.Site, template string) (string, error) {
	if strings.TrimSpace(template) == "" {
		return "", ErrVhostRejected{"This value should not be blank."}
	}
	if len(template) > MaxVhostTemplate {
		return "", ErrVhostRejected{"Vhost template is too large."}
	}
	if strings.Contains(template, "disable_symlinks") {
		return "", ErrVhostRejected{"disable_symlinks is not allowed."}
	}
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // OPS-07, G-376
	if err != nil {
		return "", err
	}
	defer unlock()
	// Reverse proxy configuré (G-488) : son vhost est tiré de sa configuration, qui le réécrit en
	// entier. Contrôlé sous le verrou, pour le panneau, l'API et le point d'entrée MCP.
	if configured, err := (site.Repo{DB: o.DB}).ProxyConfigured(ctx, s.ID); err != nil {
		return "", err
	} else if configured {
		return "", ErrVhostRejected{MsgVhostManaged}
	}
	vs, err := o.VhostSite(ctx, s)
	if err != nil {
		return "", err
	}
	old := s.VhostTemplate
	next := *s
	next.VhostTemplate = template
	if err := o.ApplyVhost(ctx, &next, vs); err != nil {
		return "", VhostRefusal(err)
	}
	if _, err := o.DB.ExecContext(ctx, `UPDATE site SET vhost_template = ?, updated_at = ? WHERE id = ?`, template, store.FormatTime(o.Now()), s.ID); err != nil {
		// Rollback : base non modifiée, l'ancien vhost est remis en service.
		undoCtx, cancel := system.UndoContext(ctx)
		defer cancel()
		if rerr := o.ApplyVhost(undoCtx, s, vs); rerr != nil {
			return "", errors.Join(err, fmt.Errorf("remise de l'ancien vhost : %w", rerr))
		}
		return "", err
	}
	s.VhostTemplate = template
	return old, nil
}
