package antivirus

// Analyses des sites (lot A2 de docs/todo_antivirus.md, décision G-221).
//
// Lancées par « wpanelctl antivirus:scan » (cron : incrémentale chaque nuit, complète chaque
// semaine ; « --queued » chaque minute pour les analyses demandées depuis le panneau), une à la
// fois (verrou de l'appelant). Pour chaque site :
//  1. liste des fichiers de htdocs et tmp, sous l'identité du site (find -P -xdev, exclusions
//     du site écartées) ; incrémentale : seuls les fichiers dont la date de modification ou de
//     changement d'état (ctime, que le site ne peut pas antidater) suit le début de la dernière
//     analyse réussie ; les fichiers plus gros que MaxFileSize sont comptés « non analysés » ;
//  2. analyse par le démon, sous l'identité du site (clamdscan --fdpass : le démon ne reçoit
//     aucun droit sur les sites) ;
//  3. cœur de WordPress comparé à ses empreintes officielles (wordpress.go, G-224) ;
//  4. détections enregistrées (une détection ouverte du même fichier et de la même signature
//     est mise à jour), notification critique par site si l'analyse trouve quelque chose.
// Rien n'est supprimé ni déplacé : signalement seul (§8, décision 2) ; la quarantaine est une
// action manuelle (quarantine.go).
//
// En mode « pendant les analyses », le démon est chargé avant le premier site et arrêté après le
// dernier ; sous 1,2 Go de mémoire disponible, les analyses sont reportées (notification).

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/notify"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Types d'analyse.
const (
	KindFull        = "full"
	KindIncremental = "incremental"
)

// États d'une analyse.
const (
	ScanQueued    = "queued"
	ScanRunning   = "running"
	ScanClean     = "clean"
	ScanInfected  = "infected"
	ScanError     = "error"
	ScanPostponed = "postponed"
)

// États d'une détection. detected : à traiter ; quarantined, restored, deleted : quarantaine
// (lot A3, G-222 ; deleted : copie supprimée à la main ou après 30 jours) ; ignored : fausse
// détection.
const (
	FindingDetected    = "detected"
	FindingQuarantined = "quarantined"
	FindingRestored    = "restored"
	FindingDeleted     = "deleted"
	FindingIgnored     = "ignored"
)

// Événements du journal d'audit : analyse demandée depuis le panneau, exclusions d'un site
// modifiées.
const (
	EventScanRequest = "ANTIVIRUS_SCAN_REQUEST"
	EventExclusions  = "ANTIVIRUS_EXCLUSIONS"
)

// Limites.
const (
	// DefaultMaxFileSize : fichier plus gros non analysé (MaxFileSize de clamd.conf).
	DefaultMaxFileSize = 25 << 20
	// ScanTimeout : durée maximale de l'analyse d'un site.
	ScanTimeout = time.Hour
	// MaxExclusions : exclusions par site.
	MaxExclusions = 20
	// notifiedFiles : fichiers cités dans une notification.
	notifiedFiles = 10
)

// Erreurs.
var (
	ErrDisabled     = errors.New("The antivirus is disabled.")
	ErrPostponed    = errors.New("Antivirus scans postponed: not enough memory available to load ClamAV.")
	ErrNoSignatures = errors.New("Antivirus scans postponed: the ClamAV signatures are not downloaded yet.")
	ErrScanPending  = errors.New("A scan of this site is already queued or running.")
	ErrExclusion    = errors.New("Invalid exclusion: a path relative to the site folder is expected (for example htdocs/example.com/node_modules).")
)

// SiteDirs : dossiers analysés d'un site (§8, décision 3).
func SiteDirs(user string) []string {
	home := "/home/" + user
	return []string{home + "/htdocs", home + "/tmp"}
}

// Scanner : analyses des sites.
type Scanner struct {
	DB  *store.DB
	Run system.Runner
	Now func() time.Time
	// MaxFileSize : taille au-delà de laquelle un fichier n'est pas analysé (0 : DefaultMaxFileSize).
	MaxFileSize int64
	// Progress : message de suivi (CLI) ; nil : rien.
	Progress func(string)
}

func (s *Scanner) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Scanner) progress(format string, a ...any) {
	if s.Progress != nil {
		s.Progress(fmt.Sprintf(format, a...))
	}
}

func (s *Scanner) maxFileSize() int64 {
	if s.MaxFileSize > 0 {
		return s.MaxFileSize
	}
	return DefaultMaxFileSize
}

// Options : choix des sites d'une passe.
type Options struct {
	Domain string // un seul site ("" : tous)
	Full   bool   // analyse complète (sinon : incrémentale, complète pour un site jamais analysé)
	Queued bool   // seulement les analyses demandées depuis le panneau
}

// target : site à analyser ; scanID : ligne déjà créée (demande du panneau), 0 sinon.
type target struct {
	site   *site.Site
	kind   string
	scanID int64
}

// Summary : résultat d'une passe.
type Summary struct {
	Sites    int // sites analysés
	Infected int // sites avec au moins une détection
	Failed   int // sites dont l'analyse a échoué
}

// Queue enregistre une analyse complète demandée depuis le panneau ; elle est lancée par la
// passe « --queued » suivante (au plus une minute). Refusée si l'antivirus est désactivé ou si
// une analyse du site est déjà demandée ou en cours.
func (s *Scanner) Queue(ctx context.Context, siteID int64, by string) (int64, error) {
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM antivirus_scan WHERE site_id = ? AND status IN (?, ?)`, siteID, ScanQueued, ScanRunning).Scan(&n); err != nil {
		return 0, err
	}
	if n > 0 {
		return 0, ErrScanPending
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO antivirus_scan (site_id, kind, status, requested_by, created_at) VALUES (?, ?, ?, ?, ?)`,
		siteID, KindFull, ScanQueued, nullString(by), store.FormatTime(s.now()))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Scan fait une passe d'analyses. ErrDisabled : antivirus désactivé (rien n'est lancé, les
// demandes en attente sont closes) ; ErrPostponed et ErrNoSignatures : démon non chargé
// (notification, demandes closes). Sans demande en attente, « Queued » ne lance aucune
// commande.
func (s *Scanner) Scan(ctx context.Context, svc *Service, opts Options) (Summary, error) {
	var sum Summary
	targets, err := s.targets(ctx, opts)
	if err != nil || len(targets) == 0 {
		return sum, err
	}
	info, err := svc.Info(ctx)
	if err != nil {
		return sum, err
	}
	if !info.Enabled() {
		s.closeQueued(ctx, targets, ScanError, ErrDisabled.Error())
		return sum, ErrDisabled
	}
	if err := s.startDaemon(ctx, targets); err != nil {
		return sum, err
	}
	defer func() {
		// Mode « pendant les analyses » : démon arrêté même si la passe est interrompue.
		if c, err := system.ClamAVDaemon("stop"); err == nil {
			_, _ = s.Run.Run(context.WithoutCancel(ctx), c)
		}
	}()
	for _, t := range targets {
		if ctx.Err() != nil {
			return sum, ctx.Err()
		}
		res, err := s.scanSite(ctx, t, info.Engine)
		sum.Sites++
		switch {
		case err != nil:
			sum.Failed++
			s.progress("%s : %v", t.site.DomainName, err)
		case res.found > 0:
			sum.Infected++
			s.progress("%s : %d fichier(s) détecté(s) sur %d analysé(s)", t.site.DomainName, res.found, res.files)
		default:
			s.progress("%s : %d fichier(s) analysé(s), rien trouvé", t.site.DomainName, res.files)
		}
	}
	return sum, nil
}

// startDaemon charge le démon (sans effet en mode permanent). Mémoire insuffisante ou
// signatures absentes : notification d'avertissement, demandes closes « reportées ».
func (s *Scanner) startDaemon(ctx context.Context, targets []target) error {
	c, err := system.ClamAVDaemon("start")
	if err != nil {
		return err
	}
	_, err = s.Run.Run(ctx, c)
	if err == nil {
		return nil
	}
	var se *system.Error
	code := 0
	if errors.As(err, &se) {
		code = se.Code
	}
	var refusal error
	switch code {
	case 4:
		refusal = ErrDisabled
	case 5:
		refusal = ErrPostponed
	case 6:
		refusal = ErrNoSignatures
	default:
		s.closeQueued(ctx, targets, ScanError, "ClamAV: "+err.Error())
		return err
	}
	status := ScanPostponed
	if refusal == ErrDisabled {
		status = ScanError
	} else {
		_, _ = notify.Add(ctx, s.DB, notify.SeverityWarning, "Antivirus scans postponed", refusal.Error(), s.now())
	}
	s.closeQueued(ctx, targets, status, refusal.Error())
	return refusal
}

// closeQueued clôt les demandes du panneau non lancées.
func (s *Scanner) closeQueued(ctx context.Context, targets []target, status, msg string) {
	now := store.FormatTime(s.now())
	for _, t := range targets {
		if t.scanID != 0 {
			_, _ = s.DB.ExecContext(ctx, `UPDATE antivirus_scan SET status = ?, message = ?, finished_at = ? WHERE id = ? AND status = ?`, status, msg, now, t.scanID, ScanQueued)
		}
	}
}

// targets : sites de la passe, dans l'ordre des noms de domaine.
func (s *Scanner) targets(ctx context.Context, opts Options) ([]target, error) {
	repo := site.Repo{DB: s.DB}
	var out []target
	if opts.Queued {
		rows, err := s.DB.QueryContext(ctx, `SELECT a.id, a.kind, s.domain_name FROM antivirus_scan a JOIN site s ON s.id = a.site_id WHERE a.status = ? ORDER BY a.id`, ScanQueued)
		if err != nil {
			return nil, err
		}
		type queued struct {
			id           int64
			kind, domain string
		}
		var qs []queued
		for rows.Next() {
			var q queued
			if err := rows.Scan(&q.id, &q.kind, &q.domain); err != nil {
				rows.Close()
				return nil, err
			}
			qs = append(qs, q)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		for _, q := range qs {
			st, err := repo.ByDomain(ctx, q.domain)
			if err != nil {
				return nil, err
			}
			if st != nil {
				out = append(out, target{site: st, kind: q.kind, scanID: q.id})
			}
		}
		return out, nil
	}
	var domains []string
	if opts.Domain != "" {
		domains = []string{opts.Domain}
	} else {
		rows, err := s.DB.QueryContext(ctx, `SELECT domain_name FROM site ORDER BY domain_name`)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var d string
			if err := rows.Scan(&d); err != nil {
				rows.Close()
				return nil, err
			}
			domains = append(domains, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	for _, d := range domains {
		st, err := repo.ByDomain(ctx, d)
		if err != nil {
			return nil, err
		}
		if st == nil {
			if opts.Domain != "" {
				return nil, fmt.Errorf("site %s introuvable", d)
			}
			continue
		}
		kind := KindIncremental
		if opts.Full {
			kind = KindFull
		}
		out = append(out, target{site: st, kind: kind})
	}
	return out, nil
}

// scanResult : bilan de l'analyse d'un site.
type scanResult struct {
	files, skipped, found, unreadable int
}

// lastSuccess : début de la dernière analyse réussie du site (zéro : jamais).
func (s *Scanner) lastSuccess(ctx context.Context, siteID int64) (time.Time, error) {
	var v sql.NullTime
	err := s.DB.QueryRowContext(ctx, `SELECT started_at FROM antivirus_scan WHERE site_id = ? AND status IN (?, ?) AND started_at IS NOT NULL ORDER BY started_at DESC LIMIT 1`,
		siteID, ScanClean, ScanInfected).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil || !v.Valid {
		return time.Time{}, err
	}
	return v.Time.UTC(), nil
}

// scanSite analyse un site et enregistre le résultat.
func (s *Scanner) scanSite(ctx context.Context, t target, engine string) (scanResult, error) {
	var res scanResult
	st := t.site
	since := time.Time{}
	kind := t.kind
	if kind == KindIncremental {
		last, err := s.lastSuccess(ctx, st.ID)
		if err != nil {
			return res, err
		}
		if last.IsZero() {
			kind = KindFull // jamais analysé : analyse complète
		} else {
			since = last
		}
	}
	started := s.now()
	id := t.scanID
	if id == 0 {
		r, err := s.DB.ExecContext(ctx, `INSERT INTO antivirus_scan (site_id, kind, status, created_at, started_at) VALUES (?, ?, ?, ?, ?)`,
			st.ID, kind, ScanRunning, store.FormatTime(started), store.FormatTime(started))
		if err != nil {
			return res, err
		}
		id, _ = r.LastInsertId()
	} else if _, err := s.DB.ExecContext(ctx, `UPDATE antivirus_scan SET kind = ?, status = ?, started_at = ? WHERE id = ?`, kind, ScanRunning, store.FormatTime(started), id); err != nil {
		return res, err
	}
	finish := func(status, msg string) {
		_, _ = s.DB.ExecContext(context.WithoutCancel(ctx), `UPDATE antivirus_scan SET status = ?, finished_at = ?, files = ?, skipped = ?, found = ?, signatures = ?, message = ? WHERE id = ?`,
			status, store.FormatTime(s.now()), res.files, res.skipped, res.found, nullString(engine), nullString(msg), id)
	}

	excl, err := Exclusions(ctx, s.DB, st.ID)
	if err != nil {
		finish(ScanError, err.Error())
		return res, err
	}
	home := "/home/" + st.User
	prune := make([]string, 0, len(excl))
	for _, e := range excl {
		prune = append(prune, home+"/"+e)
	}
	list, err := system.ClamAVListFiles(st.User, SiteDirs(st.User), prune)
	if err != nil {
		finish(ScanError, err.Error())
		return res, err
	}
	out, err := s.Run.Run(ctx, list)
	if err != nil {
		finish(ScanError, "file list: "+err.Error())
		return res, err
	}
	if out.Truncated {
		err := errors.New("file list too long")
		finish(ScanError, err.Error())
		return res, err
	}
	files, skipped := selectFiles(out.Stdout, home, since, s.maxFileSize())
	res.files, res.skipped = len(files), skipped
	var found []detection
	// Par lots de scanBatch fichiers (chemins en arguments, G-269). Une erreur de clamdscan qui
	// ne nomme pas un fichier (démon injoignable, pas de réponse) fait échouer l'analyse : elle
	// n'est jamais prise pour un site sain.
	for start := 0; start < len(files); start += scanBatch {
		batch := files[start:min(start+scanBatch, len(files))]
		c, err := system.ClamdScan(st.User, batch, ScanTimeout)
		if err != nil {
			finish(ScanError, err.Error())
			return res, err
		}
		r, err := s.Run.Run(ctx, c)
		f, unreadable, global := parseScan(r.Stdout, home)
		found = append(found, f...)
		res.unreadable += unreadable
		if global != "" {
			err := errors.New("clamdscan: " + global)
			finish(ScanError, err.Error())
			return res, err
		}
		if err != nil && len(f) == 0 && unreadable == 0 {
			finish(ScanError, "clamdscan: "+err.Error())
			return res, err
		}
	}
	// Cœur de WordPress (G-224) : fichiers modifiés ajoutés aux détections.
	wp := s.checkWordPress(ctx, st)
	found = append(found, wp.found...)
	found, err = s.record(ctx, st, id, found)
	if err != nil {
		finish(ScanError, err.Error())
		return res, err
	}
	res.found = len(found)
	var notes []string
	if res.unreadable > 0 {
		notes = append(notes, fmt.Sprintf("%d file(s) could not be read (removed or changed during the scan).", res.unreadable))
	}
	if res.skipped > 0 {
		notes = append(notes, fmt.Sprintf("%d file(s) not scanned (larger than %d MB or with a line break in the name).", res.skipped, s.maxFileSize()>>20))
	}
	if wp.note != "" {
		notes = append(notes, wp.note)
	}
	status := ScanClean
	if res.found > 0 {
		status = ScanInfected
		s.notifyFound(ctx, st, found)
	}
	finish(status, strings.Join(notes, " "))
	return res, nil
}

// selectFiles lit la sortie de ClamAVListFiles : chemins à analyser (sous home, modifiés depuis
// since s'il n'est pas nul) et nombre de fichiers écartés (trop gros, ou nom avec un saut de
// ligne : la liste passée à clamdscan est une ligne par fichier).
func selectFiles(out []byte, home string, since time.Time, maxSize int64) ([]string, int) {
	var files []string
	skipped := 0
	limit := float64(since.Unix()) + float64(since.Nanosecond())/1e9
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		f := strings.SplitN(string(rec), " ", 4)
		if len(f) != 4 || !strings.HasPrefix(f[3], home+"/") {
			continue
		}
		mtime, err1 := strconv.ParseFloat(f[0], 64)
		ctime, err2 := strconv.ParseFloat(f[1], 64)
		size, err3 := strconv.ParseInt(f[2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		if !since.IsZero() && mtime < limit && ctime < limit {
			continue
		}
		if size > maxSize || strings.ContainsAny(f[3], "\n\r") {
			skipped++
			continue
		}
		files = append(files, f[3])
	}
	sort.Strings(files)
	return files, skipped
}

// detection : fichier détecté (chemin relatif au dossier du compte).
type detection struct{ path, signature string }

// parseScan lit la sortie de clamdscan : détections sous home, et nombre de fichiers illisibles.
// global : première erreur qui ne nomme pas un fichier (démon injoignable, pas de réponse,
// option refusée) ; vide sinon.
func parseScan(out []byte, home string) (found []detection, unreadable int, global string) {
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, "ERROR: Can't access file "):
			unreadable++
		case strings.HasPrefix(line, "ERROR:"), strings.HasSuffix(line, ": no reply from clamd"):
			if global == "" {
				global = line
			}
		case strings.HasSuffix(line, " ERROR"):
			unreadable++ // « <chemin>: <raison> ERROR » : fichier non analysé
		case strings.HasSuffix(line, " FOUND"):
			body := strings.TrimSuffix(line, " FOUND")
			i := strings.LastIndex(body, ": ")
			if i <= 0 {
				continue
			}
			p, sig := body[:i], strings.TrimSpace(body[i+2:])
			if !strings.HasPrefix(p, home+"/") || sig == "" || path.Clean(p) != p {
				continue
			}
			found = append(found, detection{path: strings.TrimPrefix(p, home+"/"), signature: sig})
		}
	}
	return found, unreadable, global
}

// scanBatch : fichiers par appel de clamdscan (chemins en arguments, loin de la limite du noyau).
const scanBatch = 200

// record enregistre les détections et rend celles qui sont signalées : une détection ouverte du
// même fichier et de la même signature est mise à jour, sinon une ligne est ajoutée. Un fichier
// déjà jugé sain (détection ignorée ou fichier restauré, G-222) n'est plus signalé pour cette
// signature : seule sa date de dernière détection change.
func (s *Scanner) record(ctx context.Context, st *site.Site, scanID int64, found []detection) ([]detection, error) {
	now := store.FormatTime(s.now())
	var kept []detection
	for _, d := range found {
		res, err := s.DB.ExecContext(ctx, `UPDATE antivirus_finding SET last_seen_at = ? WHERE site_id = ? AND path = ? AND signature = ? AND status IN (?, ?)`,
			now, st.ID, d.path, d.signature, FindingIgnored, FindingRestored)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			continue
		}
		kept = append(kept, d)
		res, err = s.DB.ExecContext(ctx, `UPDATE antivirus_finding SET last_seen_at = ?, updated_at = ?, scan_id = ? WHERE site_id = ? AND path = ? AND signature = ? AND status = ?`,
			now, now, scanID, st.ID, d.path, d.signature, FindingDetected)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			continue
		}
		if _, err := s.DB.ExecContext(ctx, `INSERT INTO antivirus_finding (site_id, scan_id, path, signature, status, first_seen_at, last_seen_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			st.ID, scanID, d.path, d.signature, FindingDetected, now, now, now); err != nil {
			return nil, err
		}
	}
	return kept, nil
}

// notifyFound : notification critique (une par site non lue à la fois), envoyée aussi par les
// alertes externes si elles sont réglées.
func (s *Scanner) notifyFound(ctx context.Context, st *site.Site, found []detection) {
	var b strings.Builder
	fmt.Fprintf(&b, "%d file(s) detected by the antivirus on %s. Nothing was deleted or moved: check each file (Site > Protection > Antivirus).\n", len(found), st.DomainName)
	for i, d := range found {
		if i == notifiedFiles {
			fmt.Fprintf(&b, "… and %d more.\n", len(found)-notifiedFiles)
			break
		}
		fmt.Fprintf(&b, "%s: %s\n", d.path, d.signature)
	}
	_, _ = notify.Add(ctx, s.DB, notify.SeverityCritical, "Malware detected on "+st.DomainName, strings.TrimRight(b.String(), "\n"), s.now())
}

// exclusionRe : chemin relatif au dossier du compte, sans « .. » ni caractère spécial de find.
var exclusionRe = regexp.MustCompile(`^(htdocs|tmp)(/[A-Za-z0-9._@+-][A-Za-z0-9 ._@+-]*)+$`)

// ParseExclusions valide les exclusions saisies (une par ligne, lignes vides ignorées, doublons
// retirés) : chemins sous htdocs ou tmp du site, sans « .. », MaxExclusions au plus.
func ParseExclusions(text string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		e := strings.TrimSpace(strings.TrimRight(line, "\r"))
		e = strings.TrimRight(e, "/")
		if e == "" {
			continue
		}
		if !exclusionRe.MatchString(e) || path.Clean(e) != e || strings.Contains("/"+e+"/", "/../") || strings.Contains("/"+e+"/", "/./") {
			return nil, ErrExclusion
		}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	if len(out) > MaxExclusions {
		return nil, ErrExclusion
	}
	return out, nil
}

// Exclusions : exclusions enregistrées du site.
func Exclusions(ctx context.Context, db *store.DB, siteID int64) ([]string, error) {
	var text string
	err := db.QueryRowContext(ctx, `SELECT exclusions FROM antivirus_site WHERE site_id = ?`, siteID).Scan(&text)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return ParseExclusions(text)
}

// SetExclusions enregistre les exclusions du site (déjà validées par ParseExclusions).
func SetExclusions(ctx context.Context, db *store.DB, siteID int64, excl []string, now time.Time) error {
	_, err := db.ExecContext(ctx, `INSERT INTO antivirus_site (site_id, exclusions, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (site_id) DO UPDATE SET exclusions = excluded.exclusions, updated_at = excluded.updated_at`, siteID, strings.Join(excl, "\n"), store.FormatTime(now))
	return err
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
