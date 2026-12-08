package antivirus

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"w3panel/internal/store"
)

// Lecture des analyses et des détections (page du site, wpanelctl antivirus:status).

// ScanRow : une analyse d'un site.
type ScanRow struct {
	ID                         int64
	Kind, Status               string
	RequestedBy                string
	Created, Started, Finished time.Time
	Files, Skipped, Found      int
	Signatures, Message        string
}

// Finding : un fichier détecté (chemin relatif au dossier du compte).
type Finding struct {
	ID                  int64
	Path, Signature     string
	Status              string
	FirstSeen, LastSeen time.Time
	// QuarantineID : entrée de la quarantaine (état quarantined) ; SHA256 : empreinte du
	// fichier mis en quarantaine (G-222).
	QuarantineID, SHA256 string
}

// SiteLast : dernière analyse d'un site et nombre de détections ouvertes.
type SiteLast struct {
	Domain string
	ScanRow
	Open int
}

// MaxListedFindings : détections rendues pour un site au plus (les ouvertes d'abord).
const MaxListedFindings = 200

// Pending : demandes du panneau en attente.
func (s *Scanner) Pending(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM antivirus_scan WHERE status = ?`, ScanQueued).Scan(&n)
	return n, err
}

// RecoverInterrupted clôt les analyses restées « en cours » (passe interrompue : arrêt de la
// machine, processus tué). Appelée sous le verrou des passes : aucune autre ne tourne.
func (s *Scanner) RecoverInterrupted(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE antivirus_scan SET status = ?, finished_at = ?, message = 'Interrupted.' WHERE status = ?`,
		ScanError, store.FormatTime(s.now()), ScanRunning)
	return err
}

func scanRow(sc interface{ Scan(...any) error }, extra ...any) (ScanRow, error) {
	var r ScanRow
	var by, sig, msg sql.NullString
	var created, started, finished sql.NullTime
	dest := append([]any{&r.ID, &r.Kind, &r.Status, &by, &created, &started, &finished, &r.Files, &r.Skipped, &r.Found, &sig, &msg}, extra...)
	if err := sc.Scan(dest...); err != nil {
		return r, err
	}
	r.RequestedBy, r.Signatures, r.Message = by.String, sig.String, msg.String
	r.Created, r.Started, r.Finished = created.Time, started.Time, finished.Time
	return r, nil
}

const scanColumns = `a.id, a.kind, a.status, a.requested_by, a.created_at, a.started_at, a.finished_at, a.files, a.skipped, a.found, a.signatures, a.message`

// SiteScans : dernières analyses du site, de la plus récente à la plus ancienne.
func SiteScans(ctx context.Context, db *store.DB, siteID int64, limit int) ([]ScanRow, error) {
	rows, err := db.QueryContext(ctx, `SELECT `+scanColumns+` FROM antivirus_scan a WHERE a.site_id = ? ORDER BY a.id DESC LIMIT ?`, siteID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanRow{}
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SiteFindings : détections du site, les ouvertes d'abord, puis les plus récentes.
func SiteFindings(ctx context.Context, db *store.DB, siteID int64) ([]Finding, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, path, signature, status, first_seen_at, last_seen_at, quarantine_id, sha256 FROM antivirus_finding WHERE site_id = ?
		ORDER BY status = ? DESC, last_seen_at DESC, id DESC LIMIT ?`, siteID, FindingDetected, MaxListedFindings)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		var f Finding
		var first, last sql.NullTime
		var qid, sum sql.NullString
		if err := rows.Scan(&f.ID, &f.Path, &f.Signature, &f.Status, &first, &last, &qid, &sum); err != nil {
			return nil, err
		}
		f.FirstSeen, f.LastSeen, f.QuarantineID, f.SHA256 = first.Time, last.Time, qid.String, sum.String
		out = append(out, f)
	}
	return out, rows.Err()
}

// LastScans : dernière analyse de chaque site analysé, par nom de domaine.
func LastScans(ctx context.Context, db *store.DB) ([]SiteLast, error) {
	rows, err := db.QueryContext(ctx, `SELECT `+scanColumns+`, s.domain_name,
		(SELECT COUNT(*) FROM antivirus_finding f WHERE f.site_id = s.id AND f.status = ?)
		FROM antivirus_scan a JOIN site s ON s.id = a.site_id
		WHERE a.id = (SELECT MAX(b.id) FROM antivirus_scan b WHERE b.site_id = a.site_id) ORDER BY s.domain_name`, FindingDetected)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteLast
	for rows.Next() {
		var l SiteLast
		r, err := scanRow(rows, &l.Domain, &l.Open)
		if err != nil {
			return nil, err
		}
		l.ScanRow = r
		out = append(out, l)
	}
	return out, rows.Err()
}

// OpenFindings : détections ouvertes de tous les sites (tableau de bord).
func OpenFindings(ctx context.Context, db *store.DB) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM antivirus_finding WHERE status = ?`, FindingDetected).Scan(&n)
	return n, err
}

// SiteFinding : une détection du site (ErrFindingNotFound si elle n'existe pas ou appartient à
// un autre site).
func SiteFinding(ctx context.Context, db *store.DB, siteID, id int64) (Finding, error) {
	var f Finding
	var first, last sql.NullTime
	var qid, sum sql.NullString
	err := db.QueryRowContext(ctx, `SELECT id, path, signature, status, first_seen_at, last_seen_at, quarantine_id, sha256 FROM antivirus_finding WHERE id = ? AND site_id = ?`, id, siteID).
		Scan(&f.ID, &f.Path, &f.Signature, &f.Status, &first, &last, &qid, &sum)
	if errors.Is(err, sql.ErrNoRows) {
		return f, ErrFindingNotFound
	}
	f.FirstSeen, f.LastSeen, f.QuarantineID, f.SHA256 = first.Time, last.Time, qid.String, sum.String
	return f, err
}
