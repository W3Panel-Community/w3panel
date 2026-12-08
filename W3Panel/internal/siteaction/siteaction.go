// Package siteaction : actions personnalisées d'un site (G-404). Boutons écrits par
// l'administrateur ou le gestionnaire de sites (libellé, dossier de travail, commandes shell),
// affichés dans le menu burger et les tuiles de la page du site, lancés par tous ceux qui ont
// accès au site. Les commandes tournent sous le compte du site, confinées (internal/siteshell,
// « w3panel-root shell run »), 10 minutes au plus, une exécution à la fois par bouton.
package siteaction

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"w3panel/internal/siteshell"
	"w3panel/internal/store"
)

// Bornes.
const (
	MaxPerSite = 20 // boutons au plus par site
	MaxLabel   = 40 // caractères au plus d'un libellé
	// Timeout : durée maximale d'une exécution.
	Timeout = 10 * time.Minute
	// stale : exécution « en cours » plus ancienne : interrompue (panneau redémarré pendant
	// qu'elle tournait) ; le bouton peut être relancé.
	stale = Timeout + 5*time.Minute
)

// États du dernier lancement.
const (
	StateNone        = ""
	StateRunning     = "running"
	StateSuccess     = "success"
	StateFailure     = "failure"
	StateInterrupted = "interrupted" // calculé : « running » trop ancien
)

// Action : un bouton et son dernier lancement.
type Action struct {
	ID       int64
	SiteID   int64
	Label    string
	Dir      string // relatif au dossier du site ; vide : le dossier du site
	Commands string
	State    string
	Started  time.Time // zéro : jamais lancé
	Finished time.Time
	User     string
	Output   string
}

// Input : saisie contrôlée d'un bouton.
type Input struct {
	Label, Dir, Commands string
}

// Messages des refus de la saisie (anglais, traduits par le panneau).
const (
	MsgLabel      = "The label is required (40 characters at most)."
	MsgDir        = "The directory must be a path relative to the directory of the site, without “..”."
	MsgNoCommands = "The commands are required."
	MsgTooLong    = "The commands are too long: 4096 characters at most."
	MsgLines      = "The commands are too long: 50 lines at most."
	MsgControls   = "The commands contain invalid characters."
	MsgTooMany    = "A site has 20 actions at most."
)

// ErrTooMany : site qui a déjà MaxPerSite boutons ; ErrNotFound : bouton absent de ce site.
var (
	ErrTooMany  = errors.New(MsgTooMany)
	ErrNotFound = errors.New("action introuvable")
)

// Check : saisie normalisée (espaces autour du libellé et du dossier, « / » de tête et de fin
// du dossier retirés, commandes normalisées) ; msg non vide : refusée.
func Check(label, dir, commands string) (Input, string) {
	in := Input{Label: strings.TrimSpace(label), Dir: strings.Trim(strings.TrimSpace(dir), "/")}
	switch n := utf8.RuneCountInString(in.Label); {
	case n == 0 || n > MaxLabel || !utf8.ValidString(in.Label):
		return in, MsgLabel
	}
	for _, r := range in.Label {
		if r < 0x20 || r == 0x7f {
			return in, MsgLabel
		}
	}
	if siteshell.CheckDir(in.Dir) != nil {
		return in, MsgDir
	}
	cmds, err := siteshell.NormalizeScript(commands)
	in.Commands = cmds
	switch {
	case errors.Is(err, siteshell.ErrScriptTooLong):
		return in, MsgTooLong
	case errors.Is(err, siteshell.ErrScriptLines):
		return in, MsgLines
	case err != nil:
		return in, MsgControls
	case cmds == "":
		return in, MsgNoCommands
	}
	return in, ""
}

// Store : boutons des sites (table w3panel_site_action).
type Store struct{ DB *store.DB }

const columns = `id, site_id, label, directory, commands, last_state, last_started_at, last_finished_at, last_user, last_output`

func scan(sc interface{ Scan(...any) error }, now time.Time) (Action, error) {
	var (
		a                 Action
		started, finished sql.NullTime // le pilote lit les colonnes DATETIME en time.Time (UTC)
	)
	if err := sc.Scan(&a.ID, &a.SiteID, &a.Label, &a.Dir, &a.Commands, &a.State, &started, &finished, &a.User, &a.Output); err != nil {
		return a, err
	}
	if started.Valid {
		a.Started = started.Time.UTC()
	}
	if finished.Valid {
		a.Finished = finished.Time.UTC()
	}
	if a.State == StateRunning && now.Sub(a.Started) > stale {
		a.State = StateInterrupted
	}
	return a, nil
}

// List : boutons du site, dans l'ordre de création.
func (s Store) List(ctx context.Context, siteID int64, now time.Time) ([]Action, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+columns+` FROM w3panel_site_action WHERE site_id = ? ORDER BY id`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Action{}
	for rows.Next() {
		a, err := scan(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Get : bouton id du site siteID (ErrNotFound s'il n'est pas à ce site).
func (s Store) Get(ctx context.Context, siteID, id int64, now time.Time) (Action, error) {
	a, err := scan(s.DB.QueryRowContext(ctx, `SELECT `+columns+` FROM w3panel_site_action WHERE id = ? AND site_id = ?`, id, siteID), now)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// Create ajoute un bouton (ErrTooMany au-delà de MaxPerSite) et rend son identifiant.
func (s Store) Create(ctx context.Context, siteID int64, in Input, now time.Time) (int64, error) {
	ts := store.FormatTime(now)
	// Compte et ajout dans la même requête : deux ajouts simultanés ne dépassent pas la borne.
	res, err := s.DB.ExecContext(ctx, `INSERT INTO w3panel_site_action (site_id, label, directory, commands, created_at, updated_at)
		SELECT ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM w3panel_site_action WHERE site_id = ?) < ?`,
		siteID, in.Label, in.Dir, in.Commands, ts, ts, siteID, MaxPerSite)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrTooMany
	}
	return res.LastInsertId()
}

// Update change un bouton du site (son dernier lancement est gardé).
func (s Store) Update(ctx context.Context, siteID, id int64, in Input, now time.Time) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE w3panel_site_action SET label = ?, directory = ?, commands = ?, updated_at = ? WHERE id = ? AND site_id = ?`,
		in.Label, in.Dir, in.Commands, store.FormatTime(now), id, siteID)
	return affected(res, err)
}

// Delete retire un bouton du site (une exécution en cours va à son terme ; sa fin n'est
// inscrite nulle part).
func (s Store) Delete(ctx context.Context, siteID, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM w3panel_site_action WHERE id = ? AND site_id = ?`, id, siteID)
	return affected(res, err)
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Claim marque le bouton « en cours » pour user, s'il ne l'est pas déjà (ou plus : exécution
// interrompue) ; faux : déjà en cours, rien n'est lancé. Une seule requête : deux clics
// simultanés ne lancent qu'une exécution.
func (s Store) Claim(ctx context.Context, siteID, id int64, user string, now time.Time) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `UPDATE w3panel_site_action SET last_state = ?, last_started_at = ?, last_finished_at = NULL, last_user = ?, last_output = ''
		WHERE id = ? AND site_id = ? AND (last_state != ? OR last_started_at IS NULL OR last_started_at < ?)`,
		StateRunning, store.FormatTime(now), user, id, siteID, StateRunning, store.FormatTime(now.Add(-stale)))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// Finish inscrit la fin d'une exécution lancée à started (rien si le bouton a été relancé ou
// supprimé entre-temps).
func (s Store) Finish(ctx context.Context, id int64, started time.Time, state, output string, now time.Time) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE w3panel_site_action SET last_state = ?, last_finished_at = ?, last_output = ?
		WHERE id = ? AND last_state = ? AND last_started_at = ?`,
		state, store.FormatTime(now), output, id, StateRunning, store.FormatTime(started))
	return err
}

// RootFunc : « w3panel-root shell run » (demande JSON sur l'entrée, réponse sur la sortie).
type RootFunc func(ctx context.Context, stdin []byte, timeout time.Duration) ([]byte, error)

// Execute lance les commandes du bouton sous le compte account (php : version de PHP du site,
// vide : celle du système) et rend l'état et le texte à inscrire.
func Execute(ctx context.Context, root RootFunc, account, php string, a Action) (string, string) {
	if !siteshell.ValidPHP(php) {
		php = ""
	}
	req, _ := json.Marshal(siteshell.Request{Account: account, Dir: a.Dir, Commands: a.Commands, PHP: php, TimeoutSec: int(Timeout / time.Second)})
	out, err := root(ctx, req, Timeout+2*time.Minute)
	var res siteshell.Result
	if err == nil {
		if jerr := json.Unmarshal(out, &res); jerr != nil {
			err = errors.New("réponse illisible de w3panel-root")
		}
	}
	if err != nil {
		return StateFailure, err.Error()
	}
	state := StateSuccess
	if res.Code != 0 {
		state = StateFailure
	}
	return state, Message(res)
}

// Message : cause d'un échec, puis la fin de la sortie, lisible.
func Message(res siteshell.Result) string {
	var b strings.Builder
	switch {
	case res.TimedOut:
		b.WriteString("stopped after " + strconv.Itoa(int(Timeout/time.Minute)) + " minutes\n")
	case res.Code != 0:
		b.WriteString("exit code " + strconv.Itoa(res.Code) + "\n")
	}
	if res.Clipped {
		b.WriteString("…\n")
	}
	b.WriteString(siteshell.CleanOutput(res.Output))
	return strings.TrimRight(b.String(), "\n")
}
