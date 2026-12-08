package git

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/modules/git/gitexec"
	"w3panel/internal/siteshell"
)

// Commandes après la mise à jour (G-403) : écrites par l'administrateur ou le gestionnaire de
// sites sous le bouton « Update site », lancées par w3panel-root (gitexec.OpCommands) sous le
// compte du site, dans le dossier du dépôt, après une mise à jour qui a appliqué des commits ;
// jamais après un retour arrière ni un changement de branche. Un échec n'annule pas la mise à
// jour : il est inscrit dans l'historique.

const (
	// CommandsTimeout : durée maximale des commandes.
	CommandsTimeout = 10 * time.Minute
	// OpCommands : type d'opération de l'historique.
	OpCommands = "commands"
	// Événements du journal d'audit : commandes changées, commandes lancées.
	EventCommands    = "GIT_COMMANDS"
	EventCommandsRun = "GIT_COMMANDS_RUN"
	roleSiteManager  = "ROLE_SITE_MANAGER"
)

// running : sites dont les commandes tournent (début), dans ce processus : toute autre
// opération Git du site est refusée jusqu'à leur fin (lock).
var running sync.Map

// CommandsRunning : début des commandes en cours du site (zéro : aucune).
func CommandsRunning(siteID int64) time.Time {
	if v, ok := running.Load(siteID); ok {
		return v.(time.Time)
	}
	return time.Time{}
}

// CanEditCommands : l'administrateur et le gestionnaire de sites écrivent les commandes ; un
// client les voit seulement.
func CanEditCommands(role string) bool { return role == roleAdmin || role == roleSiteManager }

// SaveCommands : commandes normalisées et enregistrées (vide : aucune) ; formError si refusées.
func (x *host) SaveCommands(ctx context.Context, s module.SiteRef, text string) (string, error) {
	cmds, err := siteshell.NormalizeScript(text)
	if err != nil {
		return "", formError(commandsErrors[err])
	}
	if err := SetCommands(ctx, x.db, s.ID, cmds, time.Now()); err != nil {
		return "", err
	}
	x.audit(EventCommands, map[string]any{"domainName": s.Domain, "commands": cmds})
	return cmds, nil
}

// commandsErrors : messages (traduits) des refus de siteshell.NormalizeScript.
var commandsErrors = map[error]string{
	siteshell.ErrScriptTooLong:  "The commands are too long: 4096 characters at most.",
	siteshell.ErrScriptLines:    "The commands are too long: 50 lines at most.",
	siteshell.ErrScriptControls: "The commands contain invalid characters.",
}

// runCommands lance les commandes du dépôt relié et inscrit leur fin dans l'historique (version
// after : celle que la mise à jour a posée). Le site doit déjà être marqué dans running (update) :
// la marque est retirée à la fin.
func (x *host) runCommands(ctx context.Context, s module.SiteRef, l *Link, after string) (*siteshell.Result, error) {
	defer running.Delete(s.ID)
	rec := x.record(ctx, s, l, OpCommands, l.Branch)
	php := s.PHPVersion
	if !siteshell.ValidPHP(php) {
		php = ""
	}
	req := gitexec.Request{Op: gitexec.OpCommands, Account: s.User, Dir: l.Directory, Commands: l.Commands, PHP: php,
		TimeoutSec: int(CommandsTimeout / time.Second)}
	resp, err := runRoot(ctx, x.root, req, CommandsTimeout+2*time.Minute)
	if err == nil && resp.Commands == nil {
		err = errBadResponse
	}
	if err != nil {
		rec.done(ResultFailure, err.Error(), "", after)
		x.audit(EventCommandsRun, map[string]any{"domainName": s.Domain, "commit": after, "result": ResultFailure, "error": err.Error()})
		return nil, err
	}
	res := resp.Commands
	result := ResultSuccess
	if res.Code != 0 {
		result = ResultFailure
	}
	rec.done(result, CommandsMessage(res), "", after)
	x.audit(EventCommandsRun, map[string]any{"domainName": s.Domain, "commit": after, "result": result, "code": res.Code, "timedOut": res.TimedOut})
	return res, nil
}

// CommandsMessage : message de l'historique : cause d'un échec, puis la fin de la sortie,
// débarrassée des séquences de couleur et des retours chariot des barres de progression.
func CommandsMessage(res *siteshell.Result) string {
	var b strings.Builder
	switch {
	case res.TimedOut:
		b.WriteString("stopped after " + strconv.Itoa(int(CommandsTimeout/time.Minute)) + " minutes\n")
	case res.Code != 0:
		b.WriteString("exit code " + strconv.Itoa(res.Code) + "\n")
	}
	if res.Clipped {
		b.WriteString("…\n")
	}
	b.WriteString(CleanOutput(res.Output))
	return strings.TrimRight(b.String(), "\n")
}

// CleanOutput : sortie lisible (siteshell.CleanOutput, commune aux actions des sites, G-404).
func CleanOutput(s string) string { return siteshell.CleanOutput(s) }
