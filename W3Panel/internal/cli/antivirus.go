package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"w3panel/internal/antivirus"
	"w3panel/internal/system"
)

// Antivirus des sites (G-221, lot A2) : analyses lancées par cron (incrémentale chaque nuit,
// complète chaque semaine ; demandes du panneau chaque minute) et état. Antivirus désactivé
// (par défaut) : les commandes ne font rien et rendent 0.

// antivirusLockFile : verrou d'une passe d'analyses, à côté de la base (une passe à la fois).
const antivirusLockFile = "antivirus.lock"

func antivirusCommands() []*Command {
	return []*Command{
		{Name: "antivirus:scan", Description: "wpanelctl antivirus:scan [--domainName=www.domain.com] [--full] [--queued]", Profiles: rootAndWpanel,
			Options: []Option{{Name: "domainName"}, {Name: "full", Flag: true}, {Name: "queued", Flag: true}}, Run: antivirusScan},
		{Name: "antivirus:status", Description: "wpanelctl antivirus:status", Profiles: rootAndWpanel, Run: antivirusStatus},
		{Name: "antivirus:quarantine:purge", Description: "wpanelctl antivirus:quarantine:purge", Profiles: rootAndWpanel, Run: antivirusQuarantinePurge},
		{Name: "antivirus:signatures:update", Description: "wpanelctl antivirus:signatures:update", Profiles: rootAndWpanel, Run: antivirusSignaturesUpdate},
	}
}

// antivirusSignaturesUpdate : signatures web de Linux Malware Detect mises à jour si leur
// version a changé (G-224, cron quotidien). Antivirus désactivé : rien, code 0 (cron).
func antivirusSignaturesUpdate(ctx context.Context, e *Env, _ *Input) int {
	svc, err := e.antivirusService()
	if err != nil {
		return e.Error(err.Error())
	}
	switch err := svc.UpdateLMD(ctx); {
	case errors.Is(err, antivirus.ErrDisabled):
		e.Println("<info>The antivirus is disabled: nothing to update.</info>")
		return 0
	case err != nil:
		return e.Error(err.Error())
	}
	e.Println("<info>Antivirus web signatures are up to date.</info>")
	return 0
}

// antivirusQuarantinePurge : copies de la quarantaine de plus de 30 jours supprimées (G-222,
// cron quotidien), même antivirus désactivé : des fichiers peuvent y rester après sa
// désactivation.
func antivirusQuarantinePurge(ctx context.Context, e *Env, _ *Input) int {
	svc, err := e.antivirusService()
	if err != nil {
		return e.Error(err.Error())
	}
	q := &antivirus.Quarantine{DB: e.DB, Run: svc.Run, Now: e.Now}
	n, err := q.Purge(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>Antivirus quarantine: %d file(s) deleted after 30 days.</info>", n))
	return 0
}

func (e *Env) antivirusService() (*antivirus.Service, error) {
	if e.Ops == nil || e.Ops.Run == nil {
		return nil, errors.New("The antivirus is not available.")
	}
	return &antivirus.Service{Run: e.Ops.Run}, nil
}

// antivirusScan : une passe d'analyses. Une autre passe en cours : rien, code 0 (cron). Démon
// non chargé faute de mémoire ou de signatures : message, code 1 (notification déjà posée).
func antivirusScan(ctx context.Context, e *Env, in *Input) int {
	svc, err := e.antivirusService()
	if err != nil {
		return e.Error(err.Error())
	}
	sc := &antivirus.Scanner{DB: e.DB, Run: svc.Run, Now: e.Now, Progress: e.Println}
	opts := antivirus.Options{Domain: in.Opt("domainName"), Full: in.Has("full"), Queued: in.Has("queued")}
	if opts.Queued && opts.Domain != "" {
		return e.Error("--queued and --domainName cannot be used together.")
	}
	// Demandes du panneau : rien en attente, rien à faire (lancée chaque minute).
	if opts.Queued {
		n, err := sc.Pending(ctx)
		if err != nil {
			return e.Error(err.Error())
		}
		if n == 0 {
			return 0
		}
	}
	unlock, err := system.LockFile(ctx, filepath.Join(filepath.Dir(e.DB.Path), antivirusLockFile), true, 0)
	if errors.Is(err, system.ErrLockBusy) {
		e.Println("An antivirus scan is already running.")
		return 0
	}
	if err != nil {
		return e.Error(err.Error())
	}
	defer unlock()
	if err := sc.RecoverInterrupted(ctx); err != nil {
		return e.Error(err.Error())
	}
	sum, err := sc.Scan(ctx, svc, opts)
	switch {
	case errors.Is(err, antivirus.ErrDisabled):
		e.Println(err.Error())
		return 0
	case err != nil:
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>Antivirus: %d site(s) scanned, %d with detections, %d failed.</info>", sum.Sites, sum.Infected, sum.Failed))
	if sum.Failed > 0 {
		return 1
	}
	return 0
}

// antivirusStatus : état de l'antivirus, puis la dernière analyse de chaque site analysé et
// le nombre de détections ouvertes.
func antivirusStatus(ctx context.Context, e *Env, _ *Input) int {
	svc, err := e.antivirusService()
	if err != nil {
		return e.Error(err.Error())
	}
	info, err := svc.Info(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	state := "disabled"
	if info.Enabled() {
		state = "enabled"
	}
	e.Println(fmt.Sprintf("antivirus=%s installed=%t mode=%s daemon=%t signatures=%t engine=%q", state, info.Installed, info.Mode, info.Daemon, info.Signatures, info.Engine))
	last, err := antivirus.LastScans(ctx, e.DB)
	if err != nil {
		return e.Error(err.Error())
	}
	for _, l := range last {
		finished := "-"
		if !l.Finished.IsZero() {
			finished = l.Finished.Format(time.RFC3339)
		}
		e.Println(fmt.Sprintf("%s last=%s kind=%s status=%s files=%d found=%d open=%d", l.Domain, finished, l.Kind, l.Status, l.Files, l.Found, l.Open))
	}
	return 0
}
