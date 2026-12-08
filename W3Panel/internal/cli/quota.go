package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"w3panel/internal/diskquota"
	"w3panel/internal/system"
)

// Quotas de disque par site (G-299, lot Q1 de docs/todo_quotas-disque.md) : même action que la
// carte de Paramètres > Resources. w3panel-root lit la partition de /home et fait tous les
// contrôles. À l'activation, les seuils de disque enregistrés des sites sont posés (G-301).

func quotaCommands() []*Command {
	return []*Command{
		{Name: "quota:status", Description: "wpanelctl quota:status", Profiles: root, Run: quotaStatus},
		{Name: "quota:enable", Description: "wpanelctl quota:enable", Profiles: root, Run: quotaEnable},
		{Name: "quota:disable", Description: "wpanelctl quota:disable", Profiles: root, Run: quotaDisable},
		// Relevé des quotas (G-303) : cron toutes les 5 minutes, compte wpanel.
		{Name: "quota:check", Description: "wpanelctl quota:check", Profiles: rootAndWpanel, Run: quotaCheck},
	}
}

func (e *Env) quotaRunner() (system.Runner, error) {
	if e.Ops == nil || e.Ops.Run == nil {
		return nil, errors.New("Disk quotas are not available.")
	}
	return e.Ops.Run, nil
}

// printQuota affiche l'état des quotas.
func (e *Env) printQuota(s diskquota.Status) {
	line := fmt.Sprintf("Disk quotas: %s", s.State)
	if s.Reason != "" {
		line += fmt.Sprintf(" (%s)", s.Reason)
	}
	e.Println(line)
	if s.Target != "" {
		e.Println(fmt.Sprintf("  Partition: %s (%s, %s)", s.Target, s.Source, s.FSType))
	}
	yes := map[bool]string{true: "yes", false: "no"}
	if s.Supported() {
		e.Println(fmt.Sprintf("  /etc/fstab: %s, mounted with quotas: %s, quotas on: %s", yes[s.Fstab], yes[s.Mounted], yes[s.On]))
	}
}

func quotaStatus(ctx context.Context, e *Env, _ *Input) int {
	r, err := e.quotaRunner()
	if err != nil {
		return e.Error(err.Error())
	}
	s, err := diskquota.Read(ctx, r)
	if err != nil {
		return e.Error(err.Error())
	}
	e.printQuota(s)
	return 0
}

func quotaEnable(ctx context.Context, e *Env, _ *Input) int {
	r, err := e.quotaRunner()
	if err != nil {
		return e.Error(err.Error())
	}
	s, err := diskquota.Enable(ctx, r)
	if err != nil {
		return e.Error(err.Error())
	}
	// Seuils enregistrés posés dans le fichier des quotas, recréé (G-301).
	applied, aerr := e.Ops.ApplyDiskQuotas(ctx)
	_ = e.audit(ctx, "DISK_QUOTA_ENABLE", map[string]any{"target": s.Target, "source": s.Source, "sites": strings.Join(applied, ", ")})
	e.printQuota(s)
	e.Println(fmt.Sprintf("  Disk limits applied to %d site(s).", len(applied)))
	if aerr != nil {
		return e.Error(aerr.Error())
	}
	return 0
}

func quotaDisable(ctx context.Context, e *Env, _ *Input) int {
	r, err := e.quotaRunner()
	if err != nil {
		return e.Error(err.Error())
	}
	s, err := diskquota.Disable(ctx, r)
	if err != nil {
		return e.Error(err.Error())
	}
	_ = e.audit(ctx, "DISK_QUOTA_DISABLE", map[string]any{"target": s.Target, "source": s.Source})
	e.printQuota(s)
	return 0
}

// quotaCheck : relevé des quotas de disque des sites (G-303) ; quotas inactifs : rien, code 0.
func quotaCheck(ctx context.Context, e *Env, _ *Input) int {
	unlock, ok, code := periodicLock(ctx, e, "quota-check")
	if !ok {
		return code
	}
	defer unlock()
	r, err := e.quotaRunner()
	if err != nil {
		return e.Error(err.Error())
	}
	c := &diskquota.Checker{DB: e.DB, Run: r, Now: e.Now}
	rep, err := c.Check(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	if !rep.Active {
		e.Println("<info>Disk quotas are inactive: nothing to check.</info>")
		return 0
	}
	e.Println(fmt.Sprintf("<info>Disk quotas: %d site(s) checked, %d notification(s).</info>", rep.Sites, len(rep.Notified)))
	return 0
}
