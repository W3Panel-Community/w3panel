package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"w3panel/internal/cronjobs"
	"w3panel/internal/hostrebuild"
	"w3panel/internal/siteredis"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/siteusers"
	"w3panel/internal/waf"
)

// hostRebuildCommands : « wpanelctl host:rebuild » (LP-AUDIT-181), lancée par w3panel-rebuild
// après la remise de l'archive système sur une machine neuve.
func hostRebuildCommands() []*Command {
	return []*Command{
		{Name: "host:rebuild", Description: "wpanelctl host:rebuild [--no-restore] (clé privée age des archives chiffrées sur l'entrée standard)", Profiles: root,
			Options: []Option{{Name: "no-restore", Flag: true}}, Run: hostRebuild},
	}
}

// hostRebuild recrée les sites de la base sur la machine, puis restaure la dernière archive de
// chacun (sauf --no-restore), avec repli sur les précédentes ; une relance reprend un passage
// interrompu (journal, OPS-03, G-372). La clé privée age, si les archives sont chiffrées, est
// lue sur l'entrée standard (jamais en argument).
func hostRebuild(ctx context.Context, e *Env, in *Input) int {
	if e.Ops == nil || e.Sites == nil {
		return e.Error("The sites are not available.")
	}
	opt := hostrebuild.Options{Restore: !in.Has("no-restore")}
	if opt.Restore && e.In != nil && !e.IsTTY {
		key, err := io.ReadAll(io.LimitReader(e.In, 64<<10))
		if err != nil {
			return e.Error(err.Error())
		}
		opt.Identity = []byte(strings.TrimSpace(string(key)))
	}
	r := &hostrebuild.Rebuilder{
		DB: e.DB, Sites: e.Sites, Databases: e.Databases,
		Cron:     &cronjobs.Service{DB: e.DB, Run: e.Ops.Run, Now: e.Now},
		Security: &sitesecurity.Service{Ops: e.Ops, Now: e.Now},
		Redis:    &siteredis.Service{DB: e.DB, Run: e.Ops.Run, Now: e.Now},
		WAF:      &waf.Service{DB: e.DB, Run: e.Ops.Run, Ops: e.Ops, Now: e.Now},
		Users:    &siteusers.Service{DB: e.DB, Run: e.Ops.Run, Now: e.Now, PasswdFile: e.PasswdFile},
	}
	if e.RemoteBackup != nil {
		r.Backup = e.RemoteBackup // interface : jamais un pointeur nil typé
	}
	rep, err := r.Run(ctx, opt)
	for _, res := range rep.Sites {
		line := fmt.Sprintf("%s (%s) : %s", res.Domain, res.User, res.Status)
		if res.Err != nil {
			line += " — " + res.Err.Error()
		}
		if res.Restored != "" {
			line += " ; archive " + res.Restored
		}
		if len(res.Skipped) > 0 {
			line += " ; archives plus récentes écartées : " + strings.Join(res.Skipped, " ; ")
		}
		if res.RestoreErr != nil {
			line += " ; restauration en échec : " + strings.ReplaceAll(res.RestoreErr.Error(), "\n", " ; ")
		}
		tag := "info"
		if res.Err != nil || res.RestoreErr != nil {
			tag = "error"
		}
		e.Println("<" + tag + ">" + line + "</" + tag + ">")
	}
	if rep.Schedule {
		e.Println("<info>Sauvegarde distante replanifiée.</info>")
	} else if rep.ScheduleNote != "" {
		e.Println("<comment>" + rep.ScheduleNote + "</comment>")
	}
	if err != nil {
		return e.Error(err.Error())
	}
	return 0
}
