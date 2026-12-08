package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"w3panel/internal/site"
	"w3panel/internal/siteops"
)

// Limites de ressources d'un site (G-268, LP-AUDIT-007) : site:limits affiche les limites d'un
// site ; avec --memory, --cpu ou --tasks, les change (pool réécrit, service PHP-FPM du site et
// tranche utilisateur limités) ; avec --reset, le site suit de nouveau les limites par défaut
// (réglées dans Paramètres > Resources, G-286). --disk : seuil de disque en Mio, 0 = illimité
// (G-301 ; posé par quota quand les quotas de disque sont actifs).

// limitsCommands déclare la commande des limites.
func limitsCommands() []*Command {
	return []*Command{
		{Name: "site:limits", Description: "wpanelctl site:limits --domainName=www.domain.com [--memory=1024] [--cpu=100] [--tasks=200] [--disk=10240] [--reset]", Profiles: root,
			Options: []Option{{Name: "domainName", Required: true}, {Name: "memory"}, {Name: "cpu"}, {Name: "tasks"}, {Name: "disk"}, {Name: "reset", Flag: true}}, Run: siteLimits},
	}
}

func siteLimits(ctx context.Context, e *Env, in *Input) int {
	if e.Ops == nil {
		return e.Error("The sites are not available.")
	}
	domain := strings.TrimSpace(in.Opt("domainName"))
	st, err := site.Repo{DB: e.DB}.ByName(ctx, domain)
	if err != nil {
		return e.Error(err.Error())
	}
	if st == nil {
		return e.Error(fmt.Sprintf("Site \"%s\" does not exist.", domain))
	}
	def, err := e.Ops.DefaultLimits(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	if in.Has("reset") {
		if in.Has("memory") || in.Has("cpu") || in.Has("tasks") || in.Has("disk") {
			return e.Error("The \"--reset\" option cannot be used with --memory, --cpu, --tasks or --disk.")
		}
		l, err := e.Ops.ResetSiteLimits(ctx, st)
		if err != nil {
			return e.Error(err.Error())
		}
		_ = e.audit(ctx, "SITE_LIMITS_RESET", map[string]any{"site": st.DomainName, "memoryMiB": l.MemoryMiB, "cpuPercent": l.CPUPercent, "tasks": l.Tasks, "diskMiB": l.DiskMiB})
		e.Println(fmt.Sprintf("%s: memory %d MiB, CPU %d %% of a core, %d processes, disk %s (default limits, applied).", st.DomainName, l.MemoryMiB, l.CPUPercent, l.Tasks, diskText(l)))
		return 0
	}
	cur, err := e.Ops.SiteLimits(ctx, st.ID)
	if err != nil {
		return e.Error(err.Error())
	}
	next := cur
	changed := false
	for _, f := range []struct {
		name string
		dst  *int
	}{{"memory", &next.MemoryMiB}, {"cpu", &next.CPUPercent}, {"tasks", &next.Tasks}, {"disk", &next.DiskMiB}} {
		if !in.Has(f.name) {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(in.Opt(f.name)))
		if err != nil {
			return e.Error(fmt.Sprintf("The \"--%s\" option must be a number.", f.name))
		}
		*f.dst, changed = n, true
	}
	if changed {
		if err := e.Ops.SetSiteLimits(ctx, st, next); err != nil {
			return e.Error(err.Error())
		}
		_ = e.audit(ctx, "SITE_LIMITS", map[string]any{"site": st.DomainName, "memoryMiB": next.MemoryMiB, "cpuPercent": next.CPUPercent, "tasks": next.Tasks, "diskMiB": next.DiskMiB})
	}
	e.Println(fmt.Sprintf("%s: memory %d MiB, CPU %d %% of a core, %d processes, disk %s%s.", st.DomainName, next.MemoryMiB, next.CPUPercent, next.Tasks, diskText(next),
		map[bool]string{true: " (applied)", false: ""}[changed]))
	if next == def && !changed {
		e.Println("  Default limits of a site.")
	}
	return 0
}

// diskText : seuil de disque lisible (« unlimited », ou seuil et limite dure).
func diskText(l siteops.Limits) string {
	if l.DiskMiB == 0 {
		return "unlimited"
	}
	return fmt.Sprintf("%d MiB (hard limit %d MiB)", l.DiskMiB, l.HardDiskMiB())
}
