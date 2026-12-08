package panel

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/http"
	"runtime"
	"strconv"

	"w3panel/internal/dashboard"
	"w3panel/internal/diskquota"
	"w3panel/internal/instance"
	"w3panel/internal/sitemetrics"
	"w3panel/internal/siteops"
	"w3panel/internal/web"
)

// chart : données d'un graphique pour les gabarits (name, information, data, categories ;
// greatestValue pour la charge).
type chart map[string]any

// instanceInfo : informations du serveur (objet « instance » des gabarits) ; une erreur est
// journalisée et laisse les valeurs connues.
func (p *Panel) instanceInfo(r *http.Request) instance.Info {
	if p.Instance == nil {
		return instance.Info{}
	}
	info, err := p.Instance(r.Context())
	if err != nil {
		web.LoggerFrom(r.Context()).Warn("informations du serveur", "erreur", err)
	}
	return info
}

// dashboard : tableau de bord de l'instance (processeur, mémoire, disque, charge) sur la
// période timeRange. Les séries viennent des tables instance_*, alimentées par le démon de
// mesures (internal/metrics).
func (p *Panel) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// Client (rôle sans vue de tous les sites) : ses sites seulement (G-298). Administrateur et
	// gestionnaire de sites gardent la vue du serveur (décision 1 de l'utilisateur).
	if u := CurrentUser(ctx); u != nil && !u.SeesAllSites() {
		p.clientDashboard(w, r)
		return
	}
	translate := p.translator(r)
	timeRange := dashboard.ParseRange(r.URL.Query().Get("timeRange"))
	win := dashboard.NewWindow(timeRange, p.Now().UTC())
	series, err := dashboard.Load(ctx, p.DB, win)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	info := p.instanceInfo(r)
	categories := win.Categories(p.userLocation(r))
	diskTotal := p.DiskTotal
	if diskTotal == nil {
		diskTotal = instance.DiskTotal
	}
	rootSize, homeSize := instance.HumanSize(diskTotal("/"), "GB"), instance.HumanSize(diskTotal("/home"), "GB")
	// Couleurs des courbes choisies par le front (web/src/charts.js), selon le thème clair ou sombre.
	disk := []any{map[string]any{"name": fmt.Sprintf("/ (%s)", rootSize), "data": series.Disk["/"]}}
	if homeSize != rootSize {
		disk = append(disk, map[string]any{"name": fmt.Sprintf("/home (%s)", homeSize), "data": series.Disk["/home"]})
	}
	cpuInfo := fmt.Sprintf("%d %s", info.Cores, translate("CPU"))
	load := []any{
		map[string]any{"name": translate("1 Minute"), "data": series.Load[1]},
		map[string]any{"name": translate("5 Minutes"), "data": series.Load[5]},
		map[string]any{"name": translate("15 Minutes"), "data": series.Load[15]},
	}
	// Le gabarit insère greatestValue tel quel dans le JavaScript (max de l'axe Y).
	greatest := strconv.FormatFloat(series.GreatestLoad(), 'f', -1, 64)
	// « cloud » toujours vide : l'encart générique est affiché, jamais les encarts propres
	// aux fournisseurs cloud prévus par le gabarit.
	p.render(w, r, "Frontend/Dashboard/index.html.twig", map[string]any{
		"cloud": "", "user": userView(CurrentUser(ctx)), "timeRange": timeRange,
		"cpuChart":         chart{"name": "CPU Usage", "information": cpuInfo, "data": series.CPU, "categories": categories},
		"memoryChart":      chart{"name": "Memory Usage", "information": instance.HumanSize(info.MemoryBytes, "GB"), "data": series.Memory, "categories": categories},
		"diskChart":        chart{"name": "Disk Usage", "information": "", "data": disk, "categories": categories},
		"loadAverageChart": chart{"name": "Load Average", "information": cpuInfo, "data": load, "categories": categories, "greatestValue": greatest},
	})
}

// clientSiteIDs : sites rattachés au compte (user_sites), comme la liste des sites d'un client.
func (p *Panel) clientSiteIDs(ctx context.Context, userID int64) ([]int64, error) {
	rows, err := p.DB.QueryContext(ctx, `SELECT s.id FROM site s JOIN user_sites us ON us.site_id = s.id WHERE us.user_id = ? ORDER BY s.id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// cpuOfAllocation : part du processeur alloué utilisée, en %. machinePercent : mesure des
// sites en % de toute la machine (internal/metrics) ; allocatedPercent : somme des quotas en %
// d'un cœur (CPUQuota). 100 = tout le processeur alloué ; plus est possible (deux budgets par
// site, L343).
func cpuOfAllocation(machinePercent float64, cores, allocatedPercent int) float64 {
	if allocatedPercent <= 0 || cores <= 0 {
		return 0
	}
	return math.Round(machinePercent*float64(cores)/float64(allocatedPercent)*10000) / 100
}

// clientDashboard : tableau de bord d'un client (G-298) : ses sites seulement, additionnés et
// rapportés aux ressources qui leur sont allouées (Paramètres > Resources, G-268). Rien du
// serveur : ni nom, ni adresse, ni taille, ni charge.
func (p *Panel) clientDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	translate := p.translator(r)
	timeRange := dashboard.ParseRange(r.URL.Query().Get("timeRange"))
	win := dashboard.NewWindow(timeRange, p.Now().UTC())
	ids, err := p.clientSiteIDs(ctx, CurrentUser(ctx).ID)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	ops := p.siteOperations()
	var alloc siteops.Limits
	diskLimited := 0 // sites avec un seuil de disque (G-303)
	for _, id := range ids {
		l, err := ops.SiteLimits(ctx, id)
		if err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		alloc.MemoryMiB += l.MemoryMiB
		alloc.CPUPercent += l.CPUPercent
		alloc.Tasks += l.Tasks
		alloc.DiskMiB += l.DiskMiB
		if l.DiskMiB > 0 {
			diskLimited++
		}
	}
	// Sites au-delà de leur quota de disque (G-303) : bandeau par site.
	var diskBanners []map[string]any
	if states, err := diskquota.SiteStates(ctx, p.DB, ids); err == nil {
		for _, id := range ids {
			if st, ok := states[id]; ok {
				v := diskQuotaView(st)
				var domain string
				_ = p.DB.QueryRowContext(ctx, `SELECT domain_name FROM site WHERE id = ?`, id).Scan(&domain)
				v["domain"] = domain
				diskBanners = append(diskBanners, v)
			}
		}
	}
	// Mesure par quota (toutes les 5 minutes) quand les quotas sont actifs : état relevé.
	var quotaMeasured bool
	_ = p.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM w3panel_site_disk_quota)`).Scan(&quotaMeasured)
	series, err := sitemetrics.LoadTotal(ctx, p.DB, ids, win)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	// Cœurs de la machine : seulement pour convertir la mesure, jamais affichés au client.
	cores := p.instanceInfo(r).Cores
	if cores <= 0 {
		cores = runtime.NumCPU()
	}
	cpu := make([]float64, len(series.CPU))
	for i, v := range series.CPU {
		cpu[i] = cpuOfAllocation(v, cores, alloc.CPUPercent)
	}
	limit := make([]float64, len(series.Memory))
	for i := range limit {
		limit[i] = float64(alloc.MemoryMiB)
	}
	allocatedCores := strconv.FormatFloat(float64(alloc.CPUPercent)/100, 'f', -1, 64)
	var disk string
	if series.LastDisk != nil {
		disk = sitemetrics.HumanBytes(series.LastDisk.Value)
	}
	// Disque alloué : somme des seuils quand tous les sites en ont un (sinon une partie de
	// l'usage n'aurait pas de limite en face) ; ligne en pointillés, en Go comme la mesure.
	allocatedDisk := translate("Unlimited")
	diskSeries := []any{map[string]any{"name": translate("Disk Usage"), "data": series.Disk}}
	if diskLimited > 0 && diskLimited == len(ids) {
		allocatedDisk = sitemetrics.HumanBytes(int64(alloc.DiskMiB) << 20)
		diskLimit := make([]float64, len(series.Disk))
		for i := range diskLimit {
			diskLimit[i] = math.Round(float64(alloc.DiskMiB)/1024*100) / 100
		}
		diskSeries = append(diskSeries, map[string]any{"name": translate("Allocated"), "data": diskLimit, "dashed": true})
	}
	diskHelp := translate("Space used by the home directories of your sites, measured once a day.")
	if quotaMeasured {
		diskHelp = translate("Space used by the files of your sites, measured every 5 minutes, against the disk allocated to them.")
	}
	categories := win.Categories(p.userLocation(r))
	p.render(w, r, "Frontend/Dashboard/client.html.twig", map[string]any{
		"user": userView(CurrentUser(ctx)), "timeRange": timeRange, "ranges": timeRanges(),
		"siteCount": len(ids), "allocatedMemory": sitemetrics.HumanBytes(int64(alloc.MemoryMiB) << 20),
		"allocatedCores": allocatedCores, "allocatedTasks": alloc.Tasks, "diskUsed": cmp.Or(disk, "-"),
		"allocatedDisk": allocatedDisk, "diskBanners": diskBanners,
		"charts": []any{
			map[string]any{"name": translate("CPU Usage"), "information": fmt.Sprintf("%s %s", allocatedCores, translate("Cores")),
				"series":     []any{map[string]any{"name": translate("CPU Usage"), "data": cpu}},
				"categories": categories, "unit": "%", "max": "", "help": translate("Share of the processor allocated to your sites (100 % = all of it). Each site has two budgets of this size (PHP and its other processes): usage can go above 100 %.")},
			map[string]any{"name": translate("Memory Usage"), "information": sitemetrics.HumanBytes(int64(alloc.MemoryMiB) << 20),
				"series": []any{
					map[string]any{"name": translate("Memory Usage"), "data": series.Memory},
					map[string]any{"name": translate("Allocated"), "data": limit, "dashed": true},
				},
				"categories": categories, "unit": " MB", "max": "", "help": translate("Resident memory (RSS) of the processes of your sites, against the memory allocated to them.")},
			map[string]any{"name": translate("Disk Usage"), "information": disk,
				"series":     diskSeries,
				"categories": categories, "unit": " GB", "max": "", "help": diskHelp},
		},
	})
}
