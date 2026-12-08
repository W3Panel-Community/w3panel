package panel

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/diskquota"
	"w3panel/internal/monitor"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
)

// Onglet Paramètres > Resources (G-286, demande de l'utilisateur du 26 nov. 2026 : « un onglet
// dans paramètres pour gérer les cgroup ») : limites de ressources des sites posées par systemd
// (cgroups) sur le service PHP-FPM de chaque site et sur sa tranche user-<uid>.slice (G-268).
// Limites par défaut, appliquées aussitôt aux sites qui les suivent, et limites propres de
// chaque site, avec retour au défaut. Jusque-là, seul « wpanelctl site:limits » les réglait
// (L343).

const (
	resourcesPage = "/admin/settings/resources"
	resourcesCSRF = "settings-resources"
)

// Événements d'audit de l'onglet (SITE_LIMITS : comme la CLI ; DISK_QUOTA_* : carte des
// quotas de disque, G-299, comme « wpanelctl quota:enable|disable »).
const (
	EventSiteLimits        = "SITE_LIMITS"
	EventSiteLimitsReset   = "SITE_LIMITS_RESET"
	EventSiteLimitsDefault = "SITE_LIMITS_DEFAULT"
	EventDiskQuotaEnable   = "DISK_QUOTA_ENABLE"
	EventDiskQuotaDisable  = "DISK_QUOTA_DISABLE"
	// EventDatabaseConnections : plafond de connexions des utilisateurs SQL (ARC-17).
	EventDatabaseConnections = "DATABASE_MAX_USER_CONNECTIONS"
)

// meminfoPath : mémoire de la machine (remplacé dans les essais).
var meminfoPath = "/proc/meminfo"

// registerResourcesPages déclare l'onglet.
func (p *Panel) registerResourcesPages(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/settings/resources", p.adminResources)
	mux.HandleFunc("POST /admin/settings/resources", p.adminResourcesDefault)
	mux.HandleFunc("POST /admin/settings/resources/site/{domainName}", p.adminResourcesSite)
	mux.HandleFunc("POST /admin/settings/resources/quota", p.adminResourcesQuota)
	mux.HandleFunc("POST /admin/settings/resources/database-connections", p.adminResourcesDatabaseConnections)
}

// parseLimits lit les quatre champs d'un formulaire de limites : processeur et processus en
// nombres entiers ; mémoire et disque en Go de 1024 Mio, décimales permises (demande de
// l'utilisateur du 29 nov. 2026 : « tu peux compter en Giga ? … pour le disk … même pour la
// ram en Go ») ; disque 0 : illimité (G-301). La base, la CLI et l'API gardent les Mio. Un
// champ absent est refusé : un formulaire sans le disque ne retire pas une limite en silence.
func parseLimits(r *http.Request) (siteops.Limits, bool) {
	var l siteops.Limits
	for _, f := range []struct {
		name string
		dst  *int
	}{{"cpu", &l.CPUPercent}, {"tasks", &l.Tasks}} {
		n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(f.name)))
		if err != nil {
			return l, false
		}
		*f.dst = n
	}
	for _, f := range []struct {
		name   string
		maxMiB int
		dst    *int
	}{{"memory", siteops.MaxMemoryMiB, &l.MemoryMiB}, {"disk", siteops.MaxDiskMiB, &l.DiskMiB}} {
		n, ok := parseGB(r.PostFormValue(f.name), f.maxMiB)
		if !ok {
			return l, false
		}
		*f.dst = n
	}
	return l, l.Valid()
}

// parseGB : taille saisie en Go (« 1 », « 1.5 », « 1,5 ») convertie en Mio, arrondie au Mio
// le plus proche ; refusée si négative, illisible ou au-delà de maxMiB.
func parseGB(v string, maxMiB int) (int, bool) {
	g, err := strconv.ParseFloat(strings.ReplaceAll(strings.TrimSpace(v), ",", "."), 64)
	if err != nil || math.IsNaN(g) || g < 0 || g > float64(maxMiB)/1024 {
		return 0, false
	}
	return int(math.Round(g * 1024)), true
}

// gb : Mio affichés en Go, sans zéro inutile ; exact (pas d'arrondi) pour la valeur d'un
// champ, afin qu'un enregistrement sans changement ne déplace pas une limite posée en Mio par
// la CLI ; arrondi au centième pour un texte.
func gb(mib int, exact bool) string {
	g := float64(mib) / 1024
	if !exact {
		g = math.Round(g*100) / 100
	}
	return strconv.FormatFloat(g, 'f', -1, 64)
}

// limitsFormError : refus d'un formulaire de limites, mémoire et disque en Go (le message de
// siteops.ErrLimits, celui de la CLI, les donne en Mio).
var limitsFormError = fmt.Sprintf("limits out of range: memory %s to %s GB, CPU %d to %d %%, processes %d to %d, disk 0 (unlimited) or %s to %s GB",
	gb(siteops.MinMemoryMiB, true), gb(siteops.MaxMemoryMiB, true), siteops.MinCPU, siteops.MaxCPU, siteops.MinTasks, siteops.MaxTasks, gb(siteops.MinDiskMiB, true), gb(siteops.MaxDiskMiB, true))

// adminResources affiche l'onglet : machine, limites par défaut, sites.
func (p *Panel) adminResources(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ops := p.siteOperations()
	def, err := ops.DefaultLimits(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	rows, err := ops.SiteLimitsList(ctx)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	used := p.latestSiteMemory(ctx)
	var sites []map[string]any
	var totalMiB, diskLimited int
	for _, row := range rows {
		totalMiB += row.Limits.MemoryMiB
		if row.Limits.DiskMiB > 0 {
			diskLimited++
		}
		v := map[string]any{"domain": row.Site.DomainName, "user": row.Site.User, "type": row.Site.Type, "own": row.Own,
			"memoryGB": gb(row.Limits.MemoryMiB, true), "cpu": row.Limits.CPUPercent, "tasks": row.Limits.Tasks, "disk": row.Limits.DiskMiB, "diskGB": gb(row.Limits.DiskMiB, true), "diskHardGB": gb(row.Limits.HardDiskMiB(), false)}
		if b, ok := used[row.Site.ID]; ok {
			v["usedGB"] = gb(int(b>>20), false)
			v["usedPercent"] = min(100, int(b>>20)*100/max(1, row.Limits.MemoryMiB))
		}
		sites = append(sites, v)
	}
	host := map[string]any{"cpus": runtime.NumCPU()}
	if b, err := os.ReadFile(meminfoPath); err == nil {
		if m := monitor.ParseMeminfo(b); m.TotalKiB > 0 {
			host["memoryGB"] = gb(int(m.TotalKiB>>10), false)
			host["overcommit"] = totalMiB > int(m.TotalKiB>>10)
		}
	}
	p.render(w, r, "Admin/Settings/resources.html.twig", map[string]any{
		"quota":       p.quotaView(ctx),
		"diskLimited": diskLimited,
		"defaults":    map[string]any{"memoryGB": gb(def.MemoryMiB, true), "cpu": def.CPUPercent, "tasks": def.Tasks, "diskGB": gb(def.DiskMiB, true)},
		"bounds": map[string]any{"memoryMaxGB": gb(siteops.MaxMemoryMiB, true), "cpuMin": siteops.MinCPU, "cpuMax": siteops.MaxCPU,
			"tasksMin": siteops.MinTasks, "tasksMax": siteops.MaxTasks, "diskMaxGB": gb(siteops.MaxDiskMiB, true)},
		"sites": sites, "host": host, "totalMemoryGB": gb(totalMiB, false),
		"dbConnections": p.databaseConnections(ctx), "dbConnectionsMax": mysqladmin.MaxUserConnectionsLimit,
	})
}

// databaseConnections : plafond réglé, ou le défaut sans service des bases.
func (p *Panel) databaseConnections(ctx context.Context) int {
	if p.Databases == nil {
		return mysqladmin.DefaultMaxUserConnections
	}
	return p.Databases.MaxUserConnections(ctx)
}

// adminResourcesDatabaseConnections enregistre le plafond de connexions simultanées des
// utilisateurs SQL des sites (ARC-17 de l'audit du 3 déc. 2026) et l'applique aussitôt à tous.
func (p *Panel) adminResourcesDatabaseConnections(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	if !s.ValidCSRF(resourcesCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	tr := p.translator(r)
	n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("connections")))
	if err != nil || n < 0 || n > mysqladmin.MaxUserConnectionsLimit || p.Databases == nil {
		s.AddFlash("danger", strings.ReplaceAll(tr("The number of connections must be between 0 (unlimited) and %max%."), "%max%", strconv.Itoa(mysqladmin.MaxUserConnectionsLimit)))
		http.Redirect(w, r, resourcesPage, http.StatusFound)
		return
	}
	extendForLongOperation(w) // un ALTER USER par utilisateur
	applied, err := p.Databases.SetMaxUserConnections(r.Context(), n)
	p.audit(r, EventDatabaseConnections, map[string]any{"connections": n, "users": applied})
	if err != nil {
		p.actionFailed(r, err)
	} else {
		s.AddFlash("success", strings.ReplaceAll(tr("The connection limit has been saved and applied to %count% database user(s)."), "%count%", strconv.Itoa(applied)))
	}
	http.Redirect(w, r, resourcesPage, http.StatusFound)
}

// quotaView : état des quotas de disque pour la carte de l'onglet (G-299) ; état illisible :
// carte sans bouton, avec un message.
func (p *Panel) quotaView(ctx context.Context) map[string]any {
	st, err := diskquota.Read(ctx, p.System)
	if err != nil || st.State == "" {
		return map[string]any{"error": true}
	}
	return map[string]any{"state": st.State, "reason": st.Reason, "target": st.Target, "source": st.Source, "fstype": st.FSType}
}

// adminResourcesQuota active ou désactive les quotas de disque de la partition de /home
// (action=enable|disable, G-299). w3panel-root refait tous les contrôles.
func (p *Panel) adminResourcesQuota(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	if !s.ValidCSRF(resourcesCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	tr := p.translator(r)
	action := r.PostFormValue("action")
	var (
		st  diskquota.Status
		err error
	)
	switch action {
	case "enable":
		extendForLongOperation(w) // quotacheck parcourt toute la partition
		st, err = diskquota.Enable(r.Context(), p.System)
		if err == nil {
			// Seuils enregistrés posés dans le fichier des quotas, recréé (G-301).
			applied, aerr := p.siteOperations().ApplyDiskQuotas(r.Context())
			p.audit(r, EventDiskQuotaEnable, map[string]any{"target": st.Target, "source": st.Source, "sites": strings.Join(applied, ", ")})
			s.AddFlash("success", strings.ReplaceAll(strings.ReplaceAll(tr("Disk quotas are active on %target%; the disk limits of %count% site(s) have been applied."), "%target%", st.Target), "%count%", strconv.Itoa(len(applied))))
			err = aerr
		}
	case "disable":
		st, err = diskquota.Disable(r.Context(), p.System)
		if err == nil {
			p.audit(r, EventDiskQuotaDisable, map[string]any{"target": st.Target, "source": st.Source})
			s.AddFlash("success", tr("Disk quotas have been disabled."))
		}
	default:
		http.Redirect(w, r, resourcesPage, http.StatusFound)
		return
	}
	if err != nil {
		p.actionFailed(r, err)
	}
	http.Redirect(w, r, resourcesPage, http.StatusFound)
}

// latestSiteMemory : dernière mémoire relevée de chaque site (octets), des 10 dernières minutes
// (démon de mesures, w3paneld) ; rien si la base ne répond pas.
func (p *Panel) latestSiteMemory(ctx context.Context) map[int64]int64 {
	out := map[int64]int64{}
	since := store.FormatTime(p.now().UTC().Add(-10 * time.Minute))
	rows, err := p.DB.QueryContext(ctx, `SELECT m.site_id, m.value FROM w3panel_site_memory m
		WHERE m.created_at >= ? AND m.created_at = (SELECT MAX(created_at) FROM w3panel_site_memory WHERE site_id = m.site_id)`, since)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, v int64
		if rows.Scan(&id, &v) == nil {
			out[id] = v
		}
	}
	return out
}

// adminResourcesDefault enregistre les limites par défaut et les applique aux sites qui les
// suivent.
func (p *Panel) adminResourcesDefault(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	if !s.ValidCSRF(resourcesCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	tr := p.translator(r)
	l, ok := parseLimits(r)
	if !ok {
		s.AddFlash("danger", limitsFormError)
		http.Redirect(w, r, resourcesPage, http.StatusFound)
		return
	}
	extendForLongOperation(w) // un pool réécrit et rechargé par site qui suit le défaut
	applied, err := p.siteOperations().SetDefaultLimits(r.Context(), l)
	p.audit(r, EventSiteLimitsDefault, map[string]any{"memoryMiB": l.MemoryMiB, "cpuPercent": l.CPUPercent, "tasks": l.Tasks, "diskMiB": l.DiskMiB, "sites": strings.Join(applied, ", ")})
	if err != nil {
		p.actionFailed(r, err)
	} else {
		s.AddFlash("success", strings.ReplaceAll(tr("The default limits have been saved and applied to %count% site(s)."), "%count%", strconv.Itoa(len(applied))))
	}
	http.Redirect(w, r, resourcesPage, http.StatusFound)
}

// adminResourcesSite enregistre les limites propres d'un site, ou les retire (action=reset).
func (p *Panel) adminResourcesSite(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := session.From(ctx)
	if !s.ValidCSRF(resourcesCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	st, err := site.Repo{DB: p.DB}.ByDomain(ctx, r.PathValue("domainName"))
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	if st == nil {
		http.Redirect(w, r, resourcesPage, http.StatusFound)
		return
	}
	tr := p.translator(r)
	ops := p.siteOperations()
	if r.PostFormValue("action") == "reset" {
		l, err := ops.ResetSiteLimits(ctx, st)
		if err != nil {
			p.actionFailed(r, err)
		} else {
			p.audit(r, EventSiteLimitsReset, map[string]any{"site": st.DomainName, "memoryMiB": l.MemoryMiB, "cpuPercent": l.CPUPercent, "tasks": l.Tasks, "diskMiB": l.DiskMiB})
			s.AddFlash("success", strings.ReplaceAll(tr("%domain% follows the default limits again."), "%domain%", st.DomainName))
		}
		http.Redirect(w, r, resourcesPage, http.StatusFound)
		return
	}
	l, ok := parseLimits(r)
	switch {
	case !ok:
		s.AddFlash("danger", limitsFormError)
	default:
		switch err := ops.SetSiteLimits(ctx, st, l); {
		case errors.Is(err, siteops.ErrLimits):
			s.AddFlash("danger", limitsFormError)
		case err != nil:
			p.actionFailed(r, err)
		default:
			p.audit(r, EventSiteLimits, map[string]any{"site": st.DomainName, "memoryMiB": l.MemoryMiB, "cpuPercent": l.CPUPercent, "tasks": l.Tasks, "diskMiB": l.DiskMiB})
			s.AddFlash("success", strings.ReplaceAll(tr("The limits of %domain% have been saved and applied."), "%domain%", st.DomainName))
		}
	}
	http.Redirect(w, r, resourcesPage, http.StatusFound)
}
