package panel

import (
	"net/http"
	"strings"

	"w3panel/internal/diskquota"
	"w3panel/internal/sitemetrics"
)

// Bandeau « disque plein » des pages d'un site (lot Q3 des quotas de disque, G-303) : un site
// au-delà de son seuil (marge en cours) ou plein le voit en tête de chacune de ses pages,
// puisque WordPress et les outils ne disent rien d'utile (« Could not create directory »,
// essai Q0). État relevé toutes les 5 minutes par « wpanelctl quota:check » ; rien quand les
// quotas sont inactifs (table vide).

// addDiskQuotaBanner ajoute « diskQuota » aux données d'une page d'un site (gabarit
// Frontend/Site/…, site avec identifiant) dont le quota est dépassé.
func (p *Panel) addDiskQuotaBanner(r *http.Request, name string, data map[string]any) {
	if data == nil || !strings.HasPrefix(name, "Frontend/Site/") || p.DB == nil {
		return
	}
	if _, set := data["diskQuota"]; set {
		return
	}
	s, ok := data["site"].(map[string]any)
	if !ok {
		return
	}
	id, ok := s["id"].(int64)
	if !ok || id == 0 {
		return
	}
	states, err := diskquota.SiteStates(r.Context(), p.DB, []int64{id})
	if err != nil {
		return
	}
	if st, ok := states[id]; ok {
		data["diskQuota"] = diskQuotaView(st)
	}
}

// diskQuotaView : données du bandeau.
func diskQuotaView(st diskquota.SiteState) map[string]any {
	v := map[string]any{"full": st.Level >= diskquota.LevelFull, "used": sitemetrics.HumanBytes(st.UsedKiB * 1024),
		"limit": sitemetrics.HumanBytes(st.SoftKiB * 1024), "hard": sitemetrics.HumanBytes(st.HardKiB * 1024)}
	if !st.GraceUntil.IsZero() {
		v["graceUntil"] = st.GraceUntil.Format("2006-01-02 15:04")
	}
	return v
}
