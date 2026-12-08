package site

import (
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var phpVersionRe = regexp.MustCompile(`^\d+\.\d+$`)

// PHPVersions : dossiers « X.Y » de /etc/php, du plus récent au plus ancien (arsort
// SORT_REGULAR : chaînes numériques comparées comme des nombres, donc 8.4 avant 8.10 —
// comportement voulu).
func PHPVersions(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && phpVersionRe.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, _ := strconv.ParseFloat(out[i], 64)
		b, _ := strconv.ParseFloat(out[j], 64)
		return a > b
	})
	return out
}

// PythonVersions : fichiers « pythonX.Y » de /usr/bin (SitePythonSettingsType), tri
// naturel décroissant (arsort SORT_NATURAL).
func PythonVersions(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		v, ok := strings.CutPrefix(e.Name(), "python")
		if !ok || e.IsDir() || !strings.Contains(v, ".") {
			continue
		}
		if _, err := strconv.ParseFloat(v, 64); err != nil {
			continue // is_numeric
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool { return naturalLess(out[j], out[i]) })
	return out
}

// naturalLess compare deux versions par blocs numériques (3.9 < 3.12).
func naturalLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x < y
		}
	}
	return len(pa) < len(pb)
}

// NodejsVersions : liste fixe de SiteNodejsSettingsType (valeur, libellé), versions LTS
// seulement, de la plus récente à la plus ancienne (la première est proposée par défaut).
// Node 26 LTS ajouté le 15 nov. 2026 (demande de l'utilisateur) ; les versions impaires (23,
// 25) n'ont jamais été LTS et ne sont plus maintenues.
var NodejsVersions = [][2]string{
	{"26", "Node 26 LTS"}, {"24", "Node 24 LTS"}, {"22", "Node 22 LTS"}, {"20", "Node 20 LTS"}, {"18", "Node 18 LTS"},
	{"16", "Node 16 LTS"}, {"14", "Node 14 LTS"}, {"12", "Node 12 LTS"},
}
