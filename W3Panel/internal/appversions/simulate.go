package appversions

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"w3panel/internal/appupgrade"
	"w3panel/internal/system"
)

// Simulation d'une mise à jour (lot M1 de docs/todo_mise-a-jour-applications.md) : ce
// qu'« apt-get install --only-upgrade » ferait pour une application de l'onglet, sans rien
// installer. « apt-get -s » sous l'identité du panneau, sans sudo : aucun pouvoir root, aucun
// verrou. Le résultat dit les paquets, leurs versions et leur dépôt, ce qui serait ajouté ou
// retiré (refus stricts, décision de l'utilisateur du 20 nov. 2026), l'effet de la mise à jour
// et si un retour arrière sera possible. Il ne dit pas si la nouvelle version fonctionne.
// L'onglet ne l'affiche plus (G-152) : elle sert à la mise à jour (Upgrade), qui en transmet
// l'empreinte à root.

// DefaultAptArchives : paquets téléchargés par apt, lus pour savoir si l'ancienne version d'un
// paquet est gardée sur le serveur (retour arrière).
const DefaultAptArchives = "/var/cache/apt/archives"

// Niveaux de risque d'une mise à jour (§5 du plan).
const (
	RiskLow    = appupgrade.RiskLow
	RiskMedium = appupgrade.RiskMedium
	RiskHigh   = appupgrade.RiskHigh
)

// ErrNotSimulable : application inconnue, sans mise à jour, ou qui ne passe pas par apt
// (W3Panel, composants livrés par son paquet).
var ErrNotSimulable = errors.New("no update to simulate for this application")

// PackageChange : un paquet de la simulation (appupgrade.PackageChange).
type PackageChange = appupgrade.PackageChange

// Simulation : résultat de la simulation d'une application.
type Simulation struct {
	Application string // nom affiché (« PHP 8.4 »)
	Package     string // paquet de référence, qui désigne l'application
	Upgraded    []PackageChange
	New         []PackageChange // paquets qui seraient installés en plus : refus strict
	Removed     []PackageChange // paquets qui seraient retirés : refus
	Risk        string
	Effect      string // effet de la mise à jour sur les sites (libellé à traduire)
	Database    bool   // serveur de bases de données : avertissement obligatoire (§3.8)
	// Rollback : retour arrière possible pour tous les paquets mis à jour.
	Rollback bool
	// Fingerprint : empreinte du plan (paquets et versions), que la mise à jour comparera.
	Fingerprint string
	// Command : commande à copier quand la mise à jour est refusée (paquet nouveau ou retiré).
	Command string
	// Upgradable : le panneau peut lancer cette mise à jour (lot M3), si elle n'est pas refusée.
	Upgradable bool
}

// Refused : la mise à jour ajouterait ou retirerait des paquets.
func (s Simulation) Refused() bool { return len(s.New) > 0 || len(s.Removed) > 0 }

// Empty : rien à mettre à jour (listes de paquets changées depuis l'affichage).
func (s Simulation) Empty() bool { return len(s.Upgraded) == 0 && !s.Refused() }

// ParseSimulation lit la sortie d'« apt-get -s » (appupgrade.ParseSimulation).
func ParseSimulation(out string) (upgraded, added, removed []PackageChange) {
	return appupgrade.ParseSimulation(out)
}

// Fingerprint : empreinte d'un plan de mise à jour (appupgrade.Fingerprint).
func Fingerprint(pkg string, upgraded, added, removed []PackageChange) string {
	return appupgrade.Fingerprint(pkg, upgraded, added, removed)
}

// Simulate simule la mise à jour de l'application désignée par son paquet de référence
// (« nginx », « php8.4-fpm ») : une application suivie, installée sur le serveur ; sinon
// ErrNotSimulable, sans rien lancer. Les paquets passés à apt sont calculés ici, d'après les
// paquets installés, jamais reçus du navigateur. Une application déjà à jour donne une
// simulation vide (Empty).
func (s *Service) Simulate(ctx context.Context, reference string) (Simulation, error) {
	res, err := s.Run.Run(ctx, system.InstalledPackages())
	if err != nil {
		return Simulation{}, err
	}
	installed := ParseInstalled(string(res.Stdout))
	app, instance, ok := appupgrade.Lookup(reference, installed)
	if !ok {
		return Simulation{}, ErrNotSimulable
	}
	pkgs := appupgrade.UpgradePackages(app, reference, instance, installed)
	cmd, err := system.SimulateUpgrade(pkgs)
	if err != nil {
		return Simulation{}, err
	}
	res, err = s.Run.Run(ctx, cmd)
	if err != nil {
		return Simulation{}, err
	}
	sim := Simulation{Application: app.Name, Package: reference, Risk: app.Risk, Effect: app.Effect, Database: app.Database, Upgradable: app.Upgradable}
	if instance != "" {
		sim.Application += " " + instance
	}
	sim.Upgraded, sim.New, sim.Removed = ParseSimulation(string(res.Stdout))
	sim.Fingerprint = Fingerprint(reference, sim.Upgraded, sim.New, sim.Removed)
	sim.Command = "sudo apt-get install --only-upgrade " + strings.Join(pkgs, " ")
	if len(sim.Upgraded) > 0 {
		s.markRollback(ctx, &sim)
	}
	return sim, nil
}

// markRollback : l'ancienne version d'un paquet mis à jour reste-t-elle disponible ? Oui si un
// dépôt la publie encore (apt-cache policy) ou si son fichier est dans le cache d'apt (§3.5 du
// plan). Sans réponse d'apt-cache, le retour arrière est annoncé impossible.
func (s *Service) markRollback(ctx context.Context, sim *Simulation) {
	names := make([]string, 0, len(sim.Upgraded))
	for _, c := range sim.Upgraded {
		names = append(names, c.Name)
	}
	policies := map[string]Policy{}
	if cmd, err := system.PackagePolicy(names); err == nil {
		if res, err := s.Run.Run(ctx, cmd); err == nil {
			policies = ParsePolicy(string(res.Stdout))
		}
	}
	archives := orDefault(s.AptArchives, DefaultAptArchives)
	sim.Rollback = true
	for i, c := range sim.Upgraded {
		p := policies[c.Name]
		sim.Upgraded[i].Rollback = (p.Installed == c.Current && len(p.InstalledOrigins) > 0) || cachedDeb(archives, c.Name, c.Current)
		sim.Rollback = sim.Rollback && sim.Upgraded[i].Rollback
	}
}

// cachedDeb : fichier « nom_version_arch.deb » présent dans le cache d'apt (« : » de l'époque
// écrit « %3a »).
func cachedDeb(dir, name, version string) bool {
	escaped := strings.ReplaceAll(version, ":", "%3a")
	matches, _ := filepath.Glob(filepath.Join(dir, glob(name)+"_"+glob(escaped)+"_*.deb"))
	for _, m := range matches {
		if st, err := os.Stat(m); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
			return true
		}
	}
	return false
}

// glob protège les caractères spéciaux de filepath.Match (« + » n'en est pas un, « [ » si).
func glob(s string) string {
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`).Replace(s)
}
