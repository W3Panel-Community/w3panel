package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"w3panel/internal/repos"
)

// reposUsage décrit les sous-commandes « w3panel repos ».
const reposUsage = `Usage : w3panel repos <check|setup|packages|platform> [options]

  check     vérifie, sans rien écrire, les dépôts APT tiers pour ce système : métadonnées
            InRelease (suite, architecture, composants) et empreintes des clés
  setup     vérifie puis écrit clés et sources deb822 (Signed-By)
            sous /etc/apt (root requis) ; rien n'est écrit si un dépôt échoue
  packages  affiche les paquets de la distribution prévus par le catalogue
  platform  affiche le système détecté (« debian 13 trixie amd64 ») ; code 1 et message qui
            nomme les systèmes acceptés si celui-ci n'est pas pris en charge (G-133)

Options :
  --with-postgresql  ajoute le dépôt PostgreSQL (non installé par défaut)
  --all              (check) vérifie tous les systèmes et architectures du catalogue
  --dry-run          (setup) vérifie et affiche les fichiers sans les écrire
  --root DOSSIER     (setup, platform) travaille sous DOSSIER au lieu de / (essais)
`

// reposCommand exécute « w3panel repos … » (aucune configuration du panneau nécessaire).
func reposCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, reposUsage)
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("w3panel repos "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, reposUsage) }
	withPostgreSQL := fs.Bool("with-postgresql", false, "")
	dryRun := fs.Bool("dry-run", false, "")
	root := fs.String("root", "", "")
	all := fs.Bool("all", false, "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	catalog, err := repos.LoadCatalog()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	switch sub {
	case "packages":
		return reposPackages(catalog, stdout)
	case "platform":
		platform, err := (&repos.Installer{Catalog: catalog, Root: *root}).DetectPlatform(context.Background())
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "%s %s %s %s\n", platform.ID, platform.VersionID, platform.Codename, platform.Arch)
		return 0
	case "check", "setup":
	default:
		fs.Usage()
		return 2
	}
	if sub == "setup" && !*dryRun && *root == "" && os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "w3panel repos setup : à lancer en root (ou avec --dry-run)")
		return 1
	}

	ctx := context.Background()
	installer := &repos.Installer{Catalog: catalog, Root: *root}
	if *all {
		if sub != "check" {
			fs.Usage()
			return 2
		}
		return reposCheckAll(ctx, installer, stdout, stderr)
	}
	platform, err := installer.DetectPlatform(ctx)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "système : %s %s (%s), %s\n", platform.ID, platform.VersionID, platform.Codename, platform.Arch)
	sources, err := catalog.Sources(platform, *withPostgreSQL)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	reports := installer.Check(ctx, sources)
	failed := false
	for _, r := range reports {
		status := "ok"
		switch {
		case r.Err != nil:
			status, failed = "ÉCHEC : "+r.Err.Error(), true
		case len(r.Conflicts) > 0:
			status, failed = "CONFLIT : déjà déclaré dans "+strings.Join(r.Conflicts, ", "), true
		case r.IPv4Only:
			// G-433 : « repos setup » règle alors APT sur IPv4.
			status = "ok, en IPv4 seulement (demande refusée en IPv6)"
		}
		fmt.Fprintf(stdout, "  %-11s %s %s [%s] : %s\n", r.Source.Name, r.Source.URI, r.Source.Suite, strings.Join(r.Source.Components, " "), status)
	}
	if failed {
		fmt.Fprintln(stderr, "au moins un dépôt est refusé : rien n'est écrit")
		return 1
	}
	if sub == "check" {
		fmt.Fprintln(stdout, "tous les dépôts sont disponibles et signés par les clés attendues")
		return 0
	}
	if *dryRun {
		for _, r := range reports {
			keyPath := catalog.Implementation.APTSecurity.KeyringsDir + "/" + repos.FilePrefix + r.Source.Name + ".gpg"
			fmt.Fprintf(stdout, "\n# %s/%s%s.sources\n%s", catalog.Implementation.APTSecurity.SourcesDir, repos.FilePrefix, r.Source.Name, repos.RenderSources(r.Source, keyPath))
			if r.Source.PinOrigin != "" {
				fmt.Fprintf(stdout, "\n# %s/%s%s.pref\n%s", catalog.Implementation.APTSecurity.PreferencesDir, repos.FilePrefix, r.Source.Name, repos.RenderPreferences(r.Source))
			}
		}
		if slices.ContainsFunc(reports, func(r repos.Report) bool { return r.IPv4Only }) {
			fmt.Fprintf(stdout, "\n# %s/%s\n%s", catalog.Implementation.APTSecurity.ConfDir, repos.IPv4ConfName, repos.IPv4Conf)
		}
		return 0
	}
	written, err := installer.Write(reports)
	for _, path := range written {
		fmt.Fprintf(stdout, "écrit : %s\n", path)
	}
	if err != nil {
		fmt.Fprintf(stderr, "écriture : %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "dépôts installés ; lancer « apt-get update » avant d'installer les paquets")
	return 0
}

// reposCheckAll vérifie tous les dépôts (PostgreSQL compris) pour chaque système et
// architecture du catalogue, sans rien écrire ni lire du système local.
func reposCheckAll(ctx context.Context, installer *repos.Installer, stdout, stderr io.Writer) int {
	catalog := installer.Catalog
	failed := 0
	for _, platform := range catalog.AllPlatforms() {
		sources, err := catalog.Sources(platform, true)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		for _, r := range installer.Check(ctx, sources) {
			status := "ok"
			if r.Err != nil {
				status = "ÉCHEC : " + r.Err.Error()
				failed++
			} else if r.IPv4Only {
				status = "ok, en IPv4 seulement (demande refusée en IPv6)"
			}
			fmt.Fprintf(stdout, "%-6s %-5s %-8s %-6s %-11s %s\n", platform.ID, platform.VersionID, platform.Codename, platform.Arch, r.Source.Name, status)
		}
	}
	if failed > 0 {
		fmt.Fprintf(stderr, "%d vérification(s) en échec\n", failed)
		return 1
	}
	return 0
}

// reposPackages affiche les paquets de la distribution, un groupe par ligne : tous les groupes
// du catalogue (w3panel-install installe chaque paquet affiché).
func reposPackages(catalog *repos.Catalog, stdout io.Writer) int {
	for _, group := range catalog.DistributionGroups() {
		fmt.Fprintf(stdout, "%s: %s\n", group, strings.Join(catalog.DistributionPackages[group], " "))
	}
	return 0
}
