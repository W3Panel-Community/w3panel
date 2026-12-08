// Commande w3paneld : démon de métriques du panneau. Chaque minute, il écrit dans les
// tables instance_* de la base les mesures du serveur (CPU, mémoire, charge moyenne,
// occupation de « / » et « /home ») que lit le tableau de bord, et le processeur et la
// mémoire de chaque compte de site (G-068).
//
// Il n'envoie rien à l'extérieur et n'importe que la configuration, la base et
// internal/metrics.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"w3panel/internal/config"
	"w3panel/internal/metrics"
	"w3panel/internal/store"
)

// version est remplacée à la compilation : -ldflags "-X main.version=…".
var version = "dev"

// main lance la commande et sort avec son code de retour.
func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `Usage : w3paneld [--config FICHIER] [--once]

Écrit chaque minute les mesures du serveur (tables instance_*) et celles des sites
(processeur et mémoire, tables w3panel_site_*) dans la base du panneau.

Options :
  --config FICHIER  configuration (défaut : $W3PANEL_CONFIG ou ` + config.DefaultPath + `)
  --once            écrit une seule mesure (CPU sur une seconde) puis s'arrête
  --version         affiche la version
`

// run analyse les arguments, exécute la sous-commande et renvoie le code de sortie.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("w3paneld", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	configPath := fs.String("config", "", "")
	once := fs.Bool("once", false, "")
	showVersion := fs.Bool("version", false, "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, version)
		return 0
	}

	cfg, err := config.Load(*configPath, config.OSEnv)
	if err != nil {
		fmt.Fprintf(stderr, "configuration invalide :\n%v\n", err)
		return 1
	}
	log := cfg.Log.Logger(stderr)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout()})
	if err != nil {
		fmt.Fprintf(stderr, "w3paneld : %v\n", err)
		return 1
	}
	defer db.Close()
	if err := metrics.CheckTables(ctx, db); err != nil {
		fmt.Fprintf(stderr, "w3paneld : %v\n", err)
		return 1
	}

	d := &metrics.Daemon{DB: db, Collector: &metrics.Collector{Src: metrics.Proc{}, Log: log}, Log: log}
	// Mesures par site (G-068) : seulement si la base a les tables de la migration 0008.
	if ok, err := metrics.SiteTablesPresent(ctx, db); err != nil {
		fmt.Fprintf(stderr, "w3paneld : %v\n", err)
		return 1
	} else if ok {
		d.Sites = &metrics.SiteCollector{Src: metrics.Proc{}, Procs: metrics.Proc{}, Log: log}
	} else {
		log.Warn("mesures par site désactivées : tables absentes (w3panel db migrate)")
	}
	if *once {
		d.Prime()
		time.Sleep(time.Second)
		s, err := d.Tick(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "w3paneld : %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, describe(s))
		return 0
	}

	log.Info("démarrage", "version", version, "base", db.Path)
	if err := d.Run(ctx); err != nil {
		fmt.Fprintf(stderr, "w3paneld : %v\n", err)
		return 1
	}
	log.Info("arrêt")
	return 0
}

// describe résume une mesure écrite (--once).
func describe(s metrics.Sample) string {
	out := "minute " + store.FormatTime(s.At) + " UTC :"
	if s.CPU != nil {
		out += fmt.Sprintf(" cpu %d %%", *s.CPU)
	}
	if s.Memory != nil {
		out += fmt.Sprintf(", mémoire %d %%", *s.Memory)
	}
	if s.Load != nil {
		out += fmt.Sprintf(", charge %.2f %.2f %.2f", s.Load.One, s.Load.Five, s.Load.Fifteen)
	}
	for _, d := range metrics.Disks {
		if v, ok := s.Disks[d]; ok {
			out += fmt.Sprintf(", %s %d %%", d, v)
		}
	}
	if len(s.Sites) > 0 {
		out += fmt.Sprintf(", %d site(s)", len(s.Sites))
	}
	return out
}
