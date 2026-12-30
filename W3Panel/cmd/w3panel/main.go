// Commande w3panel : serveur du panneau (HTTPS natif) et CLI d'exploitation.
//
// Appelé sous le nom « wpanelctl » (lien symbolique), le binaire se comporte comme la CLI
// wpanelctl ; « w3panel ctl … » est équivalent.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"w3panel/internal/app"
	"w3panel/internal/appproxy"
	"w3panel/internal/clamrelay"
	"w3panel/internal/config"
	"w3panel/internal/tlsconf"
)

// version est remplacée à la compilation : -ldflags "-X main.version=…".
var version = "dev"

// main lance la commande et sort avec son code de retour.
func main() {
	os.Exit(run(os.Args, os.Stdout, os.Stderr))
}

const usage = `Usage : w3panel [--config FICHIER] <commande>

Commandes :
  serve                  lance le panneau (HTTPS natif sur server.listen)
  config check           valide la configuration (sans afficher de secret)
  tls check              valide le certificat et la clé configurés
  tls selfsigned --cert F --key F [--host H]...
                         écrit un certificat auto-signé (première installation)
  db check               compare le schéma de la base au schéma attendu (lecture seule)
  db migrate [--create]  applique les migrations ; --create crée une base absente
  db encrypt-secrets     chiffre les secrets écrits en clair par une version antérieure, puis
                         nettoie le fichier de la base (lancé par la mise à jour ; rejouable)
  db backup [--dir D] [--keep N]
                         copie cohérente de la base dans D (défaut /opt/w3panel/backups),
                         N copies gardées (défaut 3)
  db snapshot --dir D    copie cohérente des bases du panneau et de l'API dans D, sans
                         arrêter les services (mise à jour avec retour arrière)
  db register-server [--host H] [--port P] --user U [--check] < mot de passe
                         enregistre un serveur SQL (connexion d'essai, mot de passe chiffré) ;
                         actif et par défaut s'il est le premier
  db purge-events [--keep-days N]
                         supprime les événements de plus de N jours (défaut 365)
  metrics site-disk      mesure la place occupée par le dossier de chaque site (du sous
                         l'identité du site ; tâche cron quotidienne)
  app-port-relay --port N  relais de la porte d'une application en mode port, sous le compte
                         du site (w3panel-app-port@.service, socket transmis par systemd)
  clamav-relay [--listen S] [--group G] [--upstream S]
                         relais entre les sites et le démon ClamAV : seules les commandes
                         d'analyse passent (w3panel-clamav-relay.service)
  ctl <commande wpanelctl>  CLI wpanelctl (aussi disponible sous le nom « wpanelctl »)
  repos check|setup|packages [--with-postgresql] [--dry-run]
                         dépôts APT tiers (PHP, MariaDB, Redis) : vérification
                         et installation signée (voir « w3panel repos »)
  migrate-name           passe un serveur installé avant 0.40.0 sous les noms W3Panel (root ;
                         lancé par w3panel-setup, sans effet sur un serveur à jour) ;
                         --prepare : contrôles avant la mise à jour, rien n'est modifié
  version                affiche la version
`

// ctlSignals : signaux qui annulent une commande wpanelctl (Ctrl-C, arrêt, fin de la session SSH).
var ctlSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}

// ctlContext : contexte d'une commande wpanelctl, annulé au premier signal de ctlSignals
// (OPS-02, G-371). Avant, le signal tuait le processus sur le coup : la pile d'annulation de
// site:create ne tournait pas (compte, vhost, pool restés sans site en base). L'opération
// annulée défait ce qu'elle a fait, puis la commande sort. Le signal suivant reprend son effet
// par défaut : un second Ctrl-C tue la commande tout de suite.
func ctlContext() (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), ctlSignals...)
	go func() {
		<-ctx.Done()
		stop()
	}()
	return ctx, stop
}

// run analyse les arguments, exécute la sous-commande et renvoie le code de sortie.
func run(args []string, stdout, stderr io.Writer) int {
	if filepath.Base(args[0]) == "wpanelctl" {
		ctx, stop := ctlContext()
		defer stop()
		return app.RunCtl(ctx, args[1:], stdout, stderr, version)
	}

	fs := flag.NewFlagSet("w3panel", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "fichier de configuration (défaut : $W3PANEL_CONFIG ou "+config.DefaultPath+")")
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fs.Usage()
		return 2
	}

	switch rest[0] {
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "ctl":
		ctx, stop := ctlContext()
		defer stop()
		return app.RunCtl(ctx, rest[1:], stdout, stderr, version)
	case "repos":
		return reposCommand(rest[1:], stdout, stderr)
	case "tls":
		if len(rest) >= 2 && rest[1] == "selfsigned" {
			return tlsSelfSigned(rest[2:], stdout, stderr)
		}
	case "clamav-relay":
		return clamavRelay(rest[1:], stderr)
	case "app-port-relay":
		return appPortRelay(rest[1:], stderr)
	case "migrate-name":
		return migrateName(rest[1:], stdout, stderr)
	}

	cfg, err := config.Load(*configPath, config.OSEnv)
	if err != nil {
		fmt.Fprintf(stderr, "configuration invalide :\n%v\n", err)
		return 1
	}

	if len(rest) >= 2 && rest[0] == "db" && rest[1] == "backup" {
		return dbBackup(cfg, rest[2:], stdout, stderr)
	}
	if len(rest) >= 2 && rest[0] == "db" && rest[1] == "snapshot" {
		fs := flag.NewFlagSet("db snapshot", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dir := fs.String("dir", "", "dossier des copies (absolu, existant)")
		if err := fs.Parse(rest[2:]); err != nil || fs.NArg() > 0 || !filepath.IsAbs(*dir) {
			fmt.Fprintln(stderr, "usage : w3panel db snapshot --dir DOSSIER_ABSOLU")
			return 2
		}
		return app.DBSnapshot(context.Background(), cfg, *dir, stdout, stderr)
	}
	if len(rest) >= 2 && rest[0] == "db" && rest[1] == "purge-events" {
		fs := flag.NewFlagSet("db purge-events", flag.ContinueOnError)
		fs.SetOutput(stderr)
		keep := fs.Int("keep-days", 365, "jours d'événements gardés")
		if err := fs.Parse(rest[2:]); err != nil || fs.NArg() > 0 {
			return 2
		}
		return app.DBPurgeEvents(context.Background(), cfg, *keep, time.Now(), stdout, stderr)
	}
	if len(rest) >= 2 && rest[0] == "db" && rest[1] == "register-server" {
		return app.DBRegisterServer(context.Background(), cfg, rest[2:], os.Stdin, stdout, stderr, nil)
	}

	switch strings.Join(rest, " ") {
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := app.Serve(ctx, cfg, version, stderr); err != nil {
			fmt.Fprintf(stderr, "w3panel : %v\n", err)
			return 1
		}
		return 0
	case "config check":
		return configCheck(cfg, stdout, stderr)
	case "tls check":
		return tlsCheck(cfg, stdout, stderr)
	case "db check":
		return app.DBCheck(context.Background(), cfg, stdout, stderr)
	case "db migrate":
		return app.DBMigrate(context.Background(), cfg, false, stdout, stderr)
	case "db migrate --create":
		return app.DBMigrate(context.Background(), cfg, true, stdout, stderr)
	case "db encrypt-secrets":
		return app.DBEncryptSecrets(context.Background(), cfg, stdout, stderr)
	case "metrics site-disk":
		return app.MetricsSiteDisk(context.Background(), cfg, nil, stdout, stderr)
	}
	fmt.Fprintf(stderr, "commande inconnue : %s\n\n", strings.Join(rest, " "))
	fs.Usage()
	return 2
}

// configCheck : sous-commande « config check » (configuration valide, sans afficher de secret).
func configCheck(cfg *config.Config, stdout, stderr io.Writer) int {
	fmt.Fprintf(stdout, "écoute            : %s\n", cfg.Server.Listen)
	if cfg.Server.TLSEnabled() {
		fmt.Fprintf(stdout, "protocole         : HTTPS natif\ncertificat        : %s\nclé privée        : %s\n",
			cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile)
	} else {
		fmt.Fprintf(stdout, "protocole         : HTTP clair (mode %q)\n", cfg.Server.PlainHTTP)
	}
	fmt.Fprintf(stdout, "base              : %s\nsecret applicatif : %s\n", cfg.Database.Path, cfg.App.SecretFile)
	ok := true
	if _, err := cfg.LoadSecret(); err != nil {
		fmt.Fprintf(stderr, "ERREUR : %v\n", err)
		ok = false
	}
	if cfg.Server.TLSEnabled() {
		if _, _, err := tlsconf.Load(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile); err != nil {
			fmt.Fprintf(stderr, "ERREUR : %v\n", err)
			ok = false
		}
	}
	if !ok {
		return 1
	}
	fmt.Fprintln(stdout, "configuration valide")
	return 0
}

// tlsCheck : sous-commande « tls check » (certificat et clé configurés). Code 1 si HTTPS est
// désactivé ou la paire invalide, 3 si le certificat est hors de sa période de validité.
func tlsCheck(cfg *config.Config, stdout, stderr io.Writer) int {
	if !cfg.Server.TLSEnabled() {
		fmt.Fprintf(stderr, "HTTPS désactivé (server.plain_http = %q)\n", cfg.Server.PlainHTTP)
		return 1
	}
	_, info, err := tlsconf.Load(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "sujet  : %s\nnoms   : %s\nvalide : %s → %s\n", info.Subject, strings.Join(info.DNSNames, ", "),
		info.NotBefore.UTC().Format(time.RFC3339), info.NotAfter.UTC().Format(time.RFC3339))
	if w := tlsconf.KeyPermissionWarning(cfg.Server.TLS.KeyFile); w != "" {
		fmt.Fprintf(stderr, "avertissement : %s\n", w)
	}
	if info.Expired(time.Now()) {
		fmt.Fprintln(stderr, "avertissement : certificat hors de sa période de validité")
		return 3
	}
	return 0
}

// dbBackup : sous-commande « db backup » (copie cohérente de la base, rotation).
func dbBackup(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("db backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "/opt/w3panel/backups", "dossier des copies")
	keep := fs.Int("keep", 3, "nombre de copies gardées")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || *keep < 1 || !filepath.IsAbs(*dir) {
		fmt.Fprintln(stderr, "usage : w3panel db backup [--dir DOSSIER_ABSOLU] [--keep N≥1]")
		return 2
	}
	return app.DBBackup(context.Background(), cfg, *dir, *keep, stdout, stderr)
}

// multiFlag est une option répétable (--host a --host b).
type multiFlag []string

// String renvoie les valeurs séparées par des virgules.
func (m *multiFlag) String() string { return strings.Join(*m, ",") }

// Set ajoute une valeur.
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// tlsSelfSigned : sous-commande « tls selfsigned » (certificat auto-signé de première installation).
func tlsSelfSigned(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tls selfsigned", flag.ContinueOnError)
	fs.SetOutput(stderr)
	certFile := fs.String("cert", "", "fichier certificat à écrire")
	keyFile := fs.String("key", "", "fichier clé à écrire (mode 0640)")
	days := fs.Int("days", 3650, "durée de validité en jours")
	force := fs.Bool("force", false, "remplacer des fichiers existants")
	var hosts multiFlag
	fs.Var(&hosts, "host", "nom DNS ou adresse IP (répétable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *certFile == "" || *keyFile == "" {
		fmt.Fprintln(stderr, "--cert et --key sont obligatoires")
		return 2
	}
	if !*force {
		for _, f := range []string{*certFile, *keyFile} {
			if _, err := os.Stat(f); err == nil {
				fmt.Fprintf(stderr, "%s existe déjà (utiliser --force pour le remplacer)\n", f)
				return 1
			}
		}
	}
	certPEM, keyPEM, err := tlsconf.SelfSigned(hosts, time.Duration(*days)*24*time.Hour, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := writeAtomic(*keyFile, keyPEM, 0o640); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := writeAtomic(*certFile, certPEM, 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "certificat auto-signé écrit : %s, %s\n", *certFile, *keyFile)
	return 0
}

// writeAtomic écrit dans un fichier temporaire du même dossier puis le renomme.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".w3panel-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return errors.Join(fmt.Errorf("écriture de %s", path), err)
	}
	return nil
}

// clamavRelay : relais entre les sites et le démon ClamAV (G-264, w3panel-clamav-relay.service),
// sans configuration du panneau.
func clamavRelay(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("clamav-relay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "/run/w3panel-clamav/clamd.sock", "socket ouvert aux sites")
	group := fs.String("group", "w3panel-sites", "groupe du socket ouvert aux sites")
	upstream := fs.String("upstream", "/run/w3panel-clamd/clamd.sock", "socket du démon")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 2
	}
	ln, err := clamrelay.Listen(*listen, *group)
	if err != nil {
		fmt.Fprintf(stderr, "clamav-relay : %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	r := &clamrelay.Relay{Upstream: *upstream, Log: func(l string) { fmt.Fprintln(stderr, "clamav-relay : "+l) }}
	if err := r.Serve(ctx, ln); err != nil {
		fmt.Fprintf(stderr, "clamav-relay : %v\n", err)
		return 1
	}
	return 0
}

// appPortRelay : relais de la porte d'une application en mode port (G-266,
// w3panel-app-port@.service) : socket d'écoute transmis par systemd (descripteur 3).
func appPortRelay(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("app-port-relay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", 0, "port de l'application sur 127.0.0.1")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *port < 1024 || *port > 65535 {
		fmt.Fprintln(stderr, "usage : w3panel app-port-relay --port 1024..65535")
		return 2
	}
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		fmt.Fprintln(stderr, "app-port-relay : lancé sans socket transmis par systemd")
		return 2
	}
	ln, err := net.FileListener(os.NewFile(3, "porte"))
	if err != nil {
		fmt.Fprintf(stderr, "app-port-relay : %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	r := &appproxy.PortRelay{Port: *port, Log: func(l string) { fmt.Fprintln(stderr, "app-port-relay : "+l) }}
	if err := r.Serve(ctx, ln); err != nil {
		fmt.Fprintf(stderr, "app-port-relay : %v\n", err)
		return 1
	}
	return 0
}
