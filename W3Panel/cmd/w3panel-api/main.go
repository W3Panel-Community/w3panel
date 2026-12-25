// Commande w3panel-api : API REST de W3Panel (decisions.md G-037, docs/doc_api.md).
//
// Service indépendant du panneau : l'arrêter ne change rien au panneau ni à wpanelctl. Il
// appelle les mêmes cas d'usage que le panneau et la CLI, sous le compte wpanel.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/app"
	"w3panel/internal/config"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/store"
)

// version est remplacée à la compilation : -ldflags "-X main.version=…".
var version = "dev"

// main lance la commande et sort avec son code de retour.
func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

var usage = `Usage : w3panel-api [--config FICHIER] <commande>

Commandes :
  serve                               lance l'API (HTTPS natif sur api.listen)
  keys create --name N --scopes a,b --allowed-ips A[,B…] [--user U] [--description D] [--expires-in DURÉE]
                                      crée une clé (affichée une seule fois) ; au moins une
                                      adresse ou un réseau autorisé (CIDR) est obligatoire ;
                                      --user : utilisateur du panneau dont la clé prend les
                                      droits (sans : droits d'administrateur) ;
                                      DURÉE : 90d, 12h, never (défaut : 365d)
  keys renew --name N [--expires-in DURÉE]
                                      nouveau jeton pour la même clé (nom, portées et adresses
                                      gardés) ; l'ancien cesse aussitôt de fonctionner
  keys set-ips --name N --allowed-ips A[,B…]
                                      remplace les adresses autorisées de la clé
  keys list                           liste les clés
  keys revoke --name N                révoque une clé
  jobs active                         nombre de tâches en attente ou en cours (lecture seule ;
                                      0 si la base de l'API n'existe pas)
  openapi                             écrit la spécification OpenAPI 3.1 (JSON)
  version                             affiche la version

Portées : ` + strings.Join(apikey.AllScopes(), ", ") + "\n         et <module>:read, <module>:write d'un module externe installé qui a des routes d'API\n"

// run analyse les arguments, exécute la sous-commande et renvoie le code de sortie.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("w3panel-api", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	configPath := fs.String("config", "", "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fs.Usage()
		return 2
	}
	if rest[0] == "version" {
		fmt.Fprintln(stdout, version)
		return 0
	}
	cfg, err := config.Load(*configPath, config.OSEnv)
	if err != nil {
		fmt.Fprintf(stderr, "configuration invalide :\n%v\n", err)
		return 1
	}
	ctx := context.Background()
	switch rest[0] {
	case "serve":
		ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := app.ServeAPI(ctx, cfg, version, stderr); err != nil {
			fmt.Fprintf(stderr, "w3panel-api : %v\n", err)
			return 1
		}
		return 0
	case "jobs":
		if len(rest) != 2 || rest[1] != "active" {
			fs.Usage()
			return 2
		}
		return jobsActive(ctx, cfg, stdout, stderr)
	case "openapi":
		srv := app.NewAPIServer(cfg, nil, nil, nil, nil, version, cfg.Log.Logger(io.Discard))
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(srv.OpenAPI()); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	case "keys":
		return keys(ctx, cfg, rest[1:], stdout, stderr)
	}
	fs.Usage()
	return 2
}

// keys : sous-commandes « keys create|renew|list|set-ips|revoke » des clés de l'API.
func keys(ctx context.Context, cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet("keys "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "nom de la clé")
	scopes := fs.String("scopes", "", "portées séparées par des virgules")
	description := fs.String("description", "", "usage de la clé (facultatif, une ligne)")
	allowedIPs := fs.String("allowed-ips", "", "adresses, réseaux ou noms de domaine autorisés, séparés par des virgules (au moins un ; un nom est résolu en IPv4 et IPv6)")
	expiresIn := fs.String("expires-in", "365d", "durée de validité : 90d, 12h… ; never : la clé n'expire pas")
	keyUser := fs.String("user", "", "utilisateur du panneau dont la clé prend les droits (vide : droits d'administrateur)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	db, err := app.OpenAPIStore(ctx, cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer db.Close()
	st := &apikey.Store{DB: db, ExtraScopes: func(ctx context.Context) ([]string, error) {
		extra, err := app.ExtScopes(ctx, cfg, version)
		if err != nil { // les portées du cœur restent utilisables
			fmt.Fprintln(stderr, "portées des modules externes illisibles :", err)
		}
		return extra, nil
	}}
	switch args[0] {
	case "create":
		ips, hosts, err := resolveAllowed(ctx, *allowedIPs)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		expires, err := parseExpiresIn(*expiresIn, time.Now())
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		// Utilisateur de la clé : compte actif du panneau, suivi par son identifiant (AX-3).
		var userID int64
		if u := strings.TrimSpace(*keyUser); u != "" {
			if userID, err = panelUserID(ctx, cfg, u); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
		}
		token, k, err := st.CreateForUserID(ctx, *name, *description, userID, *keyUser, strings.Split(*scopes, ","), ips, expires)
		if err == nil && len(hosts) > 0 {
			err = st.SetAllowed(ctx, k.Name, ips, hosts)
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		owner := "sans utilisateur : droits d'administrateur"
		if k.UserName != "" {
			owner = "droits de l'utilisateur " + k.UserName + " du panneau"
		}
		fmt.Fprintf(stderr, "clé %q créée (portées : %s ; %s ; %s) ; le jeton ci-dessous ne sera plus affiché :\n", k.Name, strings.Join(k.Scopes, " "), owner, expiryLabel(k))
		fmt.Fprintln(stdout, token)
		return 0
	case "renew":
		expires, err := parseExpiresIn(*expiresIn, time.Now())
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		token, k, err := st.Renew(ctx, *name, expires)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stderr, "clé %q renouvelée (%s) : l'ancien jeton ne fonctionne plus ; le nouveau, ci-dessous, ne sera plus affiché :\n", k.Name, expiryLabel(k))
		fmt.Fprintln(stdout, token)
		return 0
	case "list":
		keys, err := st.List(ctx)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NOM\tIDENTIFIANT\tUTILISATEUR\tPORTÉES\tADRESSES\tCRÉÉE\tDERNIÈRE UTILISATION\tEXPIRE\tÉTAT")
		for _, k := range keys {
			used, state := "-", "active"
			if k.LastUsed != nil {
				used = k.LastUsed.Format(time.DateTime)
			}
			expires := "jamais"
			if k.ExpiresAt != nil {
				expires = k.ExpiresAt.Format(time.DateTime)
			}
			switch {
			case k.RevokedAt != nil:
				state = "révoquée " + k.RevokedAt.Format(time.DateTime)
			case k.Expired(time.Now()):
				state = "expirée"
			}
			ips := apikey.FormatAllowedIPs(k.AllowedIPs)
			if ips == "" {
				ips = "aucune (clé refusée)"
			}
			owner := "-"
			if k.UserName != "" {
				owner = k.UserName
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", k.Name, k.ID, owner, strings.Join(k.Scopes, " "), ips, k.CreatedAt.Format(time.DateTime), used, expires, state)
		}
		tw.Flush()
		return 0
	case "set-ips":
		ips, hosts, err := resolveAllowed(ctx, *allowedIPs)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := st.SetAllowed(ctx, *name, ips, hosts); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "clé %q : adresses autorisées : %s\n", *name, apikey.FormatAllowedIPs(ips))
		return 0
	case "revoke":
		if err := st.Revoke(ctx, *name); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "clé %q révoquée et effacée\n", *name)
		return 0
	}
	fmt.Fprint(stderr, usage)
	return 2
}

// parseExpiresIn lit une durée de validité (« 90d », « 12h ») et rend la date de fin comptée
// depuis now ; « never » (ou vide) : nil, la clé n'expire pas. Sans l'option, la commande passe
// 365d (durée par défaut, décision du 21 nov. 2026).
func parseExpiresIn(v string, now time.Time) (*time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" || v == "never" {
		return nil, nil
	}
	unit := time.Hour
	switch {
	case strings.HasSuffix(v, "d"):
		unit = 24 * time.Hour
	case strings.HasSuffix(v, "h"):
	default:
		return nil, fmt.Errorf("durée %q : un nombre suivi de d (jours) ou h (heures) attendu", v)
	}
	n, err := strconv.Atoi(v[:len(v)-1])
	if err != nil || n < 1 || n > 3650*24 {
		return nil, fmt.Errorf("durée %q : un nombre suivi de d (jours) ou h (heures) attendu", v)
	}
	t := now.Add(time.Duration(n) * unit)
	return &t, nil
}

// expiryLabel décrit la fin de validité d'une clé.
func expiryLabel(k *apikey.Key) string {
	if k.ExpiresAt == nil {
		return "sans date d'expiration"
	}
	return "expire le " + k.ExpiresAt.Format(time.DateTime) + " UTC"
}

// jobsActive écrit le nombre de tâches de l'API en attente ou en cours, base ouverte en lecture
// seule (sans migration) ; base absente : 0. Sert à la mise à jour (G-122), qui attend la fin
// des tâches avant d'arrêter les services.
func jobsActive(ctx context.Context, cfg *config.Config, stdout, stderr io.Writer) int {
	db, err := store.Open(ctx, store.Options{Path: cfg.API.DatabasePath, ReadOnly: true, BusyTimeout: cfg.Database.BusyTimeout()})
	if errors.Is(err, store.ErrMissing) {
		fmt.Fprintln(stdout, 0)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer db.Close()
	n, err := jobs.Active(ctx, db)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, n)
	return 0
}

// panelUserID : identifiant du compte actif du panneau nommé name, lu dans la base du panneau
// (lecture seule) ; erreur si le compte n'existe pas ou est désactivé.
func panelUserID(ctx context.Context, cfg *config.Config, name string) (int64, error) {
	db, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout(), ReadOnly: true})
	if err != nil {
		return 0, fmt.Errorf("base du panneau : %w", err)
	}
	defer db.Close()
	u, err := account.Repo{DB: db}.ByUserName(ctx, name)
	if err != nil {
		return 0, err
	}
	if u == nil || !u.Active {
		return 0, fmt.Errorf("utilisateur %q inconnu ou désactivé dans le panneau", name)
	}
	return u.ID, nil
}

// resolveAllowed : adresses, réseaux et noms de domaine (résolus en IPv4 et IPv6 ; un nom
// relayé par Cloudflare, d'après la liste des plages du serveur, est refusé), 0.6.1.
func resolveAllowed(ctx context.Context, raw string) ([]netip.Prefix, []apikey.HostEntry, error) {
	ranges := (&sitesecurity.Cloudflare{}).Ranges()
	return apikey.ResolveAllowed(ctx, raw, net.DefaultResolver, func(a netip.Addr) bool {
		for _, p := range ranges {
			if p.Contains(a) {
				return true
			}
		}
		return false
	})
}
