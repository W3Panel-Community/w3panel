package app

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"w3panel/internal/config"
	"w3panel/internal/databases"
	"w3panel/internal/secret"
	"w3panel/internal/sqlserver"
	"w3panel/internal/store"
)

// DBRegisterServer exécute « w3panel db register-server » : enregistre un serveur SQL (le
// MariaDB local créé par le script d'installation) comme le formulaire de l'administration,
// avec la même validation et la même connexion d'essai. Le mot de passe est lu sur la
// première ligne de l'entrée standard, jamais en argument. Le serveur devient actif s'il n'y
// a pas encore de serveur actif pour sa famille de moteurs (--engine mysql, par défaut, ou
// postgresql : G-052), et « par défaut » s'il n'existe encore aucun serveur par défaut. Relancer la commande pour un serveur (hôte, port, utilisateur) déjà
// enregistré ne change rien (code 0). Avec --check, rien n'est lu ni écrit : code 0 si le
// serveur est enregistré, 1 sinon (le script d'installation ne crée le compte qu'une fois).
// Code 2 : usage incorrect.
//
// probe remplace la connexion d'essai dans les tests (nil : vraie connexion).
func DBRegisterServer(ctx context.Context, cfg *config.Config, args []string, stdin io.Reader, stdout, stderr io.Writer, probe databases.Probe) int {
	fs := flag.NewFlagSet("w3panel db register-server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	engine := fs.String("engine", sqlserver.FamilyMySQL, "moteur : mysql (MySQL/MariaDB) ou postgresql")
	host := fs.String("host", "127.0.0.1", "hôte du serveur SQL")
	port := fs.String("port", "", "port du serveur SQL (défaut : 3306, ou 5432 pour postgresql)")
	user := fs.String("user", "", "utilisateur d'administration")
	check := fs.Bool("check", false, "code 0 si déjà enregistré, 1 sinon")
	update := fs.Bool("update", false, "serveur déjà enregistré : mot de passe remplacé (reconstruction, LP-AUDIT-181)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *user == "" || !sqlserver.ValidFamily(*engine) {
		fmt.Fprintln(stderr, "usage : w3panel db register-server [--engine mysql|postgresql] [--host H] [--port P] --user U [--check|--update] < mot de passe")
		return 2
	}
	if *port == "" {
		*port = fmt.Sprint(sqlserver.DefaultPort(*engine))
	}
	if *check {
		return dbServerRegistered(ctx, cfg, *host, *port, *user, stderr)
	}
	password, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintln(stderr, err)
		return 1
	}
	password = strings.TrimRight(password, "\r\n")

	appSecret, err := cfg.LoadSecret()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	cipher, err := secret.New(appSecret)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	db, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout()})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer db.Close()

	var existing int64
	switch err := db.QueryRowContext(ctx, `SELECT id FROM database_server WHERE host = ? AND port = ? AND user_name = ?`, *host, *port, *user).Scan(&existing); {
	case err == nil && !*update:
		fmt.Fprintf(stdout, "serveur SQL %s@%s:%s déjà enregistré\n", *user, *host, *port)
		return 0
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		fmt.Fprintln(stderr, err)
		return 1
	}

	// --update (LP-AUDIT-181) : base du panneau remise sur une machine neuve, mot de passe du compte
	// SQL du panneau posé de nouveau dans le serveur : l'enregistrement existant le reprend (connexion
	// d'essai comprise), sans changer d'identifiant (les bases des sites y restent rattachées).
	svc := &databases.Service{DB: db, Cipher: cipher, Now: time.Now, Probe: probe}
	violations, row, err := svc.SaveServer(ctx, existing, databases.ServerInput{Engine: *engine, Host: *host, Port: *port, User: *user, Password: password})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if len(violations) > 0 {
		fields := make([]string, 0, len(violations))
		for field, msgs := range violations {
			fields = append(fields, field+" : "+strings.Join(msgs, " "))
		}
		sort.Strings(fields)
		fmt.Fprintf(stderr, "serveur SQL refusé :\n  %s\n", strings.Join(fields, "\n  "))
		return 1
	}
	// Actif s'il n'y a pas encore de serveur actif de sa famille (un serveur actif par famille).
	var active int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM database_server WHERE is_active = 1 AND id <> ? AND (engine = ?) = ?`, row.ID, sqlserver.EnginePostgreSQL, *engine == sqlserver.FamilyPostgreSQL).Scan(&active); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if active == 0 {
		if _, _, err := svc.SetActiveServer(ctx, row.ID); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if _, err := db.ExecContext(ctx, `UPDATE database_server SET is_default = 1 WHERE id = ? AND NOT EXISTS (SELECT 1 FROM database_server WHERE is_default = 1)`, row.ID); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "serveur SQL %s@%s:%s enregistré\n", *user, *host, *port)
	return 0
}

// dbServerRegistered renvoie 0 si le serveur (hôte, port, utilisateur) est enregistré, 1 sinon
// ou en cas d'erreur (base lue seulement).
func dbServerRegistered(ctx context.Context, cfg *config.Config, host, port, user string, stderr io.Writer) int {
	db, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout(), ReadOnly: true})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer db.Close()
	var id int64
	if err := db.QueryRowContext(ctx, `SELECT id FROM database_server WHERE host = ? AND port = ? AND user_name = ?`, host, port, user).Scan(&id); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			fmt.Fprintln(stderr, err)
		}
		return 1
	}
	return 0
}

// DBPurgeEvents exécute « w3panel db purge-events » : supprime les événements (journal des
// actions du panneau, de la CLI et de l'API) plus anciens que keepDays jours (audit AM-8 :
// la table grossissait sans fin). Lancée chaque jour par le cron du paquet.
func DBPurgeEvents(ctx context.Context, cfg *config.Config, keepDays int, now time.Time, stdout, stderr io.Writer) int {
	if keepDays < 1 {
		fmt.Fprintln(stderr, "usage : w3panel db purge-events [--keep-days N≥1]")
		return 2
	}
	db, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout()})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer db.Close()
	res, err := db.ExecContext(ctx, `DELETE FROM event WHERE created_at < ?`, store.FormatTime(now.AddDate(0, 0, -keepDays)))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	n, _ := res.RowsAffected()
	fmt.Fprintf(stdout, "%d événement(s) de plus de %d jours supprimé(s)\n", n, keepDays)
	// Notifications (LP-AUDIT-214 : la sonde et monitor:check en ajoutaient sans fin) : lues
	// depuis plus de NotificationReadDays jours, ou plus vieilles que keepDays jours.
	res, err = db.ExecContext(ctx, `DELETE FROM notification WHERE (is_read = 1 AND created_at < ?) OR created_at < ?`,
		store.FormatTime(now.AddDate(0, 0, -NotificationReadDays)), store.FormatTime(now.AddDate(0, 0, -keepDays)))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	n, _ = res.RowsAffected()
	fmt.Fprintf(stdout, "%d notification(s) supprimée(s)\n", n)
	return 0
}

// NotificationReadDays : durée de conservation d'une notification lue.
const NotificationReadDays = 90
