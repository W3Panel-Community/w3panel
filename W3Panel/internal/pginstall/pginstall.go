// Package pginstall : installation de PostgreSQL depuis l'administration (décisions G-064 et
// G-065). Le travail est fait par le script root packaging/libexec/w3panel-postgresql (le
// même que w3panel-install --with-postgresql), dans une unité systemd transitoire : le
// panneau lance l'opération puis lit son état. Deux opérations : le serveur local complet
// (install), ou les outils seuls pour un serveur distant (client : psql et pg_dump des
// exports, imports et sauvegardes, extension pgsql du PHP des sites et d'Adminer). Aucun
// retrait : il supprimerait les bases des sites.
package pginstall

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"w3panel/internal/phpversions"
	"w3panel/internal/site"
	"w3panel/internal/sqlserver"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Événements du journal d'audit.
const (
	EventInstall       = "POSTGRESQL_INSTALL"
	EventClientInstall = "POSTGRESQL_CLIENT_INSTALL"
)

// Actions du script.
const (
	ActionServer = "install"
	ActionClient = "client"
)

// Messages d'erreur (anglais, traduits par le catalogue, G-070).
var (
	ErrInstalled       = errors.New("A PostgreSQL server is already registered.")
	ErrClientInstalled = errors.New("PostgreSQL client tools are already installed.")
	ErrNoServer        = errors.New("No PostgreSQL server is registered.")
	ErrBusy            = errors.New("PostgreSQL installation is already in progress.")
)

// errNoRunner : aucun exécuteur de commandes (panneau sans accès au système).
var errNoRunner = errors.New("exécuteur de commandes absent")

// Job : dernière opération, même format d'état que les versions de PHP (Action : install ou
// client).
type Job = phpversions.Job

// Service : installation de PostgreSQL.
type Service struct {
	Run system.Runner
	DB  *store.DB
	// PHPDir : configuration de PHP (/etc/php) ; BinDir : dossier de psql et pg_dump
	// (/usr/bin). Vides : valeurs du système.
	PHPDir, BinDir string
}

// Registered : un serveur PostgreSQL est enregistré dans le panneau (local ou distant) ; le
// bouton d'installation du serveur n'est alors pas proposé.
func (s *Service) Registered(ctx context.Context) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM database_server WHERE engine = ?`, sqlserver.EnginePostgreSQL).Scan(&n)
	return n > 0, err
}

// ClientMissing : outils absents de la machine, dans l'ordre (« psql », « pg_dump »,
// « php8.4-pgsql »…) ; vide si tout est là. Même contrôle que le script (client_ready).
func (s *Service) ClientMissing() []string {
	bin, phpDir := s.BinDir, s.PHPDir
	if bin == "" {
		bin = "/usr/bin"
	}
	if phpDir == "" {
		phpDir = "/etc/php"
	}
	var missing []string
	for _, tool := range []string{"psql", "pg_dump"} {
		if st, err := os.Stat(filepath.Join(bin, tool)); err != nil || st.IsDir() || st.Mode()&0o111 == 0 {
			missing = append(missing, tool)
		}
	}
	for _, v := range site.PHPVersions(phpDir) {
		if st, err := os.Stat(filepath.Join(phpDir, v, "fpm")); err != nil || !st.IsDir() {
			continue // PHP sans PHP-FPM : ni site ni Adminer (le script fait de même)
		}
		if _, err := os.Stat(filepath.Join(phpDir, v, "mods-available", "pgsql.ini")); err != nil {
			missing = append(missing, "php"+v+"-pgsql")
		}
	}
	return missing
}

// Start lance l'installation du serveur local après contrôle : aucun serveur PostgreSQL
// enregistré, aucune opération en cours. Codes du script : 3 donne ErrBusy, 4 ErrInstalled.
func (s *Service) Start(ctx context.Context) error {
	if done, err := s.Registered(ctx); err != nil {
		return err
	} else if done {
		return ErrInstalled
	}
	return s.start(ctx, ActionServer)
}

// StartClient lance l'installation des outils seuls après contrôle : un serveur PostgreSQL
// enregistré (sinon c'est le serveur qu'il faut installer), des outils absents, aucune
// opération en cours. Codes du script : 3 donne ErrBusy, 4 ErrClientInstalled.
func (s *Service) StartClient(ctx context.Context) error {
	if done, err := s.Registered(ctx); err != nil {
		return err
	} else if !done {
		return ErrNoServer
	}
	if len(s.ClientMissing()) == 0 {
		return ErrClientInstalled
	}
	return s.start(ctx, ActionClient)
}

func (s *Service) start(ctx context.Context, action string) error {
	if job, err := s.Status(ctx); err != nil {
		return err
	} else if job.Running() {
		return ErrBusy
	}
	c, err := system.PostgreSQLInstallStart(action)
	if err != nil {
		return err
	}
	res, err := s.Run.Run(ctx, c)
	if err != nil {
		code := res.Code
		var se *system.Error
		if errors.As(err, &se) {
			code = se.Code
		}
		switch {
		case code == 3:
			return ErrBusy
		case code == 4 && action == ActionClient:
			return ErrClientInstalled
		case code == 4:
			return ErrInstalled
		}
		return err
	}
	return nil
}

// Status : dernière opération (Job vide si aucune) ; erreur si Run est nil.
func (s *Service) Status(ctx context.Context) (Job, error) {
	if s.Run == nil {
		return Job{}, errNoRunner
	}
	res, err := s.Run.Run(ctx, system.PostgreSQLInstallStatus())
	if err != nil {
		return Job{}, err
	}
	return phpversions.ParseStatus(string(res.Stdout)), nil
}

// Refusal : refus attendu (déjà installé, aucun serveur, opération en cours), pas une panne.
func Refusal(err error) bool {
	return errors.Is(err, ErrInstalled) || errors.Is(err, ErrClientInstalled) || errors.Is(err, ErrNoServer) || errors.Is(err, ErrBusy)
}
