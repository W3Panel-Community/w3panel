package appversions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"w3panel/internal/appupgrade"
	"w3panel/internal/system"
)

// Mise à jour d'une application (lot M3 de docs/todo_mise-a-jour-applications.md) : le panneau
// simule la mise à jour (sans l'afficher, G-152), puis ne transmet à « w3panel-root apps
// start » que le paquet de référence de l'application et l'empreinte de ce plan. Root refait la
// simulation et tous les contrôles, refuse si le plan a changé, fait la mise à jour dans l'unité
// w3panel-apps et écrit son état, relu par « apps status ».

// Operation : une mise à jour lancée depuis l'onglet (appupgrade.Operation).
type Operation = appupgrade.Operation

// Refus de la mise à jour (libellés traduits par l'onglet).
var (
	ErrUpgradeBusy    = errors.New("Another operation on the packages is already running. Try again when it is over.")
	ErrUpgradeRefused = errors.New("The update was refused: the panel cannot update this application, or the packages changed meanwhile. Try again.")
	// ErrUpgradeChangesPackages : la mise à jour installerait ou retirerait des paquets (refus
	// strict, décision du 20 nov. 2026) ; commande « CLI » à lancer à la main.
	ErrUpgradeChangesPackages = errors.New("Update refused: it would install or remove packages. The panel only updates packages that are already installed.")
	// ErrNothingToUpgrade : plus rien à mettre à jour (listes changées depuis l'affichage).
	ErrNothingToUpgrade = errors.New("Nothing to update anymore: the package lists have changed since the page was displayed.")
)

// Upgrade simule la mise à jour de l'application désignée par son paquet de référence, puis la
// lance pour ce plan (StartUpgrade). Rend l'identifiant de l'opération et la simulation (pour
// l'audit). Refus avant root : application inconnue ou que le panneau ne met pas à jour
// (ErrUpgradeRefused), paquet ajouté ou retiré (ErrUpgradeChangesPackages), rien à mettre à
// jour (ErrNothingToUpgrade).
func (s *Service) Upgrade(ctx context.Context, reference string) (string, Simulation, error) {
	sim, err := s.Simulate(ctx, reference)
	switch {
	case errors.Is(err, ErrNotSimulable):
		return "", sim, fmt.Errorf("%w (%v)", ErrUpgradeRefused, err)
	case err != nil:
		return "", sim, err
	case !sim.Upgradable:
		return "", sim, fmt.Errorf("%w (mise à jour pas faite par le panneau : %s)", ErrUpgradeRefused, reference)
	case sim.Refused():
		return "", sim, ErrUpgradeChangesPackages
	case sim.Empty():
		return "", sim, ErrNothingToUpgrade
	}
	id, err := s.StartUpgrade(ctx, reference, sim.Fingerprint)
	return id, sim, err
}

// StartUpgrade lance la mise à jour de l'application désignée par son paquet de référence, pour
// le plan d'empreinte fingerprint ; rend l'identifiant de l'opération. ErrUpgradeBusy : une
// opération sur les paquets tourne déjà ; ErrUpgradeRefused : root a refusé (détail dans
// l'erreur enveloppée, pour le journal du panneau).
func (s *Service) StartUpgrade(ctx context.Context, reference, fingerprint string) (string, error) {
	cmd, err := system.AppsUpgradeStart(reference, fingerprint)
	if err != nil {
		return "", fmt.Errorf("%w (%v)", ErrUpgradeRefused, err)
	}
	res, err := s.Run.Run(ctx, cmd)
	if err != nil {
		code := res.Code
		var se *system.Error
		if errors.As(err, &se) {
			code = se.Code
		}
		switch code {
		case 3:
			return "", ErrUpgradeBusy
		case system.RootRefusedCode:
			return "", fmt.Errorf("%w (%v)", ErrUpgradeRefused, err)
		}
		return "", err
	}
	id := strings.TrimSpace(string(res.Stdout))
	if !appupgrade.OperationIDRe.MatchString(id) {
		return "", fmt.Errorf("identifiant d'opération illisible : %q", id)
	}
	return id, nil
}

// Operations : dix dernières opérations, de la plus récente à la plus ancienne.
func (s *Service) Operations(ctx context.Context) ([]Operation, error) {
	res, err := s.Run.Run(ctx, system.AppsUpgradeStatus())
	if err != nil {
		return nil, err
	}
	var out struct {
		Operations []Operation `json:"operations"`
	}
	if err := json.Unmarshal(res.Stdout, &out); err != nil {
		return nil, fmt.Errorf("état des mises à jour illisible : %w", err)
	}
	return out.Operations, nil
}

// OperationLog : fin du journal d'une opération.
func (s *Service) OperationLog(ctx context.Context, id string) (string, error) {
	cmd, err := system.AppsUpgradeLog(id)
	if err != nil {
		return "", err
	}
	res, err := s.Run.Run(ctx, cmd)
	if err != nil {
		return "", err
	}
	return string(res.Stdout), nil
}
