package appupgrade

import (
	"regexp"
	"time"
)

// Opération de mise à jour (lot M3, §3.3 et §3.6 du plan) : écrite par w3panel-root dans
// /var/lib/w3panel/apps/ops/<id>.json, rendue au panneau par « w3panel-root apps status ».

// États d'une opération.
const (
	StatusRunning = "running"
	// StatusSucceeded : mise à jour faite, contrôles réussis.
	StatusSucceeded = "succeeded"
	// StatusAborted : arrêtée avant le moindre changement (simulation différente, téléchargement
	// impossible…) : rien n'a été installé.
	StatusAborted = "aborted"
	// StatusRolledBack : installation ou contrôle en échec, anciennes versions réinstallées.
	StatusRolledBack = "rolled_back"
	// StatusFailed : installation ou contrôle en échec, sans retour arrière possible.
	StatusFailed = "failed"
	// StatusRollbackFailed : le retour arrière a échoué lui aussi.
	StatusRollbackFailed = "rollback_failed"
)

// Operation : une mise à jour lancée depuis l'onglet.
type Operation struct {
	ID          string `json:"id"`
	Application string `json:"application"` // nom affiché (« PHP 8.4 »)
	Reference   string `json:"reference"`   // paquet de référence
	Fingerprint string `json:"fingerprint"`
	Status      string `json:"status"`
	// Step : étape en cours ou dernière étape (« simulate », « backup », « download »,
	// « install », « check », « rollback »).
	Step     string          `json:"step,omitempty"`
	Started  time.Time       `json:"started"`
	Finished time.Time       `json:"finished,omitzero"`
	Packages []PackageChange `json:"packages,omitempty"`
	// Rollback : les anciens paquets ont été mis de côté (retour arrière possible).
	Rollback bool `json:"rollback"`
	// Message : motif de l'arrêt ou de l'échec, ou avertissement d'une mise à jour réussie.
	Message string `json:"message,omitempty"`
}

// Running : l'opération n'est pas terminée.
func (o Operation) Running() bool { return o.Status == StatusRunning }

// Finished : état terminal connu.
func Finished(status string) bool {
	switch status {
	case StatusSucceeded, StatusAborted, StatusRolledBack, StatusFailed, StatusRollbackFailed:
		return true
	}
	return false
}

// OperationIDRe : identifiant d'une opération (date UTC et six chiffres hexadécimaux).
var OperationIDRe = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$`)
