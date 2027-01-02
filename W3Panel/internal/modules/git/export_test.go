package git

import "time"

// Fonctions internes ouvertes aux essais du paquet git_test.
var (
	DirOptions   = dirOptions
	DirSelection = dirSelection
	RunRoot      = runRoot

	FailureMessages = failureMessages
)

// MarkCommandsRunning : commandes après la mise à jour du site marquées en cours (essais du
// refus des autres opérations) ; la fonction rendue retire la marque.
func MarkCommandsRunning(siteID int64) func() {
	running.Store(siteID, time.Now())
	return func() { running.Delete(siteID) }
}

// Délais des opérations qui écrivent les fichiers du site.
const (
	RollbackTimeout = rollbackTimeout
	UpdateTimeout   = updateTimeout
	WriteTimeout    = writeTimeout
)
