package module

import (
	"context"
	"strings"
	"time"
)

// Opérations de Staging prêtées par le cœur (internal/sitestaging) au seul module « staging »
// (G-451, todo_deploiement-git-staging.md, §6) : un module n'importe pas le cœur et ne crée pas
// de site. Les droits de l'utilisateur sont contrôlés par le module avant chaque appel.

// StagingModule : module qui crée et actualise des sites de Staging. Réservé aux modules de
// stagingModules.
type StagingModule interface {
	Module
	RegisterStaging(h StagingHost)
}

// stagingModules : modules qui reçoivent StagingHost. Liste fermée, comme endpointModules.
var stagingModules = map[string]bool{"staging": true}

// StagingHost : opérations de Staging du cœur. Elles sont longues et bloquantes : le module les
// lance en arrière-plan.
type StagingHost interface {
	// Plan : ce que serait la copie du site, sans rien changer. stagingID : Staging à actualiser, 0
	// pour une création.
	Plan(ctx context.Context, productionID, stagingID int64, excludes []string) (*StagingPlan, error)
	// Create crée le Staging et y copie la production ; un échec supprime tout ce qui a été créé.
	Create(ctx context.Context, r StagingCreate) (*StagingResult, error)
	// Refresh recopie la production ; un échec remet le Staging comme avant.
	Refresh(ctx context.Context, r StagingRefresh) (*StagingResult, error)
	// Interrupted : opération coupée avant la fin (arrêt du service), que la suivante défait
	// d'abord ; nil s'il n'y en a pas.
	Interrupted(ctx context.Context, productionID int64) (*StagingInterrupted, error)
	// Recover défait tout de suite l'opération coupée ; sans effet s'il n'y en a pas.
	Recover(ctx context.Context, productionID int64) error
	// Access : le compte userID est actif et a accès au site siteID (droits du panneau).
	Access(ctx context.Context, userID, siteID int64) (s SiteRef, ok bool, err error)
	// Go lance f en arrière-plan. L'arrêt du panneau lui laisse un délai pour finir, annule son
	// contexte, puis attend le retour arrière.
	Go(f func(ctx context.Context))
	// Connections : connexions SQL du Staging, mots de passe compris.
	Connections(ctx context.Context, stagingID int64) ([]StagingConnection, error)
	// NewPassword : mot de passe aléatoire.
	NewPassword() string
}

// Étapes annoncées par StagingCreate.Step et StagingRefresh.Step.
const (
	StagingStepRecover   = "recover"   // opération précédente, coupée, défaite
	StagingStepSite      = "site"      // site créé
	StagingStepExport    = "export"    // bases de la production lues
	StagingStepFiles     = "files"     // fichiers copiés à part
	StagingStepSwap      = "swap"      // fichiers mis en place
	StagingStepDatabases = "databases" // bases importées
	StagingStepWordPress = "wordpress" // configuration et adresses de WordPress
	StagingStepRollback  = "rollback"  // échec : état précédent remis
)

// StagingMessage : texte pour l'utilisateur, en anglais, clé du catalogue de traductions. Les valeurs
// (%domain%, %name%…) restent à part : un texte déjà composé ne se traduirait pas. La valeur de
// StagingReason est elle-même un texte à traduire.
type StagingMessage struct {
	Message string            `json:"message"`
	Values  map[string]string `json:"values,omitempty"`
}

// StagingReason : valeur traduite à son tour.
const StagingReason = "%reason%"

// Text rend le texte, traduit par tr (nil : en anglais).
func (m StagingMessage) Text(tr func(string) string) string {
	if tr == nil {
		tr = func(s string) string { return s }
	}
	pairs := make([]string, 0, 2*len(m.Values))
	for k, v := range m.Values {
		if k == StagingReason {
			v = tr(v)
		}
		pairs = append(pairs, k, v)
	}
	return strings.NewReplacer(pairs...).Replace(tr(m.Message))
}

// StagingError : refus ou échec à montrer à l'utilisateur.
type StagingError struct{ StagingMessage }

func (e *StagingError) Error() string { return e.Text(nil) }

// StagingCreate : création demandée.
type StagingCreate struct {
	ProductionID int64
	Excludes     []string
	// AuthUser, AuthPassword : authentification HTTP du Staging, exigée.
	AuthUser, AuthPassword string
	// Created est appelée dès que le site existe, avant la copie (ligne du module) ; un échec
	// arrête la création, qui se défait.
	Created func(ctx context.Context, stagingID int64) error
	Step    func(step string)
}

// StagingRefresh : actualisation demandée. Le module garantit que les deux sites vont ensemble.
type StagingRefresh struct {
	ProductionID, StagingID int64
	Excludes                []string
	Step                    func(step string)
}

// StagingDatabase : base de la production et sa copie.
type StagingDatabase struct {
	Production string   `json:"production"`
	Staging    string   `json:"staging"`
	Users      []string `json:"users,omitempty"`
}

// StagingPlan : noms calculés et contenu trouvé.
type StagingPlan struct {
	Type      string
	Domain    string
	SiteUser  string
	Databases []StagingDatabase
	// AppSocket, AppPort : écoute de l'application (Node.js, Python).
	AppSocket bool
	AppPort   int
	WordPress bool
	// EnvFiles : fichiers .env de la production, qui ne seront pas copiés.
	EnvFiles []string
	// Folders : dossiers du site qui peuvent être exclus, sur deux niveaux.
	Folders []string
	Files   int64
	Bytes   int64
}

// StagingResult : compte rendu d'une copie. Aucun mot de passe.
type StagingResult struct {
	StagingID int64     `json:"staging_id"`
	Domain    string    `json:"domain"`
	At        time.Time `json:"at"`
	Files     int64     `json:"files"`
	Bytes     int64     `json:"bytes"`
	WordPress bool      `json:"wordpress,omitempty"`
	// Databases : bases copiées ; Added : bases que la production a gagnées depuis la création.
	Databases []StagingDatabase `json:"databases,omitempty"`
	Added     []string          `json:"added,omitempty"`
	// EnvFiles, SecretFiles, Unreadable, Links : entrées de la production non copiées (fichiers
	// .env, fichiers contenant un mot de passe SQL, illisibles, liens qui sortent du site).
	EnvFiles    []string `json:"env_files,omitempty"`
	SecretFiles []string `json:"secret_files,omitempty"`
	Unreadable  []string `json:"unreadable,omitempty"`
	Links       []string `json:"links,omitempty"`
	// Kept : entrées du Staging gardées.
	Kept []string `json:"kept,omitempty"`
	// Omitted : noms non listés, au-delà des 200 premiers de chaque liste.
	Omitted  int              `json:"omitted,omitempty"`
	Warnings []StagingMessage `json:"warnings,omitempty"`
}

// StagingInterrupted : opération coupée avant sa fin.
type StagingInterrupted struct {
	Creation bool // création (le site sera supprimé), sinon actualisation (l'état précédent remis)
	Since    time.Time
}

// StagingConnection : connexion SQL du Staging, à reporter dans la configuration de l'application.
type StagingConnection struct {
	Engine, Host             string
	Port                     int
	Database, User, Password string
	ReadOnly                 bool
}
