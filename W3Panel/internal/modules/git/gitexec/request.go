// Package gitexec : partie root du module Git (docs/todo_module-git.md, §5.4 et §5.5). Elle
// tourne dans « w3panel-root module git run » : la demande du panneau arrive en JSON sur
// stdin, le compte du site est relu par root (module.RootHost), le dossier est vérifié sans
// suivre aucun lien, et git est lancé sous le compte du site, dans sa tranche de ressources,
// par systemd-run (jamais en root, jamais par un shell).
package gitexec

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"time"

	"w3panel/internal/siteshell"
)

// Opérations connues.
const (
	OpInspect = "inspect" // lecture du dépôt d'un dossier (G1)
	OpRemote  = "remote"  // accès au dépôt distant : branches, branche par défaut (G3)
	OpClone   = "clone"   // clone dans un dossier absent ou vide (G3)
	OpAttach  = "attach"  // reprise d'un dépôt présent : origin vérifié, fetch (G3)
	OpInit    = "init"    // dépôt créé sur des fichiers présents, sur confirmation (G3)
	// Lot G4 (G-336) : site relié.
	OpUpdate   = "update"   // mise à jour : fetch, puis avance rapide seule (décision 1)
	OpRollback = "rollback" // retour arrière : reset --keep vers une version de la branche suivie
	OpBranch   = "branch"   // changement de branche suivie : checkout sans -f
	// G-403 : commandes shell de l'administrateur ou du gestionnaire, lancées après une mise à
	// jour qui a appliqué des commits, dans le dossier du dépôt, sous le compte du site.
	OpCommands = "commands"
	// Lot L1 (docs/todo_publication-git.md, §2.1) : dépôt local du dossier du site, sans réseau ;
	// dossier de la forme exacte htdocs/<un nom> (D0), git appelé avec --git-dir et --work-tree.
	OpLocalPreview = "local-preview" // aperçu sans rien écrire : fichiers retenus, écartés, empreinte
	OpLocalInit    = "local-init"    // création : .gitignore, git init, add, premier commit
	OpStatus       = "status"        // état : prêts pour le commit, non ajoutés, nouveaux
	OpAdd          = "add"           // fichiers ajoutés au prochain commit (jamais -f)
	OpUnstage      = "unstage"       // fichiers retirés du prochain commit (index seul)
	OpCommit       = "commit"        // commit de ce qui a été ajouté
	// OpLocalRollback : retour arrière du dépôt local (G-423) : reset --keep, ou revert des
	// commits déjà envoyés.
	OpLocalRollback = "local-rollback"
)

// Lot L2 (§2.2, §2.3) : liaison du dépôt local avec le dépôt du client, envoi et récupération.
const (
	OpRemoteCheck = "remote-check" // lecture du dépôt distant : vide, public, histoire liée ou non
	OpLink        = "link"         // origin ajouté, ou remplacé sur confirmation (sans réseau)
	OpPush        = "push"         // envoi des commits, jamais forcé (pushArgs)
	OpPull        = "pull"         // avance rapide, ou commits du site remis par-dessus (rebase)
)

// syncOps : opérations du lot L2.
var syncOps = map[string]bool{OpRemoteCheck: true, OpLink: true, OpPush: true, OpPull: true}

// localOps : opérations du dépôt local (lot L1).
var localOps = map[string]bool{OpLocalPreview: true, OpLocalInit: true, OpStatus: true, OpAdd: true, OpUnstage: true, OpCommit: true, OpLocalRollback: true}

// MaxRequest : taille maximale d'une demande (JSON sur stdin).
const MaxRequest = 64 << 10

// Request : demande du panneau à « w3panel-root module git run ».
type Request struct {
	Op      string `json:"op"`
	Account string `json:"account"`       // compte du site
	Dir     string `json:"dir,omitempty"` // dossier du dépôt, relatif au dossier personnel du site
	URL     string `json:"url,omitempty"`
	Branch  string `json:"branch,omitempty"`
	// Key : clé privée du site en clair (format OpenSSH), déchiffrée par le panneau pour cette
	// opération ; jamais écrite ailleurs que dans le dossier root des identifiants de l'unité.
	Key string `json:"key,omitempty"`
	// KnownHosts : clés d'hôte épinglées (fournisseur) ou acceptées (serveur personnel).
	KnownHosts string `json:"knownHosts,omitempty"`
	// Scan : serveur personnel sans clé d'hôte acceptée : ses clés sont lues et rendues ;
	// AcceptFingerprint : clé d'hôte acceptée par l'utilisateur, seule gardée.
	Scan              bool   `json:"scan,omitempty"`
	AcceptFingerprint string `json:"acceptFingerprint,omitempty"`
	// AllowPrivate : hôte de la liste de l'administrateur (adresse non publique permise).
	AllowPrivate bool `json:"allowPrivate,omitempty"`
	// ReplaceOrigin : remplacer un origin différent (attach), confirmé par l'utilisateur.
	ReplaceOrigin bool `json:"replaceOrigin,omitempty"`
	// Commit : version visée par un retour arrière (empreinte complète) ; Preview : retour
	// arrière seulement décrit (confirmation), rien n'est changé.
	Commit  string `json:"commit,omitempty"`
	Preview bool   `json:"preview,omitempty"`
	// Commands : commandes après la mise à jour (siteshell.NormalizeScript) ; PHP : version de
	// PHP du site (« 8.3 », vide : version du système) ; TimeoutSec : durée maximale.
	Commands   string `json:"commands,omitempty"`
	PHP        string `json:"php,omitempty"`
	TimeoutSec int    `json:"timeoutSec,omitempty"`
	// Lot L1. Gitignore : .gitignore proposé (local-preview, local-init), modifiable dans
	// l'aperçu ; vide : modèle de l'application détectée ; ignoré quand le site a déjà le sien.
	// Fingerprint : empreinte de la liste de l'aperçu (local-init). Files, All : fichiers choisis
	// ou tous (add, unstage). Message et auteur (D3) : local-init, commit.
	Gitignore   string   `json:"gitignore,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Files       []string `json:"files,omitempty"`
	All         bool     `json:"all,omitempty"`
	Message     string   `json:"message,omitempty"`
	AuthorName  string   `json:"authorName,omitempty"`
	AuthorEmail string   `json:"authorEmail,omitempty"`
}

// ErrRefused : demande refusée sans rien lancer (code module.RootRefused).
var ErrRefused = errors.New("demande refusée")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w : %s", ErrRefused, fmt.Sprintf(format, a...))
}

// ReadRequest lit et contrôle une demande : opération connue, dossier permis (CheckDir). Le
// compte est contrôlé par root (module.RootHost.SiteAccount).
func ReadRequest(r io.Reader) (Request, error) {
	var req Request
	b, err := io.ReadAll(io.LimitReader(r, MaxRequest+1))
	if err != nil {
		return req, err
	}
	if len(b) > MaxRequest {
		return req, refuse("demande trop grande")
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, refuse("demande illisible : %v", err)
	}
	switch {
	case localOps[req.Op]:
		return req, checkLocal(req)
	case syncOps[req.Op]:
		return req, checkSync(req)
	case req.Op == OpInspect, req.Op == OpRemote, req.Op == OpClone, req.Op == OpAttach, req.Op == OpInit, req.Op == OpUpdate,
		req.Op == OpRollback, req.Op == OpBranch, req.Op == OpCommands:
	default:
		return req, refuse("opération %q inconnue", req.Op)
	}
	if req.Op != OpRemote {
		if err := CheckDir(req.Dir); err != nil {
			return req, err
		}
	}
	if req.Op == OpCommands {
		if n, err := siteshell.NormalizeScript(req.Commands); err != nil || n == "" || n != req.Commands {
			return req, refuse("commandes refusées")
		}
		if !siteshell.ValidPHP(req.PHP) {
			return req, refuse("version de PHP %q refusée", req.PHP)
		}
		if t := time.Duration(req.TimeoutSec) * time.Second; t < siteshell.MinTimeout || t > siteshell.MaxTimeout {
			return req, refuse("durée refusée")
		}
		return req, nil
	}
	if req.Op != OpInspect && req.Op != OpRollback {
		if _, err := ParseURL(req.URL); err != nil {
			return req, err
		}
	}
	// Branche : exigée par les opérations qui écrivent, facultative pour la lecture (état de la
	// branche suivie : en avance, en retard).
	if req.Op != OpRemote && (req.Op != OpInspect || req.Branch != "") {
		if err := CheckBranch(req.Branch); err != nil {
			return req, err
		}
	}
	if req.Op == OpRollback && !shaRe.MatchString(req.Commit) {
		return req, refuse("version %q : empreinte complète attendue", req.Commit)
	}
	if len(req.Key) > 16<<10 || len(req.KnownHosts) > 32<<10 || len(req.AcceptFingerprint) > 100 {
		return req, refuse("demande trop grande")
	}
	return req, nil
}

// dirPartRe : élément d'un chemin de dépôt : ni caché, ni option déguisée, caractères sûrs.
var dirPartRe = regexp.MustCompile(`^[A-Za-z0-9_@+][A-Za-z0-9._@+-]{0,127}$`)

// reservedTop : dossiers du dossier personnel d'un site qui ne reçoivent jamais de dépôt
// (journaux, fichiers temporaires, sauvegardes).
var reservedTop = map[string]bool{"logs": true, "tmp": true, "backups": true}

// MaxDepth : profondeur maximale d'un dossier de dépôt.
const MaxDepth = 16

// CheckDir : dossier de dépôt permis (§5.5) : relatif au dossier personnel du site, canonique,
// sans « . », « .. », élément caché ni option déguisée, hors des dossiers réservés ; le dossier
// personnel lui-même est refusé.
func CheckDir(dir string) error {
	if dir == "" || len(dir) > 1024 || strings.HasPrefix(dir, "/") || path.Clean(dir) != dir {
		return refuse("dossier %q : chemin relatif au dossier du site attendu", dir)
	}
	parts := strings.Split(dir, "/")
	if len(parts) > MaxDepth {
		return refuse("dossier %q : trop profond", dir)
	}
	for _, p := range parts {
		if !dirPartRe.MatchString(p) {
			return refuse("dossier %q : élément %q refusé (ni caché, ni « .. », caractères A-Z a-z 0-9 . _ @ + -)", dir, p)
		}
	}
	if reservedTop[parts[0]] {
		return refuse("dossier %q : %s est réservé", dir, parts[0])
	}
	return nil
}

// branchRe : nom de branche permis (sous-ensemble de git check-ref-format --branch).
var branchRe = regexp.MustCompile(`^[A-Za-z0-9._/+-]{1,200}$`)

// CheckBranch : nom de branche sûr : caractères permis, ni option déguisée, ni « .. », « // »,
// « @{ », fin en « / », « . » ou « .lock ».
func CheckBranch(b string) error {
	if !branchRe.MatchString(b) || strings.HasPrefix(b, "-") || strings.HasPrefix(b, "/") || strings.HasPrefix(b, ".") ||
		strings.Contains(b, "..") || strings.Contains(b, "//") || strings.Contains(b, "/.") || strings.HasSuffix(b, "/") ||
		strings.HasSuffix(b, ".") || strings.HasSuffix(b, ".lock") {
		return refuse("branche %q refusée", b)
	}
	return nil
}

// RemoteInfo : dépôt distant joint : branches et branche par défaut.
type RemoteInfo struct {
	Branches []string `json:"branches"`
	Default  string   `json:"default,omitempty"`
	// KnownHosts : clé d'hôte acceptée d'un serveur personnel (à garder avec le dépôt).
	KnownHosts string `json:"knownHosts,omitempty"`
}

// Response : réponse de « run » (JSON sur stdout). Un échec de git (accès, dossier…) est une
// réponse normale (Failure), pas une erreur de w3panel-root.
type Response struct {
	Inspect  *Inspection `json:"inspect,omitempty"`
	Remote   *RemoteInfo `json:"remote,omitempty"`
	HostKeys []HostKey   `json:"hostKeys,omitempty"` // serveur personnel : clés à accepter
	// OriginMismatch : attach, origin actuel différent (sans identifiants) : rien n'est changé
	// sans ReplaceOrigin.
	OriginMismatch string `json:"originMismatch,omitempty"`
	// Change : mise à jour, retour arrière ou changement de branche (lot G4).
	Change  *Change  `json:"change,omitempty"`
	Failure *Failure `json:"failure,omitempty"`
	// Lot L1 : aperçu de la création du dépôt local ; état du dépôt local.
	Preview *LocalPreview `json:"preview,omitempty"`
	Local   *LocalStatus  `json:"local,omitempty"`
	// Lot L2 : dépôt distant lu ; envoi fait.
	Check  *RemoteCheck `json:"check,omitempty"`
	Pushed *PushResult  `json:"pushed,omitempty"`
	// Commands : fin des commandes après la mise à jour (G-403).
	Commands *siteshell.Result `json:"commands,omitempty"`
}
