package siteshell

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"time"

	"w3panel/internal/module"
)

// Actions personnalisées d'un site (G-404) : « w3panel-root shell run ». La demande du
// panneau arrive en JSON sur stdin ; root relit le compte (module.RootHost.SiteAccount), résout
// le dossier (WorkDir), puis lance les commandes comme Run ; le résultat (Result) sort en JSON
// sur stdout. Un code de sortie non nul des commandes est une réponse normale, pas une erreur.

// MaxRequest : taille maximale d'une demande (JSON sur stdin).
const MaxRequest = 16 << 10

// Request : demande du panneau à « w3panel-root shell run ».
type Request struct {
	Account    string `json:"account"`       // compte du site
	Dir        string `json:"dir,omitempty"` // dossier de travail relatif au dossier du site ; vide : le dossier du site
	Commands   string `json:"commands"`      // NormalizeScript
	PHP        string `json:"php,omitempty"` // version de PHP du site (« 8.3 ») ; vide : celle du système
	TimeoutSec int    `json:"timeoutSec"`
}

// MaxDirDepth : éléments au plus d'un dossier de travail.
const MaxDirDepth = 16

// dirPartRe : élément d'un dossier de travail (ni « .. », ni option déguisée).
var dirPartRe = regexp.MustCompile(`^[A-Za-z0-9_@+][A-Za-z0-9._@+-]{0,254}$|^\.[A-Za-z0-9_@+-][A-Za-z0-9._@+-]{0,253}$`)

// CheckDir : dossier de travail relatif au dossier du site : vide (le dossier du site) ou
// chemin propre, sans « .. », 1024 caractères au plus. Root vérifie encore le dossier réel
// (WorkDir : liens résolus, jamais hors du dossier du site).
func CheckDir(dir string) error {
	if dir == "" {
		return nil
	}
	if len(dir) > 1024 || strings.HasPrefix(dir, "/") || path.Clean(dir) != dir {
		return refuse("dossier %q : chemin relatif au dossier du site attendu", dir)
	}
	parts := strings.Split(dir, "/")
	if len(parts) > MaxDirDepth {
		return refuse("dossier %q : trop profond", dir)
	}
	for _, p := range parts {
		if p == ".." || !dirPartRe.MatchString(p) {
			return refuse("dossier %q : élément %q refusé", dir, p)
		}
	}
	return nil
}

// ReadRequest lit et contrôle une demande ; le compte est contrôlé ensuite par root.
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
	if err := CheckDir(req.Dir); err != nil {
		return req, err
	}
	if n, err := NormalizeScript(req.Commands); err != nil || n == "" || n != req.Commands {
		return req, refuse("commandes refusées")
	}
	if !ValidPHP(req.PHP) {
		return req, refuse("version de PHP %q refusée", req.PHP)
	}
	if t := time.Duration(req.TimeoutSec) * time.Second; t < MinTimeout || t > MaxTimeout {
		return req, refuse("durée refusée")
	}
	return req, nil
}

// Main : « w3panel-root shell run » ; x nil : systemd-run. Code module.RootRefused : demande
// ou compte refusés, rien n'a été lancé.
func Main(ctx context.Context, h module.RootHost, args []string, stdin io.Reader, stdout io.Writer, x Exec) (int, error) {
	if len(args) != 1 || args[0] != "run" {
		return module.RootRefused, refuse("usage : w3panel-root shell run (demande JSON sur l'entrée)")
	}
	req, err := ReadRequest(stdin)
	if err != nil {
		return exitCode(err), err
	}
	acct, err := h.SiteAccount(req.Account)
	if err != nil {
		return module.RootRefused, refuse("compte %q : %v", req.Account, err)
	}
	dir, err := WorkDir(acct.Home, path.Join(acct.Home, req.Dir))
	if err != nil {
		return exitCode(err), err
	}
	phpDir := ""
	if req.PHP != "" {
		if phpDir, err = PHPLink(req.PHP); err != nil {
			return exitCode(err), err
		}
	}
	res, err := Run(ctx, Spec{Account: acct, Dir: dir, PHPDir: phpDir, Script: req.Commands,
		Timeout: time.Duration(req.TimeoutSec) * time.Second, Description: "W3Panel: action of " + acct.Name}, x)
	if err != nil {
		return exitCode(err), err
	}
	return 0, json.NewEncoder(stdout).Encode(res)
}

func exitCode(err error) int {
	if errors.Is(err, ErrRefused) {
		return module.RootRefused
	}
	return 1
}
