package gitexec

import (
	"context"
	"path"
	"time"

	"w3panel/internal/module"
	"w3panel/internal/siteshell"
)

// commands : commandes après la mise à jour (G-403), dans le dossier du dépôt, sous le compte du
// site, confinées par siteshell ; un code de sortie non nul est une réponse normale (le
// panneau l'inscrit dans l'historique), pas une erreur de w3panel-root.
func (o Ops) commands(ctx context.Context, acct module.SiteAccount, req Request) (*Response, error) {
	dir, err := siteshell.WorkDir(acct.Home, path.Join(acct.Home, req.Dir))
	if err != nil {
		return nil, refuse("%v", err)
	}
	phpDir := ""
	if req.PHP != "" {
		if phpDir, err = siteshell.PHPLink(req.PHP); err != nil {
			return nil, refuse("%v", err)
		}
	}
	res, err := siteshell.Run(ctx, siteshell.Spec{Account: acct, Dir: dir, PHPDir: phpDir, Script: req.Commands,
		Timeout: time.Duration(req.TimeoutSec) * time.Second, Description: "W3Panel: Git commands of " + acct.Name}, o.Shell)
	if err != nil {
		return nil, err
	}
	return &Response{Commands: &res}, nil
}
