package cli

import (
	"context"
	"errors"

	"w3panel/internal/loginprotection"
)

// Sécurité > Login Protection (G-398, G-399) : réglages réappliqués depuis la base, en root.
// Lancée par w3panel-setup à chaque installation et mise à jour : les valeurs par défaut
// durcies sont posées sans attendre un enregistrement dans le panneau, et un fichier remis à
// la main est réécrit. Lot K2 : sshd ; lot K3 : ProFTPD (rien s'il n'est pas installé).
func loginProtectionCommands() []*Command {
	return []*Command{
		{Name: "login-protection:apply", Description: "wpanelctl login-protection:apply", Profiles: root, Run: loginProtectionApply},
	}
}

func loginProtectionApply(ctx context.Context, e *Env, _ *Input) int {
	if e.Ops == nil || e.Ops.Run == nil {
		return e.Error("Login Protection is not available.")
	}
	ssh, serr := loginprotection.LoadSSH(ctx, e.DB)
	ftp, ferr := loginprotection.LoadFTP(ctx, e.DB)
	list, lerr := loginprotection.LoadExceptions(ctx, e.DB)
	if err := errors.Join(serr, ferr, lerr); err != nil {
		// Valeurs par défaut ou exceptions lisibles appliquées quand même.
		e.Println("Warning: " + err.Error())
	}
	// Un service en échec n'empêche pas l'autre.
	code := 0
	if err := loginprotection.ApplySSH(ctx, e.Ops.Run, ssh, list); err != nil {
		code = e.Error("SSH: " + err.Error())
	} else {
		e.Println("SSH login protection applied.")
	}
	if err := loginprotection.ApplyFTP(ctx, e.Ops.Run, ftp, list); err != nil {
		code = e.Error("FTP: " + err.Error())
	} else {
		e.Println("FTP login protection applied.")
	}
	return code
}
