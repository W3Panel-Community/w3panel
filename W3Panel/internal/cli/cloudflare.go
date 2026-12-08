package cli

import (
	"context"
	"math/rand/v2"
	"time"
)

// cloudflareCommands déclare la commande de mise à jour des adresses de Cloudflare.
func cloudflareCommands() []*Command {
	return []*Command{
		{Name: "cloudflare:update:ips", Description: "wpanelctl cloudflare:update:ips", Profiles: rootAndWpanel, Options: []Option{{Name: "delay"}}, Run: cloudflareUpdate},
	}
}

// cloudflareUpdate : CloudflareUpdateIpsCommand (cron 06:20 avec --delay=true). --delay :
// attente aléatoire de 15 à 180 s (valeur « (bool) » du PHP : vide ou « 0 » = pas
// d'attente).
func cloudflareUpdate(ctx context.Context, e *Env, in *Input) int {
	if e.Cloudflare == nil {
		return e.Error("Cloudflare IPs update is not available.")
	}
	if d := in.Opt("delay"); d != "" && d != "0" {
		sleep := e.Sleep
		if sleep == nil {
			sleep = time.Sleep
		}
		sleep(time.Duration(15+rand.IntN(166)) * time.Second)
	}
	if _, err := e.Cloudflare.Update(ctx); err != nil {
		return e.Error(err.Error())
	}
	e.Println("<info>Cloudflare IPs have been updated.</info>")
	return 0
}
