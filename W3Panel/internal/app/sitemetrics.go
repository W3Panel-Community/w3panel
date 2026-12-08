package app

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"w3panel/internal/config"
	"w3panel/internal/diskquota"
	"w3panel/internal/sitemetrics"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// MetricsSiteDisk : « w3panel metrics site-disk » (cron quotidien, compte wpanel, G-068).
// Mesure la place occupée par le dossier de chaque site avec du, lancé sous l'identité du
// site (sudo -u, liste fermée). Codes : 0 tous mesurés, 1 erreur ou au moins un échec.
func MetricsSiteDisk(ctx context.Context, cfg *config.Config, run system.Runner, stdout, stderr io.Writer) int {
	db, err := store.Open(ctx, store.Options{Path: cfg.Database.Path, BusyTimeout: cfg.Database.BusyTimeout()})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer db.Close()
	if pending, err := store.Pending(ctx, db); err != nil || len(pending) > 0 {
		fmt.Fprintln(stderr, "base non migrée (w3panel db migrate)")
		return 1
	}
	if run == nil {
		run = NewRunner(cfg, ctlLogger(stderr))
	}
	// Quotas de disque actifs (G-303) : l'usage des sites est relevé toutes les 5 minutes par
	// « wpanelctl quota:check » ; du serait redondant, et compterait autrement (dossier du site
	// seul, au lieu de tous les fichiers du compte).
	if st, err := diskquota.Read(ctx, run); err == nil && st.Active() {
		fmt.Fprintln(stdout, "quotas de disque actifs : mesure par wpanelctl quota:check")
		return 0
	}
	c := &sitemetrics.DiskCollector{DB: db, Run: run, Now: time.Now, Log: ctlLogger(stderr)}
	rep, err := c.Collect(ctx)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "%d site(s) mesuré(s)\n", rep.Measured)
	if len(rep.Failed) > 0 {
		fmt.Fprintf(stderr, "échec pour : %s\n", strings.Join(rep.Failed, ", "))
		return 1
	}
	return 0
}
