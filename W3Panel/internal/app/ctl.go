package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"syscall"
	"time"
	"unsafe"

	"w3panel/internal/alerts"
	"w3panel/internal/cli"
	"w3panel/internal/config"
	"w3panel/internal/secret"
	"w3panel/internal/services"
	"w3panel/internal/store"
)

// RunCtl exécute une commande wpanelctl. L'appelant est lu dans SUDO_USER, posé par sudo
// (chaîne wpanelctl → sudo wpanelctlWrapper → runuser wpanel), comme dans le PHP.
func RunCtl(ctx context.Context, args []string, stdout, stderr io.Writer, version string) int {
	cfg, err := config.Load("", config.OSEnv)
	if err != nil {
		fmt.Fprintf(stderr, "configuration invalide :\n%v\n", err)
		return 1
	}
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
	secretValue, _ := cfg.LoadSecret() // seules les commandes qui déchiffrent en ont besoin
	sv := services.Build(cfg, db, NewRunner(cfg, ctlLogger(stderr)), secretValue, ctlLogger(stderr))
	env := &cli.Env{
		Databases:         sv.Databases,
		VhostTemplatesDir: cfg.App.TemplatesDir(),
		Sites:             sv.Sites,
		Certs:             sv.Certs,
		ACMEDNS:           sv.ACMEDNS,
		CustomDomain:      sv.CustomDomain,
		Backup:            sv.Backup,
		RemoteBackup:      sv.RemoteBackup,
		Cloudflare:        sv.Cloudflare,
		Ops:               sv.Ops,
		Cloud:             sv.Cloud,
		CloudSpecs:        sv.CloudSpecs,
		Host:              sv.Host,
		Dumps:             sv.Dumps,
		PageCache:         sv.PageCache,
		Alerts:            ctlAlerts(db, secretValue),
		Out:               stdout, Err: stderr, In: os.Stdin, IsTTY: isTerminal(os.Stdin),
		DB: db, Secret: secretValue, Caller: os.Getenv("SUDO_USER"), Now: time.Now,
		Registry: cli.Registry(), AppName: "W3Panel CLI",
		APIDatabase: cfg.API.DatabasePath, BusyTimeout: cfg.Database.BusyTimeout(),
	}
	return cli.Run(ctx, env, args)
}

// isTerminal : vrai seulement pour un vrai terminal (ioctl TCGETS). Un simple test
// « périphérique caractère » prenait /dev/null pour un terminal.
func isTerminal(f *os.File) bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&t)))
	return errno == 0
}

// ctlLogger : journal des commandes système de wpanelctl (avertissements et erreurs sur
// stderr, la sortie standard restant réservée aux commandes).
func ctlLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelWarn}))
}

// ctlAlerts : envoi des alertes depuis wpanelctl (monitor:check, LP-AUDIT-188), comme le
// panneau ; secret illisible : nil (rien n'est envoyé).
func ctlAlerts(db *store.DB, secretValue []byte) *alerts.Service {
	cipher, err := secret.New(secretValue)
	if err != nil {
		return nil
	}
	hostname, _ := os.Hostname()
	return &alerts.Service{DB: db, Cipher: cipher, Mailer: &alerts.Mailer{HelloName: hostname}, Host: hostname, Now: time.Now}
}
