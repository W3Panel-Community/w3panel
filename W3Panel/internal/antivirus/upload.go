package antivirus

// Analyse des fichiers envoyés par le gestionnaire de fichiers du panneau (lot A4 de
// docs/todo_antivirus.md, décision G-223). Le contenu, déjà en mémoire, est analysé avant son
// écriture : clamdscan, lancé sous l'identité du site, l'envoie au démon sur l'entrée standard.
// L'analyse n'a lieu que si le démon tourne : toujours en mode permanent, pendant les analyses
// programmées en mode « pendant les analyses ». Démon arrêté, fichier de plus de
// UploadMaxScan ou analyse en erreur : envoi accepté, non analysé, noté dans le journal du
// panneau (un gestionnaire de fichiers en panne parce que l'antivirus l'est ferait plus de tort).

import (
	"context"
	"log/slog"
	"os"
	"strings"

	"w3panel/internal/system"
)

const (
	// DaemonSocket : socket de w3panel-clamd (présent seulement quand le démon tourne).
	DaemonSocket = "/run/w3panel-clamav/clamd.sock"
	// ModeFile : mode mémorisé par w3panel-clamav (lisible par tous).
	ModeFile = "/var/lib/w3panel/clamav/mode"
	// UploadMaxScan : taille analysée au plus (StreamMaxLength du démon) ; au-delà, l'envoi n'est
	// pas analysé.
	UploadMaxScan = 25 << 20
	// EventUploadBlocked : envoi refusé par l'antivirus (journal d'audit ; données : domaine,
	// chemin, signature).
	EventUploadBlocked = "ANTIVIRUS_UPLOAD_BLOCKED"
)

// Raisons d'un envoi non analysé (UploadResult.Skipped).
const (
	SkipDisabled = "disabled" // antivirus désactivé : rien à noter
	SkipTooLarge = "too-large"
	SkipDaemon   = "daemon-stopped"
	SkipError    = "error"
)

// UploadResult : résultat de l'analyse d'un envoi. Skipped non vide : pas analysé (raison) ;
// sinon Signature non vide : menace trouvée.
type UploadResult struct {
	Skipped   string
	Signature string
}

// UploadScanner : analyse des envois du gestionnaire de fichiers.
type UploadScanner struct {
	Run system.Runner
	Log *slog.Logger
	// Socket et Mode : chemins (vides : DaemonSocket et ModeFile ; tests).
	Socket, Mode string
}

func (u *UploadScanner) mode() string {
	path := u.Mode
	if path == "" {
		path = ModeFile
	}
	b, err := os.ReadFile(path)
	if m := strings.TrimSpace(string(b)); err == nil && (m == ModeOnDemand || m == ModePermanent) {
		return m
	}
	return ModeOff
}

func (u *UploadScanner) daemonRunning() bool {
	path := u.Socket
	if path == "" {
		path = DaemonSocket
	}
	st, err := os.Stat(path)
	return err == nil && st.Mode()&os.ModeSocket != 0
}

// Scan analyse content pour le compte user.
func (u *UploadScanner) Scan(ctx context.Context, user string, content []byte) UploadResult {
	if u.Run == nil || u.mode() == ModeOff {
		return UploadResult{Skipped: SkipDisabled}
	}
	if len(content) > UploadMaxScan {
		return UploadResult{Skipped: SkipTooLarge}
	}
	if !u.daemonRunning() {
		return UploadResult{Skipped: SkipDaemon}
	}
	c, err := system.ClamdScanStream(user, content)
	if err != nil {
		return UploadResult{Skipped: SkipError}
	}
	res, err := u.Run.Run(ctx, c)
	if err != nil {
		if u.Log != nil {
			u.Log.Warn("antivirus : analyse d'un envoi en échec", "compte", user, "erreur", err)
		}
		return UploadResult{Skipped: SkipError}
	}
	if res.Code != 1 {
		return UploadResult{}
	}
	return UploadResult{Signature: streamSignature(string(res.Stdout))}
}

// ScanUpload : interface du gestionnaire de fichiers (filemanager.Scanner) ; un envoi non
// analysé est noté dans le journal, sauf antivirus désactivé.
func (u *UploadScanner) ScanUpload(ctx context.Context, user string, content []byte) string {
	r := u.Scan(ctx, user, content)
	if r.Skipped != "" && r.Skipped != SkipDisabled && u.Log != nil {
		u.Log.Warn("antivirus : envoi du gestionnaire de fichiers non analysé", "compte", user, "taille", len(content), "raison", r.Skipped)
	}
	return r.Signature
}

// streamSignature lit « stream: <signature> FOUND » ; signature réduite aux caractères des noms
// de ClamAV (elle est affichée et journalisée), « unknown » si illisible.
func streamSignature(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		rest, ok := strings.CutSuffix(line, " FOUND")
		if !ok {
			continue
		}
		if i := strings.LastIndex(rest, ": "); i >= 0 {
			rest = rest[i+2:]
		}
		sig := strings.Map(func(r rune) rune {
			if r < 0x80 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:-{}", r)) {
				return r
			}
			return -1
		}, rest)
		if len(sig) > 200 {
			sig = sig[:200]
		}
		if sig != "" {
			return sig
		}
	}
	return "unknown"
}
