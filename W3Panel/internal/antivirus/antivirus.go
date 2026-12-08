// Package antivirus : antivirus ClamAV des sites (lot A1 de docs/todo_antivirus.md, décision
// G-220), réglé depuis Sécurité > ClamAV. **Désactivé par défaut** : rien n'est installé tant
// que l'administrateur ne l'active pas. Le travail root est fait par le script
// packaging/libexec/w3panel-clamav (liste fermée d'actions et de modes) : installation et
// retrait en tâche de fond dans une unité systemd transitoire, mode du démon appliqué aussitôt.
// Le mode est mémorisé du côté root (/var/lib/w3panel/clamav/mode) : une seule source, lue
// par « w3panel-clamav info ».
package antivirus

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/phpversions"
	"w3panel/internal/system"
)

// Modes du démon (system.ClamAVMode*).
const (
	ModeOff       = system.ClamAVModeOff
	ModeOnDemand  = system.ClamAVModeOnDemand
	ModePermanent = system.ClamAVModePermanent
)

// Événements du journal d'audit.
const (
	EventEnable  = "ANTIVIRUS_ENABLE"  // activation (installation au besoin) ; données : mode
	EventMode    = "ANTIVIRUS_MODE"    // changement de mode, ClamAV activé ; données : mode
	EventDisable = "ANTIVIRUS_DISABLE" // désactivation (paquets gardés)
	EventRemove  = "ANTIVIRUS_REMOVE"  // retrait des paquets et des signatures
	EventLMD     = "ANTIVIRUS_LMD"     // signatures web activées ou retirées ; données : enabled
)

// Mémoire (lot A0, essai VM du 22 nov. 2026) : le démon chargé occupe environ
// 1 Go ; le mode permanent est réservé aux serveurs d'au moins PermanentMinMemory, sauf
// confirmation explicite de l'administrateur.
const (
	DaemonMemory       = 1200 << 20 // mémoire disponible à prévoir pendant une analyse
	PermanentMinMemory = 3 << 30
)

// Messages d'erreur (anglais, traduits par le catalogue, G-070).
var (
	ErrBusy         = errors.New("An antivirus operation is already in progress.")
	ErrInstalled    = errors.New("ClamAV is already installed and enabled.")
	ErrNotInstalled = errors.New("ClamAV is not installed.")
	ErrBadMode      = errors.New("Unknown antivirus mode.")
	ErrLowMemory    = errors.New("This server has less than 3 GB of memory: confirm to keep ClamAV loaded permanently.")
	ErrLMDFailed    = errors.New("The web signatures could not be downloaded or were refused by ClamAV: the previous ones, if any, are kept.")
)

// errNoRunner : aucun exécuteur de commandes (panneau sans accès au système).
var errNoRunner = errors.New("exécuteur de commandes absent")

// Job : dernière opération (Action : install ou remove ; Version : mode demandé), même format
// d'état que les versions de PHP.
type Job = phpversions.Job

// Info : état de l'antivirus sur la machine (w3panel-clamav info).
type Info struct {
	Installed bool
	Mode      string // off, on-demand ou permanent
	Daemon    bool   // w3panel-clamd actif
	Freshclam bool   // mise à jour des signatures active
	// Engine : « ClamAV 1.4.3/27831/Sat Nov 22 08:23:02 2026 » (moteur, version et date des
	// signatures) ; vide si inconnu.
	Engine string
	// Signatures : bases main et daily présentes ; SignaturesUpdated : date du fichier daily.
	Signatures        bool
	SignaturesUpdated time.Time
	Socket            bool // socket du démon présent
	// LMD : signatures web de Linux Malware Detect voulues (G-224, oui par défaut) ;
	// LMDVersion : version posée (« 2026052490478 »), vide si elles ne le sont pas.
	LMD        bool
	LMDVersion string
}

// LMDDate : date de publication des signatures web (huit premiers chiffres de leur version),
// zéro si inconnue.
func (i Info) LMDDate() time.Time {
	if len(i.LMDVersion) < 8 {
		return time.Time{}
	}
	t, err := time.Parse("20060102", i.LMDVersion[:8])
	if err != nil {
		return time.Time{}
	}
	return t
}

// Enabled : ClamAV installé et activé (mode autre que off).
func (i Info) Enabled() bool { return i.Installed && i.Mode != ModeOff }

// ParseInfo lit la sortie de « w3panel-clamav info » (clé=valeur ; clés inconnues ignorées).
func ParseInfo(out string) Info {
	i := Info{Mode: ModeOff}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "installed":
			i.Installed = v == "yes"
		case "mode":
			if ValidMode(v) {
				i.Mode = v
			}
		case "daemon":
			i.Daemon = v == "active"
		case "freshclam":
			i.Freshclam = v == "active"
		case "engine":
			i.Engine = v
		case "signatures":
			i.Signatures = v == "yes"
		case "signatures_updated":
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				i.SignaturesUpdated = t
			}
		case "socket":
			i.Socket = v == "yes"
		case "lmd":
			i.LMD = v == "on"
		case "lmd_version":
			if len(v) <= 16 && strings.Trim(v, "0123456789") == "" {
				i.LMDVersion = v
			}
		}
	}
	if !i.Installed {
		i.Mode = ModeOff
	}
	return i
}

// ValidMode : mode connu (off, on-demand, permanent).
func ValidMode(m string) bool { return m == ModeOff || m == ModeOnDemand || m == ModePermanent }

// Memory : mémoire de la machine (/proc/meminfo), en octets.
type Memory struct {
	Total, Available, SwapTotal, SwapFree uint64
}

// ReadMemory lit /proc/meminfo (path vide) ou le fichier donné (tests).
func ReadMemory(path string) (Memory, error) {
	if path == "" {
		path = "/proc/meminfo"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Memory{}, err
	}
	var m Memory
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		if len(f) > 2 && f[2] == "kB" {
			n <<= 10
		}
		switch f[0] {
		case "MemTotal:":
			m.Total = n
		case "MemAvailable:":
			m.Available = n
		case "SwapTotal:":
			m.SwapTotal = n
		case "SwapFree:":
			m.SwapFree = n
		}
	}
	if m.Total == 0 {
		return Memory{}, errors.New("/proc/meminfo : MemTotal absent")
	}
	return m, nil
}

// Service : antivirus de la machine.
type Service struct {
	Run system.Runner
	// Meminfo : fichier de la mémoire ("" : /proc/meminfo).
	Meminfo string
}

// Info : état de l'antivirus ; erreur si Run est nil ou si le script échoue.
func (s *Service) Info(ctx context.Context) (Info, error) {
	if s.Run == nil {
		return Info{Mode: ModeOff}, errNoRunner
	}
	res, err := s.Run.Run(ctx, system.ClamAVInfo())
	if err != nil {
		return Info{Mode: ModeOff}, err
	}
	return ParseInfo(string(res.Stdout)), nil
}

// Status : dernière opération d'installation ou de retrait (Job vide si aucune).
func (s *Service) Status(ctx context.Context) (Job, error) {
	if s.Run == nil {
		return Job{}, errNoRunner
	}
	res, err := s.Run.Run(ctx, system.ClamAVStatus())
	if err != nil {
		return Job{}, err
	}
	return phpversions.ParseStatus(string(res.Stdout)), nil
}

// Memory : mémoire de la machine.
func (s *Service) Memory() (Memory, error) { return ReadMemory(s.Meminfo) }

// Enable active l'antivirus dans le mode donné (on-demand ou permanent), ou change le mode d'un
// antivirus déjà activé. ClamAV absent : installation lancée en tâche de fond (started vrai :
// la page suit l'opération) ; présent : mode appliqué aussitôt. Le mode permanent sous
// PermanentMinMemory demande confirmLowMemory (ErrLowMemory sinon). Une opération en cours :
// ErrBusy.
func (s *Service) Enable(ctx context.Context, mode string, confirmLowMemory bool) (started bool, err error) {
	if mode != ModeOnDemand && mode != ModePermanent {
		return false, ErrBadMode
	}
	if mode == ModePermanent && !confirmLowMemory {
		if m, err := s.Memory(); err != nil || m.Total < PermanentMinMemory {
			return false, ErrLowMemory
		}
	}
	job, err := s.Status(ctx)
	if err != nil {
		return false, err
	}
	if job.Running() {
		return false, ErrBusy
	}
	info, err := s.Info(ctx)
	if err != nil {
		return false, err
	}
	if info.Installed {
		return false, s.setMode(ctx, mode)
	}
	c, err := system.ClamAVInstallStart(mode)
	if err != nil {
		return false, err
	}
	if err := s.run(ctx, c, ErrInstalled); err != nil {
		return false, err
	}
	return true, nil
}

// Disable désactive l'antivirus : démon et mise à jour des signatures arrêtés, paquets gardés.
// Sans effet si ClamAV est absent.
func (s *Service) Disable(ctx context.Context) error {
	err := s.setMode(ctx, ModeOff)
	if errors.Is(err, ErrNotInstalled) {
		return nil
	}
	return err
}

// Remove retire ClamAV (paquets et signatures) en tâche de fond ; ErrNotInstalled s'il est absent.
func (s *Service) Remove(ctx context.Context) error {
	job, err := s.Status(ctx)
	if err != nil {
		return err
	}
	if job.Running() {
		return ErrBusy
	}
	return s.run(ctx, system.ClamAVRemoveStart(), ErrNotInstalled)
}

func (s *Service) setMode(ctx context.Context, mode string) error {
	c, err := system.ClamAVMode(mode)
	if err != nil {
		return err
	}
	return s.run(ctx, c, ErrNotInstalled)
}

// run lance la commande ; code 3 du script : ErrBusy ; code 4 : nothingToDo.
func (s *Service) run(ctx context.Context, c system.Cmd, nothingToDo error) error {
	if s.Run == nil {
		return errNoRunner
	}
	res, err := s.Run.Run(ctx, c)
	if err == nil {
		return nil
	}
	code := res.Code
	var se *system.Error
	if errors.As(err, &se) {
		code = se.Code
	}
	switch code {
	case 3:
		return ErrBusy
	case 4:
		return nothingToDo
	}
	return err
}

// SetLMD active (et télécharge) ou retire les signatures web de Linux Malware Detect (G-224).
// Antivirus désactivé : ErrDisabled ; téléchargement ou contrôle en échec : ErrLMDFailed.
func (s *Service) SetLMD(ctx context.Context, on bool) error {
	action := "off"
	if on {
		action = "on"
	}
	return s.lmd(ctx, action)
}

// UpdateLMD met à jour les signatures web si leur version a changé (tâche quotidienne) ; sans
// effet si elles sont retirées.
func (s *Service) UpdateLMD(ctx context.Context) error { return s.lmd(ctx, "update") }

func (s *Service) lmd(ctx context.Context, action string) error {
	if s.Run == nil {
		return errNoRunner
	}
	c, err := system.ClamAVLMD(action)
	if err != nil {
		return err
	}
	_, err = s.Run.Run(ctx, c)
	var se *system.Error
	if errors.As(err, &se) && !se.TimedOut && se.Err == nil {
		switch se.Code {
		case 4:
			return ErrDisabled
		case 1:
			return fmt.Errorf("%w (%v)", ErrLMDFailed, err)
		}
	}
	return err
}

// Refusal : refus attendu (opération en cours, rien à faire, mémoire insuffisante, mode
// inconnu), pas une panne.
func Refusal(err error) bool {
	return errors.Is(err, ErrBusy) || errors.Is(err, ErrInstalled) || errors.Is(err, ErrNotInstalled) ||
		errors.Is(err, ErrLowMemory) || errors.Is(err, ErrBadMode) || errors.Is(err, ErrDisabled) || errors.Is(err, ErrLMDFailed)
}
