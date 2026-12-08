// Package diskquota : quotas de disque par site, côté panneau (lot Q1 de
// docs/todo_quotas-disque.md, G-299). L'activation et l'état passent par « w3panel-root
// quota » (internal/rootop/quota.go), qui lit lui-même la partition de /home et fait tous les
// contrôles ; ce paquet lit son état et lance ses deux opérations, pour Paramètres > Resources
// et pour wpanelctl.
package diskquota

import (
	"context"
	"errors"
	"strings"

	"w3panel/internal/system"
)

// États (rootop.Quota*).
const (
	StateActive      = "active"
	StateInactive    = "inactive"
	StatePartial     = "partial"
	StateUnsupported = "unsupported"
)

// Raisons d'un état « unsupported » (rootop.QuotaReason*).
const (
	ReasonContainer = "container"
	ReasonFSType    = "fstype"
	ReasonTools     = "tools"
	ReasonFstab     = "fstab"
	ReasonMount     = "mount"
)

// Status : état des quotas sur la partition de /home.
type Status struct {
	State   string // StateActive, StateInactive, StatePartial ou StateUnsupported
	Reason  string // raison d'un état StateUnsupported
	Target  string // point de montage de la partition de /home (« / » le plus souvent)
	Source  string // périphérique
	FSType  string // système de fichiers
	Fstab   bool   // option dans /etc/fstab
	Mounted bool   // partition montée avec l'option
	On      bool   // quotas allumés
}

// Active : quotas en service.
func (s Status) Active() bool { return s.State == StateActive }

// Supported : la partition et la machine permettent les quotas.
func (s Status) Supported() bool { return s.State != StateUnsupported && s.State != "" }

// Parse lit la sortie de « w3panel-root quota status » (clés inconnues ignorées).
func Parse(out string) Status {
	var s Status
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		switch k {
		case "state":
			s.State = v
		case "reason":
			s.Reason = v
		case "target":
			s.Target = v
		case "source":
			s.Source = v
		case "fstype":
			s.FSType = v
		case "fstab":
			s.Fstab = v == "yes"
		case "mounted":
			s.Mounted = v == "yes"
		case "on":
			s.On = v == "yes"
		}
	}
	return s
}

// errNoRunner : panneau sans lanceur de commandes (développement).
var errNoRunner = errors.New("quotas de disque : commandes indisponibles")

// Read lit l'état des quotas.
func Read(ctx context.Context, r system.Runner) (Status, error) {
	if r == nil {
		return Status{}, errNoRunner
	}
	res, err := r.Run(ctx, system.QuotaStatus())
	if err != nil {
		return Status{}, err
	}
	return Parse(string(res.Stdout)), nil
}

// Enable active les quotas et rend le nouvel état.
func Enable(ctx context.Context, r system.Runner) (Status, error) {
	return change(ctx, r, system.QuotaEnable())
}

// Disable désactive les quotas et rend le nouvel état.
func Disable(ctx context.Context, r system.Runner) (Status, error) {
	return change(ctx, r, system.QuotaDisable())
}

func change(ctx context.Context, r system.Runner, c system.Cmd) (Status, error) {
	if r == nil {
		return Status{}, errNoRunner
	}
	if _, err := r.Run(ctx, c); err != nil {
		return Status{}, err
	}
	return Read(ctx, r)
}
