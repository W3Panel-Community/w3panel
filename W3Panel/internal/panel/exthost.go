package panel

import (
	"context"
	"errors"
	"slices"

	"w3panel/internal/databases"
	"w3panel/internal/extmodule/host"
	"w3panel/internal/i18n"
	"w3panel/internal/lifecycle"
	"w3panel/internal/phpversions"
	"w3panel/internal/secret"
	"w3panel/internal/site"
)

// Socket des capacités des modules externes (todo_modules-officiels.md, lot O5a) : le paquet host
// contrôle les appels ; ce qui agit est le code des pages du panneau.

// NewExtHost branche le socket des capacités sur le panneau ; à appeler une fois les services
// du panneau en place.
func (p *Panel) NewExtHost(cipher *secret.Cipher) {
	if p.Tasks == nil { // essais
		p.Tasks = lifecycle.New()
	}
	p.ExtHost = &host.Host{DB: p.DB, Cipher: cipher, Modules: p.ExtModules, Tasks: p.Tasks, Now: p.Now, Log: p.Log, HTTP: host.FetchClient(),
		Creator:    p.creator,
		DeleteSite: p.removeModuleSite,
		Server:     p.extServerInfo,
		PHP:        p.extPHPVersions,
		SQLServers: func(ctx context.Context) ([]databases.ServerRow, error) {
			if p.Databases == nil {
				return nil, errNoSecret
			}
			return p.Databases.ListServers(ctx)
		},
		Databases: func() (host.Databases, error) {
			if p.Databases == nil {
				return nil, errNoSecret
			}
			return p.Databases, nil
		},
		Runner:    p.System,
		WebAccess: func(ctx context.Context, s *site.Site) error { return p.webAccessService().Reapply(ctx, s) },
		SendMail: func(ctx context.Context, to, subject, text string) error {
			if p.Alerts == nil {
				return errNoSecret
			}
			return p.Alerts.SendNotice(ctx, to, subject, text)
		},
		KeyActive: func(ctx context.Context, id string) (bool, error) {
			if p.APIKeys == nil {
				return false, errors.New("base de l'API indisponible")
			}
			return p.APIKeys.Active(ctx, id)
		},
		Translate: func(locale, message string) string {
			cat, _ := i18n.Default()
			return cat.TransValidation(message, locale)
		},
	}
	p.ExtJobs = extHostJobs{p.ExtHost}
}

// removeModuleSite : suppression ordinaire d'un site, bases comprises.
func (p *Panel) removeModuleSite(ctx context.Context, s *site.Site) error {
	if p.Databases == nil {
		return errNoSecret // refus avant toute étape, comme la page du site (G-419)
	}
	return p.siteOperations().DeleteSite(ctx, s, func(ctx context.Context) error { return p.Databases.DeleteSiteDatabases(ctx, s.ID) })
}

func (p *Panel) extServerInfo(ctx context.Context) host.ServerInfo {
	out := host.ServerInfo{Version: p.Version}
	if p.Instance != nil {
		if i, err := p.Instance(ctx); err == nil {
			out.Hostname, out.OS, out.OSVersion = i.Hostname, i.OSName, i.OSVersion
		}
	}
	if p.Alerts != nil {
		out.MailReady, _ = p.Alerts.SMTPReady(ctx)
	}
	return out
}

func (p *Panel) extPHPVersions(ctx context.Context) ([]host.PHPVersion, error) {
	offered, err := phpversions.Offered(ctx, p.DB, p.PHPDir)
	if err != nil {
		return nil, err
	}
	var out []host.PHPVersion
	for _, v := range offered {
		enabled, err := p.PHPVersions.EnabledModules(ctx, v)
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(enabled))
		for n, on := range enabled {
			if on {
				names = append(names, n)
			}
		}
		slices.Sort(names)
		out = append(out, host.PHPVersion{Version: v, Extensions: names})
	}
	return out, nil
}

// extHostJobs : tâches de host vues par les pages des modules.
type extHostJobs struct{ h *host.Host }

// extFailNotes : causes d'échec données par le panneau.
var extFailNotes = map[string]string{
	host.FailExpired:   "The task took more than one hour.",
	host.FailStopped:   "The module stopped during the task.",
	host.FailRestarted: "The panel was restarted during the task.",
}

func (e extHostJobs) Job(ctx context.Context, module, job string, userID int64) (*ExtJob, error) {
	v, err := e.h.Job(ctx, module, job, userID)
	if err != nil || v == nil {
		return nil, err
	}
	out := &ExtJob{Step: v.Step, Steps: v.Steps, Text: v.Text}
	switch v.State {
	case host.StateRunning:
		out.State = ExtJobRunning
	case host.StateDone:
		out.State = ExtJobDone
	case host.StateUndoing, host.StateFailed:
		if n := extFailNotes[v.Code]; n != "" {
			out.Notes = append(out.Notes, n)
		}
		// Montrée en cours tant que ses sites ne sont pas retirés : le domaine n'est libre qu'après.
		if out.State = ExtJobFailed; v.State == host.StateUndoing {
			out.State = ExtJobRunning
			out.Notes = append(out.Notes, "The task failed: what it created is being removed.")
		} else if v.UndoFailed {
			out.Notes = append(out.Notes, "A site it created could not be removed: an administrator must delete it.")
		}
	default:
		return nil, errors.New("état de tâche inconnu : " + v.State)
	}
	return out, nil
}

func (e extHostJobs) TakeSecret(ctx context.Context, module, job, name string, userID int64) (string, bool, error) {
	return e.h.TakeSecret(ctx, module, job, name, userID)
}
