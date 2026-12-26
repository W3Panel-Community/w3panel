package sitestaging

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"w3panel/internal/databases"
	"w3panel/internal/module"
	"w3panel/internal/site"
	"w3panel/internal/stagingname"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Opération notée avant de changer quelque chose, retirée une fois terminée ou défaite. Si le
// service s'arrête au milieu, la note reste et l'opération suivante remet d'abord l'état
// précédent : création supprimée, actualisation défaite.

// pendingKey : clé de la table config où est notée l'opération du compte user.
func pendingKey(user string) string { return "staging_pending." + user }

// pending : opération en cours ou coupée.
type pending struct {
	Creation  bool              `json:"creation,omitempty"`
	Domain    string            `json:"domain"`
	Type      string            `json:"type"`
	SiteID    int64             `json:"site_id,omitempty"` // actualisation
	Since     time.Time         `json:"since"`
	Databases []pendingDatabase `json:"databases,omitempty"`
}

// pendingDatabase : base du Staging touchée par une actualisation.
type pendingDatabase struct {
	Name     string `json:"name"`
	Source   string `json:"source"`
	ServerID int64  `json:"server_id"`
	Index    int    `json:"index"`
	// Backup : elle existait avant, sa copie est dans le dossier de travail ; sinon elle a été
	// créée par l'actualisation.
	Backup bool `json:"backup"`
	// Touched : son remplacement a commencé ; sinon elle est intacte.
	Touched bool `json:"touched,omitempty"`
}

// savePending note l'opération du compte user, ou retire la note (p nil).
func (s *Service) savePending(ctx context.Context, user string, p *pending) error {
	if p == nil {
		_, err := s.DB.ExecContext(ctx, `DELETE FROM config WHERE "key" = ?`, pendingKey(user))
		return err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT ("key") DO UPDATE SET value = excluded.value`, pendingKey(user), string(b))
	return err
}

func (s *Service) loadPending(ctx context.Context, user string) (*pending, error) {
	raw, err := store.ConfigValue(ctx, s.DB, pendingKey(user))
	if err != nil || raw == "" {
		return nil, err
	}
	p := &pending{}
	if err := json.Unmarshal([]byte(raw), p); err != nil {
		return nil, fmt.Errorf("%s : %w", pendingKey(user), err)
	}
	return p, nil
}

// Interrupted : module.StagingHost. Une opération encore en cours tient le verrou du Staging : le
// module, qui la suit, ne le demande pas pendant ce temps.
func (s *Service) Interrupted(ctx context.Context, productionID int64) (*module.StagingInterrupted, error) {
	st, err := s.repo().ByID(ctx, productionID)
	if err != nil || st == nil {
		return nil, err
	}
	user, err := stagingname.Account(st.User)
	if err != nil {
		return nil, nil // nom trop long : pas de Staging possible
	}
	p, err := s.loadPending(ctx, user)
	if err != nil || p == nil {
		return nil, err
	}
	return &module.StagingInterrupted{Creation: p.Creation, Since: p.Since}, nil
}

// recover défait l'opération coupée du compte user, verrou du Staging tenu.
func (s *Service) recover(ctx context.Context, user string, step func(string)) error {
	p, err := s.loadPending(ctx, user)
	if err != nil || p == nil {
		return err
	}
	step(module.StagingStepRecover)
	if p.Creation {
		if err := s.removeCreation(ctx, user, p); err != nil {
			return fmt.Errorf("removing the interrupted staging site: %w", err)
		}
		return s.savePending(ctx, user, nil)
	}
	st, err := s.byUser(ctx, user)
	if err != nil {
		return err
	}
	if st == nil || st.ID != p.SiteID {
		return s.savePending(ctx, user, nil) // site supprimé depuis, avec ses fichiers et ses bases
	}
	if err := s.settle(ctx, st, p); err != nil {
		return fmt.Errorf("putting back the staging site after an interrupted refresh: %w", err)
	}
	return nil
}

// byUser : site du compte user (nil s'il n'y en a pas).
func (s *Service) byUser(ctx context.Context, user string) (*site.Site, error) {
	var id int64
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM site WHERE user = ?`, user)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil || id == 0 {
		return nil, err
	}
	return s.repo().ByID(ctx, id)
}

// leftBehind : il reste quelque chose du site du compte user (site enregistré ou compte Linux).
func (s *Service) leftBehind(ctx context.Context, user string) (bool, error) {
	st, err := s.byUser(ctx, user)
	return st != nil || s.Sites.AccountExists(user), err
}

// removeCreation supprime une création coupée, à quelque étape qu'elle se soit arrêtée. Le préfixe
// du compte est réservé : ce site ne peut pas être celui de quelqu'un d'autre.
func (s *Service) removeCreation(ctx context.Context, user string, p *pending) error {
	st, err := s.byUser(ctx, user)
	if err != nil {
		return err
	}
	if st == nil {
		if !s.Sites.AccountExists(user) {
			return nil
		}
		// Coupure avant l'enregistrement : fichiers et compte retirés d'après la note.
		st = &site.Site{Type: p.Type, DomainName: p.Domain, User: user, NamesByAccount: true, FPMByAccount: true}
	}
	return s.Ops.DeleteSite(ctx, st, func(ctx context.Context) error {
		if st.ID == 0 {
			return nil
		}
		return s.Databases.DeleteSiteDatabases(ctx, st.ID)
	})
}

// rollbackTimeout : durée maximale d'un retour arrière, bases réimportées comprises.
const rollbackTimeout = time.Hour

// settle remet le Staging comme avant l'actualisation p, puis retire la note et le dossier de
// travail. Rejouable : en échec, la note reste.
func (s *Service) settle(ctx context.Context, st *site.Site, p *pending) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	folder, _ := folderOf(st)
	var errs []error
	if err := s.run(ctx)(system.StagingRollback(st.User, folder)); err != nil {
		errs = append(errs, fmt.Errorf("files: %w", err))
	} else if err := s.reapply(ctx, st); err != nil {
		errs = append(errs, err)
	}
	for _, d := range p.Databases {
		if d.Backup && !d.Touched {
			continue
		}
		if d.Backup {
			if err := s.load(ctx, st, d.Name, d.Source, d.ServerID, backupDump(d.Index)); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		err := s.Databases.DeleteDatabase(ctx, st.ID, d.Name)
		if err != nil && !errors.Is(err, databases.ErrNotFound) { // absente : déjà retirée
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if err := s.savePending(ctx, st.User, nil); err != nil {
		return err
	}
	return s.removeWork(ctx, st.User)
}

// SiteDeleted retire la note d'un Staging supprimé : crochet de siteops.Ops.OnDelete, dans le
// panneau, l'API et wpanelctl.
func SiteDeleted(db *store.DB) func(ctx context.Context, st *site.Site) error {
	return func(ctx context.Context, st *site.Site) error {
		if !stagingname.Reserved(st.User) {
			return nil
		}
		return (&Service{DB: db}).savePending(ctx, st.User, nil)
	}
}
