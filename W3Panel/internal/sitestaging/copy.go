package sitestaging

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"w3panel/internal/backup"
	"w3panel/internal/databases"
	"w3panel/internal/module"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/site"
	"w3panel/internal/sqlserver"
	"w3panel/internal/stagingfiles"
	"w3panel/internal/system"
	"w3panel/internal/webaccess"
)

// Exports du dossier de travail, numérotés dans l'ordre des bases.
func sourceDump(i int) string { return fmt.Sprintf("production-%d.sql.gz", i) } // lu en production
func importDump(i int) string { return fmt.Sprintf("import-%d.sql.gz", i) }     // sans DEFINER
func backupDump(i int) string { return fmt.Sprintf("previous-%d.sql.gz", i) }   // Staging d'avant

// copy copie la production src dans le Staging st, verrou du Staging tenu. undo nil : création, un
// échec est défait par la suppression du site ; sinon actualisation, un échec après l'échange des
// fichiers remet le Staging comme avant, d'après la note undo.
func (s *Service) copy(ctx context.Context, src *source, st *site.Site, dbs []databases.StagingDatabase, excludes []string, undo *pending, step func(string)) (*module.StagingResult, error) {
	folder, rootSub := folderOf(st)
	if err := s.removeWork(ctx, st.User); err != nil {
		return nil, err
	}
	if err := s.run(ctx)(system.Mkdir(stagingfiles.WorkDir("/home/"+st.User), "700", "", "", st.User)); err != nil {
		return nil, err
	}
	var created []string // bases ajoutées par cette copie
	// fail : échec avant que le Staging soit touché ; rien à remettre.
	fail := func(err error) (*module.StagingResult, error) {
		uctx, cancel := system.UndoContext(ctx)
		defer cancel()
		if undo != nil {
			for _, name := range created {
				err = errors.Join(err, s.Databases.DeleteDatabase(uctx, st.ID, name))
			}
		}
		return nil, errors.Join(err, s.removeWork(uctx, st.User))
	}
	rep, err := s.read(ctx, src, st, dbs, excludes, folder, step)
	if err != nil {
		return fail(err)
	}
	var added []string
	for i, d := range dbs {
		if err := s.prepareImport(ctx, st, d, i); err != nil {
			return fail(err)
		}
		if d.Exists {
			// Sauvegarde du Staging, pour le retour arrière.
			if err := s.Dumps.Export(ctx, &backup.Target{Database: d.Name, ServerID: d.ServerID, SiteUser: st.User}, workFile(st.User, backupDump(i))); err != nil {
				return fail(fmt.Errorf("copy of the staging database %s: %w", d.Name, err))
			}
			continue
		}
		if err := s.Databases.CreateStagingDatabase(ctx, st.ID, d, s.NewPassword); err != nil {
			return fail(fmt.Errorf("database %s: %w", d.Name, err))
		}
		created = append(created, d.Name)
		if undo != nil {
			added = append(added, d.Source)
		}
	}
	if undo != nil {
		for i, d := range dbs {
			undo.Databases = append(undo.Databases, pendingDatabase{Name: d.Name, Source: d.Source, ServerID: d.ServerID, Backup: d.Exists, Index: i})
		}
		// Notée avant de toucher au Staging : une coupure la laisse à l'opération suivante.
		if err := s.savePending(ctx, st.User, undo); err != nil {
			return fail(err)
		}
	}
	swap, warnings, err := s.install(ctx, src, st, dbs, folder, rootSub, undo, step)
	if err != nil {
		if undo == nil {
			return nil, err
		}
		step(module.StagingStepRollback)
		if rerr := s.settle(ctx, st, undo); rerr != nil {
			return nil, fmt.Errorf("%w; the previous state of the staging site could not be put back, the next operation will try again: %w", err, rerr)
		}
		return nil, err
	}
	if undo != nil {
		if err := s.savePending(context.WithoutCancel(ctx), st.User, nil); err != nil {
			return nil, err
		}
	}
	if err := s.removeWork(context.WithoutCancel(ctx), st.User); err != nil {
		warnings = append(warnings, message("The working folder %folder% of the staging site could not be removed.", "%folder%", "~/"+stagingfiles.WorkName))
	}
	return &module.StagingResult{StagingID: st.ID, Domain: st.DomainName, At: s.Now().UTC(), Files: rep.Files, Bytes: rep.Bytes,
		WordPress: swap.wordpress, Databases: describe(dbs), Added: added, EnvFiles: rep.Env, SecretFiles: first(rep.Secrets, &rep.Omitted),
		Unreadable: rep.Unreadable, Links: rep.Links, Kept: swap.Kept, Omitted: rep.Omitted + swap.Omitted, Warnings: warnings}, nil
}

// first : 200 premiers noms d'une liste, les autres comptés.
func first(list []string, omitted *int) []string {
	const most = 200
	if len(list) <= most {
		return list
	}
	*omitted += len(list) - most
	return list[:most]
}

// read lit la production, sous son verrou : exports de ses bases, puis ses fichiers, le tout
// rangé dans le dossier de travail du Staging. Les bases d'abord : un fichier ajouté entre les
// deux est en trop, au lieu de manquer.
func (s *Service) read(ctx context.Context, src *source, st *site.Site, dbs []databases.StagingDatabase, excludes []string, folder string, step func(string)) (*stagingfiles.Report, error) {
	ctx, unlock, err := s.repo().Lock(ctx, src.Site)
	if err != nil {
		return nil, err
	}
	defer unlock()
	step(module.StagingStepExport)
	for i, d := range dbs {
		if err := s.Dumps.Export(ctx, &backup.Target{Database: d.Source, ServerID: d.ServerID, SiteUser: st.User}, workFile(st.User, sourceDump(i))); err != nil {
			return nil, fmt.Errorf("export of the database %s: %w", d.Source, err)
		}
	}
	step(module.StagingStepFiles)
	secrets, err := s.Databases.SitePasswords(ctx, src.ID)
	if err != nil {
		return nil, err
	}
	req, err := json.Marshal(stagingfiles.Request{Folder: src.folder, Excludes: excludes, Secrets: secrets, TargetUser: st.User, TargetFolder: folder})
	if err != nil {
		return nil, err
	}
	return s.transfer(ctx, src.User, st.User, folder, req)
}

// transfer relie la lecture, sous le compte de production, à l'extraction, sous celui du Staging,
// par un tube. L'arrêt de l'une termine l'autre.
func (s *Service) transfer(ctx context.Context, from, to, folder string, req []byte) (*stagingfiles.Report, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	pack, err := system.StagingPack(from, req, w)
	unpack, uerr := system.StagingUnpack(to, folder, r)
	if err = errors.Join(err, uerr); err != nil {
		return nil, errors.Join(err, r.Close(), w.Close())
	}
	packed := make(chan error, 1)
	go func() {
		_, err := s.Run.Run(ctx, pack)
		w.Close() // fin du flux : l'extraction se termine
		packed <- err
	}()
	rep := &stagingfiles.Report{}
	uerr = s.report(ctx, rep)(unpack, nil)
	r.Close() // extraction arrêtée avant la fin : la lecture s'arrête (tube cassé)
	perr := <-packed
	switch {
	case perr != nil && uerr != nil:
		return nil, fmt.Errorf("copy of the files: %w (%w)", uerr, perr)
	case perr != nil:
		return nil, fmt.Errorf("reading the files of the production site: %w", perr)
	case uerr != nil:
		return nil, fmt.Errorf("copy of the files: %w", uerr)
	}
	return rep, nil
}

// prepareImport : export de la production prêt pour le Staging. MySQL et MariaDB : clauses DEFINER
// retirées, elles nomment l'utilisateur SQL de la production.
func (s *Service) prepareImport(ctx context.Context, st *site.Site, d databases.StagingDatabase, i int) error {
	sv, err := s.Databases.ServerByID(ctx, d.ServerID)
	if err != nil {
		return err
	}
	if sv.Family() == sqlserver.FamilyPostgreSQL {
		return s.run(ctx)(system.Move(workFile(st.User, sourceDump(i)), workFile(st.User, importDump(i)), st.User))
	}
	if err := s.run(ctx)(system.StagingSQL(st.User, sourceDump(i), importDump(i))); err != nil {
		return err
	}
	return s.run(ctx)(system.Remove(workFile(st.User, sourceDump(i)), false, st.User))
}

type swapResult struct {
	stagingfiles.SwapReport
	wordpress bool
}

// install met la copie en service : fichiers, accès de nginx, bases, WordPress.
func (s *Service) install(ctx context.Context, src *source, st *site.Site, dbs []databases.StagingDatabase, folder, rootSub string, undo *pending, step func(string)) (*swapResult, []module.StagingMessage, error) {
	step(module.StagingStepSwap)
	out := &swapResult{}
	if err := s.report(ctx, &out.SwapReport)(system.StagingSwap(st.User, folder, rootSub)); err != nil {
		return nil, nil, fmt.Errorf("replacing the files: %w", err)
	}
	if err := s.reapply(ctx, st); err != nil {
		return nil, nil, err
	}
	step(module.StagingStepDatabases)
	for i, d := range dbs {
		if undo != nil {
			undo.Databases[i].Touched = true
			if err := s.savePending(ctx, st.User, undo); err != nil {
				return nil, nil, err
			}
		}
		if err := s.load(ctx, st, d.Name, d.Source, d.ServerID, importDump(i)); err != nil {
			return nil, nil, err
		}
	}
	wp, err := s.isWordPress(ctx, src)
	if err != nil || !wp {
		return out, nil, err
	}
	out.wordpress = true
	step(module.StagingStepWordPress)
	warnings, err := s.adaptWordPress(ctx, src, st, dbs)
	if err != nil {
		return nil, nil, fmt.Errorf("WordPress: %w", err)
	}
	return out, warnings, nil
}

// reapply repose l'accès de nginx : les fichiers viennent d'un dossier hors de la racine web.
func (s *Service) reapply(ctx context.Context, st *site.Site) error {
	if err := (&webaccess.Service{DB: s.DB, Run: s.Run, GroupFile: s.Ops.GroupFile}).Reapply(ctx, st); err != nil {
		return fmt.Errorf("nginx access: %w", err)
	}
	return nil
}

// load vide une base du Staging puis y importe un export du dossier de travail, avec son propre
// utilisateur SQL : les vues et les déclencheurs lui appartiennent.
func (s *Service) load(ctx context.Context, st *site.Site, name, like string, serverID int64, dump string) error {
	if err := s.Databases.EmptyDatabase(ctx, st.ID, name, like); err != nil {
		return fmt.Errorf("emptying the database %s: %w", name, err)
	}
	if err := s.Dumps.ImportAsOwner(ctx, st.ID, &backup.Target{Database: name, ServerID: serverID, SiteUser: st.User}, workFile(st.User, dump)); err != nil {
		return fmt.Errorf("import into the database %s: %w", name, err)
	}
	return nil
}

// removeWork retire le dossier de travail du Staging.
func (s *Service) removeWork(ctx context.Context, user string) error {
	c, err := system.Remove(stagingfiles.WorkDir("/home/"+user), true, user)
	c.Timeout = time.Hour
	return s.run(ctx)(c, err)
}

// ownerOf : connexion en lecture-écriture d'une base du Staging.
func (s *Service) ownerOf(ctx context.Context, stagingID int64, database string) (*databases.SiteConnection, error) {
	conns, err := s.Databases.SiteConnections(ctx, stagingID)
	if err != nil {
		return nil, err
	}
	for i := range conns {
		if conns[i].Database == database && conns[i].Permissions == mysqladmin.PermReadWrite {
			return &conns[i], nil
		}
	}
	return nil, nil
}
