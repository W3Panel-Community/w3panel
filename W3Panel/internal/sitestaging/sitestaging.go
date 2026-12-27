// Package sitestaging : cœur du Staging (G-451, todo_deploiement-git-staging.md) : création d'un
// site isolé à l'image de la production, copie de ses fichiers et de ses bases, actualisation et
// retour arrière. La copie va toujours de la production vers le Staging. Prêté au seul module
// « staging » par module.StagingHost ; aucun lien avec le module Git.
package sitestaging

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/backup"
	"w3panel/internal/databases"
	"w3panel/internal/module"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/sitelock"
	"w3panel/internal/siteops"
	"w3panel/internal/sitesecurity"
	"w3panel/internal/stagingfiles"
	"w3panel/internal/stagingname"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// Service : opérations de Staging (module.StagingHost).
type Service struct {
	DB        *store.DB
	Run       system.Runner
	Sites     *sitecreate.Creator
	Ops       *siteops.Ops
	Databases *databases.Service // nil : secret de l'application illisible
	Dumps     *backup.Dumps
	Security  *sitesecurity.Service
	Now       func() time.Time
	// FreeSpace : octets libres du système de fichiers de path (nil : statfs).
	FreeSpace func(path string) (uint64, error)
	// Background lance une tâche suivie jusqu'à l'arrêt du panneau (nil : goroutine simple, essais).
	Background func(f func(ctx context.Context))
}

var _ module.StagingHost = (*Service)(nil)

// message : texte pour l'utilisateur et ses valeurs, données par paires (« %domain% », valeur).
func message(text string, pairs ...string) module.StagingMessage {
	m := module.StagingMessage{Message: text}
	for i := 0; i+1 < len(pairs); i += 2 {
		if m.Values == nil {
			m.Values = map[string]string{}
		}
		m.Values[pairs[i]] = pairs[i+1]
	}
	return m
}

// refuse : refus montré à l'utilisateur.
func refuse(text string, pairs ...string) error {
	return &module.StagingError{StagingMessage: message(text, pairs...)}
}

// refuseName : nom du Staging trop long ou déjà pris, montré à l'utilisateur ; err tel quel sinon.
func refuseName(err error) error {
	var long *stagingname.TooLongError
	var taken *databases.NameTakenError
	switch {
	case errors.As(err, &long):
		return refuse("The name %name% is too long: %limit% characters at most.", "%name%", long.Name, "%limit%", strconv.Itoa(long.Limit))
	case errors.As(err, &taken):
		return refuse("The name %name% is already used by another database or database user.", "%name%", taken.Name)
	}
	return err
}

// typeNames : langage d'un site, tel qu'il est montré.
var typeNames = map[string]string{site.TypePHP: "PHP", site.TypeNodejs: "Node.js", site.TypePython: "Python"}

// source : production, telle que la copie la voit.
type source struct {
	*site.Site
	folder  string // dossier du site sous htdocs
	rootSub string // racine web dans ce dossier
	php     string // version de PHP
	app     *site.AppSettings
}

func (s *Service) repo() site.Repo { return site.Repo{DB: s.DB} }

// production charge la production et refuse ce qui ne se copie pas.
func (s *Service) production(ctx context.Context, id int64) (*source, error) {
	st, err := s.repo().ByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, sitelock.ErrGone
	}
	if stagingname.Reserved(st.User) {
		return nil, refuse("%domain% is a staging site: it cannot have a staging site of its own.", "%domain%", st.DomainName)
	}
	src := &source{Site: st}
	switch st.Type {
	case site.TypePHP:
		src.php, err = s.repo().PHPVersionOf(ctx, id)
	case site.TypeNodejs, site.TypePython:
		src.app, err = s.app(ctx, st)
	case site.TypeStatic:
	default:
		return nil, refuse("A site of this type has nothing to copy to a staging site.")
	}
	if err != nil {
		return nil, err
	}
	if (st.Type == site.TypeNodejs || st.Type == site.TypePython) && src.app == nil {
		return nil, fmt.Errorf("réglages de l'application du site %s absents", st.DomainName)
	}
	src.folder, src.rootSub, _ = strings.Cut(strings.Trim(st.RootDirectory, "/"), "/")
	if !stagingfiles.ValidFolder(src.folder) {
		return nil, refuse("The root directory of %domain% is not a folder of htdocs.", "%domain%", st.DomainName)
	}
	return src, nil
}

// app : réglages de l'application d'un site Node.js ou Python ; nil pour un autre type.
func (s *Service) app(ctx context.Context, st *site.Site) (*site.AppSettings, error) {
	switch st.Type {
	case site.TypeNodejs:
		return s.repo().NodejsSettingsOf(ctx, st.ID)
	case site.TypePython:
		return s.repo().PythonSettingsOf(ctx, st.ID)
	}
	return nil, nil
}

// draft : Staging à créer.
type draft struct {
	req *sitecreate.StagingRequest
	dbs []databases.StagingDatabase
}

// draft calcule les noms du Staging de src et les contrôle.
func (s *Service) draft(ctx context.Context, src *source) (*draft, error) {
	domain, err := stagingname.Domain(src.DomainName)
	if err != nil {
		return nil, refuseName(err)
	}
	user, err := stagingname.Account(src.User)
	if err != nil {
		return nil, refuseName(err)
	}
	r := &sitecreate.StagingRequest{RootSub: src.rootSub, Request: sitecreate.Request{Type: src.Type, DomainName: domain, SiteUser: user, PHPVersion: src.php}}
	if src.Type == site.TypePHP {
		// Modèle de la production ; supprimé depuis, le modèle générique.
		r.Application = src.Application
		var missing sitecreate.ErrTemplateNotFound
		if _, err := s.Sites.Template(ctx, r.Application); errors.As(err, &missing) {
			r.Application = sitecreate.TemplateGeneric
		} else if err != nil {
			return nil, err
		}
	}
	if src.app != nil {
		r.AppVersion, r.AppSocket = src.app.Version, src.app.Socket
		if !r.AppSocket {
			if r.AppPort, err = s.Sites.FreeAppPort(ctx, src.app.Port); err != nil {
				return nil, err
			}
		}
	}
	v, err := s.Sites.ValidateStaging(ctx, r)
	if err != nil {
		return nil, err
	}
	switch {
	case len(v["domainName"]) > 0:
		return nil, refuse("The domain %domain% is not available: %reason%", "%domain%", domain, module.StagingReason, v["domainName"][0])
	case len(v["siteUser"]) > 0:
		return nil, refuse("The site user %user% is not available: %reason%", "%user%", user, module.StagingReason, v["siteUser"][0])
	case len(v["phpVersion"])+len(v["nodejsVersion"])+len(v["pythonVersion"]) > 0:
		return nil, refuse("The version of %type% used by %domain% is not available on this server.", "%type%", typeNames[src.Type], "%domain%", src.DomainName)
	case len(v) > 0:
		return nil, fmt.Errorf("site de Staging refusé : %v", v)
	}
	d := &draft{req: r}
	if d.dbs, err = s.databasesOf(ctx, src.ID, 0); err != nil {
		return nil, err
	}
	return d, nil
}

// databasesOf : bases du Staging, noms pris ou trop longs montrés à l'utilisateur.
func (s *Service) databasesOf(ctx context.Context, productionID, stagingID int64) ([]databases.StagingDatabase, error) {
	if s.Databases == nil {
		return nil, errors.New("APP_SECRET unreadable: database passwords cannot be decrypted.")
	}
	dbs, err := s.Databases.StagingDatabases(ctx, productionID, stagingID)
	return dbs, refuseName(err)
}

// describe : bases au format du contrat.
func describe(dbs []databases.StagingDatabase) []module.StagingDatabase {
	var out []module.StagingDatabase
	for _, d := range dbs {
		m := module.StagingDatabase{Production: d.Source, Staging: d.Name}
		for _, u := range d.Users {
			m.Users = append(m.Users, u.Name)
		}
		out = append(out, m)
	}
	return out
}

// scan examine le dossier de la production.
func (s *Service) scan(ctx context.Context, src *source, excludes []string) (*stagingfiles.Report, error) {
	b, err := json.Marshal(stagingfiles.Request{Folder: src.folder, Root: src.rootSub, Excludes: excludes})
	if err != nil {
		return nil, err
	}
	rep := &stagingfiles.Report{}
	return rep, s.report(ctx, rep)(system.StagingScan(src.User, b))
}

// report lance une commande et lit son compte rendu JSON dans out.
func (s *Service) report(ctx context.Context, out any) func(system.Cmd, error) error {
	return func(c system.Cmd, err error) error {
		if err != nil {
			return err
		}
		res, err := s.Run.Run(ctx, c)
		if err != nil {
			return err
		}
		if len(res.Stdout) == 0 {
			return nil // simulation (system.dry_run)
		}
		return json.Unmarshal(res.Stdout, out)
	}
}

// run lance une commande sans compte rendu.
func (s *Service) run(ctx context.Context) func(system.Cmd, error) error {
	return func(c system.Cmd, err error) error {
		if err != nil {
			return err
		}
		_, err = s.Run.Run(ctx, c)
		return err
	}
}

// cleanExcludes contrôle les dossiers à exclure.
func cleanExcludes(list []string) ([]string, error) {
	out, err := stagingfiles.CleanExcludes(list)
	var bad *stagingfiles.ExcludeError
	switch {
	case errors.As(err, &bad) && bad.Folder == "":
		return nil, refuse("At most %limit% directories can be excluded.", "%limit%", strconv.Itoa(stagingfiles.MaxExcludes))
	case errors.As(err, &bad):
		return nil, refuse("This directory cannot be excluded: %name%", "%name%", bad.Folder)
	}
	return out, err
}

// Plan : module.StagingHost.
func (s *Service) Plan(ctx context.Context, productionID, stagingID int64, excludes []string) (*module.StagingPlan, error) {
	excludes, err := cleanExcludes(excludes)
	if err != nil {
		return nil, err
	}
	src, err := s.production(ctx, productionID)
	if err != nil {
		return nil, err
	}
	out := &module.StagingPlan{Type: src.Type}
	if stagingID != 0 {
		st, err := s.stagingOf(ctx, src, stagingID)
		if err != nil {
			return nil, err
		}
		dbs, err := s.databasesOf(ctx, src.ID, st.ID)
		if err != nil {
			return nil, err
		}
		out.Domain, out.SiteUser, out.Databases = st.DomainName, st.User, describe(dbs)
		app, err := s.app(ctx, st)
		if err != nil {
			return nil, err
		}
		if app != nil {
			out.AppSocket, out.AppPort = app.Socket, app.Port
		}
	} else {
		d, err := s.draft(ctx, src)
		if err != nil {
			return nil, err
		}
		out.Domain, out.SiteUser, out.Databases = d.req.DomainName, d.req.SiteUser, describe(d.dbs)
		out.AppSocket, out.AppPort = d.req.AppSocket, d.req.AppPort
	}
	rep, err := s.scan(ctx, src, excludes)
	if err != nil {
		return nil, err
	}
	out.WordPress, out.EnvFiles, out.Folders, out.Files, out.Bytes = rep.WordPress, rep.Env, rep.Folders, rep.Files, rep.Bytes
	return out, nil
}

// spaceMargin : place laissée libre sur le disque par une copie.
const spaceMargin = 1 << 30

// checkSpace refuse une copie qui remplirait le disque ou dépasserait le quota du Staging. Les
// anciens fichiers et les anciennes bases restent jusqu'à la fin d'une actualisation.
func (s *Service) checkSpace(ctx context.Context, src *source, files int64, limits siteops.Limits, refresh bool) error {
	size, err := s.Databases.SiteDatabasesSize(ctx, src.ID)
	if err != nil {
		return err
	}
	free := s.FreeSpace
	if free == nil {
		free = freeSpace
	}
	have, err := free("/home")
	if err != nil {
		return err
	}
	if need := uint64(files) + 3*uint64(size) + spaceMargin; have < need {
		return refuse("Not enough disk space: the copy needs %need% MB free, %free% MB are available.", "%need%", strconv.FormatUint(need>>20, 10), "%free%", strconv.FormatUint(have>>20, 10))
	}
	held := files
	if refresh {
		held *= 2
	}
	if limits.DiskMiB > 0 && held>>20 >= int64(limits.DiskMiB) {
		return refuse("The disk quota of the staging site (%quota% MB) is too small: the copy needs %need% MB.", "%quota%", strconv.Itoa(limits.DiskMiB), "%need%", strconv.FormatInt(held>>20+1, 10))
	}
	return nil
}

func freeSpace(p string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

// steps annonce les étapes.
func steps(f func(string)) func(string) {
	if f == nil {
		return func(string) {}
	}
	return f
}

// Create : module.StagingHost.
func (s *Service) Create(ctx context.Context, r module.StagingCreate) (*module.StagingResult, error) {
	step := steps(r.Step)
	excludes, err := cleanExcludes(r.Excludes)
	if err != nil {
		return nil, err
	}
	if r.AuthUser == "" || r.AuthPassword == "" {
		return nil, refuse("A user name and a password are required for the HTTP authentication of the staging site.")
	}
	src, err := s.production(ctx, r.ProductionID)
	if err != nil {
		return nil, err
	}
	user, err := stagingname.Account(src.User)
	if err != nil {
		return nil, refuseName(err)
	}
	// Verrou du Staging pour toute l'opération, avant même que le site existe : deux créations ne
	// se croisent pas, et la reprise ci-dessous ne défait jamais une création en cours.
	ctx, unlock, err := sitelock.LockCtx(ctx, user, sitelock.Wait)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.recover(ctx, user, step); err != nil {
		return nil, err
	}
	d, err := s.draft(ctx, src)
	if err != nil {
		return nil, err
	}
	rep, err := s.scan(ctx, src, excludes)
	if err != nil {
		return nil, err
	}
	limits, err := s.Ops.DefaultLimits(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.checkSpace(ctx, src, rep.Bytes, limits, false); err != nil {
		return nil, err
	}
	client, err := s.client(ctx, src.ID)
	if err != nil {
		return nil, err
	}
	p := &pending{Creation: true, Domain: d.req.DomainName, Type: src.Type, Since: s.Now().UTC()}
	if err := s.savePending(ctx, user, p); err != nil {
		return nil, err
	}
	step(module.StagingStepSite)
	var out *module.StagingResult
	err = s.Sites.CreateStaging(ctx, d.req, s.Databases.DeleteSiteDatabases, func(ctx context.Context, id int64) error {
		st, err := s.repo().ByID(ctx, id)
		if err == nil && st == nil {
			err = sitelock.ErrGone
		}
		if err != nil {
			return err
		}
		if r.Created != nil {
			if err := r.Created(ctx, id); err != nil {
				return err
			}
		}
		// Authentification HTTP avant la copie : le contenu n'est jamais servi sans elle.
		v, err := s.Security.SaveBasicAuth(ctx, st, sitesecurity.BasicAuthInput{Active: true, UserName: r.AuthUser, Password: r.AuthPassword})
		if err != nil {
			return err
		}
		if len(v) > 0 {
			return refuse("The user name or the password of the HTTP authentication is not valid.")
		}
		if client != 0 {
			if err := account.AssignSite(ctx, s.DB, client, st.DomainName); err != nil {
				return err
			}
		}
		out, err = s.copy(ctx, src, st, d.dbs, excludes, nil, step)
		return err
	})
	undo, cancel := system.UndoContext(ctx)
	defer cancel()
	if err != nil {
		step(module.StagingStepRollback)
		// Suppression de rattrapage incomplète : la note reste, la création suivante la termine.
		if left, lerr := s.leftBehind(undo, user); lerr == nil && !left {
			err = errors.Join(err, s.savePending(undo, user, nil))
		}
		return nil, err
	}
	return out, s.savePending(undo, user, nil)
}

// client : client (compte de rôle Client) rattaché au site, 0 s'il n'y en a pas.
func (s *Service) client(ctx context.Context, siteID int64) (int64, error) {
	var id int64
	err := s.DB.QueryRowContext(ctx, `SELECT u.id FROM user_sites us JOIN user u ON u.id = us.user_id WHERE us.site_id = ? AND u.role = ? ORDER BY u.id LIMIT 1`, siteID, account.RoleUser).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// stagingOf charge le Staging de src. Le compte ne change jamais : un site qui n'a pas celui du
// Staging de cette production n'est jamais écrasé, même si l'appelant se trompe.
func (s *Service) stagingOf(ctx context.Context, src *source, id int64) (*site.Site, error) {
	user, err := stagingname.Account(src.User)
	if err != nil {
		return nil, refuseName(err)
	}
	st, err := s.repo().ByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if st == nil || st.User != user || st.Type != src.Type {
		return nil, refuse("The staging site of %domain% no longer exists. Create it again.", "%domain%", src.DomainName)
	}
	return st, nil
}

// Refresh : module.StagingHost.
func (s *Service) Refresh(ctx context.Context, r module.StagingRefresh) (*module.StagingResult, error) {
	step := steps(r.Step)
	excludes, err := cleanExcludes(r.Excludes)
	if err != nil {
		return nil, err
	}
	src, err := s.production(ctx, r.ProductionID)
	if err != nil {
		return nil, err
	}
	user, err := stagingname.Account(src.User)
	if err != nil {
		return nil, refuseName(err)
	}
	ctx, unlock, err := sitelock.LockCtx(ctx, user, sitelock.Wait)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.recover(ctx, user, step); err != nil {
		return nil, err
	}
	st, err := s.stagingOf(ctx, src, r.StagingID)
	if err != nil {
		return nil, err
	}
	dbs, err := s.databasesOf(ctx, src.ID, st.ID)
	if err != nil {
		return nil, err
	}
	rep, err := s.scan(ctx, src, excludes)
	if err != nil {
		return nil, err
	}
	limits, err := s.Ops.SiteLimits(ctx, st.ID)
	if err != nil {
		return nil, err
	}
	if err := s.checkSpace(ctx, src, rep.Bytes, limits, true); err != nil {
		return nil, err
	}
	return s.copy(ctx, src, st, dbs, excludes, &pending{Domain: st.DomainName, Type: st.Type, SiteID: st.ID, Since: s.Now().UTC()}, step)
}

// Recover : module.StagingHost.
func (s *Service) Recover(ctx context.Context, productionID int64) error {
	st, err := s.repo().ByID(ctx, productionID)
	if err != nil {
		return err
	}
	if st == nil {
		return sitelock.ErrGone
	}
	user, err := stagingname.Account(st.User)
	if err != nil {
		return nil // nom trop long : pas de Staging possible
	}
	ctx, unlock, err := sitelock.LockCtx(ctx, user, sitelock.Wait)
	if err != nil {
		return err
	}
	defer unlock()
	return s.recover(ctx, user, func(string) {})
}

// Access : module.StagingHost.
func (s *Service) Access(ctx context.Context, userID, siteID int64) (module.SiteRef, bool, error) {
	u, err := account.Repo{DB: s.DB}.ByID(ctx, userID)
	if err != nil || u == nil || !u.Active {
		return module.SiteRef{}, false, err
	}
	st, err := s.repo().ByID(ctx, siteID)
	if err != nil || st == nil {
		return module.SiteRef{}, false, err
	}
	ok, err := s.repo().CanAccess(ctx, u, st)
	if err != nil || !ok {
		return module.SiteRef{}, false, err
	}
	return module.SiteRef{ID: st.ID, Domain: st.DomainName, Type: st.Type, User: st.User, RootDirectory: st.RootDirectory}, true, nil
}

// Go : module.StagingHost.
func (s *Service) Go(f func(ctx context.Context)) {
	if s.Background == nil {
		go f(context.Background())
		return
	}
	s.Background(f)
}

// Connections : module.StagingHost.
func (s *Service) Connections(ctx context.Context, stagingID int64) ([]module.StagingConnection, error) {
	st, err := s.repo().ByID(ctx, stagingID)
	if err != nil {
		return nil, err
	}
	// Jamais les identifiants d'un autre site que d'un Staging.
	if st == nil || !stagingname.Reserved(st.User) || s.Databases == nil {
		return nil, nil
	}
	conns, err := s.Databases.SiteConnections(ctx, stagingID)
	if err != nil {
		return nil, err
	}
	var out []module.StagingConnection
	for _, c := range conns {
		out = append(out, module.StagingConnection{Engine: c.Server.Engine, Host: c.Server.Host, Port: c.Server.Port, Database: c.Database,
			User: c.User, Password: c.Password, ReadOnly: c.Permissions != mysqladmin.PermReadWrite})
	}
	return out, nil
}

// NewPassword : module.StagingHost.
func (s *Service) NewPassword() string { return sitecreate.GeneratePassword(20) }

// folderOf : dossier et racine web du Staging, d'après sa propre racine.
func folderOf(st *site.Site) (folder, rootSub string) {
	folder, rootSub, _ = strings.Cut(strings.Trim(st.RootDirectory, "/"), "/")
	return folder, rootSub
}

// workFile : fichier du dossier de travail du Staging.
func workFile(user, name string) string {
	return path.Join(stagingfiles.WorkDir("/home/"+user), name)
}
