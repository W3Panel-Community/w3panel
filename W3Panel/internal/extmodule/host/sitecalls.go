package host

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"w3panel/internal/account"
	"w3panel/internal/databases"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/sitelock"
	"w3panel/internal/sqlserver"
	"w3panel/internal/system"
)

// Permissions sur un site (lot O5b). Elles ne valent que sur les sites créés par la tâche en
// cours : le retour arrière ne répare pas un site déjà en service. Toutes les commandes se
// lancent sous le compte du site, sous son verrou, tenu de sa création à la fin de la tâche.

const (
	maxFile       = 8 << 20
	maxFileBody   = 12 << 20 // un fichier de 8 Mio en base64
	maxSQLBody    = 3 << 20  // 1 Mio de SQL, une fois échappé en JSON
	maxArchive    = 200 << 20
	maxPHPOutput  = 64 << 10
	maxPHPTime    = 600 // secondes
	maxMails      = 3   // par tâche
	maxMailText   = 64 << 10
	archiveTime   = 5 * time.Minute
	codeChecksum  = "CHECKSUM_MISMATCH"
	codeSite      = "NOT_MODULE_SITE"
	mkdirScript   = `umask 027 && mkdir -p -- "$1"`
	phpScript     = `umask 027 && cd -- "$1" && shift && exec "$@" 2>&1 </dev/null`
	tooLargeCode  = 63 // curl : --max-filesize dépassé
	maxPathLength = 1024
)

var (
	dbPrefixRe = regexp.MustCompile(`^[a-z]{4,8}$`)
	sha256Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// fileModeRe : de 400 à 750, sans écriture pour le groupe ni aucun droit pour les autres.
	fileModeRe = regexp.MustCompile(`^[4-7][045]0$`)
)

// Databases : opérations sur les bases d'un site (databases.Service).
type Databases interface {
	ActiveServerFor(ctx context.Context, family string) (*databases.Server, error)
	UniqueNamesFor(ctx context.Context, family, dbPrefix, userPrefix string) (string, string, error)
	AddDatabaseOn(ctx context.Context, family string, siteID int64, name, user, password string) (databases.Violations, error)
	ExecuteData(ctx context.Context, siteID int64, name, statements string) (int64, error)
}

// jobSite : site créé par une tâche en cours ; lu et changé sous liveJob.op.
type jobSite struct {
	*site.Site
	php    string
	ctx    context.Context // celui de la tâche, porteur du verrou du site
	unlock func()
	// changed : fichiers arrivés ou modifiés ; l'accès de nginx est reposé à la fin de la tâche.
	changed bool
}

// dir : dossier du site, d'où partent tous les chemins donnés par le module.
func (s *jobSite) dir() string { return "/home/" + s.User + "/htdocs/" + s.DomainName }

// adopt prend le verrou d'un site que la tâche vient de créer, jusqu'à sa fin.
func (h *Host) adopt(j *liveJob, s *site.Site, php string) error {
	ctx, unlock, err := site.Repo{DB: h.DB}.Lock(j.ctx, s)
	if err != nil {
		return err
	}
	if j.sites == nil {
		j.sites = map[int64]*jobSite{}
	}
	j.sites[s.ID] = &jobSite{Site: s, php: php, ctx: ctx, unlock: unlock}
	return nil
}

// release rend les verrous des sites d'une tâche finie (j.op tenu).
func (j *liveJob) release() {
	for _, s := range j.sites {
		s.unlock()
	}
	j.sites = nil
}

// held : ctx porteur des verrous que la tâche tient déjà (retrait des sites).
func (j *liveJob) held(ctx context.Context) context.Context {
	for _, s := range j.sites {
		ctx = sitelock.Held(ctx, s.User)
	}
	return ctx
}

// webAccess rend à nginx l'accès aux fichiers arrivés pendant la tâche.
func (h *Host) webAccess(j *liveJob) error {
	for _, s := range j.sites {
		if !s.changed {
			continue
		}
		if err := h.WebAccess(s.ctx, s.Site); err != nil {
			return err
		}
		s.changed = false
	}
	return nil
}

// onSite : f sur le site {id} de la tâche, une opération à la fois. Son contexte est celui de la
// tâche : un module qui coupe la connexion n'arrête rien à mi-chemin.
func onSite(f func(*call, context.Context, *jobSite) (any, error)) func(*call) (any, error) {
	return func(c *call) (any, error) {
		if !c.job.op.TryLock() {
			return nil, refuse(http.StatusConflict, codeInvalid, "another call of this job is in progress")
		}
		defer c.job.op.Unlock()
		id, _ := strconv.ParseInt(c.r.PathValue("id"), 10, 64)
		s := c.job.sites[id]
		if s == nil {
			return nil, refuse(http.StatusNotFound, codeSite, "not a site created by this job")
		}
		if s.ctx.Err() != nil {
			return nil, refuse(http.StatusConflict, codeJobRequired, "the job is no longer running")
		}
		return f(c, s.ctx, s)
	}
}

// siteEvent : opération sur un site au journal d'audit ; ni mot de passe, ni contenu.
func (c *call) siteEvent(name string, s *jobSite, data map[string]any) {
	data["module"], data["job"], data["site"] = c.job.module, c.job.id, s.DomainName
	c.h.record(c.job, name, data)
}

func (h *Host) databases() (Databases, error) {
	if h.Databases == nil {
		return nil, errors.New("bases de données indisponibles")
	}
	return h.Databases()
}

// createDatabase : POST /v1/sites/{id}/databases.
func (c *call) createDatabase(ctx context.Context, s *jobSite) (any, error) {
	var in struct{ Engine, DBPrefix, UserPrefix string }
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if !sqlserver.ValidFamily(in.Engine) || !dbPrefixRe.MatchString(in.DBPrefix) || !dbPrefixRe.MatchString(in.UserPrefix) {
		return nil, refuse(http.StatusBadRequest, codeInvalid, "engine mysql or postgresql, and prefixes of 4 to 8 lowercase letters expected")
	}
	dbs, err := c.h.databases()
	if err != nil {
		return nil, err
	}
	sv, err := dbs.ActiveServerFor(ctx, in.Engine)
	if errors.Is(err, databases.ErrNoServer) {
		return nil, refuse(http.StatusUnprocessableEntity, codeInvalid, "no active %s server", in.Engine)
	}
	if err != nil {
		return nil, err
	}
	name, user, err := dbs.UniqueNamesFor(ctx, in.Engine, in.DBPrefix, in.UserPrefix)
	if err != nil {
		return nil, err
	}
	password := sitecreate.GeneratePassword(24)
	v, err := dbs.AddDatabaseOn(ctx, in.Engine, s.ID, name, user, password)
	if err != nil {
		return nil, err
	}
	if len(v) > 0 { // nom pris entre-temps
		return nil, refuse(http.StatusConflict, codeInvalid, "database name taken, try again")
	}
	c.siteEvent("EXTMODULE_DATABASE_CREATE", s, map[string]any{"engine": in.Engine, "database": name, "databaseUser": user})
	return map[string]any{"engine": in.Engine, "name": name, "host": sv.Host, "port": sv.Port, "user": user, "password": password}, nil
}

// executeSQL : POST /v1/sites/{id}/databases/{name}/execute.
func (c *call) executeSQL(ctx context.Context, s *jobSite) (any, error) {
	var in struct{ SQL string }
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	dbs, err := c.h.databases()
	if err != nil {
		return nil, err
	}
	name := c.r.PathValue("name")
	n, err := dbs.ExecuteData(ctx, s.ID, name, in.SQL)
	switch {
	case errors.Is(err, databases.ErrTooLarge):
		return nil, refuse(http.StatusRequestEntityTooLarge, codeTooLarge, "more than %d bytes of SQL", databases.MaxStatements)
	case errors.Is(err, databases.ErrNotFound):
		return nil, refuse(http.StatusNotFound, codeNotFound, "not a database of this site")
	case err != nil:
		return nil, err
	}
	c.siteEvent("EXTMODULE_SQL_EXECUTE", s, map[string]any{"database": name, "rows": n})
	return map[string]any{"rows": n}, nil
}

// run lance une commande sous le compte du site ; ok : codes de sortie acceptés en plus de 0.
func (c *call) run(ctx context.Context, s *jobSite, cmd system.Cmd, ok ...int) (system.Result, error) {
	cmd.As = s.User
	if cmd.Timeout == 0 {
		cmd.Timeout = system.DefaultTimeout
	}
	cmd.OKCodes = append([]int{0}, ok...)
	return c.h.Runner.Run(ctx, cmd)
}

// localPath : chemin relatif au dossier du site, sans « .. » ; "" ou "." : le dossier lui-même.
func localPath(p string, self bool) (string, error) {
	if p == "" {
		p = "."
	}
	if !filepath.IsLocal(p) || len(p) > maxPathLength || !utf8.ValidString(p) || strings.IndexFunc(p, unicode.IsControl) >= 0 || (!self && path.Clean(p) == ".") {
		return "", refuse(http.StatusBadRequest, codeInvalid, "path inside the site folder expected")
	}
	return path.Clean(p), nil
}

// resolve : chemin absolu réel de rel, liens suivis, refusé s'il sort du dossier du site. Tout se
// lance de toute façon sous le compte du site : un lien ne lui ouvre rien de plus. missing : un
// chemin qui n'existe pas encore est accepté.
func (c *call) resolve(ctx context.Context, s *jobSite, rel string, missing bool) (string, error) {
	flag := "-e"
	if missing {
		flag = "-m"
	}
	res, err := c.run(ctx, s, system.Cmd{Name: "realpath", Program: system.ProgRealpath, Args: []string{flag, "--", s.dir() + "/" + rel}}, 1)
	if err != nil {
		return "", err
	}
	if res.Code == 1 {
		return "", refuse(http.StatusNotFound, codeNotFound, "%q does not exist", rel)
	}
	p := strings.TrimSuffix(string(res.Stdout), "\n")
	if p != s.dir() && !strings.HasPrefix(p, s.dir()+"/") {
		return "", refuse(http.StatusForbidden, codeDenied, "%q leaves the site folder", rel)
	}
	return p, nil
}

// entry : chemin d'un fichier à écrire ou à supprimer. Seul son dossier est résolu : le dernier
// nom est remplacé ou supprimé lui-même, même si c'est un lien.
func (c *call) entry(ctx context.Context, s *jobSite, rel string) (string, error) {
	dir, err := c.resolve(ctx, s, path.Dir(rel), true)
	if err != nil {
		return "", err
	}
	return dir + "/" + path.Base(rel), nil
}

func (c *call) mkdir(ctx context.Context, s *jobSite, dir string) error {
	_, err := c.run(ctx, s, system.Cmd{Name: "mkdir", Program: system.ProgBash, Args: []string{"-c", mkdirScript, "w3panel-mkdir", dir}})
	return err
}

// readFile : GET /v1/sites/{id}/files/{path}.
func (c *call) readFile(ctx context.Context, s *jobSite) (any, error) {
	rel, err := localPath(c.r.PathValue("path"), false)
	if err != nil {
		return nil, err
	}
	p, err := c.resolve(ctx, s, rel, false)
	if err != nil {
		return nil, err
	}
	if res, err := c.run(ctx, s, system.Cmd{Name: "test -f", Program: system.ProgTest, Args: []string{"-f", p}}, 1); err != nil {
		return nil, err
	} else if res.Code != 0 {
		return nil, refuse(http.StatusNotFound, codeNotFound, "%q is not a file", rel)
	}
	res, err := c.run(ctx, s, system.Cmd{Name: "lecture d'un fichier", Program: system.ProgCat, Args: []string{"--", p}, MaxOutput: maxFile})
	if err != nil {
		return nil, err
	}
	if res.Truncated {
		return nil, refuse(http.StatusRequestEntityTooLarge, codeTooLarge, "file larger than %d bytes", maxFile)
	}
	return map[string]any{"content": append([]byte{}, res.Stdout...)}, nil
}

// writeFile : PUT /v1/sites/{id}/files/{path} ; les dossiers manquants sont créés en 750.
func (c *call) writeFile(ctx context.Context, s *jobSite) (any, error) {
	rel, err := localPath(c.r.PathValue("path"), false)
	if err != nil {
		return nil, err
	}
	var in struct {
		Content []byte
		Mode    string
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if in.Mode == "" {
		in.Mode = "640"
	}
	if !fileModeRe.MatchString(in.Mode) {
		return nil, refuse(http.StatusBadRequest, codeInvalid, "mode between 400 and 750 expected, nothing for others")
	}
	if len(in.Content) > maxFile {
		return nil, refuse(http.StatusRequestEntityTooLarge, codeTooLarge, "file larger than %d bytes", maxFile)
	}
	p, err := c.entry(ctx, s, rel)
	if err != nil {
		return nil, err
	}
	s.changed = true
	if err := c.mkdir(ctx, s, path.Dir(p)); err != nil {
		return nil, err
	}
	return struct{}{}, system.WriteFile(ctx, c.h.Runner, system.File{Path: p, Content: in.Content, Mode: in.Mode, As: s.User})
}

// deleteFile : DELETE /v1/sites/{id}/files/{path} ; ?recursive=true pour un dossier.
func (c *call) deleteFile(ctx context.Context, s *jobSite) (any, error) {
	rel, err := localPath(c.r.PathValue("path"), false)
	if err != nil {
		return nil, err
	}
	p, err := c.entry(ctx, s, rel)
	if err != nil {
		return nil, err
	}
	cmd, err := system.Remove(p, c.r.URL.Query().Get("recursive") == "true", s.User)
	if err != nil {
		return nil, err
	}
	_, err = c.run(ctx, s, cmd)
	return struct{}{}, err
}

// chmod : POST /v1/sites/{id}/chmod : {path, mode}, ou {path, dirs, files} pour toute une
// arborescence, dont les liens ne sont pas suivis.
func (c *call) chmod(ctx context.Context, s *jobSite) (any, error) {
	var in struct {
		Path, Mode, Dirs, Files string
		Recursive               bool
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	rel, err := localPath(in.Path, in.Recursive)
	if err != nil {
		return nil, err
	}
	modes := []string{in.Mode}
	if in.Recursive {
		modes = []string{in.Dirs, in.Files}
	}
	for _, m := range modes {
		if !fileModeRe.MatchString(m) {
			return nil, refuse(http.StatusBadRequest, codeInvalid, "mode between 400 and 750 expected, nothing for others")
		}
	}
	p, err := c.resolve(ctx, s, rel, false)
	if err != nil {
		return nil, err
	}
	s.changed = true
	var cmds []system.Cmd
	if in.Recursive {
		// Fichiers d'abord : un dossier fermé en écriture ou en passage ne les cache pas.
		for _, k := range [][2]string{{"f", in.Files}, {"d", in.Dirs}} {
			cmd, err := system.ChmodTree(p, k[0], k[1], s.User)
			if err != nil {
				return nil, err
			}
			cmds = append(cmds, cmd)
		}
	} else {
		cmd, err := system.Chmod(p, in.Mode, false, s.User)
		if err != nil {
			return nil, err
		}
		cmds = append(cmds, cmd)
	}
	for _, cmd := range cmds {
		if _, err := c.run(ctx, s, cmd); err != nil {
			return nil, err
		}
	}
	return struct{}{}, nil
}

// archiveURL suit les redirections de raw et rend l'adresse finale. Chaque étape doit rester en
// HTTPS vers un hôte approuvé (github.com renvoie vers codeload.github.com) ; le client refuse
// les adresses privées.
func (c *call) archiveURL(ctx context.Context, raw string) (string, error) {
	check := func(u *url.URL) error {
		if u.Scheme != "https" || u.User != nil || u.Opaque != "" || (u.Port() != "" && u.Port() != "443") {
			return refuse(http.StatusBadRequest, codeInvalid, "https address expected")
		}
		if !slices.Contains(c.module.ArchiveHosts, strings.ToLower(u.Hostname())) {
			return refuse(http.StatusForbidden, codeHost, "host %q not approved", u.Hostname())
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", refuse(http.StatusBadRequest, codeInvalid, "https address expected")
	}
	if err := check(u); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "W3Panel")
	client := *c.h.HTTP
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return refuse(http.StatusBadGateway, codeUnavailable, "too many redirects")
		}
		return check(r.URL)
	}
	resp, err := client.Do(req)
	var refused *callError
	if errors.As(err, &refused) {
		return "", refused
	}
	if err != nil {
		c.h.Log.Warn("module externe : archive", "module", c.peer.Module, "hôte", u.Hostname(), "erreur", err)
		return "", refuse(http.StatusBadGateway, codeUnavailable, "%s does not answer", u.Hostname())
	}
	resp.Body.Close() // seule l'adresse finale compte : curl télécharge sous le compte du site
	if resp.StatusCode != http.StatusOK {
		return "", refuse(http.StatusBadGateway, codeUnavailable, "%s answers HTTP %d", resp.Request.URL.Hostname(), resp.StatusCode)
	}
	return resp.Request.URL.String(), nil
}

// deployArchive : POST /v1/sites/{id}/archive : .tar.gz téléchargé, comparé à sha256 s'il est
// donné, puis extrait dans dir. Rien n'est extrait si l'empreinte ne va pas.
func (c *call) deployArchive(ctx context.Context, s *jobSite) (any, error) {
	var in struct {
		URL, SHA256, Dir string
		Strip            int
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	rel, err := localPath(in.Dir, true)
	if err != nil {
		return nil, err
	}
	if (in.SHA256 != "" && !sha256Re.MatchString(in.SHA256)) || in.Strip < 0 || in.Strip > 3 {
		return nil, refuse(http.StatusBadRequest, codeInvalid, "sha256 of 64 lowercase hexadecimal digits and strip from 0 to 3 expected")
	}
	dir, err := c.resolve(ctx, s, rel, true)
	if err != nil {
		return nil, err
	}
	final, err := c.archiveURL(ctx, in.URL)
	if err != nil {
		return nil, err
	}
	tmp := "/home/" + s.User + "/tmp/module-" + strings.ToLower(sitecreate.GeneratePassword(16)) + ".tar.gz"
	defer func() { // même si la tâche est annulée
		undo, cancel := system.UndoContext(ctx)
		defer cancel()
		if cmd, err := system.Remove(tmp, false, s.User); err == nil {
			_, _ = c.run(undo, s, cmd)
		}
	}()
	cmd, err := system.DownloadLimited(final, tmp, s.User, archiveTime, maxArchive)
	if err != nil {
		return nil, err
	}
	res, err := c.run(ctx, s, cmd, tooLargeCode)
	if err != nil {
		c.h.Log.Warn("module externe : archive", "module", c.peer.Module, "erreur", err)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, refuse(http.StatusBadGateway, codeUnavailable, "download failed")
	}
	if res.Code == tooLargeCode {
		return nil, refuse(http.StatusRequestEntityTooLarge, codeTooLarge, "archive larger than %d bytes", maxArchive)
	}
	sum, err := system.SHA256File(ctx, c.h.Runner, tmp, s.User)
	if err != nil {
		return nil, err
	}
	if in.SHA256 != "" && sum != in.SHA256 {
		return nil, refuse(http.StatusUnprocessableEntity, codeChecksum, "SHA-256 of the archive: %s", sum)
	}
	s.changed = true
	if err := c.mkdir(ctx, s, dir); err != nil {
		return nil, err
	}
	if cmd, err = system.ExtractTarGzStrip(tmp, dir, s.User, in.Strip); err != nil {
		return nil, err
	}
	if _, err := c.run(ctx, s, cmd); err != nil {
		c.h.Log.Warn("module externe : archive", "module", c.peer.Module, "erreur", err)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, refuse(http.StatusUnprocessableEntity, codeInvalid, "the archive cannot be extracted (.tar.gz expected)")
	}
	// tar suit l'umask de sudo (022) : rien ne reste ouvert aux autres comptes.
	if _, err := c.run(ctx, s, system.Cmd{Name: "chmod", Program: system.ProgChmod, Args: []string{"-R", "g-w,o=", "--", dir}, Timeout: system.LongTimeout}); err != nil {
		return nil, err
	}
	c.siteEvent("EXTMODULE_ARCHIVE_DEPLOY", s, map[string]any{"url": in.URL, "sha256": sum, "dir": rel})
	return map[string]any{"sha256": sum}, nil
}

// runPHP : POST /v1/sites/{id}/php : script du site, avec le PHP du site. Un code de sortie autre
// que 0 est rendu au module, ce n'est pas une erreur de l'appel.
func (c *call) runPHP(ctx context.Context, s *jobSite) (any, error) {
	var in struct {
		Dir, Script string
		Args        []string
		Timeout     int
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if in.Timeout == 0 {
		in.Timeout = 120
	}
	size := 0
	for _, a := range in.Args {
		if strings.ContainsRune(a, 0) || !utf8.ValidString(a) {
			return nil, refuse(http.StatusBadRequest, codeInvalid, "invalid argument")
		}
		size += len(a)
	}
	if in.Timeout < 1 || in.Timeout > maxPHPTime || len(in.Args) > 100 || size > 64<<10 {
		return nil, refuse(http.StatusBadRequest, codeInvalid, "timeout from 1 to %d seconds, 100 arguments and 64 KiB at most", maxPHPTime)
	}
	rel, err := localPath(in.Dir, true)
	if err != nil {
		return nil, err
	}
	script, err := localPath(in.Script, false)
	if err != nil {
		return nil, err
	}
	dir, err := c.resolve(ctx, s, rel, false)
	if err != nil {
		return nil, err
	}
	if _, err := c.resolve(ctx, s, rel+"/"+script, false); err != nil {
		return nil, err
	}
	s.changed = true
	c.siteEvent("EXTMODULE_PHP_RUN", s, map[string]any{"script": path.Join(rel, script)})
	args := append([]string{"-c", phpScript, "w3panel-module-php", dir, system.ProgPHPCLIDir + "/php" + s.php, "./" + script}, in.Args...)
	res, err := c.run(ctx, s, system.Cmd{Name: "script PHP d'un module", Program: system.ProgBash, Args: args, Timeout: time.Duration(in.Timeout) * time.Second})
	var failed *system.Error
	if err != nil {
		if !errors.As(err, &failed) || failed.Err != nil || ctx.Err() != nil {
			return nil, err
		}
		if failed.TimedOut {
			return nil, refuse(http.StatusGatewayTimeout, codeUnavailable, "the script took more than %d seconds", in.Timeout)
		}
	}
	out := res.Stdout
	if len(out) > maxPHPOutput {
		out = out[len(out)-maxPHPOutput:]
	}
	return map[string]any{"exitCode": res.Code, "output": string(bytes.ToValidUTF8(out, []byte("\uFFFD")))}, nil
}

// assignClient : POST /v1/sites/{id}/client, par un administrateur.
func (c *call) assignClient(ctx context.Context, s *jobSite) (any, error) {
	var in struct{ ClientID int64 }
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if c.role != account.RoleAdmin {
		return nil, refuse(http.StatusForbidden, codeDenied, "administrators only")
	}
	err := account.AssignSite(ctx, c.h.DB, in.ClientID, s.DomainName)
	var taken account.ErrSiteTaken
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, refuse(http.StatusUnprocessableEntity, codeInvalid, "unknown client")
	case errors.As(err, &taken):
		return nil, refuse(http.StatusConflict, codeInvalid, "this site already has a client")
	case err != nil:
		return nil, err
	}
	c.siteEvent("EXTMODULE_CLIENT_ASSIGN", s, map[string]any{"clientId": in.ClientID})
	return struct{}{}, nil
}

// sendMail : POST /v1/sites/{id}/mail, au client du site seulement.
func (c *call) sendMail(ctx context.Context, s *jobSite) (any, error) {
	var in struct{ Subject, Text string }
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	control := func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }
	if in.Subject == "" || !plainText(in.Subject, 200) || in.Text == "" || len(in.Text) > maxMailText || strings.IndexFunc(in.Text, control) >= 0 {
		return nil, refuse(http.StatusBadRequest, codeInvalid, "subject of 200 characters and plain text of 64 KiB at most expected")
	}
	var to string
	err := c.h.DB.QueryRowContext(ctx, `SELECT u.email FROM user u JOIN user_sites us ON us.user_id = u.id WHERE us.site_id = ? AND u.role = ?`, s.ID, account.RoleUser).Scan(&to)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, refuse(http.StatusConflict, codeInvalid, "this site has no client")
	}
	if err != nil {
		return nil, err
	}
	if c.job.mails >= maxMails {
		return nil, refuse(http.StatusTooManyRequests, codeRate, "%d e-mails per job at most", maxMails)
	}
	c.job.mails++
	if err := c.h.SendMail(ctx, to, in.Subject, in.Text); err != nil {
		c.h.Log.Warn("module externe : e-mail", "module", c.peer.Module, "erreur", err)
		return nil, refuse(http.StatusBadGateway, codeUnavailable, "the e-mail was not sent, see the panel log")
	}
	c.siteEvent("EXTMODULE_MAIL_SEND", s, map[string]any{"subject": in.Subject})
	return struct{}{}, nil
}
