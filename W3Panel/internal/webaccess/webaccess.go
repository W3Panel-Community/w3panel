// Package webaccess règle l'accès de nginx aux fichiers d'un site par des ACL POSIX, à la place
// de son appartenance au groupe du site (plan docs/todo_compte-unique-par-site.md, lot 1).
//
// Modèle : nginx n'est membre d'aucun groupe de site et « autres » n'a aucun droit. Il reçoit
// la traversée du dossier du site et des dossiers qui mènent à la racine web, la lecture de la
// racine web, et rien ailleurs. Aucune entrée n'est posée pour un autre compte que nginx.
//
// Tout est posé par un script fixe lancé sous le compte du site : le propriétaire d'un fichier
// peut en régler les ACL, et le noyau l'empêche de toucher autre chose que ses fichiers. Il n'y
// a donc ni moteur de calcul ni code privilégié ; seule la sortie de nginx du groupe se fait en
// root (w3panel-root account web-ungroup). Le script peut être relancé sans effet : c'est
// ce que font le panneau après ses propres opérations et la tâche de nuit.
//
// L'état d'un site n'est pas enregistré : il se lit dans le système. Un site est servi par ACL
// quand nginx n'est pas membre de son groupe.
package webaccess

import (
	"bufio"
	"context"
	"crypto/tls"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

//go:embed apply.sh
var applyScript string

//go:embed repair-exec.sh
var repairExecScript string

//go:embed remove.sh
var removeScript string

// Timeout : délai des scripts (parcours de tout le dossier d'un site).
const Timeout = 30 * time.Minute

// MaxExtraPaths : chemins publics ajoutés à la racine web (cibles de liens symboliques).
const MaxExtraPaths = 50

// Erreurs de refus.
var (
	ErrByGroup = errors.New("nginx is a member of the group of this site: its access does not come from ACLs")
	ErrByACL   = errors.New("nginx already reaches this site through ACLs only")
)

// Service regroupe les dépendances.
type Service struct {
	DB  *store.DB
	Run system.Runner
	// HTTP : code de la réponse du site à un chemin, demandé à nginx sur la machine ; nil : les
	// réponses ne sont pas comparées.
	HTTP func(ctx context.Context, domain, path string) (int, error)
	// GroupFile, ProcDir : fichier des groupes et dossier des processus (vides : ceux du
	// système ; essais).
	GroupFile, ProcDir string
	// Wait, Poll : attente maximale des processus de nginx après un rechargement, et pas.
	Wait, Poll time.Duration
	// Log reçoit l'avancement (nil : rien).
	Log func(line string)
}

func (s *Service) logf(format string, a ...any) {
	if s.Log != nil {
		s.Log(fmt.Sprintf(format, a...))
	}
}

func (s *Service) exec(ctx context.Context) func(system.Cmd, error) (system.Result, error) {
	return func(c system.Cmd, err error) (system.Result, error) {
		if err != nil {
			return system.Result{}, err
		}
		return s.Run.Run(ctx, c)
	}
}

// group lit le groupe du site dans le fichier des groupes : identifiant, et appartenance de
// nginx. Le groupe d'un site porte le nom de son compte.
func (s *Service) group(st *site.Site) (gid string, member bool, err error) {
	file := s.GroupFile
	if file == "" {
		file = "/etc/group"
	}
	f, err := os.Open(file)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) == 4 && fields[0] == st.User {
			// L'ancien compte nginx (G-146) lit aussi le site par le groupe (G-259).
			members := strings.Split(fields[3], ",")
			return fields[2], slices.Contains(members, system.WebServerUser) || slices.Contains(members, system.LegacyWebServerUser), nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", false, err
	}
	return "", false, fmt.Errorf("%w: %q", errNoGroup, st.User)
}

// errNoGroup : le groupe du site n'est pas dans le fichier des groupes.
var errNoGroup = errors.New("group not found")

// ByACL : nginx n'est pas membre du groupe du site ; il ne l'atteint que par ses ACL.
func (s *Service) ByACL(st *site.Site) (bool, error) {
	_, member, err := s.group(st)
	return !member, err
}

// Strict : le site n'a aucun compte SSH, SFTP ou FTP dans son groupe. Ses fichiers sont alors
// tenus en 640 et ses dossiers en 750. Sinon ses modes sont laissés tels quels : ces comptes
// écrivent par le groupe, jusqu'à leur retrait (lot 3).
func (s *Service) Strict(ctx context.Context, st *site.Site) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM ssh_user WHERE site_id = ?1) + (SELECT COUNT(*) FROM ftp_user WHERE site_id = ?1)
		+ (SELECT COUNT(*) FROM w3panel_sftp_user WHERE site_id = ?1)`, st.ID).Scan(&n)
	return n == 0, err
}

// Root : racine web du site, relative à son dossier.
func Root(st *site.Site) (string, error) {
	root := path.Join("htdocs", strings.Trim(st.RootDirectory, "/"))
	if st.RootDirectory == "" || !validPath(root) || root == "htdocs" || !within(root, "htdocs") {
		return "", fmt.Errorf("site %s: no usable root directory", st.DomainName)
	}
	return root, nil
}

// validPath : chemin relatif au dossier du site, canonique, sans remontée ni caractère de
// contrôle, et qui ne commence pas par un tiret (il est passé en argument à setfacl).
func validPath(p string) bool {
	if p == "" || p != path.Clean(p) || path.IsAbs(p) || p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "-") {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// within : p est dir ou se trouve dessous.
func within(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// Paths : chemins publics du site, relatifs à son dossier : la racine web, puis les dossiers et
// fichiers du site que des liens symboliques de la racine web désignent hors d'elle (le lien
// « public/storage » de Laravel vers « storage/app/public »). nginx suit ces liens : sans
// entrée sur leur cible, il répondrait 404. Une cible hors du dossier du site est ignorée.
func (s *Service) Paths(ctx context.Context, st *site.Site) ([]string, error) {
	root, err := Root(st)
	if err != nil {
		return nil, err
	}
	if err := system.CheckUser(st.User); err != nil {
		return nil, err
	}
	home := "/home/" + st.User
	res, err := s.Run.Run(ctx, system.Cmd{Name: "liens de la racine web", Program: system.ProgFind,
		Args: []string{"-P", home + "/" + root, "-type", "l", "-printf", `%p\t%Y\t%l\n`}, As: st.User, Timeout: Timeout, MaxOutput: 4 << 20})
	if err != nil {
		return nil, err
	}
	var extra []string
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 || (f[1] != "d" && f[1] != "f") {
			continue
		}
		target := f[2]
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(f[0]), target)
		}
		rel, ok := strings.CutPrefix(path.Clean(target), home+"/")
		if !ok || !validPath(rel) || within(rel, root) || within(root, rel) {
			continue
		}
		extra = append(extra, rel)
	}
	slices.Sort(extra)
	extra = slices.Compact(extra)
	// Un chemin contenu dans un autre est déjà couvert par lui.
	kept := extra[:0]
	for _, p := range extra {
		if !slices.ContainsFunc(kept, func(k string) bool { return within(p, k) }) {
			kept = append(kept, p)
		}
	}
	if len(kept) > MaxExtraPaths {
		kept = kept[:MaxExtraPaths]
	}
	return append([]string{root}, kept...), nil
}

// applyCmd : script de pose, sous le compte du site.
func applyCmd(user string, strict bool, paths []string) (system.Cmd, error) {
	if err := system.CheckUser(user); err != nil {
		return system.Cmd{}, err
	}
	if len(paths) == 0 {
		return system.Cmd{}, fmt.Errorf("%w : aucun chemin public", system.ErrNotAllowed)
	}
	for _, p := range paths {
		if !validPath(p) {
			return system.Cmd{}, fmt.Errorf("%w : chemin public %q", system.ErrNotAllowed, p)
		}
	}
	flag := "0"
	if strict {
		flag = "1"
	}
	args := append([]string{"-c", applyScript, "w3panel-web-access", system.WebServerUser, "/home/" + user, flag}, paths...)
	return system.Cmd{Name: "accès de nginx par ACL", Program: system.ProgBash, Args: args, As: user, Timeout: Timeout}, nil
}

// removeCmd : script de retrait, sous le compte du site.
func removeCmd(user string) (system.Cmd, error) {
	if err := system.CheckUser(user); err != nil {
		return system.Cmd{}, err
	}
	return system.Cmd{Name: "retrait des ACL de nginx", Program: system.ProgBash,
		Args: []string{"-c", removeScript, "w3panel-web-access", system.WebServerUser, "/home/" + user}, As: user, Timeout: Timeout}, nil
}

// Apply pose les ACL de nginx sur le site, et ses modes s'il est strict, que nginx soit ou non
// membre de son groupe. Rejouable.
func (s *Service) Apply(ctx context.Context, st *site.Site) error {
	// Verrou du site (G-258, LP-AUDIT-152) : jamais pendant une suppression, une restauration ou
	// une conversion lancée ailleurs ; repris sans attente si ctx le porte déjà.
	ctx, unlock, err := sitelock.LockCtx(ctx, st.User, sitelock.Wait)
	if err != nil {
		return err
	}
	defer unlock()
	paths, err := s.Paths(ctx, st)
	if err != nil {
		return err
	}
	strict, err := s.Strict(ctx, st)
	if err != nil {
		return err
	}
	res, err := s.exec(ctx)(applyCmd(st.User, strict, paths))
	if n := foreignCount(res.Stdout); n > 0 {
		s.logf("%s: %d element(s) of another owner left unchanged", st.DomainName, n)
	}
	return err
}

// CodeACLUnsupported : code de sortie du script de pose quand le système de fichiers refuse les
// ACL (fichier témoin, avant tout changement).
const CodeACLUnsupported = 3

// ACLUnsupported : err vient du refus des ACL par le système de fichiers (ZFS sans
// acltype=posixacl…), et seulement de lui (G-260, LP-AUDIT-154) ; un délai dépassé ou une autre
// erreur ne l'est pas.
func ACLUnsupported(err error) bool {
	var se *system.Error
	return errors.As(err, &se) && !se.TimedOut && se.Code == CodeACLUnsupported
}

// foreignCount lit la ligne « foreign=N » du script de pose (éléments d'un autre propriétaire,
// passés sans être touchés, G-259) ; 0 sans elle.
func foreignCount(out []byte) int {
	for _, l := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(l, "foreign="); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return n
			}
		}
	}
	return 0
}

// Reapply repose les ACL d'un site servi par ACL, après une opération du panneau qui a amené
// des fichiers sans elles (déplacement, restauration). Sans effet, et sans erreur, sur un site
// dont nginx est encore membre du groupe.
//
// Un site dont le groupe n'existe pas n'est pas un site en service (base d'essai, site en cours
// de suppression) : rien n'est fait non plus.
func (s *Service) Reapply(ctx context.Context, st *site.Site) error {
	byACL, err := s.ByACL(st)
	if errors.Is(err, errNoGroup) {
		return nil
	}
	if err != nil || !byACL {
		return err
	}
	return s.Apply(ctx, st)
}

// workers compte les processus de nginx qui ne sont pas root (ceux qui servent les sites), et
// parmi eux ceux qui ont le groupe gid. Un processus garde ses groupes jusqu'à son
// remplacement : après un rechargement, les anciens finissent leurs connexions.
func (s *Service) workers(gid string) (total, with int, err error) {
	dir := s.ProcDir
	if dir == "" {
		dir = "/proc"
	}
	files, err := filepath.Glob(dir + "/[0-9]*/status")
	if err != nil {
		return 0, 0, err
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue // processus terminé entre-temps
		}
		var name, uid, groups string
		for _, line := range strings.Split(string(raw), "\n") {
			key, value, _ := strings.Cut(line, ":")
			switch key {
			case "Name":
				name = strings.TrimSpace(value)
			case "Uid":
				if fields := strings.Fields(value); len(fields) > 1 {
					uid = fields[1] // identifiant effectif
				}
			case "Groups":
				groups = value
			}
		}
		if name != "nginx" || uid == "" || uid == "0" {
			continue
		}
		total++
		if slices.Contains(strings.Fields(groups), gid) {
			with++
		}
	}
	return total, with, nil
}

// wait relève les processus de nginx jusqu'à ce que done soit vrai, Wait au plus.
func (s *Service) wait(ctx context.Context, gid string, done func(total, with int) bool) (total, with int, err error) {
	wait, poll := s.Wait, s.Poll
	if wait <= 0 {
		wait = 60 * time.Second
	}
	if poll <= 0 {
		poll = time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		total, with, err = s.workers(gid)
		if err != nil || done(total, with) || !time.Now().Before(deadline) {
			return total, with, err
		}
		select {
		case <-ctx.Done():
			return total, with, ctx.Err()
		case <-time.After(poll):
		}
	}
}

// status : code de la page d'accueil du site (0 : pas de comparaison ou erreur de connexion).
func (s *Service) status(ctx context.Context, st *site.Site) int {
	if s.HTTP == nil {
		return 0
	}
	code, err := s.HTTP(ctx, st.DomainName, "/")
	if err != nil {
		return 0
	}
	return code
}

// Report : ce qu'Enable a fait, ou ferait.
type Report struct {
	// Paths : chemins publics (la racine web d'abord).
	Paths []string
	// Strict : site tenu en 640 et 750 (aucun compte dans son groupe).
	Strict bool
	// Before, After : code de la page d'accueil avant et après (0 : non relevé).
	Before, After int
	// OldWorkers : processus de nginx qui avaient encore le groupe à la fin de l'attente.
	OldWorkers int
}

// Enable fait passer un site à l'accès par ACL : pose des ACL (nginx est encore dans le groupe,
// le service ne change pas), sortie de nginx du groupe, rechargement, contrôle de la réponse de
// la page d'accueil. Si elle a changé, le site est ramené à son état d'avant. dryRun : rien
// n'est écrit, le rapport dit ce qui serait fait.
func (s *Service) Enable(ctx context.Context, st *site.Site, dryRun bool) (Report, error) {
	var rep Report
	gid, member, err := s.group(st)
	if err != nil {
		return rep, err
	}
	if !member {
		return rep, ErrByACL
	}
	if rep.Paths, err = s.Paths(ctx, st); err != nil {
		return rep, err
	}
	if rep.Strict, err = s.Strict(ctx, st); err != nil {
		return rep, err
	}
	if dryRun {
		return rep, nil
	}
	ctx, unlock, err := sitelock.LockCtx(ctx, st.User, sitelock.Wait) // G-258
	if err != nil {
		return rep, err
	}
	defer unlock()
	rep.Before = s.status(ctx, st)
	if _, err := s.exec(ctx)(applyCmd(st.User, rep.Strict, rep.Paths)); err != nil {
		// Les entrées déjà posées ne donnent rien de plus que le groupe : elles sont retirées,
		// au mieux, pour laisser le site comme il était.
		undo, cancel := system.UndoContext(ctx)
		defer cancel()
		_, _ = s.exec(undo)(removeCmd(st.User))
		return rep, fmt.Errorf("ACLs not applied, the site is unchanged: %w", err)
	}
	s.logf("ACLs applied on %s", strings.Join(rep.Paths, ", "))
	fail := func(cause error) (Report, error) {
		undo, cancel := system.UndoContext(ctx)
		defer cancel()
		if rerr := s.disable(undo, st, gid); rerr != nil {
			return rep, fmt.Errorf("%w; ROLLBACK INCOMPLETE: %v", cause, rerr)
		}
		return rep, fmt.Errorf("%w; nginx was put back in the group of the site", cause)
	}
	if _, err := s.exec(ctx)(system.RemoveWebServerFromGroup(st.User)); err != nil {
		return fail(err)
	}
	if err := s.reloadNginx(ctx); err != nil {
		return fail(err)
	}
	_, with, err := s.wait(ctx, gid, func(_, with int) bool { return with == 0 })
	if err != nil {
		return fail(err)
	}
	rep.OldWorkers = with
	rep.After = s.status(ctx, st)
	if rep.After != rep.Before {
		return fail(fmt.Errorf("the home page answered %d before and %d after", rep.Before, rep.After))
	}
	return rep, nil
}

// Disable ramène un site à l'accès par le groupe : nginx y rentre, puis ses ACL sont retirées.
func (s *Service) Disable(ctx context.Context, st *site.Site) error {
	gid, member, err := s.group(st)
	if err != nil {
		return err
	}
	if member {
		return ErrByGroup
	}
	ctx, unlock, err := sitelock.LockCtx(ctx, st.User, sitelock.Wait) // G-258
	if err != nil {
		return err
	}
	defer unlock()
	return s.disable(ctx, st, gid)
}

// reloadNginx recharge nginx sous le verrou de sa configuration (G-258, LP-AUDIT-152) : un
// rechargement pendant l'écriture du vhost d'un autre site échouait à cause de ce fichier en
// transit.
func (s *Service) reloadNginx(ctx context.Context) error {
	lctx, unlock, err := system.LockNginx(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	_, err = s.exec(lctx)(system.ServiceReload("nginx"))
	return err
}

// disable : nginx dans le groupe, rechargement, puis retrait des ACL. Elles ne sont retirées
// qu'une fois un processus de nginx porteur du groupe : retirées plus tôt, le site répondrait
// 404 le temps du remplacement des processus (vu sur VM le 24 nov. 2026). Si aucun ne l'a pris,
// elles restent et le site reste servi.
func (s *Service) disable(ctx context.Context, st *site.Site, gid string) error {
	if _, err := s.exec(ctx)(system.AddWebServerToGroup(st.User)); err != nil {
		return err
	}
	if err := s.reloadNginx(ctx); err != nil {
		return err
	}
	total, with, err := s.wait(ctx, gid, func(total, with int) bool { return with > 0 })
	if err != nil {
		return err
	}
	if total > 0 && with == 0 {
		return errors.New("no nginx process has taken the group of the site: its ACLs are kept, the site stays served")
	}
	_, err = s.exec(ctx)(removeCmd(st.User))
	return err
}

// Outcome : résultat de la pose sur un site, pour ApplyAll.
type Outcome struct {
	Domain string
	Err    error
}

// ApplyAll repose les ACL de tous les sites servis par ACL (tâche de nuit) : un fichier amené à
// la main dans une racine web y reçoit l'entrée de nginx, et les sites stricts reviennent à 640
// et 750. Un échec sur un site n'arrête pas les autres.
func (s *Service) ApplyAll(ctx context.Context) ([]Outcome, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT domain_name FROM site ORDER BY domain_name`)
	if err != nil {
		return nil, err
	}
	var domains []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return nil, err
		}
		domains = append(domains, d)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	var out []Outcome
	for _, d := range domains {
		st, err := site.Repo{DB: s.DB}.ByDomain(ctx, d)
		if err != nil || st == nil {
			continue
		}
		byACL, err := s.ByACL(st)
		if err == nil && !byACL {
			continue
		}
		if err == nil {
			err = s.Apply(ctx, st)
		}
		out = append(out, Outcome{Domain: d, Err: err})
	}
	return out, nil
}

// LocalStatus demande un chemin du site à nginx sur la machine (127.0.0.1:443, nom du site en
// SNI et en en-tête) et rend le code de la réponse, sans suivre de redirection. Le certificat
// n'est pas contrôlé : un site neuf a un certificat autosigné.
func LocalStatus(ctx context.Context, domain, urlPath string) (int, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, "127.0.0.1:443")
			},
			TLSClientConfig:   &tls.Config{ServerName: domain, InsecureSkipVerify: true}, //nolint:gosec // boucle locale, certificat autosigné
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+urlPath, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// ExecRepairedKey : clé de configuration posée une fois la remise en état de G-251 faite.
const ExecRepairedKey = "web_access_exec_repaired"

// RepairExecOnce rend, une seule fois par serveur, le bit d'exécution du propriétaire aux vrais
// exécutables des zones d'exécution (~/.nvm, node_modules, dossiers bin et .bin) des sites servis
// par ACL : la 0.6.8 l'avait retiré à tous les fichiers (G-250), binaire node compris (G-251).
// Rend le nombre de sites traités ; 0 si c'est déjà fait. Un échec sur un site n'arrête pas les
// autres, et la clé n'est posée que si tous ont réussi (la passe suivante recommence).
func (s *Service) RepairExecOnce(ctx context.Context) (int, error) {
	var done string
	_ = s.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, ExecRepairedKey).Scan(&done)
	if done == "1" {
		return 0, nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT domain_name FROM site ORDER BY domain_name`)
	if err != nil {
		return 0, err
	}
	var domains []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return 0, err
		}
		domains = append(domains, d)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, d := range domains {
		st, err := site.Repo{DB: s.DB}.ByDomain(ctx, d)
		if err != nil || st == nil {
			continue
		}
		byACL, err := s.ByACL(st)
		if err != nil || !byACL {
			continue
		}
		cmd, err := repairExecCmd(st.User)
		if err == nil {
			_, err = s.exec(ctx)(cmd, nil)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", d, err))
			continue
		}
		n++
	}
	if len(errs) > 0 {
		return n, errors.Join(errs...)
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, '1') ON CONFLICT("key") DO UPDATE SET value = '1'`, ExecRepairedKey)
	return n, err
}

// repairExecCmd : script de remise en état, sous le compte du site.
func repairExecCmd(user string) (system.Cmd, error) {
	if err := system.CheckUser(user); err != nil {
		return system.Cmd{}, err
	}
	return system.Cmd{Name: "remise en état des exécutables", Program: system.ProgBash,
		Args: []string{"-c", repairExecScript, "w3panel-exec-repair", "/home/" + user}, As: user, Timeout: Timeout}, nil
}
