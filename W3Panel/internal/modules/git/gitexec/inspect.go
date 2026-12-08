package gitexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"w3panel/internal/module"
)

// DirState : état d'un dossier de dépôt vu par root, sans suivre aucun lien.
type DirState struct {
	Exists bool
	// GitDir : « .git » est un dossier ; GitFile : « .git » est un fichier (gitdir: ailleurs),
	// refusé : le dépôt pourrait désigner les fichiers d'un autre site.
	GitDir, GitFile bool
	// Empty : dossier vide.
	Empty bool
}

// StatDir ouvre le dossier rel sous le dossier personnel du site sans suivre aucun lien ni
// quitter son système de fichiers ; le dossier personnel et le dossier doivent appartenir au
// compte du site.
func StatDir(acct module.SiteAccount, rel string) (DirState, error) {
	fd, st, err := openSiteDir(acct, rel)
	if fd >= 0 {
		unix.Close(fd)
	}
	return st, err
}

// openSiteDir : StatDir, et le dossier laissé ouvert (descripteur à fermer par l'appelant ; -1 :
// dossier absent ou refusé).
func openSiteDir(acct module.SiteAccount, rel string) (int, DirState, error) {
	var st DirState
	home, err := unix.Open(acct.Home, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, st, fmt.Errorf("dossier du site : %w", err)
	}
	defer unix.Close(home)
	var s unix.Stat_t
	if err := unix.Fstat(home, &s); err != nil {
		return -1, st, err
	}
	if int(s.Uid) != acct.UID {
		return -1, st, refuse("dossier du site : propriétaire %d", s.Uid)
	}
	how := &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV}
	dir, err := unix.Openat2(home, rel, how)
	switch {
	case errors.Is(err, unix.ENOENT):
		return -1, st, nil
	case errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP), errors.Is(err, unix.EXDEV):
		return -1, st, refuse("dossier %s : pas un dossier du site (lien, fichier ou autre système de fichiers)", rel)
	case err != nil:
		return -1, st, fmt.Errorf("dossier %s : %w", rel, err)
	}
	ok := false
	defer func() {
		if !ok {
			unix.Close(dir)
		}
	}()
	if err := unix.Fstat(dir, &s); err != nil {
		return -1, st, err
	}
	if int(s.Uid) != acct.UID {
		return -1, st, refuse("dossier %s : n'appartient pas au compte du site", rel)
	}
	st.Exists = true
	var g unix.Stat_t
	if err := unix.Fstatat(dir, ".git", &g, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		switch g.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			st.GitDir = int(g.Uid) == acct.UID
			if !st.GitDir {
				return -1, st, refuse("dossier %s : .git n'appartient pas au compte du site", rel)
			}
		default:
			st.GitFile = true
		}
	}
	names, err := readNames(dir, 1)
	if err != nil {
		return -1, st, err
	}
	st.Empty = len(names) == 0
	ok = true
	return dir, st, nil
}

// readNames lit au plus n noms du dossier (hors « . » et « .. »).
func readNames(fd, n int) ([]string, error) {
	dup, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dup)
	if _, err := unix.Seek(dup, 0, 0); err != nil {
		return nil, err
	}
	buf := make([]byte, 8192)
	var out []string
	for len(out) < n {
		k, err := unix.Getdents(dup, buf)
		if err != nil {
			return nil, err
		}
		if k <= 0 {
			break
		}
		_, _, names := unix.ParseDirent(buf[:k], n-len(out), nil)
		out = append(out, names...)
	}
	return out, nil
}

// Inspection : état d'un dépôt (lecture seule).
type Inspection struct {
	Dir     string `json:"dir"`
	Exists  bool   `json:"exists"`
	Empty   bool   `json:"empty"`
	Repo    bool   `json:"repo"`              // dépôt git valide, à la racine du dossier
	GitFile bool   `json:"gitFile,omitempty"` // .git est un fichier : refusé
	Branch  string `json:"branch,omitempty"`  // branche active (vide : HEAD détachée ou dépôt vide)
	Head    string `json:"head,omitempty"`    // commit actif
	Subject string `json:"subject,omitempty"` // titre du commit actif
	Date    string `json:"date,omitempty"`    // date du commit actif (ISO 8601)
	// Détail du commit actif (fenêtre « Commit actuel » de l'onglet Git) : auteur, message après
	// le titre, fichiers changés par rapport au premier parent (MaxCommitFiles au plus, totaux
	// exacts sauf sortie de git coupée, FilesMore).
	Author     string       `json:"author,omitempty"` // « nom <adresse> »
	Body       string       `json:"body,omitempty"`   // MaxBody octets au plus
	Files      []CommitFile `json:"files,omitempty"`
	FilesCount int          `json:"filesCount,omitempty"`
	FilesMore  bool         `json:"filesMore,omitempty"` // liste lue en partie (sortie de git coupée)
	Insertions int          `json:"insertions,omitempty"`
	Deletions  int          `json:"deletions,omitempty"`
	Origin     string       `json:"origin,omitempty"`  // URL du remote origin, sans identifiants
	Dirty      bool         `json:"dirty"`             // fichiers suivis modifiés
	Changes    []string     `json:"changes,omitempty"` // fichiers suivis modifiés (50 au plus)
	// Branche suivie (demandée) : version du dépôt distant connue du serveur (dernier fetch,
	// sans réseau) et écart de la version du site : commits en avance (absents du dépôt
	// distant), en retard (après un retour arrière, ou fetch sans mise à jour).
	Tracking string `json:"tracking,omitempty"`
	Ahead    int    `json:"ahead,omitempty"`
	Behind   int    `json:"behind,omitempty"`
}

// MaxChanges : fichiers modifiés rendus au plus.
const MaxChanges = 50

// CommitFile : fichier changé par le commit actif ; Binary : fichier binaire (sans nombre de lignes).
type CommitFile struct {
	Path    string `json:"path"`
	Added   int    `json:"added"`
	Deleted int    `json:"deleted"`
	Binary  bool   `json:"binary,omitempty"`
}

// MaxCommitFiles : fichiers du commit actif rendus au plus ; MaxBody : octets du message gardés.
const (
	MaxCommitFiles = 100
	MaxBody        = 16 << 10
)

var shaRe = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// ValidCommit : empreinte complète de commit (SHA-1 ou SHA-256, minuscules).
func ValidCommit(s string) bool { return shaRe.MatchString(s) }

// Inspect lit l'état du dépôt du dossier rel : dossier (root, sans lien), puis git sous le
// compte du site, en lecture seule.
func Inspect(ctx context.Context, r Runner, acct module.SiteAccount, rel string) (*Inspection, error) {
	return InspectBranch(ctx, r, acct, rel, "")
}

// InspectBranch : Inspect, plus l'écart avec la branche suivie branch (non vide, contrôlée).
func InspectBranch(ctx context.Context, r Runner, acct module.SiteAccount, rel, branch string) (*Inspection, error) {
	in := &Inspection{Dir: rel}
	st, err := StatDir(acct, rel)
	if err != nil {
		return nil, err
	}
	in.Exists, in.Empty, in.GitFile = st.Exists, st.Empty, st.GitFile
	if !st.GitDir {
		return in, nil
	}
	abs := path.Join(acct.Home, rel)
	res, err := r.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, err
	}
	if res.Code != 0 || strings.TrimSpace(string(res.Stdout)) != abs {
		return in, nil // .git présent mais pas un dépôt valide, ou dépôt plus haut
	}
	in.Repo = true
	if res, err = r.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "symbolic-ref", "--quiet", "--short", "HEAD"); err != nil {
		return nil, err
	} else if res.Code == 0 {
		in.Branch = firstLine(res.Stdout)
	}
	// Commit actif et ses fichiers en un appel : champs séparés par NUL, puis lignes
	// « ajoutées\tretirées\tchemin » terminées par NUL (-z) ; ni textconv ni diff externe, un
	// commit de fusion comparé à son premier parent.
	if res, err = r.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "log", "-1", "--no-show-signature", "--no-renames", "--no-textconv", "--no-ext-diff",
		"--diff-merges=first-parent", "--numstat", "-z", "--format=%H%x00%cI%x00%an%x00%ae%x00%s%x00%b%x00", "--"); err != nil {
		return nil, err
	} else if res.Code == 0 {
		commitDetail(in, res.Stdout, len(res.Stdout) >= MaxOutput)
	}
	if res, err = r.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "config", "--local", "--get", "remote.origin.url"); err != nil {
		return nil, err
	} else if res.Code == 0 {
		in.Origin = SafeURL(firstLine(res.Stdout))
	}
	if res, err = r.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "status", "--porcelain=v1", "-z", "--untracked-files=no"); err != nil {
		return nil, err
	} else if res.Code == 0 {
		entries := bytes.Split(res.Stdout, []byte{0})
		for i := 0; i < len(entries); i++ {
			e := entries[i]
			if len(e) < 4 || e[2] != ' ' {
				continue
			}
			if e[0] == 'R' || e[0] == 'C' {
				i++ // nom d'origine d'un renommage ou d'une copie : entrée suivante
			}
			in.Dirty = true
			if len(in.Changes) < MaxChanges {
				in.Changes = append(in.Changes, clip(string(e[3:]), 300))
			}
		}
	}
	if branch != "" && in.Head != "" {
		tracking, err := revParse(ctx, r, acct, abs, "refs/remotes/origin/"+branch)
		if err != nil {
			return nil, err
		}
		in.Tracking = tracking
		if tracking != "" {
			if res, err = r.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "rev-list", "--left-right", "--count", "HEAD..."+tracking, "--"); err != nil {
				return nil, err
			} else if res.Code == 0 {
				fmt.Sscanf(string(res.Stdout), "%d %d", &in.Ahead, &in.Behind)
			}
		}
	}
	return in, nil
}

// commitDetail lit la sortie de git log -1 --numstat -z (format de InspectBranch) ; cut : sortie
// coupée à MaxOutput, la dernière entrée est ignorée.
func commitDetail(in *Inspection, out []byte, cut bool) {
	f := strings.SplitN(string(out), "\x00", 7)
	if len(f) < 6 || !shaRe.MatchString(f[0]) {
		return
	}
	in.Head, in.Date, in.Subject = f[0], f[1], clip(f[4], 200)
	if name := clip(f[2], 200); name != "" {
		in.Author = name
		if mail := clip(f[3], 200); mail != "" {
			in.Author += " <" + mail + ">"
		}
	}
	in.Body = clipText(strings.TrimSpace(f[5]), MaxBody)
	if len(f) < 7 {
		return
	}
	entries := strings.Split(strings.TrimLeft(f[6], "\x00\n"), "\x00")
	if cut && len(entries) > 0 {
		entries, in.FilesMore = entries[:len(entries)-1], true
	}
	for _, e := range entries {
		n := strings.SplitN(e, "\t", 3)
		if len(n) != 3 || n[2] == "" {
			continue
		}
		cf := CommitFile{Path: clip(n[2], 300)}
		if n[0] == "-" && n[1] == "-" {
			cf.Binary = true
		} else {
			cf.Added, _ = strconv.Atoi(n[0])
			cf.Deleted, _ = strconv.Atoi(n[1])
		}
		in.FilesCount++
		in.Insertions += cf.Added
		in.Deletions += cf.Deleted
		if len(in.Files) < MaxCommitFiles {
			in.Files = append(in.Files, cf)
		}
	}
}

// clipText : clip pour un texte de plusieurs lignes (sauts de ligne gardés, tabulations en
// espaces), coupé à n octets sans couper un caractère.
func clipText(s string, n int) string {
	lines := strings.Split(strings.ReplaceAll(s, "\t", "    "), "\n")
	for i, l := range lines {
		lines[i] = clip(l, len(l))
	}
	s = strings.Join(lines, "\n")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8Start(s[n]) {
		n--
	}
	return s[:n]
}

// revParse : empreinte du commit désigné par ref (vide : absent).
func revParse(ctx context.Context, r Runner, acct module.SiteAccount, abs, ref string) (string, error) {
	res, err := r.Git(ctx, acct, abs, TimeoutLocal, Extra{}, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", err
	}
	if h := firstLine(res.Stdout); res.Code == 0 && shaRe.MatchString(h) {
		return h, nil
	}
	return "", nil
}

// firstLine : première ligne, bornée.
func firstLine(b []byte) string {
	s, _, _ := strings.Cut(string(b), "\n")
	return clip(strings.TrimSpace(s), 500)
}

// clip coupe s à n octets sans couper un caractère, et retire les caractères de contrôle.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8Start(s[n]) {
		n--
	}
	return s[:n]
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// scpRe : forme « utilisateur@hôte:chemin » des URL SSH.
var scpRe = regexp.MustCompile(`^([A-Za-z0-9._-]+@)?([A-Za-z0-9.-]+):(.*)$`)

// SafeURL : URL d'un remote sans identifiants (« https://jeton@hôte/… » ne doit jamais sortir de
// root ni entrer dans un journal) ; l'utilisateur d'une URL SSH (git@) est gardé.
func SafeURL(raw string) string {
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
		switch u.Scheme {
		case "ssh":
			if u.User != nil {
				u.User = url.User(u.User.Username())
			}
		default:
			u.User = nil
		}
		return clip(u.String(), 500)
	}
	if m := scpRe.FindStringSubmatch(raw); m != nil && !strings.Contains(m[1], ":") {
		return clip(raw, 500)
	}
	return "(unreadable URL)"
}
