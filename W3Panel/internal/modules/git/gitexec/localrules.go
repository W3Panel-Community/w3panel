package gitexec

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Lot L1 (docs/todo_publication-git.md) : règles du dépôt local, sans git ni disque (fonctions
// pures) : dossier du site (D0), chemins, message, auteur (D3), .gitignore (D4, D5), limites de
// taille (D7), empreinte de l'aperçu, configuration locale permise (D19).

// Limites du dépôt local.
const (
	MaxFileSize  = 100 << 20 // D7 : 100 Mo par fichier
	MaxTotalSize = 1 << 30   // D7 : 1 Go au total
	MaxPaths     = 1000      // fichiers d'une demande add ou unstage
	MaxPath      = 4096      // octets d'un chemin
	MaxGitignore = 16 << 10  // .gitignore proposé
	MaxMessage   = 4 << 10   // message de commit
	MaxList      = 64 << 20  // sortie gardée d'une liste de fichiers (ls-files, status)
	MaxListed    = 1000      // chemins rendus par liste
)

// CheckSiteDir : D0, le dépôt local n'est permis que dans le dossier d'un site, de la forme
// exacte htdocs/<un nom> : jamais htdocs lui-même, un sous-dossier ou un autre dossier.
func CheckSiteDir(dir string) error {
	if err := CheckDir(dir); err != nil {
		return err
	}
	if parts := strings.Split(dir, "/"); len(parts) != 2 || parts[0] != "htdocs" {
		return refuse("dossier %q : htdocs/<site> attendu", dir)
	}
	return nil
}

// checkLocal : contrôle des demandes du dépôt local.
func checkLocal(req Request) error {
	if err := CheckSiteDir(req.Dir); err != nil {
		return err
	}
	if req.URL != "" || req.Key != "" || req.KnownHosts != "" || req.Commands != "" {
		return refuse("opération locale : champ inattendu")
	}
	if len(req.Gitignore) > MaxGitignore || !utf8.ValidString(req.Gitignore) || strings.ContainsRune(req.Gitignore, 0) {
		return refuse(".gitignore refusé")
	}
	switch req.Op {
	case OpLocalPreview:
		if req.Branch != "" {
			return CheckBranch(req.Branch)
		}
	case OpLocalInit:
		if !fingerprintRe.MatchString(req.Fingerprint) {
			return refuse("empreinte de l'aperçu attendue")
		}
		if req.Message != "" {
			if err := checkMessage(req.Message); err != nil {
				return err
			}
		}
		if err := CheckBranch(req.Branch); err != nil {
			return err
		}
		return CheckAuthor(req.AuthorName, req.AuthorEmail)
	case OpAdd, OpUnstage:
		if req.All == (len(req.Files) > 0) {
			return refuse("fichiers choisis ou tous, l'un des deux")
		}
		return checkPaths(req.Files)
	case OpCommit:
		if err := checkMessage(req.Message); err != nil {
			return err
		}
		return CheckAuthor(req.AuthorName, req.AuthorEmail)
	case OpLocalRollback:
		if !ValidCommit(req.Commit) {
			return refuse("version invalide")
		}
		return CheckAuthor(req.AuthorName, req.AuthorEmail)
	}
	return nil
}

// checkSync : contrôle des demandes du lot L2 : dossier du site, URL contrôlée, branche (sauf
// link), envoi seulement par SSH (clé en écriture, D12), auteur pour le pull (rebase).
func checkSync(req Request) error {
	if err := CheckSiteDir(req.Dir); err != nil {
		return err
	}
	r, err := ParseURL(req.URL)
	if err != nil {
		return err
	}
	if req.Op != OpLink || req.Branch != "" {
		if err := CheckBranch(req.Branch); err != nil {
			return err
		}
	}
	if req.Commands != "" || req.Gitignore != "" || req.Fingerprint != "" || len(req.Files) > 0 || req.All || req.Message != "" {
		return refuse("opération %s : champ inattendu", req.Op)
	}
	if len(req.Key) > 16<<10 || len(req.KnownHosts) > 32<<10 || len(req.AcceptFingerprint) > 100 {
		return refuse("demande trop grande")
	}
	switch req.Op {
	case OpPush:
		if r.Scheme != "ssh" {
			return refuse("envoi : adresse SSH et clé en écriture attendues")
		}
	case OpPull:
		return CheckAuthor(req.AuthorName, req.AuthorEmail)
	}
	return nil
}

// checkPaths : chemins relatifs au dossier du site, canoniques, sans « .. » ni élément .git,
// sans caractère de contrôle (git les reçoit après « -- », sans motif : --literal-pathspecs).
func checkPaths(files []string) error {
	if len(files) > MaxPaths {
		return refuse("trop de fichiers (%d au plus)", MaxPaths)
	}
	for _, f := range files {
		if f == "" || len(f) > MaxPath || !utf8.ValidString(f) || strings.HasPrefix(f, "/") || path.Clean(f) != f || f == "." {
			return refuse("chemin %.80q refusé", f)
		}
		for _, r := range f {
			if r < 0x20 || r == 0x7f {
				return refuse("chemin %.80q refusé", f)
			}
		}
		for _, p := range strings.Split(f, "/") {
			if p == ".." || strings.EqualFold(p, ".git") {
				return refuse("chemin %.80q refusé", f)
			}
		}
	}
	return nil
}

// checkMessage : message de commit non vide, texte lisible (sauts de ligne et tabulations
// permis).
func checkMessage(m string) error {
	if strings.TrimSpace(m) == "" || len(m) > MaxMessage || !utf8.ValidString(m) {
		return refuse("message de commit refusé")
	}
	for _, r := range m {
		if (r < 0x20 && r != '\n' && r != '\t' && r != '\r') || r == 0x7f {
			return refuse("message de commit refusé")
		}
	}
	return nil
}

// emailRe : adresse de l'auteur (l'adresse masquée des fournisseurs, « 123+nom@users.noreply.… »,
// comprise).
var emailRe = regexp.MustCompile("^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+$")

// CheckAuthor : identité Git du site (D3), toujours donnée par le panneau (qui la contrôle
// aussi à la saisie).
func CheckAuthor(name, email string) error {
	if strings.TrimSpace(name) == "" || len(name) > 100 || !utf8.ValidString(name) || strings.ContainsAny(name, "<>") {
		return refuse("nom de l'auteur refusé")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return refuse("nom de l'auteur refusé")
		}
	}
	if len(email) > 254 || !emailRe.MatchString(email) {
		return refuse("adresse de l'auteur refusée")
	}
	return nil
}

// Applications reconnues (modèle de .gitignore, D4).
const (
	AppWordPress   = "wordpress"
	AppDrupal      = "drupal"
	AppLaravel     = "laravel"
	AppSymfony     = "symfony"
	AppCodeIgniter = "codeigniter4"
	AppNode        = "nodejs"
	AppPython      = "python"
	AppGeneric     = "generic"
)

// DetectApp : application du dossier du site d'après ses fichiers repères ; has dit si un
// chemin (relatif au dossier du site) existe.
func DetectApp(has func(rel string) bool) string {
	switch {
	case has("wp-config.php") || has("wp-load.php") || has("wp-includes/version.php"):
		return AppWordPress
	case has("core/lib/Drupal.php") || has("web/core/lib/Drupal.php"):
		return AppDrupal
	case has("artisan") && has("bootstrap/app.php"):
		return AppLaravel
	case has("bin/console") && (has("symfony.lock") || has("config/bundles.php")):
		return AppSymfony
	case has("spark") && has("app/Config/App.php"):
		return AppCodeIgniter
	case has("package.json"):
		return AppNode
	case has("requirements.txt") || has("pyproject.toml") || has("manage.py"):
		return AppPython
	}
	return AppGeneric
}

// appMarkers : fichiers lus par DetectApp.
var appMarkers = []string{"wp-config.php", "wp-load.php", "wp-includes/version.php", "core/lib/Drupal.php", "web/core/lib/Drupal.php",
	"artisan", "bootstrap/app.php", "bin/console", "symfony.lock", "config/bundles.php", "spark", "app/Config/App.php", "package.json",
	"requirements.txt", "pyproject.toml", "manage.py"}

// sensitiveRules : fichiers sensibles écartés par tout modèle (D5).
const sensitiveRules = `# Sensitive files (never in the repository)
.env
.env.*
auth.json
*.sql
*.sql.gz
*.pem
*.key
id_rsa*
id_dsa*
id_ecdsa*
id_ed25519*
.htpasswd

# Backups and logs
*.bak
*.backup
*.tar.gz
*.tgz
*.log
error_log
`

// appRules : règles propres à chaque application.
var appRules = map[string]string{
	AppWordPress: `# WordPress: configuration, uploads, caches
wp-config.php
/wp-content/uploads/
/wp-content/cache/
/wp-content/upgrade/
/wp-content/backup*/
/wp-content/ai1wm-backups/
`,
	AppDrupal: `# Drupal: settings and uploaded files
sites/*/settings*.php
sites/*/files/
/vendor/
`,
	AppLaravel: `# Laravel
/vendor/
/node_modules/
/public/hot
/public/storage
/storage/*.key
`,
	AppSymfony: `# Symfony
/vendor/
/var/
/public/bundles/
`,
	AppCodeIgniter: `# CodeIgniter 4
/vendor/
/writable/
`,
	AppNode: `# Node.js
node_modules/
.npm/
`,
	AppPython: `# Python
__pycache__/
*.pyc
.venv/
venv/
`,
}

// GitignoreTemplate : .gitignore proposé pour l'application (D4, D5), plus les dépôts Git
// imbriqués trouvés (jamais suivis : git les ajouterait comme sous-modules sans adresse).
func GitignoreTemplate(app string, nested []string) string {
	var b strings.Builder
	b.WriteString(sensitiveRules)
	if r := appRules[app]; r != "" {
		b.WriteString("\n" + r)
	}
	if len(nested) > 0 {
		b.WriteString("\n# Nested Git repositories (not tracked)\n")
		for _, n := range nested {
			b.WriteString("/" + escapeGitignore(strings.TrimSuffix(n, "/")) + "/\n")
		}
	}
	return b.String()
}

// escapeGitignore : chemin lu littéralement dans un .gitignore, placé après « / » (les
// caractères de motif sont échappés ; « ! » et « # » ne comptent qu'en début de ligne).
func escapeGitignore(p string) string {
	var b strings.Builder
	for _, r := range p {
		if strings.ContainsRune(`\*?[`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	s := b.String()
	if strings.HasSuffix(s, " ") {
		s = strings.TrimSuffix(s, " ") + `\ `
	}
	return s
}

// normalizeGitignore : texte du .gitignore écrit (fin de ligne finale).
func normalizeGitignore(s string) string {
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return s
}

var fingerprintRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Fingerprint : empreinte de l'aperçu : .gitignore utilisé (gardé, ou texte proposé) et liste
// triée des chemins retenus. Les tailles n'y entrent pas (un cache qui grandit ne force pas un
// nouvel aperçu) ; les limites sont vérifiées de nouveau à la création.
func Fingerprint(gitignore string, kept bool, paths []string) string {
	h := sha256.New()
	h.Write([]byte("w3panel-local-v1\x00"))
	if kept {
		h.Write([]byte("kept\x00"))
	} else {
		h.Write([]byte("new\x00" + gitignore + "\x00"))
	}
	sorted := append([]string(nil), paths...)
	sort.Strings(sorted)
	for _, p := range sorted {
		h.Write([]byte(p + "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// allowedConfig : réglage de la configuration locale permis (D19) : format du dépôt, réglages
// courants, remote (url et fetch), branches suivies, identité. Tout le reste (filtres, pilotes
// de diff ou de fusion, signature, inclusions, url.*.insteadOf, pushurl, sshCommand, worktree…)
// est refusé.
func allowedConfig(key, value string) bool {
	section, sub, name := splitConfigKey(key)
	v := strings.ToLower(strings.TrimSpace(value))
	switch {
	case sub == "" && section == "core":
		switch name {
		case "repositoryformatversion":
			return v == "0" || v == "1"
		case "bare":
			return v == "false"
		case "filemode", "logallrefupdates", "ignorecase", "precomposeunicode", "symlinks", "autocrlf", "eol", "safecrlf", "quotepath":
			return true
		}
	case sub == "" && section == "extensions":
		return name == "objectformat" && (v == "sha1" || v == "sha256")
	case sub == "" && commonConfig[section+"."+name]:
		return true
	case sub != "" && section == "remote":
		return name == "url" || name == "fetch"
	case sub != "" && section == "branch":
		return name == "remote" || name == "merge" || name == "rebase" || name == "description"
	}
	return false
}

// commonConfig : réglages courants sans sous-section, permis quelle que soit leur valeur.
var commonConfig = map[string]bool{"user.name": true, "user.email": true, "init.defaultbranch": true, "pull.rebase": true, "pull.ff": true,
	"fetch.prune": true, "push.default": true}

// splitConfigKey : section, sous-section et nom d'une clé de git config --list.
func splitConfigKey(key string) (section, sub, name string) {
	i, j := strings.IndexByte(key, '.'), strings.LastIndexByte(key, '.')
	if i < 0 {
		return key, "", ""
	}
	section, name = key[:i], key[j+1:]
	if j > i {
		sub = key[i+1 : j]
	}
	return section, sub, name
}

// safeSubRe : sous-section affichée telle quelle (nom de branche ou de remote).
var safeSubRe = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,100}$`)

// displayConfigKey : clé montrée dans un refus ; une sous-section qui pourrait porter une
// adresse avec identifiants (url.<adresse>.insteadOf, http.<adresse>.extraHeader) est masquée.
func displayConfigKey(key string) string {
	section, sub, name := splitConfigKey(key)
	switch {
	case sub == "":
		return clip(key, 200)
	case safeSubRe.MatchString(sub):
		return clip(section+"."+sub+"."+name, 200)
	}
	return clip(section+".*."+name, 200)
}

// refusedConfig : réglages refusés d'une sortie de git config --list -z (« clé\nvaleur\0 »,
// « clé\0 » sans valeur), sans doublon, dans l'ordre de lecture.
func refusedConfig(out []byte) []string {
	var bad []string
	seen := map[string]bool{}
	for _, e := range strings.Split(string(out), "\x00") {
		if e == "" {
			continue
		}
		key, value, _ := strings.Cut(e, "\n")
		if !allowedConfig(key, value) {
			if d := displayConfigKey(key); !seen[d] {
				seen[d] = true
				bad = append(bad, d)
			}
		}
	}
	return bad
}
