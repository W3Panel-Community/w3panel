package legacyname

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// topDirs : dossiers d'avant 0.40.0 déplacés en entier (fusionnés si le paquet a déjà créé le
// nouveau, voir moveEntry).
var topDirs = []string{
	"/etc/" + Product, "/opt/" + Product, "/home/" + Account,
}

// scanDirs : dossiers dont les entrées (un niveau) qui portent un ancien nom sont renommées.
// Relevé R0 sur un serveur en service (todo_renommage-w3panel.md §7).
var scanDirs = []string{
	"/etc", "/etc/apt/apt.conf.d", "/etc/apt/keyrings", "/etc/apt/sources.list.d",
	"/etc/apt/preferences.d", "/etc/cron.d", "/etc/logrotate.d", "/etc/sudoers.d",
	"/etc/sysctl.d", "/etc/nginx", "/etc/nginx/conf.d", "/etc/nginx/modules-enabled",
	"/etc/nginx/modules-available", "/etc/nginx/snippets", "/etc/nginx/sites-available",
	"/etc/nginx/sites-enabled", "/etc/proftpd", "/etc/proftpd/conf.d", "/etc/ssh",
	"/etc/ssh/sshd_config.d", "/etc/systemd/system", "/etc/systemd/system/*.wants",
	"/etc/systemd/system/*.d", "/etc/systemd/system.control", "/etc/php/*/*/conf.d",
	"/etc/php/*/fpm/pool.d", "/etc/postgresql/*/main", "/etc/redis", "/etc/clamav",
	"/etc/apparmor.d/local", "/var/lib", "/var/log", "/var/backups", "/var/spool/cron/crontabs",
	// Cache de pages de nginx (sinon nginx -t échoue : dossier parent absent) et signatures de
	// Linux Malware Detect (sinon chargées deux fois) : relevé R6 du 8 déc. 2026.
	"/var/cache/nginx", "/var/lib/clamav",
}

// obsoleteLinks : liens posés par l'ancien w3panel-setup dans un dossier de l'ancien paquet
// (PHP-FPM d'Adminer) : retirés, sinon dpkg --purge laisse le dossier.
var obsoleteLinks = []string{"/usr/lib/" + Product + "/php-fpm"}

// redisCompatFile : lien /run/<ancien>-redis → /run/w3panel-redis recréé à chaque démarrage. Le
// panneau affichait le chemin du socket Redis de chaque site, que le client a pu recopier dans
// son application (wp-config.php, .env) ; les fichiers des sites ne sont jamais réécrits. Retiré
// avec la fin de la compatibilité (D8).
const redisCompatFile = "/etc/tmpfiles.d/w3panel-legacy-redis.conf"

// siteCacheDir : dossier du cache de pages dans le dossier de chaque site (contrôleur PHP et
// réglages, écrits par le panneau) : renommé et réécrit. Avec siteRestoreDir, seules entrées des
// dossiers des sites renommées (un fichier du client n'est jamais touché).
const siteCacheDir = "." + Account + "-cache"

// siteRestoreDir : dossier de travail d'une restauration du site non réglée (restorefiles), qui
// garde les anciens fichiers du site pour le retour arrière : renommé pour que le panneau le
// retrouve (site:restore:rollback, site:restore:discard), contenu jamais réécrit.
const siteRestoreDir = "." + Product + "-restore"

// treeDirs : dossiers (nouveaux noms) où les entrées sont renommées à toutes les profondeurs.
var treeDirs = []string{"/etc/w3panel", "/opt/w3panel", "/var/lib/w3panel", "/var/log/w3panel"}

// preferOld : fichiers que le nouveau paquet pose aussi ; c'est l'ancien, réglé pour ce serveur,
// qui reste. Pour les autres, le fichier livré par le nouveau paquet reste et l'ancien est retiré
// (gardé dans la copie de sécurité).
var preferOld = map[string]bool{"/etc/w3panel/config.toml": true}

// renamedFile : liste des chemins renommés (nouveaux noms), relue par l'étape des contenus.
const renamedFile = "renommes"

// unitsFile : unités des sites actives avant l'arrêt, relancées sous leur nouveau nom.
const unitsFile = "unites-actives"

// backup : copie de sécurité avant tout changement : configuration, bases du panneau, comptes,
// unités des sites. Rejouée, elle ne remplace pas une copie déjà faite.
func (m *Migrator) backup(ctx context.Context) error {
	dest := m.path(BackupDir)
	if _, err := os.Stat(dest + "/fait"); err == nil {
		return nil
	}
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return err
	}
	sources := []string{"/etc/" + Product, "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/fstab"}
	sources = append(sources, m.glob("/opt/"+Product+"/htdocs/app/data/*.sq3*")...)
	sources = append(sources, m.glob("/etc/systemd/system/*"+Product+"*")...)
	sources = append(sources, m.glob("/etc/nginx/sites-enabled/*")...)
	for _, src := range sources {
		if _, err := os.Lstat(m.path(src)); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := copyTree(m.path(src), filepath.Join(dest, src), m.Root == ""); err != nil {
			return fmt.Errorf("copie de %s : %w", src, err)
		}
	}
	m.logf("copie de sécurité dans %s", BackupDir)
	return os.WriteFile(dest+"/fait", nil, 0o600)
}

// stopUnits : unités des sites (dans /etc/systemd/system) sous l'ancien nom, notées si elles
// tournaient, puis arrêtées. Les services du panneau, eux, ont été arrêtés par l'ancien paquet.
func (m *Migrator) stopUnits(ctx context.Context) error {
	var active []string
	for _, unit := range m.glob("/etc/systemd/system/*" + Product + "*") {
		info, err := os.Lstat(m.path(unit))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		name := filepath.Base(unit)
		if out, _ := m.Run(ctx, "systemctl", "is-active", name); strings.TrimSpace(out) == "active" {
			active = append(active, name)
		}
	}
	if err := m.record(unitsFile, active); err != nil {
		return err
	}
	for _, name := range active {
		if _, err := m.Run(ctx, "systemctl", "stop", name); err != nil {
			return fmt.Errorf("arrêt de %s : %w", name, err)
		}
		m.logf("%s arrêtée", name)
	}
	return nil
}

// renamePaths : dossiers déplacés, entrées renommées, liens symboliques refaits vers les
// nouveaux noms. Liste des chemins renommés gardée pour l'étape des contenus.
func (m *Migrator) renamePaths(ctx context.Context) error {
	var renamed []string
	add := func(p string) { renamed = append(renamed, p) }
	for _, p := range obsoleteLinks {
		if info, err := os.Lstat(m.path(p)); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			if err := os.Remove(m.path(p)); err != nil {
				return err
			}
			m.logf("%s retiré (lien de l'ancien paquet)", p)
		}
	}
	for _, dir := range topDirs {
		if err := m.moveEntry(dir, Map(dir), add); err != nil {
			return err
		}
	}
	for _, pattern := range scanDirs {
		for _, dir := range m.glob(pattern) {
			entries, err := os.ReadDir(m.path(dir))
			if err != nil {
				continue
			}
			for _, e := range entries {
				if Has(e.Name()) {
					if err := m.moveEntry(dir+"/"+e.Name(), dir+"/"+Map(e.Name()), add); err != nil {
						return err
					}
				}
			}
		}
	}
	for _, dir := range m.glob("/home/*/" + siteCacheDir) {
		if err := m.moveEntry(dir, filepath.Dir(dir)+"/"+Map(siteCacheDir), add); err != nil {
			return err
		}
	}
	for _, dir := range m.glob("/home/*/" + siteRestoreDir) {
		if err := m.moveEntry(dir, filepath.Dir(dir)+"/"+Map(siteRestoreDir), func(string) {}); err != nil {
			return err
		}
	}
	for _, dir := range treeDirs {
		if err := m.renameTree(dir, add); err != nil {
			return err
		}
	}
	// Liens dont la cible porte un ancien nom (activation des unités, /home/wpanel → /opt).
	for _, p := range renamed {
		if err := m.retarget(p); err != nil {
			return err
		}
	}
	for _, dir := range treeDirs {
		filepath.WalkDir(m.path(dir), func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Type()&fs.ModeSymlink != 0 {
				return m.retarget(strings.TrimPrefix(p, m.Root))
			}
			return nil
		})
	}
	return m.record(renamedFile, renamed)
}

// moveEntry renomme old en new. Si new existe déjà (posé par le nouveau paquet) : dossiers
// fusionnés entrée par entrée ; fichier : l'ancien gagne s'il est dans preferOld, sinon il est
// retiré (il est dans la copie de sécurité). Rejouable : old absent, rien à faire.
func (m *Migrator) moveEntry(old, new string, add func(string)) error {
	oi, err := os.Lstat(m.path(old))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	ni, err := os.Lstat(m.path(new))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.Rename(m.path(old), m.path(new)); err != nil {
			return err
		}
		m.logf("%s → %s", old, new)
		add(new)
		return nil
	case err != nil:
		return err
	case oi.IsDir() && ni.IsDir():
		entries, err := os.ReadDir(m.path(old))
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := m.moveEntry(old+"/"+e.Name(), new+"/"+Map(e.Name()), add); err != nil {
				return err
			}
		}
		return os.Remove(m.path(old))
	case preferOld[new] && oi.Mode().IsRegular():
		if err := os.Rename(m.path(old), m.path(new)); err != nil {
			return err
		}
		m.logf("%s → %s (réglages du serveur gardés)", old, new)
		add(new)
		return nil
	default:
		m.logf("%s retiré : %s, livré par le paquet, le remplace", old, new)
		return os.RemoveAll(m.path(old))
	}
}

// renameTree renomme, à toutes les profondeurs, les entrées d'un dossier qui portent un ancien
// nom (base de l'API, copies d'avant mise à jour…).
func (m *Migrator) renameTree(dir string, add func(string)) error {
	entries, err := os.ReadDir(m.path(dir))
	if err != nil {
		return nil
	}
	for _, e := range entries {
		p := dir + "/" + e.Name()
		if Has(e.Name()) {
			if err := m.moveEntry(p, dir+"/"+Map(e.Name()), add); err != nil {
				return err
			}
			p = dir + "/" + Map(e.Name())
		}
		if e.IsDir() {
			if err := m.renameTree(p, add); err != nil {
				return err
			}
		}
	}
	return nil
}

// retarget refait un lien symbolique dont la cible porte un ancien nom.
func (m *Migrator) retarget(p string) error {
	info, err := os.Lstat(m.path(p))
	if err != nil || info.Mode()&fs.ModeSymlink == 0 {
		return nil
	}
	target, err := os.Readlink(m.path(p))
	if err != nil || !Has(target) {
		return err
	}
	tmp := m.path(p) + ".w3panel-lien"
	os.Remove(tmp)
	if err := os.Symlink(Map(target), tmp); err != nil {
		return err
	}
	return os.Rename(tmp, m.path(p))
}

// mapContents réécrit le contenu des fichiers écrits par le panneau (table complète) et des
// vhosts (motifs précis seulement). Jamais : secrets, certificats, bases, sauvegardes, journaux,
// fichiers binaires.
func (m *Migrator) mapContents(ctx context.Context) error {
	renamed, err := m.recorded(renamedFile)
	if err != nil {
		return err
	}
	var full []string
	for _, p := range renamed {
		if m.mappableDir(p) {
			full = append(full, m.files(p)...)
		}
	}
	for _, p := range []string{"/etc/w3panel", "/etc/nginx/modsecurity", "/etc/fstab"} {
		full = append(full, m.files(p)...)
	}
	full = append(full, m.glob("/etc/apparmor.d/local/*")...)
	full = append(full, m.glob("/etc/logrotate.d/*")...)
	full = append(full, m.glob("/etc/systemd/system/*.d/*")...)
	slices.Sort(full)
	full = slices.Compact(full)
	for _, p := range full {
		if !m.mappable(p) {
			continue
		}
		changed, err := m.rewrite(p, Map)
		if err != nil {
			return err
		}
		if changed {
			m.logf("%s réécrit", p)
		}
	}
	vhosts := append(m.glob("/etc/nginx/sites-enabled/*"), m.glob("/etc/nginx/sites-available/*")...)
	for _, p := range vhosts {
		if slices.Contains(full, p) {
			continue
		}
		changed, err := m.rewrite(p, MapTokens)
		if err != nil {
			return err
		}
		if changed {
			m.logf("%s réécrit (vhost : chemins et noms du panneau seulement)", p)
		}
	}
	return nil
}

// files : fichiers ordinaires sous p (p lui-même si c'est un fichier).
func (m *Migrator) files(p string) []string {
	var out []string
	filepath.WalkDir(m.path(p), func(f string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			out = append(out, strings.TrimPrefix(f, m.Root))
		}
		return nil
	})
	return out
}

// mappableDir : dossier dont les fichiers peuvent être réécrits (pas les données, journaux,
// sauvegardes : inutile de les parcourir).
func (m *Migrator) mappableDir(p string) bool {
	for _, prefix := range noMapPrefixes {
		if p+"/" == prefix || strings.HasPrefix(p, prefix) {
			return false
		}
	}
	return true
}

// noMapPrefixes : jamais réécrits.
var noMapPrefixes = []string{"/opt/", "/var/log/", "/var/backups/", "/home/wpanel/", "/var/spool/", "/var/cache/", "/var/lib/clamav/"}

// mappable : fichier texte écrit par le panneau. Exclus : données (/opt), journaux, sauvegardes,
// secrets, clés et certificats, gros fichiers.
func (m *Migrator) mappable(p string) bool {
	if !m.mappableDir(p) {
		return false
	}
	base := filepath.Base(p)
	if base == "app_secret" || strings.Contains(base, "secret") {
		return false
	}
	for _, ext := range []string{".key", ".pem", ".crt", ".p12", ".pfx", ".gpg", ".asc", ".sq3", ".db", ".gz", ".log"} {
		if strings.HasSuffix(base, ext) {
			return false
		}
	}
	info, err := os.Lstat(m.path(p))
	return err == nil && info.Mode().IsRegular() && info.Size() <= 4<<20
}

// rewrite réécrit un fichier texte sur place (même inode : propriétaire, droits et ACL gardés)
// si la table change quelque chose. Fichier binaire : intact.
func (m *Migrator) rewrite(p string, mapping func(string) string) (bool, error) {
	b, err := os.ReadFile(m.path(p))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.EISDIR) {
			return false, nil
		}
		return false, err
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return false, nil
	}
	out := mapping(string(b))
	if out == string(b) {
		return false, nil
	}
	f, err := os.OpenFile(m.path(p), os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return false, err
	}
	if _, err := io.WriteString(f, out); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return false, err
	}
	return true, f.Close()
}

// restart : systemd relu, unités des sites relancées sous leur nouveau nom, puis nginx (après
// contrôle), sshd, ProFTPD et profils AppArmor relus. Les services du panneau sont démarrés
// ensuite par w3panel-setup.
func (m *Migrator) restart(ctx context.Context) error {
	if _, err := m.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := m.redisCompat(ctx); err != nil {
		return err
	}
	active, err := m.recorded(unitsFile)
	if err != nil {
		return err
	}
	var units []string
	for _, unit := range active {
		units = append(units, Map(unit))
	}
	// Services du panneau relevés par Prepare : réactivés, puis relancés avec les unités des
	// sites ; le panneau, son démon et Adminer sont démarrés ensuite par w3panel-setup.
	pkg, err := m.recorded(packageUnitsFile)
	if err != nil {
		return err
	}
	setupStarts := []string{"w3panel.service", "w3paneld.service", "w3panel-adminer.service"}
	for _, line := range pkg {
		verb, unit, _ := strings.Cut(line, " ")
		switch unit = Map(unit); {
		case verb == "enable":
			if _, err := m.Run(ctx, "systemctl", "enable", unit); err != nil {
				m.logf("%s non réactivée : %v", unit, err)
			}
		case verb == "start" && !slices.Contains(setupStarts, unit) && !slices.Contains(units, unit):
			units = append(units, unit)
		}
	}
	for _, unit := range units {
		if _, err := m.Run(ctx, "systemctl", "start", unit); err != nil {
			m.logf("%s ne démarre pas (repris par w3panel-setup) : %v", unit, err)
			continue
		}
		m.logf("%s démarrée", unit)
	}
	if out, err := m.Run(ctx, "nginx", "-t"); err != nil {
		return fmt.Errorf("configuration de nginx refusée (nginx -t) : %s", strings.TrimSpace(out))
	}
	if _, err := m.Run(ctx, "systemctl", "reload-or-restart", "nginx.service"); err != nil {
		return fmt.Errorf("rechargement de nginx : %w", err)
	}
	if _, err := os.Stat(m.path("/usr/sbin/sshd")); err == nil {
		if out, err := m.Run(ctx, "sshd", "-t"); err != nil {
			return fmt.Errorf("configuration de sshd refusée (sshd -t) : %s", strings.TrimSpace(out))
		}
		m.Run(ctx, "systemctl", "try-reload-or-restart", "ssh.service")
	}
	m.Run(ctx, "systemctl", "try-restart", "proftpd.service")
	for _, local := range m.glob("/etc/apparmor.d/local/*") {
		profile := "/etc/apparmor.d/" + filepath.Base(local)
		if _, err := os.Stat(m.path(profile)); err == nil {
			if _, err := m.Run(ctx, "apparmor_parser", "-r", "-W", profile); err != nil {
				m.logf("profil AppArmor %s non relu : %v", profile, err)
			}
		}
	}
	return nil
}

// copyTree copie un fichier, un lien ou un dossier en gardant droits et dates (et propriétaires
// si owners).
func copyTree(src, dst string, owners bool) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			os.Remove(target)
			if err := os.Symlink(link, target); err != nil {
				return err
			}
		case info.IsDir():
			if err := os.MkdirAll(target, info.Mode().Perm()|0o700); err != nil {
				return err
			}
		case info.Mode().IsRegular():
			if err := copyFile(p, target, info.Mode().Perm()); err != nil {
				return err
			}
		default:
			return nil // socket, tube : rien à copier
		}
		if owners {
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				os.Lchown(target, int(st.Uid), int(st.Gid))
			}
		}
		return nil
	})
}

func copyFile(src, dst string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// redisCompat : si un site a son Redis, l'ancien chemin des sockets reste valable (lien recréé
// par systemd-tmpfiles à chaque démarrage), pour les applications qui l'ont recopié.
func (m *Migrator) redisCompat(ctx context.Context) error {
	if len(m.glob("/etc/w3panel/redis/*.conf")) == 0 {
		return nil
	}
	if err := os.MkdirAll(m.path(filepath.Dir(redisCompatFile)), 0o755); err != nil {
		return err
	}
	line := "# Écrit par W3Panel : ancien chemin des sockets Redis des sites (passage à 0.40.0).\nL /run/" + Product + "-redis - - - - /run/w3panel-redis\n"
	if err := os.WriteFile(m.path(redisCompatFile), []byte(line), 0o644); err != nil {
		return err
	}
	// Dossier vide laissé par l'ancienne unité (RuntimeDirectory) : systemd-tmpfiles ne
	// remplace pas un dossier existant par le lien (relevé sur aubuntu, 8 déc. 2026). os.Remove
	// ne retire qu'un dossier vide : un socket encore présent le garde.
	if info, err := os.Lstat(m.path("/run/" + Product + "-redis")); err == nil && info.IsDir() {
		if err := os.Remove(m.path("/run/" + Product + "-redis")); err != nil {
			m.logf("ancien dossier des sockets Redis non retiré : %v", err)
		}
	}
	if _, err := m.Run(ctx, "systemd-tmpfiles", "--create", redisCompatFile); err != nil {
		m.logf("lien de l'ancien chemin Redis non créé (au prochain démarrage) : %v", err)
	}
	m.logf("ancien chemin des sockets Redis gardé : /run/%s-redis → /run/w3panel-redis", Product)
	return nil
}
