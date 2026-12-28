package legacyname

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Migrator passe un serveur installé avant 0.40.0 sous les nouveaux noms
// (todo_renommage-w3panel.md, §4 et §9). Lancé en root par w3panel-setup (postinst du paquet
// w3panel), après que dpkg a retiré l'ancien paquet. Chaque étape est notée dans un fichier
// d'état une fois faite : relancé après une coupure, il reprend à l'étape suivante ; chaque
// étape est aussi rejouable (rien n'est fait deux fois).
type Migrator struct {
	// Root : préfixe des chemins (essais ; vide en service).
	Root string
	// Run lance une commande système et rend sa sortie (standard et erreur mêlées).
	Run func(ctx context.Context, name string, args ...string) (string, error)
	// Out reçoit le compte rendu.
	Out io.Writer
	// Now : horloge (nom du dossier de la copie de sécurité).
	Now func() time.Time
	// Sleep : attente entre deux essais de renommage d'un compte encore occupé.
	Sleep func(time.Duration)
}

// StateDir : fichier d'état et compte rendu de la migration.
const StateDir = "/var/lib/w3panel-migrate-name"

// BackupDir : copie de sécurité faite avant tout changement (retour arrière à la main, D2).
const BackupDir = "/var/backups/w3panel-avant-0.40.0"

// steps : étapes, dans l'ordre (§9).
var steps = []struct {
	name string
	run  func(*Migrator, context.Context) error
}{
	{"copie", (*Migrator).backup},
	{"arret", (*Migrator).stopUnits},
	{"comptes", (*Migrator).renameAccounts},
	{"chemins", (*Migrator).renamePaths},
	{"contenus", (*Migrator).mapContents},
	{"sql", (*Migrator).renameSQLAccounts},
	{"base", (*Migrator).renameTables},
	{"relance", (*Migrator).restart},
}

func (m *Migrator) path(p string) string { return m.Root + p }

func (m *Migrator) logf(format string, args ...any) {
	fmt.Fprintf(m.Out, "w3panel migrate-name : "+format+"\n", args...)
}

// Needed dit si le serveur a encore quelque chose sous les anciens noms : dossier de
// configuration ou de données, compte système, ou migration commencée et pas finie.
//
// Compte système seulement (UID inférieur à 1000, ceux que l'ancien paquet créait). Un serveur
// installé en 0.40.0 ou après n'a pas de fichier d'état : la question y est reposée à chaque
// mise à jour. Le compte d'un site ou d'une personne dont le nom ressemble à un ancien nom
// (« lpanel01 », « mylightpanel ») y lançait la migration entière, en root, et renommait ce
// compte (ARC2-014).
func (m *Migrator) Needed() (bool, error) {
	done, err := m.done()
	if err != nil {
		return false, err
	}
	if len(done) > 0 {
		return !done["fin"], nil
	}
	for _, p := range []string{"/etc/" + Product, "/opt/" + Product} {
		if _, err := os.Lstat(m.path(p)); err == nil {
			return true, nil
		}
	}
	users, err := m.legacySystemAccounts()
	return len(users) > 0, err
}

// systemUIDMax : dernier UID des comptes système (UID_MIN de Debian et d'Ubuntu moins un).
const systemUIDMax = 999

// legacySystemAccounts : comptes système de /etc/passwd qui portent un ancien nom.
func (m *Migrator) legacySystemAccounts() ([]string, error) {
	b, err := os.ReadFile(m.path("/etc/passwd"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 || !Has(f[0]) {
			continue
		}
		if uid, err := strconv.Atoi(f[2]); err == nil && uid >= 0 && uid <= systemUIDMax {
			out = append(out, f[0])
		}
	}
	return out, nil
}

// Migrate déroule les étapes qui restent. Rien à faire : aucune sortie.
func (m *Migrator) Migrate(ctx context.Context) error {
	need, err := m.Needed()
	if err != nil || !need {
		return err
	}
	if m.Now == nil {
		m.Now = time.Now
	}
	if m.Sleep == nil {
		m.Sleep = time.Sleep
	}
	if err := os.MkdirAll(m.path(StateDir), 0o700); err != nil {
		return err
	}
	done, err := m.done()
	if err != nil {
		return err
	}
	if len(done) == 0 {
		if err := m.check(); err != nil {
			return err
		}
	}
	for _, s := range steps {
		if done[s.name] {
			continue
		}
		m.logf("étape « %s »", s.name)
		if err := s.run(m, ctx); err != nil {
			return fmt.Errorf("étape « %s » : %w (relancer /usr/lib/w3panel/w3panel-setup une fois la cause corrigée : la migration reprend à cette étape ; copie de sécurité dans %s)", s.name, err, BackupDir)
		}
		if err := m.mark(s.name); err != nil {
			return err
		}
	}
	m.logf("serveur passé sous les noms W3Panel")
	return m.mark("fin")
}

// packageUnitsFile : services du panneau activés ou actifs sous l'ancien nom, relevés par Prepare
// avant que l'ancien paquet ne les arrête et ne les désactive (son prerm « remove ») ; repris
// sous le nouveau nom à l'étape « relance ». Lignes « enable <unité> » ou « start <unité> ».
const packageUnitsFile = "unites-paquet"

// Prepare : lancé par le script de mise à jour (release-site/install) avec le programme du
// nouveau paquet, avant qu'apt ne retire l'ancien. dpkg appelle le prerm « remove » de l'ancien
// paquet avant le preinst du nouveau (Debian Policy §6.6) : un refus dans le preinst arriverait
// une fois le panneau arrêté. Les contrôles de check sont donc faits ici, et les services du
// panneau relevés tant qu'ils sont encore activés (API, ACME-DNS, ClamAV, portes des
// applications…). Sans effet si la migration a déjà commencé.
func (m *Migrator) Prepare(ctx context.Context) error {
	need, err := m.Needed()
	if err != nil || !need {
		return err
	}
	done, err := m.done()
	if err != nil || len(done) > 0 {
		return err
	}
	if err := m.check(); err != nil {
		return err
	}
	var lines []string
	out, err := m.Run(ctx, "systemctl", "list-unit-files", "--state=enabled", "--no-legend", "--plain", Product+"*")
	if err != nil {
		return fmt.Errorf("services activés (systemctl list-unit-files) : %w", err)
	}
	for _, unit := range firstFields(out) {
		// Instances (unités des sites, portes des applications) : leur lien d'activation est
		// renommé avec les fichiers ; le modèle, lui, ne s'active pas.
		if !strings.Contains(unit, "@") {
			lines = append(lines, "enable "+unit)
		}
	}
	out, err = m.Run(ctx, "systemctl", "list-units", "--state=active", "--no-legend", "--plain", Product+"*")
	if err != nil {
		return fmt.Errorf("services actifs (systemctl list-units) : %w", err)
	}
	for _, unit := range firstFields(out) {
		lines = append(lines, "start "+unit)
	}
	if err := os.MkdirAll(m.path(StateDir), 0o700); err != nil {
		return err
	}
	if err := m.record(packageUnitsFile, lines); err != nil {
		return err
	}
	m.logf("contrôles passés ; %d services du panneau relevés", len(lines))
	return nil
}

// firstFields : premier mot de chaque ligne non vide (nom d'unité dans la sortie de systemctl).
func firstFields(out string) []string {
	var units []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			units = append(units, f[0])
		}
	}
	return units
}

func (m *Migrator) stateFile() string { return m.path(StateDir + "/etat") }

// done lit les étapes faites.
func (m *Migrator) done() (map[string]bool, error) {
	out := map[string]bool{}
	f, err := os.Open(m.stateFile())
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			out[line] = true
		}
	}
	return out, sc.Err()
}

// mark note une étape faite (écriture synchronisée : une coupure juste après ne la refait pas).
func (m *Migrator) mark(step string) error {
	f, err := os.OpenFile(m.stateFile(), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(step + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// record ajoute une ligne au fichier d'un relevé (unités actives…), lu à une étape suivante.
func (m *Migrator) record(name string, lines []string) error {
	return os.WriteFile(m.path(StateDir+"/"+name), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
}

func (m *Migrator) recorded(name string) ([]string, error) {
	b, err := os.ReadFile(m.path(StateDir + "/" + name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out, nil
}

// legacyEntries : noms des comptes (/etc/passwd) ou groupes (/etc/group) d'avant 0.40.0.
func (m *Migrator) legacyEntries(file string) ([]string, error) {
	b, err := os.ReadFile(m.path(file))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		name, _, _ := strings.Cut(line, ":")
		if name != "" && Has(name) {
			out = append(out, name)
		}
	}
	return out, nil
}

// entryExists : un compte ou un groupe de ce nom existe.
func (m *Migrator) entryExists(file, name string) (bool, error) {
	b, err := os.ReadFile(m.path(file))
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if n, _, _ := strings.Cut(line, ":"); n == name {
			return true, nil
		}
	}
	return false, nil
}

// check : contrôles avant toute modification. Un compte ou un groupe qui porte déjà le nouveau
// nom (un site nommé « wpanel », par exemple) bloquerait le renommage : refus, rien n'est fait.
// (Le preinst du paquet fait le même contrôle avant que dpkg ne retire l'ancien paquet.)
func (m *Migrator) check() error {
	var clash []string
	for _, file := range []string{"/etc/passwd", "/etc/group"} {
		old, err := m.legacyEntries(file)
		if err != nil {
			return err
		}
		for _, name := range old {
			taken, err := m.entryExists(file, Map(name))
			if err != nil {
				return err
			}
			if taken {
				clash = append(clash, Map(name)+" ("+file+")")
			}
		}
	}
	if len(clash) > 0 {
		return fmt.Errorf("noms déjà pris, rien n'a été modifié : %s", strings.Join(clash, ", "))
	}
	return nil
}

// renameAccounts : comptes puis groupes (UID et GID gardés : fichiers et ACL inchangés). Un
// compte encore occupé par un processus (usermod refuse) : processus arrêtés, puis nouvel essai.
func (m *Migrator) renameAccounts(ctx context.Context) error {
	users, err := m.legacyEntries("/etc/passwd")
	if err != nil {
		return err
	}
	for _, old := range users {
		name := Map(old)
		if err := m.usermod(ctx, old, "-l", name, old); err != nil {
			return err
		}
		m.logf("compte %s → %s", old, name)
		home, err := m.homeOf(name)
		if err != nil {
			return err
		}
		if Has(home) {
			if _, err := m.Run(ctx, "usermod", "-d", Map(home), name); err != nil {
				return fmt.Errorf("dossier personnel de %s : %w", name, err)
			}
		}
	}
	groups, err := m.legacyEntries("/etc/group")
	if err != nil {
		return err
	}
	for _, old := range groups {
		if _, err := m.Run(ctx, "groupmod", "-n", Map(old), old); err != nil {
			return fmt.Errorf("groupe %s : %w", old, err)
		}
		m.logf("groupe %s → %s", old, Map(old))
	}
	return nil
}

func (m *Migrator) usermod(ctx context.Context, user string, args ...string) error {
	var err error
	for _, signal := range []string{"", "-TERM", "-KILL"} {
		if signal != "" {
			m.logf("processus du compte %s arrêtés (%s)", user, signal)
			m.Run(ctx, "pkill", signal, "-u", user)
			m.Sleep(2 * time.Second)
		}
		if _, err = m.Run(ctx, "usermod", args...); err == nil {
			return nil
		}
	}
	return fmt.Errorf("compte %s : %w", user, err)
}

func (m *Migrator) homeOf(user string) (string, error) {
	b, err := os.ReadFile(m.path("/etc/passwd"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 7 && f[0] == user {
			return f[5], nil
		}
	}
	return "", nil
}

// glob : chemins (sans le préfixe Root) qui répondent à un motif.
func (m *Migrator) glob(pattern string) []string {
	found, _ := filepath.Glob(m.path(pattern))
	out := make([]string, 0, len(found))
	for _, f := range found {
		out = append(out, strings.TrimPrefix(f, m.Root))
	}
	slices.Sort(out)
	return out
}
