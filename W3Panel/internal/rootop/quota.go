package rootop

// Quotas de disque par site (lot Q1 de docs/todo_quotas-disque.md, G-299) : activation et
// désactivation des quotas utilisateur sur la partition de /home, serveur par serveur, depuis
// Paramètres > Resources ou « wpanelctl quota:enable ». Chaque site a son compte Linux,
// propriétaire de ses fichiers : un quota utilisateur est un quota par site.
//
// Quotas classiques journalisés (fichier aquota.user, format vfsv1) : la fonction « quota »
// intégrée d'ext4 ne s'active que partition démontée. ext4 seulement (XFS : au montage
// seulement ; btrfs : autre mécanisme) ; jamais dans un conteneur.
//
//	quota status   état sur la sortie, « clé=valeur » par ligne
//	quota enable   option ajoutée à /etc/fstab, partition remontée, quotas allumés
//	quota disable  quotas éteints, option retirée, fichier des quotas supprimé
//	quota set <compte du site> <Mio>
//	               seuil d'un site (0 : illimité), limite dure au-dessus (HardLimitMiB) ;
//	               quotas inactifs : rien, « skipped » sur la sortie (lot Q2, G-301)
//	quota report   usage des comptes des sites, une ligne par compte :
//	               « <compte> <utilisé> <seuil> <limite> <fin de la marge> » (Kio ; fin de la
//	               marge en secondes depuis 1970, 0 sans marge en cours) ; quotas inactifs :
//	               « inactive » seul (lot Q3, G-303)
//
// La partition est celle de /home, lue ici ; seul « set » reçoit des arguments, contrôlés.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Seuil de disque d'un site (lot Q2, G-301) : 0 (illimité) ou entre MinDiskMiB et MaxDiskMiB.
const (
	MinDiskMiB = 256
	MaxDiskMiB = 1 << 24 // 16 Tio
	// diskMarginMinMiB : écart minimal entre seuil et limite dure (décision du 28 nov. 2026 :
	// 10 % du seuil, 256 Mio au moins).
	diskMarginMinMiB = 256
)

// HardLimitMiB : limite dure d'un site dont le seuil est soft Mio (0 : illimité). Entre les
// deux, l'écriture marche pendant la marge de 7 jours ; au-delà de la limite dure, jamais.
func HardLimitMiB(soft int) int {
	if soft <= 0 {
		return 0
	}
	return soft + max(soft/10, diskMarginMinMiB)
}

// ValidDiskMiB : seuil accepté.
func ValidDiskMiB(n int) bool { return n == 0 || (n >= MinDiskMiB && n <= MaxDiskMiB) }

// Programmes des quotas (paquet quota, dépendance de w3panel) et du montage (util-linux,
// systemd).
const (
	progFindmnt     = "/usr/bin/findmnt"
	progMount       = "/usr/bin/mount"
	progDetectVirt  = "/usr/bin/systemd-detect-virt"
	progQuotacheck  = "/usr/sbin/quotacheck"
	progQuotaon     = "/usr/sbin/quotaon"
	progQuotaoff    = "/usr/sbin/quotaoff"
	progSetquota    = "/usr/sbin/setquota"
	progRepquota    = "/usr/sbin/repquota"
	QuotaHomeDir    = "/home"
	quotaFstab      = "/etc/fstab"
	quotaFstabCopy  = "/etc/fstab.w3panel-quota" // copie d'avant le dernier changement
	QuotaFile       = "aquota.user"
	QuotaGraceSecs  = "604800" // marge de 7 jours au-dessus du seuil (décision 2)
	quotaMountOpt   = "usrjquota=" + QuotaFile
	quotaFormatOpt  = "jqfmt=vfsv1"
	quotaRemountOpt = "remount," + quotaMountOpt + "," + quotaFormatOpt
)

// États rendus par « quota status ».
const (
	QuotaActive      = "active"      // option dans /etc/fstab, partition montée avec, quotas allumés
	QuotaInactive    = "inactive"    // rien de posé
	QuotaPartial     = "partial"     // à moitié posé (coupure, redémarrage manqué) : enable termine
	QuotaUnsupported = "unsupported" // partition ou machine non prise en charge (reason)
)

// Raisons d'un état « unsupported ».
const (
	QuotaReasonContainer = "container" // conteneur : la partition appartient à l'hôte
	QuotaReasonFSType    = "fstype"    // pas ext4
	QuotaReasonTools     = "tools"     // paquet quota absent
	QuotaReasonFstab     = "fstab"     // aucune ou plusieurs lignes de /etc/fstab pour la partition
	QuotaReasonMount     = "mount"     // partition de /home illisible
)

// quotaState : partition de /home et état des quotas.
type quotaState struct {
	Target, Source, FSType string
	Reason                 string // non vide : non pris en charge
	Fstab, Mounted, On     bool
}

// state rend l'état résumé.
func (s quotaState) state() string {
	switch {
	case s.Reason != "":
		return QuotaUnsupported
	case s.Fstab && s.Mounted && s.On:
		return QuotaActive
	case s.Fstab || s.Mounted || s.On:
		return QuotaPartial
	}
	return QuotaInactive
}

// write écrit l'état, « clé=valeur » par ligne (lu par diskquota.ParseStatus).
func (s quotaState) write(w io.Writer) {
	yes := map[bool]string{true: "yes", false: "no"}
	fmt.Fprintf(w, "state=%s\nreason=%s\ntarget=%s\nsource=%s\nfstype=%s\nfstab=%s\nmounted=%s\non=%s\n",
		s.state(), s.Reason, s.Target, s.Source, s.FSType, yes[s.Fstab], yes[s.Mounted], yes[s.On])
}

// mountPointRe : point de montage lisible tel quel (findmnt -r échappe les espaces en \x20).
var mountPointRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)

// Quota exécute « quota status|enable|disable ». Sortie de status sur stdout ; avertissements
// utiles des outils sur stderr. Code 2 : refusé, rien n'a été changé.
func (h *Host) Quota(args []string, stdout, stderr io.Writer) (int, error) {
	if err := cleanArgs(args); err != nil {
		return CodeRefused, err
	}
	if h.Capture == nil || h.Combined == nil {
		return CodeRefused, refuse("quota : lanceurs indisponibles")
	}
	if len(args) == 3 && args[0] == "set" {
		return h.quotaSet(args[1], args[2], stdout, stderr)
	}
	if len(args) != 1 {
		return CodeRefused, refuse("quota : « status », « enable », « disable », « report » ou « set <compte> <Mio> » attendu")
	}
	st := h.quotaInspect()
	if args[0] == "report" {
		return h.quotaReport(st, stdout)
	}
	switch args[0] {
	case "status":
		st.write(stdout)
		return 0, nil
	case "enable":
		if st.Reason != "" {
			return CodeRefused, refuse("quotas non pris en charge (%s) : %s", st.Reason, quotaReasonText(st))
		}
		return h.quotaEnable(st, stderr)
	case "disable":
		// Rien de posé, ou partition non prise en charge : rien à retirer.
		if st.state() == QuotaInactive || st.Reason != "" {
			return 0, nil
		}
		return h.quotaDisable(st, stderr)
	}
	return CodeRefused, refuse("quota : opération %q inconnue", args[0])
}

// quotaReasonText : explication d'un refus, pour le journal et le panneau.
func quotaReasonText(st quotaState) string {
	switch st.Reason {
	case QuotaReasonContainer:
		return "machine dans un conteneur"
	case QuotaReasonFSType:
		return fmt.Sprintf("système de fichiers %s, ext4 attendu", st.FSType)
	case QuotaReasonTools:
		return "paquet quota absent"
	case QuotaReasonFstab:
		return fmt.Sprintf("une seule ligne de %s attendue pour %s", quotaFstab, st.Target)
	}
	return "partition de " + QuotaHomeDir + " illisible"
}

// quotaInspect lit la partition de /home, /etc/fstab et l'état des quotas.
func (h *Host) quotaInspect() quotaState {
	var st quotaState
	if _, code, err := h.Capture(progDetectVirt, []string{"-c", "-q"}); err == nil && code == 0 {
		st.Reason = QuotaReasonContainer
		return st
	}
	out, code, err := h.Capture(progFindmnt, []string{"-n", "-r", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS", "--target", QuotaHomeDir})
	f := strings.Fields(string(out))
	if err != nil || code != 0 || len(f) != 4 || !mountPointRe.MatchString(f[0]) || filepath.Clean(f[0]) != f[0] {
		st.Reason = QuotaReasonMount
		return st
	}
	st.Target, st.Source, st.FSType = f[0], f[1], f[2]
	st.Mounted = slices.Contains(strings.Split(f[3], ","), quotaMountOpt)
	if st.FSType != "ext4" {
		st.Reason = QuotaReasonFSType
		return st
	}
	if _, err := os.Stat(h.fs(progQuotaon)); err != nil {
		st.Reason = QuotaReasonTools
		return st
	}
	content, err := os.ReadFile(h.fs(quotaFstab))
	if err != nil {
		st.Reason = QuotaReasonFstab
		return st
	}
	line, fields := fstabLine(string(content), st.Target)
	if line < 0 {
		st.Reason = QuotaReasonFstab
		return st
	}
	st.Fstab = hasQuotaOptions(fields[3])
	if out, _, err := h.Capture(progQuotaon, []string{"-p", "-u", st.Target}); err == nil {
		st.On = bytes.Contains(out, []byte(" is on"))
	}
	return st
}

// fstabFieldRe : champs d'une ligne de /etc/fstab, positions gardées pour réécrire la ligne
// sans toucher à ses espacements.
var fstabFieldRe = regexp.MustCompile(`\S+`)

// fstabLine rend l'indice de la seule ligne active de content montée sur target, et ses
// champs ; -1 si aucune ou plusieurs.
func fstabLine(content, target string) (int, []string) {
	found, fields := -1, []string(nil)
	for i, l := range strings.Split(content, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || strings.HasPrefix(f[0], "#") || f[1] != target {
			continue
		}
		if found >= 0 {
			return -1, nil
		}
		found, fields = i, f
	}
	return found, fields
}

// isQuotaOption : option de quota utilisateur (classique ou journalisée) ou format.
func isQuotaOption(o string) bool {
	return o == "usrquota" || o == "quota" || strings.HasPrefix(o, "usrjquota=") || strings.HasPrefix(o, "jqfmt=")
}

// hasQuotaOptions : les options posées par enable sont présentes.
func hasQuotaOptions(opts string) bool {
	list := strings.Split(opts, ",")
	return slices.Contains(list, quotaMountOpt) && slices.Contains(list, quotaFormatOpt)
}

// quotaOptions rend les options de montage avec (on) ou sans les options de quota ; les
// autres sont gardées dans leur ordre.
func quotaOptions(opts string, on bool) string {
	var keep []string
	for _, o := range strings.Split(opts, ",") {
		if o != "" && !isQuotaOption(o) {
			keep = append(keep, o)
		}
	}
	if on {
		keep = append(keep, quotaMountOpt, quotaFormatOpt)
	}
	if len(keep) == 0 {
		return "defaults"
	}
	return strings.Join(keep, ",")
}

// fstabWithQuota rend content avec les options de la ligne de target changées.
func fstabWithQuota(content, target string, on bool) (string, error) {
	idx, _ := fstabLine(content, target)
	if idx < 0 {
		return "", refuse("une seule ligne de %s attendue pour %s", quotaFstab, target)
	}
	lines := strings.Split(content, "\n")
	l := lines[idx]
	pos := fstabFieldRe.FindAllStringIndex(l, -1)
	opts := l[pos[3][0]:pos[3][1]]
	lines[idx] = l[:pos[3][0]] + quotaOptions(opts, on) + l[pos[3][1]:]
	return strings.Join(lines, "\n"), nil
}

// quotaDeprecatedRe : avertissements des outils filtrés pour ne pas passer pour une erreur :
// fichiers de quotas externes d'ext4 « dépréciés » (le noyau les gère : essai Q0), et tmpfs
// montés avec usrquota (/tmp et /dev/shm sous Ubuntu 26.04), que quota 4.09 ne sait pas lire
// (« Cannot stat() mounted device tmpfs » à chaque appel, essai G-299).
var quotaDeprecatedRe = regexp.MustCompile(`(?i)ext4 quota feature|external quota files|deprecated|cannot stat\(\) mounted device tmpfs`)

// quotaTool lance un outil des quotas ; sa sortie, sans l'avertissement des fichiers
// externes, va sur stderr.
func (h *Host) quotaTool(stderr io.Writer, program string, args ...string) error {
	out, code, err := h.Combined(program, args)
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" && !quotaDeprecatedRe.MatchString(l) {
			fmt.Fprintln(stderr, l)
		}
	}
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("%s : code %d", filepath.Base(program), code)
	}
	return nil
}

// quotaWriteFstab change les options de quota de la ligne de target dans /etc/fstab.
func (h *Host) quotaWriteFstab(stderr io.Writer, target string, on bool) (restore func(), err error) {
	return h.writeFstab(stderr, quotaFstabCopy, func(old string) (string, error) { return fstabWithQuota(old, target, on) })
}

// writeFstab remplace /etc/fstab par edit(contenu actuel), copie de l'ancien dans copyPath, et
// vérifie le résultat par « findmnt --verify » ; un fichier qui passait et ne passe plus est
// remis tel quel. Commun aux quotas (G-299) et à hidepid (G-308).
func (h *Host) writeFstab(stderr io.Writer, copyPath string, edit func(string) (string, error)) (restore func(), err error) {
	path := h.fs(quotaFstab)
	old, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	next, err := edit(string(old))
	if err != nil {
		return nil, err
	}
	if next == string(old) {
		return func() {}, nil
	}
	if err := writeFileAtomic(h.fs(copyPath), old); err != nil {
		return nil, err
	}
	_, before, _ := h.Capture(progFindmnt, []string{"--verify", "--tab-file", path})
	if err := writeFileAtomic(path, []byte(next)); err != nil {
		return nil, err
	}
	restore = func() {
		if err := writeFileAtomic(path, old); err != nil {
			fmt.Fprintln(stderr, "w3panel-root : /etc/fstab non remis :", err)
		}
		_ = h.quotaTool(stderr, progSystemctl, "daemon-reload")
	}
	if out, after, _ := h.Capture(progFindmnt, []string{"--verify", "--tab-file", path}); after != 0 && before == 0 {
		restore()
		return nil, fmt.Errorf("%s refusé par findmnt --verify, remis tel quel : %s", quotaFstab, firstLine(out))
	}
	return restore, h.quotaTool(stderr, progSystemctl, "daemon-reload")
}

// firstLine : première ligne non vide d'une sortie.
func firstLine(out []byte) string {
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return ""
}

// writeFileAtomic écrit un fichier du système (0644, root) par un fichier temporaire du même
// dossier.
func writeFileAtomic(path string, content []byte) error {
	return writeFileAtomicMode(path, content, 0o644)
}

// writeFileAtomicMode : writeFileAtomic avec le mode voulu, posé avant le contenu (un fichier
// en 600 n'est jamais lisible par d'autres, même un instant).
func writeFileAtomicMode(path string, content []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// quotaEnable : option dans /etc/fstab, partition remontée avec, fichier des quotas créé,
// quotas allumés, marge de 7 jours. Reprend un état partiel ; déjà actif : rien. En cas
// d'échec, ce qui a été posé par cet appel est retiré.
func (h *Host) quotaEnable(st quotaState, stderr io.Writer) (int, error) {
	if st.state() == QuotaActive {
		return 0, nil
	}
	var undo []func()
	fail := func(err error) (int, error) {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
		return 1, err
	}
	if !st.Fstab {
		restore, err := h.quotaWriteFstab(stderr, st.Target, true)
		if err != nil {
			if restore != nil {
				restore()
			}
			return 1, err
		}
		undo = append(undo, restore)
	}
	if !st.Mounted {
		if err := h.quotaTool(stderr, progMount, "-o", quotaRemountOpt, st.Target); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { _ = h.quotaTool(stderr, progMount, "-o", "remount,usrjquota=", st.Target) })
	}
	if !st.On {
		if err := h.quotaTool(stderr, progQuotacheck, "-ucm", st.Target); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { _ = os.Remove(h.fs(filepath.Join(st.Target, QuotaFile))) })
		if err := h.quotaTool(stderr, progQuotaon, "-u", st.Target); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { _ = h.quotaTool(stderr, progQuotaoff, "-u", st.Target) })
	}
	if err := h.quotaTool(stderr, progSetquota, "-u", "-t", QuotaGraceSecs, QuotaGraceSecs, st.Target); err != nil {
		return fail(err)
	}
	return 0, nil
}

// quotaDisable : quotas éteints, option retirée de /etc/fstab, partition remontée sans,
// fichier des quotas supprimé. Les limites des sites restent en base (réappliquées à la
// prochaine activation, lot Q2). ext4 garde « jqfmt=vfsv1 » affiché jusqu'au redémarrage,
// sans effet (essai Q0).
func (h *Host) quotaDisable(st quotaState, stderr io.Writer) (int, error) {
	var errs []error
	if st.On {
		if err := h.quotaTool(stderr, progQuotaoff, "-u", st.Target); err != nil {
			return 1, err
		}
	}
	if st.Fstab {
		if _, err := h.quotaWriteFstab(stderr, st.Target, false); err != nil {
			errs = append(errs, err)
		}
	}
	if st.Mounted {
		if err := h.quotaTool(stderr, progMount, "-o", "remount,usrjquota=", st.Target); err != nil {
			errs = append(errs, err)
		}
	}
	if err := os.Remove(h.fs(filepath.Join(st.Target, QuotaFile))); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return 1, err
	}
	return 0, nil
}

// quotaSet pose le seuil et la limite dure du compte d'un site. Quotas pas actifs : rien
// (le panneau réapplique les seuils enregistrés à l'activation).
func (h *Host) quotaSet(name, mib string, stdout, stderr io.Writer) (int, error) {
	n, err := strconv.Atoi(mib)
	if err != nil || strconv.Itoa(n) != mib || !ValidDiskMiB(n) {
		return CodeRefused, refuse("seuil %q : 0 ou %d à %d Mio attendu", mib, MinDiskMiB, MaxDiskMiB)
	}
	acc, err := h.load()
	if err != nil {
		return 1, err
	}
	if _, err := acc.site(name); err != nil {
		return CodeRefused, err
	}
	st := h.quotaInspect()
	if st.state() != QuotaActive {
		fmt.Fprintln(stdout, "skipped")
		return 0, nil
	}
	soft, hard := strconv.Itoa(n*1024), strconv.Itoa(HardLimitMiB(n)*1024) // blocs de 1 Kio
	if err := h.quotaTool(stderr, progSetquota, "-u", name, soft, hard, "0", "0", st.Target); err != nil {
		return 1, err
	}
	fmt.Fprintln(stdout, "set")
	return 0, nil
}

// quotaReport écrit l'usage des comptes des sites, lu par « repquota -u -p -n -O csv » (uid
// en chiffres, fin de la marge en secondes depuis 1970). Les autres comptes (root, services,
// personnes) ne sont pas rendus.
func (h *Host) quotaReport(st quotaState, stdout io.Writer) (int, error) {
	if st.state() != QuotaActive {
		fmt.Fprintln(stdout, "inactive")
		return 0, nil
	}
	acc, err := h.load()
	if err != nil {
		return 1, err
	}
	sites := map[int]string{}
	for name := range acc.users {
		if u, err := acc.site(name); err == nil {
			sites[u.UID] = name
		}
	}
	out, code, err := h.Capture(progRepquota, []string{"-u", "-p", "-n", "-O", "csv", st.Target})
	if err != nil {
		return 1, err
	}
	if code != 0 {
		return code, fmt.Errorf("repquota : code %d", code)
	}
	for _, r := range parseRepquotaCSV(out) {
		if name, ok := sites[r.uid]; ok {
			fmt.Fprintf(stdout, "%s %d %d %d %d\n", name, r.used, r.soft, r.hard, r.grace)
		}
	}
	return 0, nil
}

// repquotaRow : ligne de « repquota -O csv » pour un uid (Kio ; fin de la marge en secondes).
type repquotaRow struct {
	uid                     int
	used, soft, hard, grace int64
}

// parseRepquotaCSV lit « repquota -u -p -n -O csv » : en-tête, puis
// « #uid,état blocs,état fichiers,utilisé,seuil,limite,fin de la marge,… ». Lignes mal
// formées ignorées.
func parseRepquotaCSV(out []byte) []repquotaRow {
	var rows []repquotaRow
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Split(strings.TrimSpace(l), ",")
		if len(f) < 7 || !strings.HasPrefix(f[0], "#") {
			continue
		}
		uid, err := strconv.Atoi(f[0][1:])
		if err != nil || uid < 0 {
			continue
		}
		var n [4]int64
		ok := true
		for i, v := range []string{f[3], f[4], f[5], f[6]} {
			if n[i], err = strconv.ParseInt(v, 10, 64); err != nil || n[i] < 0 {
				ok = false
			}
		}
		if ok {
			rows = append(rows, repquotaRow{uid: uid, used: n[0], soft: n[1], hard: n[2], grace: n[3]})
		}
	}
	return rows
}
