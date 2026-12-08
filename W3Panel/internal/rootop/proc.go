package rootop

// Processus des autres comptes masqués (G-308, plan todo_3_moyenne.md §5.3, AI-20,
// LP-AUDIT-023 ; décision de l'utilisateur du 29 nov. 2026 : appliqué d'office à l'installation
// et à la mise à jour, avec une option pour s'en passer) : /proc monté avec
// « hidepid=invisible,gid=<w3proc> ». Chaque compte ne voit plus que ses propres processus (ni
// leurs lignes de commande, ni leur environnement) ; root et les membres du groupe w3proc
// (wpanel : panneau, API, démon de mesures ; polkitd) voient tout.
//
//	w3panel-root proc status       état : state=on|off|partial, fstab, mounted, gid
//	w3panel-root proc hidepid      option dans /etc/fstab, /proc remonté avec
//	w3panel-root proc nohidepid    option retirée, /proc remonté sans
//
// Réservé à root (w3panel-setup) : cmd/w3panel-root refuse un appel venu de sudo par un
// autre compte. Rien n'est fait dans un conteneur (/proc y est celui de l'hôte ou d'un espace de
// noms, remonté par d'autres règles).

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
)

// ProcGroup : groupe dont les membres voient tous les processus (option gid= de /proc).
const ProcGroup = "w3proc"

const (
	procTarget    = "/proc"
	procFstabCopy = "/etc/fstab.w3panel-proc" // copie d'avant le dernier changement
	// procFstabComment : ligne posée au-dessus de la ligne de /proc ajoutée par W3Panel ;
	// nohidepid retire les deux lignes quand il ne reste que « defaults ».
	procFstabComment = "# W3Panel : processus des autres comptes masqués (hidepid, G-308)"
	procHidepid      = "hidepid=invisible"
)

// procState : état de /proc.
type procState struct {
	Container bool
	GID       int  // groupe w3proc (-1 : absent)
	Fstab     bool // /etc/fstab porte hidepid=invisible et le bon gid
	Mounted   bool // /proc monté avec hidepid et le bon gid
}

func (s procState) state() string {
	switch {
	case s.Container:
		return "unsupported"
	case s.Fstab && s.Mounted:
		return "on"
	case !s.Fstab && !s.Mounted:
		return "off"
	}
	return "partial"
}

// Proc : « w3panel-root proc status|hidepid|nohidepid ».
func (h *Host) Proc(args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) != 1 || (args[0] != "status" && args[0] != "hidepid" && args[0] != "nohidepid") {
		return CodeRefused, refuse("usage : proc status|hidepid|nohidepid")
	}
	if h.Capture == nil || h.Combined == nil {
		return CodeRefused, refuse("proc indisponible")
	}
	st, err := h.procInspect()
	if err != nil {
		return 1, err
	}
	switch args[0] {
	case "status":
		fmt.Fprintf(stdout, "state=%s\nfstab=%s\nmounted=%s\ngid=%d\n", st.state(), yesNo(st.Fstab), yesNo(st.Mounted), st.GID)
		return 0, nil
	case "hidepid":
		return h.procApply(st, true, stdout, stderr)
	}
	return h.procApply(st, false, stdout, stderr)
}

// procInspect lit le groupe w3proc, /etc/fstab et les options de /proc.
func (h *Host) procInspect() (procState, error) {
	st := procState{GID: -1}
	if _, code, err := h.Capture(progDetectVirt, []string{"-c", "-q"}); err == nil && code == 0 {
		st.Container = true
		return st, nil
	}
	a, err := h.load()
	if err != nil {
		return st, err
	}
	if g, ok := a.groups[ProcGroup]; ok {
		st.GID = g.GID
	}
	content, err := os.ReadFile(h.fs(quotaFstab))
	if err != nil {
		return st, err
	}
	if lines, err := procFstabLines(string(content)); err == nil && len(lines) == 1 {
		st.Fstab = procOptionsOn(strings.Fields(strings.Split(string(content), "\n")[lines[0]])[3], st.GID)
	}
	out, code, err := h.Capture(progFindmnt, []string{"-n", "-r", "-o", "OPTIONS", procTarget})
	if err == nil && code == 0 {
		st.Mounted = procOptionsOn(strings.TrimSpace(string(out)), st.GID)
	}
	return st, nil
}

// procOptionsOn : options qui masquent les processus aux autres comptes, avec le gid du groupe
// w3proc (« hidepid=2 » : forme numérique des noyaux d'avant 5.8, affichée par certains).
func procOptionsOn(opts string, gid int) bool {
	list := strings.Split(opts, ",")
	return gid >= 0 && (slices.Contains(list, procHidepid) || slices.Contains(list, "hidepid=2")) && slices.Contains(list, "gid="+strconv.Itoa(gid))
}

// isProcOption : option posée ou retirée par hidepid/nohidepid.
func isProcOption(o string) bool {
	return strings.HasPrefix(o, "hidepid=") || strings.HasPrefix(o, "gid=")
}

// procOptions rend les options de /proc avec (on) ou sans hidepid et gid ; les autres sont
// gardées dans leur ordre.
func procOptions(opts string, gid int, on bool) string {
	var keep []string
	for _, o := range strings.Split(opts, ",") {
		if o != "" && o != "defaults" && !isProcOption(o) {
			keep = append(keep, o)
		}
	}
	if on {
		keep = append([]string{"defaults"}, append(keep, procHidepid, "gid="+strconv.Itoa(gid))...)
	}
	if len(keep) == 0 {
		return "defaults"
	}
	return strings.Join(keep, ",")
}

// procFstabLines : indices des lignes actives de /etc/fstab montées sur /proc ; une ligne de
// /proc d'un autre type de système de fichiers est refusée.
func procFstabLines(content string) ([]int, error) {
	var out []int
	for i, l := range strings.Split(content, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || strings.HasPrefix(f[0], "#") || f[1] != procTarget {
			continue
		}
		if f[2] != "proc" {
			return nil, refuse("ligne de %s pour %s de type %s", quotaFstab, procTarget, f[2])
		}
		out = append(out, i)
	}
	return out, nil
}

// procFstab rend content avec hidepid posé (on) ou retiré. Sans ligne pour /proc, on en ajoute
// une, précédée de procFstabComment ; off retire cette ligne quand il n'y reste que « defaults ».
// Plusieurs lignes pour /proc : refus.
func procFstab(content string, gid int, on bool) (string, error) {
	idx, err := procFstabLines(content)
	if err != nil {
		return "", err
	}
	switch {
	case len(idx) > 1:
		return "", refuse("plusieurs lignes de %s pour %s", quotaFstab, procTarget)
	case len(idx) == 0 && !on:
		return content, nil
	case len(idx) == 0:
		if content != "" && !strings.HasSuffix(content, "\n") {
			content += "\n"
		}
		return content + procFstabComment + "\nproc\t" + procTarget + "\tproc\t" + procOptions("defaults", gid, true) + "\t0\t0\n", nil
	}
	lines := strings.Split(content, "\n")
	i := idx[0]
	l := lines[i]
	pos := fstabFieldRe.FindAllStringIndex(l, -1)
	opts := procOptions(l[pos[3][0]:pos[3][1]], gid, on)
	if !on && opts == "defaults" && i > 0 && lines[i-1] == procFstabComment {
		return strings.Join(append(lines[:i-1], lines[i+1:]...), "\n"), nil
	}
	lines[i] = l[:pos[3][0]] + opts + l[pos[3][1]:]
	return strings.Join(lines, "\n"), nil
}

// procApply pose (on) ou retire hidepid : /etc/fstab (copie gardée, contrôlé par findmnt), puis
// /proc remonté. Échec du remontage : /etc/fstab remis. Déjà dans l'état voulu : rien.
func (h *Host) procApply(st procState, on bool, stdout, stderr io.Writer) (int, error) {
	if st.Container {
		fmt.Fprintln(stdout, "skipped: container")
		return 0, nil
	}
	if on && st.GID < 0 {
		return CodeRefused, refuse("groupe %s absent", ProcGroup)
	}
	if (on && st.state() == "on") || (!on && st.state() == "off") {
		return 0, nil
	}
	restore, err := h.writeFstab(stderr, procFstabCopy, func(old string) (string, error) { return procFstab(old, st.GID, on) })
	if err != nil {
		if restore != nil {
			restore()
		}
		return 1, err
	}
	opt := "remount,hidepid=off"
	if on {
		opt = "remount," + procHidepid + ",gid=" + strconv.Itoa(st.GID)
	}
	if (on && !st.Mounted) || (!on && st.Mounted) {
		if err := h.quotaTool(stderr, progMount, "-o", opt, procTarget); err != nil {
			restore()
			return 1, err
		}
	}
	return 0, nil
}

// yesNo : « yes » ou « no » (sortie de status).
func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
