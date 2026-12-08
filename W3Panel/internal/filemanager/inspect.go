package filemanager

import (
	"context"
	"sort"
	"strings"
)

// InspectLimit : entrées d'un dossier rendues au plus par Inspect.
const InspectLimit = 1000

// PermissionEntry : type, propriétaire et mode d'une entrée (API GET /sites/{domain}/permissions).
type PermissionEntry struct {
	Name  string `json:"name"`
	Type  string `json:"type" enum:"directory,file,symlink,other"`
	Owner string `json:"owner"`
	Group string `json:"group"`
	Mode  string `json:"mode" doc:"octal, 4 chiffres"`
}

// Inspection : l'entrée inspectée et, pour un dossier, ses entrées directes.
type Inspection struct {
	Path      string            `json:"path" doc:"relatif au dossier de l'utilisateur du site"`
	Entry     PermissionEntry   `json:"entry"`
	Children  []PermissionEntry `json:"children" doc:"dossier seulement, triées par nom, au plus 1000"`
	Truncated bool              `json:"truncated"`
}

// Inspect lit le type, le propriétaire et le mode de l'entrée rel (relative au dossier du
// site ; un lien symbolique n'est pas suivi) et, pour un dossier, ceux de ses entrées
// directes. Tout est lu sous l'identité de l'utilisateur du site, sans rien modifier ; le
// parent est résolu dans le dossier du site (realpath), comme pour le gestionnaire de fichiers.
func (m *Manager) Inspect(ctx context.Context, j Jail, rel string) (*Inspection, error) {
	parts, err := Components(rel)
	if err != nil {
		return nil, err
	}
	t := Target{ID: "/" + strings.Join(parts, "/"), parts: parts}
	var p string
	if t.IsRoot() {
		p, err = m.contentPath(ctx, j, t)
	} else {
		p, err = m.entryPath(ctx, j, t)
	}
	if err != nil {
		return nil, err
	}
	raw, ok := m.stat(ctx, j, p)
	if !ok {
		return nil, ErrNotFound
	}
	out := &Inspection{Path: strings.TrimPrefix(t.ID, "/"), Entry: permissionEntry(raw), Children: []PermissionEntry{}}
	if t.IsRoot() {
		out.Entry.Name = ""
	}
	if raw.OwnType != 'd' {
		return out, nil
	}
	list, err := m.listRaw(ctx, j, p)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(list, func(a, b int) bool { return NaturalLess(list[a].Name, list[b].Name) })
	if len(list) > InspectLimit {
		list, out.Truncated = list[:InspectLimit], true
	}
	for _, r := range list {
		out.Children = append(out.Children, permissionEntry(r))
	}
	return out, nil
}

// permissionEntry convertit une entrée de find (-printf %y : type propre, lien non suivi).
func permissionEntry(r RawEntry) PermissionEntry {
	kind := "other"
	switch r.OwnType {
	case 'd':
		kind = "directory"
	case 'f':
		kind = "file"
	case 'l':
		kind = "symlink"
	}
	owner, group, _ := strings.Cut(r.Owner, ":")
	return PermissionEntry{Name: r.Name, Type: kind, Owner: owner, Group: group, Mode: r.Mode}
}
