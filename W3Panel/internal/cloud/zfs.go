package cloud

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/instance"
	"w3panel/internal/system"
)

// Instantanés ZFS du dataset qui contient /home. Rien n'est appelé sur le réseau : les commandes passent par le
// programme fixe w3panel-zfs, en root, qui choisit lui-même le dataset. W3Panel ne crée et ne
// supprime que des instantanés « w3panel-… » ; les autres (outil tiers, administrateur) sont
// listés mais protégés.

// Constantes de l'intégration ZFS.
const (
	ZFSCloud      = "zfs"           // identifiant du « fournisseur » (chemins /admin/zfs/…)
	ZFSPrefix     = "w3panel-"      // préfixe des instantanés gérés par W3Panel
	ZFSAutoPrefix = "w3panel-auto-" // préfixe des instantanés automatiques (rotation)
	ZFSMounts     = "/proc/self/mounts"
	ZFSTarget     = "/home"
)

// HomeDataset lit une table des montages (format de /proc/self/mounts) et renvoie le dataset
// ZFS qui contient target (point de montage le plus long qui le précède) ; false si ce
// montage n'est pas en ZFS (ext4…) ou si le fichier est illisible.
func HomeDataset(mountsFile, target string) (string, bool) {
	b, err := os.ReadFile(mountsFile)
	if err != nil {
		return "", false
	}
	best, source, fstype := -1, "", ""
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		mnt := unescapeMount(f[1])
		if mnt != "/" && target != mnt && !strings.HasPrefix(target, strings.TrimSuffix(mnt, "/")+"/") {
			continue
		}
		// À longueur égale, le dernier montage l'emporte (montage par-dessus un autre).
		if len(mnt) >= best {
			best, source, fstype = len(mnt), unescapeMount(f[0]), f[2]
		}
	}
	if fstype != "zfs" || source == "" || strings.Contains(source, "@") {
		return "", false
	}
	return source, true
}

// unescapeMount décode les séquences octales de /proc/self/mounts (\040 pour l'espace…).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ZFS : instantanés du dataset de /home par w3panel-zfs.
type ZFS struct {
	Run system.Runner
	Now func() time.Time
}

// Check vérifie que la liste des instantanés est lisible.
func (z *ZFS) Check(ctx context.Context) error {
	_, err := z.Snapshots(ctx)
	return err
}

// DefaultName : « w3panel-AAAAMMJJ-HHMMSS » (UTC).
func (z *ZFS) DefaultName(context.Context) (string, error) {
	return ZFSPrefix + clockOrNow(z.Now)().UTC().Format("20060102-150405"), nil
}

// Snapshots : instantanés du dataset, du plus récent au plus ancien. ID : nom après « @ ».
func (z *ZFS) Snapshots(ctx context.Context) ([]Snapshot, error) {
	c, err := system.ZFS("list", "")
	if err != nil {
		return nil, err
	}
	res, err := z.Run.Run(ctx, c)
	if err != nil {
		return nil, err
	}
	out := []Snapshot{}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			continue
		}
		_, snap, ok := strings.Cut(f[0], "@")
		if !ok || snap == "" {
			continue
		}
		created, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil {
			continue
		}
		used, _ := strconv.ParseInt(f[2], 10, 64)
		out = append(out, Snapshot{ID: snap, Name: snap, CreatedAt: time.Unix(created, 0).UTC(), Size: zfsSize(used), Status: "available",
			DeleteProtected: !system.ZFSSnapshotNameRe.MatchString(snap)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// zfsSize : espace propre à l'instantané, lisible (« 0 B », « 12 MB », « 3 GB »).
func zfsSize(bytes int64) string {
	for _, u := range []string{"TB", "GB", "MB", "KB"} {
		if instance.HumanSize(bytes, u) != "0 "+u {
			return instance.HumanSize(bytes, u)
		}
	}
	return fmt.Sprintf("%d B", bytes)
}

// Create crée un instantané récursif. Nom saisi : préfixé par « w3panel- » s'il ne l'est pas ;
// tâche planifiée : « w3panel-auto-AAAAMMJJ-HHMMSS ».
func (z *ZFS) Create(ctx context.Context, name string, automatic bool) (string, error) {
	if automatic {
		name = ZFSAutoPrefix + clockOrNow(z.Now)().UTC().Format("20060102-150405")
	} else if !strings.HasPrefix(name, ZFSPrefix) {
		name = ZFSPrefix + name
	}
	c, err := system.ZFS("create", name)
	if err != nil {
		return "", err
	}
	if _, err := z.Run.Run(ctx, c); err != nil {
		return "", err
	}
	return name, nil
}

// Delete supprime un instantané « w3panel-… » du dataset (nil, nil si inconnu ou protégé).
func (z *ZFS) Delete(ctx context.Context, id string) (*Snapshot, error) {
	list, err := z.Snapshots(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range list {
		if s.ID != id || s.DeleteProtected {
			continue
		}
		c, err := system.ZFS("destroy", s.ID)
		if err != nil {
			return nil, err
		}
		if _, err := z.Run.Run(ctx, c); err != nil {
			return nil, err
		}
		return &s, nil
	}
	return nil, nil
}

// Clean supprime les instantanés automatiques plus anciens que before.
func (z *ZFS) Clean(ctx context.Context, before time.Time) error {
	list, err := z.Snapshots(ctx)
	if err != nil {
		return err
	}
	for _, s := range list {
		if !strings.HasPrefix(s.ID, ZFSAutoPrefix) || s.DeleteProtected || !s.CreatedAt.Before(before) {
			continue
		}
		c, err := system.ZFS("destroy", s.ID)
		if err != nil {
			return err
		}
		if _, err := z.Run.Run(ctx, c); err != nil {
			return err
		}
	}
	return nil
}
