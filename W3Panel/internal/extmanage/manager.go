package extmanage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"w3panel/internal/extmodule"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// rootTimeout : délai d'une opération root sur un module (paquet de 64 Mio au plus).
const rootTimeout = 5 * time.Minute

// Refus : rien n'a été changé.
var (
	ErrBusy         = errors.New("une autre opération sur un module est en cours")
	ErrInstalled    = errors.New("module déjà installé")
	ErrNotInstalled = errors.New("module non installé")
	ErrDisabled     = errors.New("module désactivé")
	// ErrOffer : version qui n'est plus, ou pas, celle que le catalogue propose à ce serveur.
	ErrOffer = errors.New("version non proposée par le catalogue")
	// ErrApproval : permissions ou hôtes non approuvés, ou différents de ceux montrés.
	ErrApproval   = errors.New("permissions à approuver")
	ErrNoPrevious = errors.New("pas de version précédente")
)

// ErrHandshake : le module installé ne répond pas ; l'opération a été défaite.
var ErrHandshake = errors.New("le module ne répond pas")

// Installed : module installé, tel qu'enregistré en base.
type Installed struct {
	ID, Name, Version, PreviousVersion    string
	Permissions, FetchHosts, ArchiveHosts []string
	Enabled                               bool
	InstalledAt, UpdatedAt                time.Time
}

// Manager : opérations sur les modules externes, pour le panneau et wpanelctl.
type Manager struct {
	DB      *store.DB
	Run     system.Runner
	Catalog *Catalog // nil : wpanelctl, paquets donnés en fichier
	Client  *Client
	Now     func() time.Time
	// Version : version de W3Panel ; Arch : architecture du serveur.
	Version, Arch string
	Builtin       []string
	// FSRoot : préfixe des fichiers lus (essais).
	FSRoot string

	mu sync.Mutex
}

// Root : « w3panel-root extmodule <args> ».
func (m *Manager) root(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	if m.Run == nil {
		return nil, errors.New("opérations root indisponibles")
	}
	res, err := m.Run.Run(ctx, system.Cmd{Name: "extmodule " + args[0], Program: system.ProgRoot,
		Args: append([]string{"extmodule"}, args...), As: system.AsRoot, Stdin: stdin, Timeout: rootTimeout})
	return res.Stdout, err
}

func (m *Manager) client() *Client {
	if m.Client != nil {
		return m.Client
	}
	return &Client{}
}

const columns = `id, name, version, previous_version, permissions, fetch_hosts, archive_hosts, enabled, installed_at, updated_at`

func scan(row interface{ Scan(...any) error }) (*Installed, error) {
	var i Installed
	var perms, fetch, archives string
	if err := row.Scan(&i.ID, &i.Name, &i.Version, &i.PreviousVersion, &perms, &fetch, &archives, &i.Enabled, &i.InstalledAt, &i.UpdatedAt); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		in  string
		out *[]string
	}{{perms, &i.Permissions}, {fetch, &i.FetchHosts}, {archives, &i.ArchiveHosts}} {
		if err := json.Unmarshal([]byte(f.in), f.out); err != nil {
			return nil, fmt.Errorf("module %s : %w", i.ID, err)
		}
	}
	return &i, nil
}

// List : modules installés, par nom.
func (m *Manager) List(ctx context.Context) ([]*Installed, error) {
	rows, err := m.DB.QueryContext(ctx, `SELECT `+columns+` FROM w3panel_extmodule ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Installed
	for rows.Next() {
		i, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// Get : module installé, ou nil.
func (m *Manager) Get(ctx context.Context, id string) (*Installed, error) {
	i, err := scan(m.DB.QueryRowContext(ctx, `SELECT `+columns+` FROM w3panel_extmodule WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return i, err
}

// record enregistre la version active et ce que son manifeste demande (approuvé avant).
func (m *Manager) record(ctx context.Context, mf *extmodule.Manifest, previous string) error {
	list := func(s []string) string {
		if s == nil {
			s = []string{}
		}
		b, _ := json.Marshal(s) // des chaînes : ne peut pas échouer
		return string(b)
	}
	now := store.FormatTime(m.Now())
	_, err := m.DB.ExecContext(ctx, `INSERT INTO w3panel_extmodule (`+columns+`) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name, version = excluded.version, previous_version = excluded.previous_version,
		permissions = excluded.permissions, fetch_hosts = excluded.fetch_hosts, archive_hosts = excluded.archive_hosts, enabled = 1, updated_at = excluded.updated_at`,
		mf.ID, mf.Name, mf.Version, previous, list(mf.Permissions), list(mf.Hosts.Fetch), list(mf.Hosts.Archives), now, now)
	return err
}

// Request : ce qu'une version demande et que l'administrateur approuve.
type Request struct {
	Permissions, FetchHosts, ArchiveHosts []string
}

// Asked : ce que demande une version du catalogue.
func Asked(e *extmodule.IndexEntry) Request {
	return Request{Permissions: e.Permissions, FetchHosts: e.Hosts.Fetch, ArchiveHosts: e.Hosts.Archives}
}

// Fingerprint : empreinte de ce qui est montré à l'administrateur pour une version ; le
// formulaire la renvoie, et une demande différente n'est pas prise pour approuvée.
func Fingerprint(id string, e *extmodule.IndexEntry) string {
	r := Asked(e)
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n", id, e.Version)
	for _, l := range [][]string{r.Permissions, r.FetchHosts, r.ArchiveHosts} {
		s := slices.Clone(l)
		slices.Sort(s)
		fmt.Fprintf(h, "%s\n", strings.Join(s, ","))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Added : ce qu'une version demande de plus que ce qui est déjà approuvé (décision B).
func (i *Installed) Added(e *extmodule.IndexEntry) Request {
	return Request{Permissions: extmodule.NewPermissions(i.Permissions, e.Permissions),
		FetchHosts:   extmodule.NewPermissions(i.FetchHosts, e.Hosts.Fetch),
		ArchiveHosts: extmodule.NewPermissions(i.ArchiveHosts, e.Hosts.Archives)}
}

// Approved : ce que l'administrateur a approuvé.
func (i *Installed) Approved() Request {
	return Request{Permissions: i.Permissions, FetchHosts: i.FetchHosts, ArchiveHosts: i.ArchiveHosts}
}

// Empty : rien de demandé.
func (r Request) Empty() bool {
	return len(r.Permissions)+len(r.FetchHosts)+len(r.ArchiveHosts) == 0
}

// begin : une seule opération à la fois ; root a son propre verrou contre wpanelctl.
func (m *Manager) begin() (func(), error) {
	if !m.mu.TryLock() {
		return nil, ErrBusy
	}
	return m.mu.Unlock, nil
}

// offer : version que le catalogue propose à ce serveur ; version doit être celle-là (page
// affichée avant une nouvelle publication : l'administrateur doit la revoir).
func (m *Manager) offer(ctx context.Context, id, version string) (*Snapshot, *extmodule.IndexEntry, error) {
	if m.Catalog == nil {
		return nil, nil, ErrCatalog
	}
	s, err := m.Catalog.Get(ctx, false)
	if s == nil {
		return nil, nil, err
	}
	im := s.Index.Module(id)
	if im == nil {
		return nil, nil, ErrOffer
	}
	e := im.Latest(m.Version, m.Arch)
	if e == nil || e.Version != version {
		return nil, nil, ErrOffer
	}
	return s, e, nil
}

// Install installe la version proposée par le catalogue ; approval : Fingerprint montré.
func (m *Manager) Install(ctx context.Context, id, version, approval string) error {
	done, err := m.begin()
	if err != nil {
		return err
	}
	defer done()
	if i, err := m.Get(ctx, id); err != nil {
		return err
	} else if i != nil {
		return ErrInstalled
	}
	s, e, err := m.offer(ctx, id, version)
	if err != nil {
		return err
	}
	if approval != Fingerprint(id, e) {
		return ErrApproval
	}
	pkg, err := m.Catalog.Package(ctx, s, id, e, m.Arch)
	if err != nil {
		return err
	}
	return m.install(ctx, manifestOf(id, s, e), s.Raw, s.Signature, pkg)
}

// Update passe à la version proposée ; approval n'est exigé que si elle demande plus que ce
// qui est approuvé.
func (m *Manager) Update(ctx context.Context, id, version, approval string) error {
	done, err := m.begin()
	if err != nil {
		return err
	}
	defer done()
	i, err := m.Get(ctx, id)
	switch {
	case err != nil:
		return err
	case i == nil:
		return ErrNotInstalled
	case !i.Enabled:
		return ErrDisabled
	}
	s, e, err := m.offer(ctx, id, version)
	if err != nil {
		return err
	}
	if extmodule.CompareVersions(e.Version, i.Version) <= 0 {
		return ErrOffer
	}
	if !i.Added(e).Empty() && approval != Fingerprint(id, e) {
		return ErrApproval
	}
	pkg, err := m.Catalog.Package(ctx, s, id, e, m.Arch)
	if err != nil {
		return err
	}
	return m.update(ctx, i.Version, manifestOf(id, s, e), s.Raw, s.Signature, pkg)
}

// manifestOf : ce que le catalogue dit du manifeste ; root vérifie que le paquet dit pareil.
func manifestOf(id string, s *Snapshot, e *extmodule.IndexEntry) *extmodule.Manifest {
	return &extmodule.Manifest{ID: id, Name: s.Index.Module(id).Name, Version: e.Version, Permissions: e.Permissions, Hosts: e.Hosts}
}

// InstallFile installe ou met à jour depuis un paquet donné (wpanelctl, root) ; mf : son
// manifeste, déjà contrôlé.
func (m *Manager) InstallFile(ctx context.Context, update bool, mf *extmodule.Manifest, index, sig, pkg []byte) error {
	done, err := m.begin()
	if err != nil {
		return err
	}
	defer done()
	if !update {
		return m.install(ctx, mf, index, sig, pkg)
	}
	i, err := m.Get(ctx, mf.ID)
	if err != nil {
		return err
	}
	current := ""
	if i != nil {
		if !i.Enabled {
			return ErrDisabled
		}
		current = i.Version
	} else if old, err := m.manifest(mf.ID); err == nil {
		current = old.Version // installé avant que la base ne le note
	}
	return m.update(ctx, current, mf, index, sig, pkg)
}

func (m *Manager) install(ctx context.Context, mf *extmodule.Manifest, index, sig, pkg []byte) error {
	// Données d'une installation d'avant, gardées au retrait : jamais effacées par un échec.
	_, statErr := os.Lstat(m.FSRoot + extmodule.StateDir(mf.ID))
	kept := !errors.Is(statErr, os.ErrNotExist)
	if _, err := m.root(ctx, extmodule.EncodeFrame(index, sig, pkg), "install", mf.ID, mf.Version); err != nil {
		return err
	}
	err := m.client().Hello(ctx, mf.ID, mf.Version)
	if err == nil {
		err = m.client().Lifecycle(ctx, mf.ID, map[string]any{"event": "installed"})
	}
	if err != nil {
		err = fmt.Errorf("%w : %w", ErrHandshake, err)
	} else {
		err = m.record(ctx, mf, "")
	}
	if err == nil {
		return nil
	}
	args := []string{"remove", mf.ID}
	if !kept {
		args = append(args, "--purge")
	}
	if _, undo := m.root(ctx, nil, args...); undo != nil {
		err = errors.Join(err, fmt.Errorf("retour arrière : %w", undo))
	}
	return err
}

func (m *Manager) update(ctx context.Context, from string, mf *extmodule.Manifest, index, sig, pkg []byte) error {
	if _, err := m.root(ctx, extmodule.EncodeFrame(index, sig, pkg), "update", mf.ID, mf.Version); err != nil {
		return err
	}
	// Poignée de main avant l'événement : c'est la nouvelle version qui migre ses données.
	err := m.client().Hello(ctx, mf.ID, mf.Version)
	if err == nil {
		err = m.client().Lifecycle(ctx, mf.ID, map[string]any{"event": "upgraded", "from": from})
	}
	if err != nil {
		err = fmt.Errorf("%w : %w", ErrHandshake, err)
	} else {
		err = m.record(ctx, mf, from)
	}
	if err == nil {
		return nil
	}
	if _, undo := m.root(ctx, nil, "rollback", mf.ID); undo != nil {
		return errors.Join(err, fmt.Errorf("retour arrière : %w", undo))
	}
	// Root ne garde qu'une version précédente : le retour vient de la consommer.
	if _, dbErr := m.DB.ExecContext(ctx, `UPDATE w3panel_extmodule SET previous_version = '' WHERE id = ?`, mf.ID); dbErr != nil {
		err = errors.Join(err, dbErr)
	}
	return err
}

// manifest : manifeste de la version active, lu dans le code installé (à root, lisible).
func (m *Manager) manifest(id string) (*extmodule.Manifest, error) {
	b, err := os.ReadFile(m.FSRoot + extmodule.CurrentLink(id) + "/module.json")
	if err != nil {
		return nil, err
	}
	mf, err := extmodule.ParseManifest(b, m.Builtin...)
	if err == nil && mf.ID != id {
		err = fmt.Errorf("manifeste de %q au lieu de %q", mf.ID, id)
	}
	return mf, err
}

// Manifest : manifeste de la version active d'un module installé.
func (m *Manager) Manifest(id string) (*extmodule.Manifest, error) { return m.manifest(id) }

// Manifests : manifestes des modules installés, désactivés compris. Un module dont la version
// change à cet instant, ou au manifeste illisible, est passé.
func (m *Manager) Manifests(ctx context.Context) ([]*extmodule.Manifest, error) {
	list, err := m.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []*extmodule.Manifest
	for _, i := range list {
		if mf, err := m.manifest(i.ID); err == nil && mf.Version == i.Version {
			out = append(out, mf)
		}
	}
	return out, nil
}

// Rollback revient à la version précédente et à ses données. Les permissions enregistrées
// redeviennent celles de cette version. Module absent de la base (installé avant le lot O3) :
// root décide seul.
func (m *Manager) Rollback(ctx context.Context, id string) (string, error) {
	done, err := m.begin()
	if err != nil {
		return "", err
	}
	defer done()
	i, err := m.Get(ctx, id)
	switch {
	case err != nil:
		return "", err
	case i != nil && !i.Enabled:
		return "", ErrDisabled
	case i != nil && i.PreviousVersion == "":
		return "", ErrNoPrevious
	}
	if _, err := m.root(ctx, nil, "rollback", id); err != nil {
		return "", err
	}
	mf, err := m.manifest(id)
	if err != nil {
		return "", err
	}
	if err := m.record(ctx, mf, ""); err != nil {
		return "", err
	}
	if err := m.client().Hello(ctx, id, mf.Version); err != nil {
		return mf.Version, fmt.Errorf("%w : %w", ErrHandshake, err)
	}
	return mf.Version, nil
}

// SetEnabled démarre ou arrête un module ; ses données restent.
func (m *Manager) SetEnabled(ctx context.Context, id string, on bool) error {
	done, err := m.begin()
	if err != nil {
		return err
	}
	defer done()
	i, err := m.Get(ctx, id)
	if err != nil {
		return err
	}
	op := "stop"
	if on {
		op = "start"
	}
	if _, err := m.root(ctx, nil, op, id); err != nil {
		return err
	}
	if i == nil {
		return nil // installé avant le lot O3 : rien en base
	}
	if on {
		if err := m.client().Hello(ctx, id, i.Version); err != nil {
			err = fmt.Errorf("%w : %w", ErrHandshake, err)
			if _, undo := m.root(ctx, nil, "stop", id); undo != nil {
				err = errors.Join(err, fmt.Errorf("retour arrière : %w", undo))
			}
			return err
		}
	}
	_, err = m.DB.ExecContext(ctx, `UPDATE w3panel_extmodule SET enabled = ?, updated_at = ? WHERE id = ?`, on, store.FormatTime(m.Now()), id)
	return err
}

// Remove retire un module ; purge : ses données aussi. Les sites ne sont jamais touchés.
func (m *Manager) Remove(ctx context.Context, id string, purge bool) error {
	done, err := m.begin()
	if err != nil {
		return err
	}
	defer done()
	i, err := m.Get(ctx, id)
	if err != nil {
		return err
	}
	args := []string{"remove", id}
	if purge {
		args = append(args, "--purge")
	}
	if i != nil && i.Enabled {
		// Prévenu, mais un module en panne n'empêche pas son retrait.
		_ = m.client().Lifecycle(ctx, id, map[string]any{"event": "uninstalling", "purge": purge})
	}
	if _, err := m.root(ctx, nil, args...); err != nil {
		return err
	}
	return m.DB.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM w3panel_extmodule WHERE id = ?`, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM config WHERE "key" LIKE ?`, "module."+id+".%")
		return err
	})
}

// Logs : dernières lignes du journal du service d'un module.
func (m *Manager) Logs(ctx context.Context, id string, lines int) ([]byte, error) {
	return m.root(ctx, nil, "logs", id, strconv.Itoa(lines))
}

// Health : état des modules activés, demandé à tous en même temps.
func (m *Manager) Health(ctx context.Context, list []*Installed) map[string]Health {
	var mu sync.Mutex
	var wg sync.WaitGroup
	out := map[string]Health{}
	for _, i := range list {
		if !i.Enabled {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, err := m.client().Health(ctx, i.ID)
			if err != nil {
				h = Health{Status: "unavailable", Text: err.Error()}
			}
			mu.Lock()
			out[i.ID] = h
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}
