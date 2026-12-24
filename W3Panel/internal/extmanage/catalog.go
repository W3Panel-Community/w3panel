// Package extmanage : modules externes officiels côté panneau et wpanelctl
// (todo_modules-officiels.md, lot O3) : catalogue téléchargé et vérifié, installation, mise à
// jour, retour arrière, activation, retrait, état enregistré en base.
//
// Root (w3panel-root extmodule) refait tous les contrôles qui comptent ; ceux d'ici servent à
// montrer un catalogue vérifié et à ne rien lancer d'inutile.
package extmanage

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"w3panel/internal/extmodule"
	"w3panel/internal/store"
)

const (
	// CatalogTTL : durée de la copie du catalogue (décision A du lot O3).
	CatalogTTL = time.Hour
	// catalogRetry : attente après un échec, pour que chaque affichage de la page n'attende pas
	// un site de distribution injoignable ; « Actualiser » passe outre.
	catalogRetry   = time.Minute
	catalogTimeout = 10 * time.Second
	packageTimeout = 3 * time.Minute
	maxSignature   = 4096
)

// ErrCatalog : catalogue injoignable ou refusé.
var ErrCatalog = errors.New("catalogue des modules indisponible")

// ErrNoCatalog : rien n'a encore été publié (404, et aucun catalogue jamais accepté) ; ce n'est
// pas une panne. Un 404 après un premier catalogue en est une.
var ErrNoCatalog = errors.New("aucun catalogue publié")

// errNotFound : réponse 404 du site de distribution.
var errNotFound = errors.New("HTTP 404")

// Snapshot : catalogue vérifié, avec ses octets signés (transmis tels quels à root).
type Snapshot struct {
	Index          *extmodule.Index
	Raw, Signature []byte
	FetchedAt      time.Time
	Test           bool   // catalogue d'essai
	base           string // adresse d'où viennent les paquets
}

// Catalog lit le catalogue officiel, ou celui d'essai si root l'a demandé.
type Catalog struct {
	DB   *store.DB
	Keys []ed25519.PublicKey
	Now  func() time.Time
	// URL, TestURL, HTTP, TestMode : remplacés dans les essais.
	URL, TestURL string
	HTTP         *http.Client
	TestMode     func() bool
	Builtin      []string

	mu       sync.Mutex
	last     *Snapshot
	failedAt time.Time
	failure  error
	test     bool // catalogue visé par last et failure
}

// testMode : extmodule.TestCatalogFile est un fichier de root que lui seul peut modifier.
func testMode() bool {
	st, err := os.Lstat(extmodule.TestCatalogFile)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Uid == 0
}

// Get rend le catalogue : la copie de moins d'une heure, sinon un nouveau téléchargement
// (toujours avec refresh). En cas d'échec, l'ancienne copie, si elle existe, est rendue avec
// l'erreur.
func (c *Catalog) Get(ctx context.Context, refresh bool) (*Snapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	mode := c.TestMode
	if mode == nil {
		mode = testMode
	}
	test, now := mode(), c.Now()
	if c.test != test {
		c.last, c.failure, c.test = nil, nil, test
	}
	if !refresh {
		if c.last != nil && now.Sub(c.last.FetchedAt) < CatalogTTL {
			return c.last, nil
		}
		if c.failure != nil && now.Sub(c.failedAt) < catalogRetry {
			return c.last, c.failure
		}
	}
	s, err := c.fetch(ctx, test, now)
	if err != nil {
		c.failure, c.failedAt = fmt.Errorf("%w : %w", ErrCatalog, err), now
		return c.last, c.failure
	}
	c.last, c.failure = s, nil
	return s, nil
}

// dateKey : réglage qui garde la date du dernier catalogue accepté, une par catalogue.
func dateKey(test bool) string {
	if test {
		return "extmodule.index_date_test"
	}
	return "extmodule.index_date"
}

func (c *Catalog) fetch(ctx context.Context, test bool, now time.Time) (*Snapshot, error) {
	base := c.URL
	if base == "" {
		base = extmodule.CatalogURL
	}
	if test {
		if base = c.TestURL; base == "" {
			base = extmodule.TestCatalogURL
		}
	}
	base = strings.TrimSuffix(base, "/")
	ctx, cancel := context.WithTimeout(ctx, catalogTimeout)
	defer cancel()
	var notBefore time.Time
	if v, err := store.ConfigValue(ctx, c.DB, dateKey(test)); err != nil {
		return nil, err
	} else if v != "" {
		if notBefore, err = time.Parse(time.RFC3339Nano, v); err != nil {
			return nil, fmt.Errorf("%s illisible : %w", dateKey(test), err)
		}
	}
	raw, err := c.download(ctx, base+"/index.json", extmodule.MaxIndexSize)
	if errors.Is(err, errNotFound) && notBefore.IsZero() {
		return nil, ErrNoCatalog
	}
	if err != nil {
		return nil, err
	}
	sig, err := c.download(ctx, base+"/index.json.sig", maxSignature)
	if err != nil {
		return nil, err
	}
	ix, err := extmodule.ParseIndex(raw, sig, c.Keys, notBefore, now, c.Builtin...)
	if err != nil {
		return nil, err
	}
	if ix.GeneratedAt.After(notBefore) {
		if err := setConfig(ctx, c.DB, dateKey(test), ix.GeneratedAt.UTC().Format(time.RFC3339Nano)); err != nil {
			return nil, err
		}
	}
	return &Snapshot{Index: ix, Raw: raw, Signature: sig, FetchedAt: now, Test: test, base: base}, nil
}

// Package télécharge le paquet d'une version ; root en comparera l'empreinte à celle du
// catalogue signé.
func (c *Catalog) Package(ctx context.Context, s *Snapshot, id string, e *extmodule.IndexEntry, arch string) ([]byte, error) {
	want, ok := e.Packages[arch]
	if !ok {
		return nil, fmt.Errorf("aucun paquet %s pour %s %s", arch, id, e.Version)
	}
	ctx, cancel := context.WithTimeout(ctx, packageTimeout)
	defer cancel()
	return c.download(ctx, extmodule.PackageURL(s.base, id, e.Version, arch), want.Size)
}

// download : GET sans redirection suivie, de max octets au plus.
func (c *Catalog) download(ctx context.Context, url string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "W3Panel")
	client := http.Client{}
	if c.HTTP != nil {
		client = *c.HTTP
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%s : %w", url, errNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s : HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s : plus de %d octets", url, max)
	}
	return b, nil
}

func setConfig(ctx context.Context, db *store.DB, key, value string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, key, value)
	return err
}
