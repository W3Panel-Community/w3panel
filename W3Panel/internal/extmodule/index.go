package extmodule

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// IndexVersion : seule version du catalogue comprise.
const IndexVersion = 1

// MaxIndexSize : taille maximale de index.json.
const MaxIndexSize = 4 << 20

// IndexFutureSlack : avance tolérée de la date du catalogue sur l'horloge du serveur.
const IndexFutureSlack = 24 * time.Hour

// TrustedKeys : clés publiques ed25519 du dépôt des modules officiels, compilées dans W3Panel.
// Une liste, pour pouvoir changer de clé : l'ancienne reste le temps que les serveurs se mettent
// à jour. Leur clé privée est chiffrée sur le poste de l'éditeur (w3panel-modtool keygen).
var TrustedKeys = []ed25519.PublicKey{
	mustKey("DtQteMDNjQT2+Gz2BZpRO1CrNvpeK3rJn7Ww8Sx/Q6M="), // 25 déc. 2026
}

// mustKey décode une clé publique compilée ; une clé illisible arrête le programme (et les essais).
func mustKey(s string) ed25519.PublicKey {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		panic("extmodule : clé publique compilée illisible : " + s)
	}
	return b
}

// Index : contenu de /modules/index.json.
type Index struct {
	IndexVersion int           `json:"index_version"`
	GeneratedAt  time.Time     `json:"generated_at"`
	Modules      []IndexModule `json:"modules"`
}

// IndexModule : un module du catalogue.
type IndexModule struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description map[string]string `json:"description"`
	Versions    []IndexEntry      `json:"versions"`
}

// IndexEntry : une version publiée d'un module.
type IndexEntry struct {
	Version           string                  `json:"version"`
	Date              string                  `json:"date"`
	Notes             map[string]string       `json:"notes"`
	MinW3PanelVersion string                  `json:"min_w3panel_version"`
	Permissions       []string                `json:"permissions"`
	Hosts             Hosts                   `json:"hosts"`
	Packages          map[string]IndexPackage `json:"packages"`
}

// IndexPackage : paquet d'une architecture. Son adresse n'est pas dans le catalogue : elle se
// déduit de l'identifiant, de la version et de l'architecture (PackageURL).
type IndexPackage struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

var (
	sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
	dateRe   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// ParseIndex vérifie la signature de index.json (sig : index.json.sig, signature ed25519 en
// base64) par l'une des clés, puis le lit strictement. notBefore : date du dernier catalogue
// accepté (un catalogue plus ancien est refusé : retour à une version retirée) ; now : horloge.
// builtin : modules intégrés enregistrés.
func ParseIndex(data, sig []byte, keys []ed25519.PublicKey, notBefore, now time.Time, builtin ...string) (*Index, error) {
	if len(keys) == 0 {
		return nil, invalid("catalogue : aucune clé de confiance compilée")
	}
	if len(data) > MaxIndexSize {
		return nil, invalid("catalogue : plus de %d octets", MaxIndexSize)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return nil, invalid("catalogue : signature illisible")
	}
	ok := false
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, data, raw) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, invalid("catalogue : signature fausse")
	}
	// Signé, mais lu aussi strictement qu'un manifeste : une erreur de publication ne doit pas
	// passer.
	if !utf8.Valid(data) {
		return nil, invalid("catalogue : UTF-8 invalide")
	}
	if err := checkDuplicateKeys(data); err != nil {
		return nil, err
	}
	var ix Index
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ix); err != nil {
		return nil, invalid("catalogue : %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalid("catalogue : contenu après l'objet")
	}
	if ix.IndexVersion != IndexVersion {
		return nil, invalid("catalogue : index_version %d", ix.IndexVersion)
	}
	if ix.GeneratedAt.IsZero() {
		return nil, invalid("catalogue : generated_at absent")
	}
	if ix.GeneratedAt.Before(notBefore) {
		return nil, invalid("catalogue du %s plus ancien que le dernier accepté (%s)", ix.GeneratedAt.UTC().Format(time.RFC3339), notBefore.UTC().Format(time.RFC3339))
	}
	if ix.GeneratedAt.After(now.Add(IndexFutureSlack)) {
		return nil, invalid("catalogue daté du %s, dans le futur", ix.GeneratedAt.UTC().Format(time.RFC3339))
	}
	seen := map[string]bool{}
	for i := range ix.Modules {
		m := &ix.Modules[i]
		if err := ValidID(m.ID, builtin...); err != nil {
			return nil, err
		}
		if seen[m.ID] {
			return nil, invalid("catalogue : module %q en double", m.ID)
		}
		seen[m.ID] = true
		if err := m.validate(); err != nil {
			return nil, err
		}
	}
	return &ix, nil
}

func (m *IndexModule) validate() error {
	if err := plainText(m.ID+" name", m.Name, 64, true); err != nil {
		return err
	}
	if err := texts(m.ID+" description", m.Description, 300); err != nil {
		return err
	}
	if len(m.Versions) == 0 {
		return invalid("catalogue : %s sans version", m.ID)
	}
	versions := map[string]bool{}
	for _, v := range m.Versions {
		where := m.ID + " " + v.Version
		if _, err := ParseVersion(v.Version); err != nil {
			return invalid("catalogue : %s : %v", m.ID, err)
		}
		if versions[v.Version] {
			return invalid("catalogue : %s en double", where)
		}
		versions[v.Version] = true
		if _, err := time.Parse(time.DateOnly, v.Date); err != nil || !dateRe.MatchString(v.Date) {
			return invalid("catalogue : %s : date %q", where, v.Date)
		}
		if len(v.Notes) > 0 {
			if err := texts(where+" notes", v.Notes, 2000); err != nil {
				return err
			}
		}
		if _, err := ParseVersion(v.MinW3PanelVersion); err != nil {
			return invalid("catalogue : %s : min_w3panel_version : %v", where, err)
		}
		for i, p := range v.Permissions {
			if _, ok := LookupPermission(p); !ok || slices.Contains(v.Permissions[:i], p) {
				return invalid("catalogue : %s : permission %q", where, p)
			}
		}
		for _, h := range append(slices.Clone(v.Hosts.Fetch), v.Hosts.Archives...) {
			if !hostRe.MatchString(h) {
				return invalid("catalogue : %s : hôte %q", where, h)
			}
		}
		if len(v.Packages) == 0 {
			return invalid("catalogue : %s sans paquet", where)
		}
		for arch, p := range v.Packages {
			if !slices.Contains(Architectures, arch) {
				return invalid("catalogue : %s : architecture %q", where, arch)
			}
			if !sha256Re.MatchString(p.SHA256) || p.Size < 1 || p.Size > MaxPackageSize {
				return invalid("catalogue : %s %s : empreinte ou taille invalide", where, arch)
			}
		}
	}
	return nil
}

// Module : module du catalogue, ou nil.
func (ix *Index) Module(id string) *IndexModule {
	for i := range ix.Modules {
		if ix.Modules[i].ID == id {
			return &ix.Modules[i]
		}
	}
	return nil
}

// Latest : la plus récente version installable sur ce serveur (version de W3Panel au moins
// égale à min_w3panel_version, paquet pour arch), ou nil.
func (m *IndexModule) Latest(w3panel, arch string) *IndexEntry {
	var best *IndexEntry
	for i := range m.Versions {
		v := &m.Versions[i]
		if _, ok := v.Packages[arch]; !ok || CompareVersions(w3panel, v.MinW3PanelVersion) < 0 {
			continue
		}
		if best == nil || CompareVersions(v.Version, best.Version) > 0 {
			best = v
		}
	}
	return best
}

// Entry : version précise d'un module, ou nil.
func (m *IndexModule) Entry(version string) *IndexEntry {
	for i := range m.Versions {
		if m.Versions[i].Version == version {
			return &m.Versions[i]
		}
	}
	return nil
}

// PackageURL : adresse d'un paquet sous base (par exemple https://w3panel.siladel.fr/modules).
func PackageURL(base, id, version, arch string) string {
	return strings.TrimSuffix(base, "/") + "/" + id + "/" + PackageFileName(id, version, arch)
}

// CheckPackage : le paquet téléchargé est bien celui que le catalogue annonce (identifiant,
// version, version minimale de W3Panel, architecture, permissions, hôtes). L'empreinte et la
// taille, elles, sont comparées par l'appelant sur l'archive (IndexPackage).
func CheckPackage(p *Package, id string, e *IndexEntry, arch string) error {
	m := p.Manifest
	switch {
	case m.ID != id:
		return invalid("paquet de %q au lieu de %q", m.ID, id)
	case m.Version != e.Version:
		return invalid("paquet en version %s au lieu de %s", m.Version, e.Version)
	case m.MinW3PanelVersion != e.MinW3PanelVersion:
		return invalid("min_w3panel_version %s au lieu de %s (catalogue)", m.MinW3PanelVersion, e.MinW3PanelVersion)
	case !slices.Contains(m.Architecture, arch):
		return invalid("paquet sans l'architecture %s", arch)
	case !sameSet(m.Permissions, e.Permissions):
		return invalid("permissions du paquet différentes de celles du catalogue")
	case !sameSet(m.Hosts.Fetch, e.Hosts.Fetch) || !sameSet(m.Hosts.Archives, e.Hosts.Archives):
		return invalid("hôtes du paquet différents de ceux du catalogue")
	}
	return nil
}

// NewPermissions : permissions de next absentes de granted (une mise à jour qui les demande
// attend une nouvelle approbation).
func NewPermissions(granted, next []string) []string {
	var out []string
	for _, p := range next {
		if !slices.Contains(granted, p) {
			out = append(out, p)
		}
	}
	return out
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}
