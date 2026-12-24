package extmodule

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

// Clés d'essai, tirées de graines fixes : jamais celles du dépôt (lot O7).
var (
	testKey  = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	otherKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	testNow  = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
)

func indexMap() map[string]any {
	perms := manifestMap()["permissions"]
	hosts := manifestMap()["hosts"]
	return map[string]any{
		"index_version": 1,
		"generated_at":  "2026-12-24T10:00:00Z",
		"modules": []any{map[string]any{
			"id": "dolibarr", "name": "Dolibarr", "description": map[string]any{"en": "Dolibarr ERP/CRM sites."},
			"versions": []any{
				map[string]any{"version": "1.0.0", "date": "2026-12-20", "notes": map[string]any{"en": "First version."},
					"min_w3panel_version": "0.51.0", "permissions": perms, "hosts": hosts,
					"packages": map[string]any{"amd64": map[string]any{"sha256": strings.Repeat("a", 64), "size": 1000}, "arm64": map[string]any{"sha256": strings.Repeat("b", 64), "size": 1000}}},
				map[string]any{"version": "1.1.0", "date": "2026-12-24",
					"min_w3panel_version": "0.52.0", "permissions": perms, "hosts": hosts,
					"packages": map[string]any{"amd64": map[string]any{"sha256": strings.Repeat("c", 64), "size": 1000}}},
			},
		}},
	}
}

func sign(key ed25519.PrivateKey, data []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, data)) + "\n")
}

var trusted = []ed25519.PublicKey{otherKey.Public().(ed25519.PublicKey), testKey.Public().(ed25519.PublicKey)}

// O1 : catalogue signé accepté (par la seconde clé de la liste) ; dernière version installable.
func TestParseIndex(t *testing.T) {
	data := encode(t, indexMap())
	ix, err := ParseIndex(data, sign(testKey, data), trusted, time.Time{}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	m := ix.Module("dolibarr")
	if m == nil || ix.Module("autre") != nil || len(m.Versions) != 2 {
		t.Fatalf("catalogue : %+v", ix)
	}
	for _, c := range []struct{ w3panel, arch, want string }{
		{"0.52.0", "amd64", "1.1.0"}, {"0.51.3", "amd64", "1.0.0"}, {"0.52.0", "arm64", "1.0.0"}, {"0.50.3", "amd64", ""}, {"1.0.0", "riscv64", ""},
	} {
		got := ""
		if e := m.Latest(c.w3panel, c.arch); e != nil {
			got = e.Version
		}
		if got != c.want {
			t.Errorf("W3Panel %s %s : %q, attendu %q", c.w3panel, c.arch, got, c.want)
		}
	}
	if m.Entry("1.0.0") == nil || m.Entry("2.0.0") != nil {
		t.Error("Entry")
	}
	// Même date que le dernier accepté : accepté (catalogue relu).
	if _, err := ParseIndex(data, sign(testKey, data), trusted, ix.GeneratedAt, testNow); err != nil {
		t.Errorf("même catalogue relu : %v", err)
	}
}

// O1 : signature fausse, absente, d'une autre clé, catalogue ancien ou futur, contenu invalide.
func TestParseIndexRefusals(t *testing.T) {
	data := encode(t, indexMap())
	good := sign(testKey, data)
	onlyOther := []ed25519.PublicKey{otherKey.Public().(ed25519.PublicKey)}
	altered := bytes.Replace(data, []byte(`"size":1000`), []byte(`"size":1001`), 1)
	for name, c := range map[string]struct {
		data, sig []byte
		keys      []ed25519.PublicKey
		notBefore time.Time
	}{
		"aucune clé":            {data, good, nil, time.Time{}},
		"autre clé":             {data, good, onlyOther, time.Time{}},
		"contenu modifié":       {altered, good, trusted, time.Time{}},
		"signature vide":        {data, nil, trusted, time.Time{}},
		"signature tronquée":    {data, good[:20], trusted, time.Time{}},
		"signature pas base64":  {data, []byte("!!!"), trusted, time.Time{}},
		"clé de mauvaise forme": {data, good, []ed25519.PublicKey{ed25519.PublicKey("court")}, time.Time{}},
		"plus ancien":           {data, good, trusted, time.Date(2026, 12, 24, 11, 0, 0, 0, time.UTC)},
	} {
		if _, err := ParseIndex(c.data, c.sig, c.keys, c.notBefore, testNow); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s : accepté (%v)", name, err)
		}
	}
	entry := func(i int, k string, v any) func(map[string]any) {
		return func(m map[string]any) {
			m["modules"].([]any)[0].(map[string]any)["versions"].([]any)[i].(map[string]any)[k] = v
		}
	}
	mod := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) { m["modules"].([]any)[0].(map[string]any)[k] = v }
	}
	for name, mutate := range map[string]func(map[string]any){
		"futur":                func(m map[string]any) { m["generated_at"] = "2026-12-26T12:00:00Z" },
		"sans date":            func(m map[string]any) { delete(m, "generated_at") },
		"index_version 2":      func(m map[string]any) { m["index_version"] = 2 },
		"champ inconnu":        func(m map[string]any) { m["extra"] = 1 },
		"module en double":     func(m map[string]any) { m["modules"] = append(m["modules"].([]any), m["modules"].([]any)[0]) },
		"id réservé":           mod("id", "console"),
		"sans version":         mod("versions", []any{}),
		"version en double":    entry(1, "version", "1.0.0"),
		"version mal formée":   entry(0, "version", "1.0"),
		"date mal formée":      entry(0, "date", "24/12/2026"),
		"date impossible":      entry(0, "date", "2026-13-40"),
		"notes sans anglais":   entry(0, "notes", map[string]any{"fr": "x"}),
		"permission inconnue":  entry(0, "permissions", []any{"root"}),
		"hôte invalide":        entry(0, "hosts", map[string]any{"fetch": []any{"127.0.0.1"}}),
		"sans paquet":          entry(0, "packages", map[string]any{}),
		"architecture":         entry(0, "packages", map[string]any{"i386": map[string]any{"sha256": strings.Repeat("a", 64), "size": 1}}),
		"empreinte majuscule":  entry(0, "packages", map[string]any{"amd64": map[string]any{"sha256": strings.Repeat("A", 64), "size": 1}}),
		"taille nulle":         entry(0, "packages", map[string]any{"amd64": map[string]any{"sha256": strings.Repeat("a", 64), "size": 0}}),
		"taille au-delà":       entry(0, "packages", map[string]any{"amd64": map[string]any{"sha256": strings.Repeat("a", 64), "size": MaxPackageSize + 1}}),
		"adresse dans l'index": entry(0, "url", "https://ailleurs.example/x.tar.gz"),
	} {
		m := indexMap()
		mutate(m)
		d := encode(t, m)
		if _, err := ParseIndex(d, sign(testKey, d), trusted, time.Time{}, testNow); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s : accepté (%v)", name, err)
		}
	}
}

// O1 : le paquet téléchargé est celui que le catalogue annonce ; permissions nouvelles.
func TestCheckPackage(t *testing.T) {
	archive := tarGz(t, goodItems(t)...)
	p, err := Inspect(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	data := encode(t, indexMap())
	ix, err := ParseIndex(data, sign(testKey, data), trusted, time.Time{}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	e := ix.Module("dolibarr").Entry("1.0.0")
	if err := CheckPackage(p, "dolibarr", e, "amd64"); err != nil {
		t.Fatalf("paquet conforme refusé : %v", err)
	}
	for name, c := range map[string]struct {
		id, arch string
		change   func(*IndexEntry)
	}{
		"autre module":  {"autre", "amd64", nil},
		"autre version": {"dolibarr", "amd64", func(e *IndexEntry) { e.Version = "1.1.0" }},
		"autre minimum": {"dolibarr", "amd64", func(e *IndexEntry) { e.MinW3PanelVersion = "0.40.0" }},
		"permission en plus": {"dolibarr", "amd64", func(e *IndexEntry) {
			e.Permissions = append(e.Permissions[:len(e.Permissions):len(e.Permissions)], "server.read")
		}},
		"permission en moins":  {"dolibarr", "amd64", func(e *IndexEntry) { e.Permissions = e.Permissions[1:] }},
		"hôte différent":       {"dolibarr", "amd64", func(e *IndexEntry) { e.Hosts.Fetch = []string{"example.com"} }},
		"architecture absente": {"dolibarr", "riscv64", nil},
	} {
		cp := *e
		cp.Permissions = append([]string(nil), e.Permissions...)
		if c.change != nil {
			c.change(&cp)
		}
		if err := CheckPackage(p, c.id, &cp, c.arch); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s : accepté (%v)", name, err)
		}
	}
	// Ordre des permissions indifférent.
	cp := *e
	cp.Permissions = append([]string(nil), e.Permissions...)
	cp.Permissions[0], cp.Permissions[1] = cp.Permissions[1], cp.Permissions[0]
	if err := CheckPackage(p, "dolibarr", &cp, "amd64"); err != nil {
		t.Errorf("ordre des permissions : %v", err)
	}
	if got := NewPermissions([]string{"audit.write"}, []string{"audit.write", "server.read"}); len(got) != 1 || got[0] != "server.read" {
		t.Errorf("NewPermissions : %v", got)
	}
	if got := NewPermissions([]string{"audit.write", "server.read"}, []string{"audit.write"}); got != nil {
		t.Errorf("NewPermissions (moins) : %v", got)
	}
}

// O7 : la clé du dépôt est compilée, et elle seule ; un catalogue signé par une autre est refusé.
func TestTrustedKeys(t *testing.T) {
	if len(TrustedKeys) != 1 {
		t.Fatalf("%d clés compilées, 1 attendue", len(TrustedKeys))
	}
	const want = "wg+sWN4lpmu6sq7niyj+YFORSSMeFreZUt4GORfFlNA="
	if got := base64.StdEncoding.EncodeToString(TrustedKeys[0]); got != want {
		t.Errorf("clé compilée %s, %s attendue", got, want)
	}
	data := encode(t, indexMap())
	if _, err := ParseIndex(data, sign(testKey, data), TrustedKeys, time.Time{}, testNow); !errors.Is(err, ErrInvalid) {
		t.Errorf("catalogue signé par une autre clé accepté : %v", err)
	}
	if _, err := ParseIndex(data, sign(testKey, data), nil, time.Time{}, testNow); !errors.Is(err, ErrInvalid) {
		t.Errorf("catalogue accepté sans clé : %v", err)
	}
}
