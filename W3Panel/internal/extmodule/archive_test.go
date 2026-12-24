package extmodule

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"image"
	"image/png"
	"io"
	"strings"
	"testing"
)

// item : un élément d'archive d'essai.
type item struct {
	name string
	typ  byte
	body string
	link string
	size int64 // annoncée ; -1 : len(body)
}

func file(name, body string) item { return item{name: name, typ: tar.TypeReg, body: body, size: -1} }
func dir(name string) item        { return item{name: name, typ: tar.TypeDir, size: -1} }

func pngBytes(t *testing.T, w, h int) string {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, w, h))); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func tarGz(t *testing.T, items ...item) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, it := range items {
		size := it.size
		if size < 0 {
			size = int64(len(it.body))
		}
		if it.typ != tar.TypeReg {
			size = 0
		}
		h := &tar.Header{Name: it.name, Typeflag: it.typ, Size: size, Linkname: it.link, Mode: 0o644}
		if it.typ == tar.TypeChar {
			h.Devmajor, h.Devminor = 1, 3
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if it.typ == tar.TypeReg {
			if _, err := io.WriteString(tw, it.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// goodItems : paquet valide du module Dolibarr.
func goodItems(t *testing.T) []item {
	return []item{
		file("module.json", string(encode(t, manifestMap()))),
		dir("bin/"), file("bin/dolibarr", "\x7fELF…"),
		dir("lang/"), file("lang/en.json", `{"Create a Dolibarr Site": "Create a Dolibarr Site"}`),
		file("lang/fr.json", `{"Create a Dolibarr Site": "Créer un site Dolibarr"}`),
		file("lang/pt_BR.json", `{}`),
		file("icon.png", pngBytes(t, 64, 64)),
		dir("share/"), dir("share/sql/"), file("share/sql/llx_const.sql", "INSERT …"),
	}
}

// O1 : un paquet valide est lu ; « ./ » en tête de nom accepté.
func TestInspect(t *testing.T) {
	p, err := Inspect(bytes.NewReader(tarGz(t, goodItems(t)...)))
	if err != nil {
		t.Fatal(err)
	}
	if p.Manifest.ID != "dolibarr" || p.Lang["fr"]["Create a Dolibarr Site"] != "Créer un site Dolibarr" || len(p.Lang) != 3 || len(p.Icon) == 0 {
		t.Errorf("paquet : %+v", p)
	}
	if len(p.Entries) != 7 { // les fichiers seulement
		t.Errorf("éléments : %d", len(p.Entries))
	}
	items := goodItems(t)
	for i := range items {
		items[i].name = "./" + items[i].name
	}
	if _, err := Inspect(bytes.NewReader(tarGz(t, items...))); err != nil {
		t.Errorf("noms en ./ : %v", err)
	}
	// Sans icône : accepté.
	if _, err := Inspect(bytes.NewReader(tarGz(t, without(goodItems(t), "icon.png")...))); err != nil {
		t.Errorf("sans icône : %v", err)
	}
}

func without(items []item, name string) []item {
	var out []item
	for _, it := range items {
		if it.name != name {
			out = append(out, it)
		}
	}
	return out
}

// O1 : archives piégées et paquets incomplets refusés.
func TestInspectRefusals(t *testing.T) {
	add := func(extra ...item) []item { return append(goodItems(t), extra...) }
	cases := map[string][]item{
		"lien symbolique":         add(item{name: "share/x", typ: tar.TypeSymlink, link: "/etc/shadow"}),
		"lien dur":                add(item{name: "share/x", typ: tar.TypeLink, link: "module.json"}),
		"périphérique":            add(item{name: "share/x", typ: tar.TypeChar}),
		"FIFO":                    add(item{name: "share/x", typ: tar.TypeFifo}),
		"chemin absolu":           add(file("/etc/cron.d/x", "x")),
		"remontée":                add(file("share/../../etc/x", "x")),
		"remontée nue":            add(file("../x", "x")),
		"nom non propre":          add(file("share//x", "x")),
		"nom caché":               add(file("share/.htaccess", "x")),
		"barre oblique inverse":   add(file("share\\x", "x")),
		"hors des dossiers":       add(file("etc/x", "x")),
		"fichier à la racine":     add(file("README", "x")),
		"second programme":        add(file("bin/autre", "x")),
		"dossier dans bin":        add(dir("bin/sub/")),
		"doublon":                 add(file("share/sql/llx_const.sql", "y")),
		"module.json absent":      without(goodItems(t), "module.json"),
		"programme absent":        without(goodItems(t), "bin/dolibarr"),
		"programme vide":          append(without(goodItems(t), "bin/dolibarr"), file("bin/dolibarr", "")),
		"anglais absent":          without(goodItems(t), "lang/en.json"),
		"langue mal nommée":       add(file("lang/french.json", "{}")),
		"langue pas JSON":         add(file("lang/de.json", "Hallo")),
		"langue tableau":          add(file("lang/de.json", `["a"]`)),
		"langue clé en double":    add(file("lang/de.json", `{"a":"b","a":"c"}`)),
		"langue valeur non texte": add(file("lang/de.json", `{"a":1}`)),
		"langue contrôle":         add(file("lang/de.json", "{\"a\":\"b\\u0007\"}")),
		"icône pas PNG":           append(without(goodItems(t), "icon.png"), file("icon.png", "<svg onload=alert(1)>")),
		"icône trop grande":       append(without(goodItems(t), "icon.png"), file("icon.png", pngBytes(t, 512, 512))),
		"icône trop petite":       append(without(goodItems(t), "icon.png"), file("icon.png", pngBytes(t, 8, 8))),
		"manifeste invalide":      append(without(goodItems(t), "module.json"), file("module.json", `{"id":"x"}`)),
		"programme d'un autre id": func() []item {
			m := manifestMap()
			m["id"], m["entrypoint"] = "autre", "bin/autre"
			return append(without(goodItems(t), "module.json"), file("module.json", string(encode(t, m))))
		}(),
	}
	for name, items := range cases {
		if _, err := Inspect(bytes.NewReader(tarGz(t, items...))); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s : accepté (%v)", name, err)
		}
	}
	for name, data := range map[string][]byte{
		"pas gzip":     []byte("PK\x03\x04 zip"),
		"gzip tronqué": tarGz(t, goodItems(t)...)[:200],
		"vide":         nil,
	} {
		if _, err := Inspect(bytes.NewReader(data)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s : accepté (%v)", name, err)
		}
	}
}

// O1 : bornes de taille (archive compressée, fichier, nombre d'éléments).
func TestWalkLimits(t *testing.T) {
	// Taille annoncée au-delà de MaxFileSize : refusée sur l'en-tête, sans rien lire.
	big := item{name: "share/big", typ: tar.TypeReg, size: MaxFileSize + 1}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: big.name, Typeflag: tar.TypeReg, Size: big.size, Mode: 0o644})
	tw.Flush()
	gz.Close()
	err := Walk(bytes.NewReader(buf.Bytes()), "", func(Entry, io.Reader) error { return nil })
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "taille") {
		t.Errorf("fichier trop grand : %v", err)
	}
	// Trop d'éléments.
	many := goodItems(t)
	for i := 0; i <= MaxEntries; i++ {
		many = append(many, dir("share/d"+strings.Repeat("x", i%50)+string(rune('a'+i%26))+itoa(i)+"/"))
	}
	if _, err := Inspect(bytes.NewReader(tarGz(t, many...))); !errors.Is(err, ErrInvalid) {
		t.Errorf("trop d'éléments : %v", err)
	}
	// Archive compressée au-delà de MaxPackageSize.
	c := &cappedReader{r: bytes.NewReader(make([]byte, 10)), left: 4}
	b, err := io.ReadAll(c)
	if len(b) != 4 || !errors.Is(err, ErrInvalid) {
		t.Errorf("plafond : %d octets, %v", len(b), err)
	}
	// Erreur de fn rendue telle quelle.
	stop := errors.New("arrêt")
	if err := Walk(bytes.NewReader(tarGz(t, goodItems(t)...)), "dolibarr", func(Entry, io.Reader) error { return stop }); err != stop {
		t.Errorf("erreur de fn : %v", err)
	}
	// id attendu : bin/<autre> refusé dès la lecture.
	if err := Walk(bytes.NewReader(tarGz(t, goodItems(t)...)), "autre", func(Entry, io.Reader) error { return nil }); !errors.Is(err, ErrInvalid) {
		t.Errorf("bin d'un autre module : %v", err)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var s string
	for ; i > 0; i /= 10 {
		s = string(rune('0'+i%10)) + s
	}
	return s
}
