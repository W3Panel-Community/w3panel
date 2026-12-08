package qrcode

import (
	"bufio"
	"encoding/base64"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestTables(t *testing.T) {
	for v := 1; v <= MaxVersion; v++ {
		b := blocks[v]
		if got := b[1]*(b[2]+b[0]) + b[3]*(b[4]+b[0]); got != rawCodewords(v) {
			t.Errorf("version %d : %d codes dans les blocs, %d attendus", v, got, rawCodewords(v))
		}
	}
	for v, want := range map[int][]int{1: nil, 2: {6, 18}, 7: {6, 22, 38}, 14: {6, 26, 46, 66}, 20: {6, 34, 62, 90}} {
		if got := alignmentPositions(v); !reflect.DeepEqual(got, want) {
			t.Errorf("alignement v%d = %v, attendu %v", v, got, want)
		}
	}
}

// formatOf lit le masque dans la première copie de l'information de format (niveau M).
func formatOf(t *testing.T, m [][]bool) int {
	bits := 0
	for i := 0; i <= 5; i++ {
		if m[i][8] {
			bits |= 1 << i
		}
	}
	for i, b := range []bool{m[7][8], m[8][8], m[8][7]} {
		if b {
			bits |= 1 << (6 + i)
		}
	}
	for i := 9; i < 15; i++ {
		if m[8][14-i] {
			bits |= 1 << i
		}
	}
	bits ^= 0x5412
	if bits>>13 != 0 {
		t.Fatalf("niveau de correction %d, M attendu", bits>>13)
	}
	return bits >> 10 & 7
}

// TestMatchesReferenceQRCode compare module par module avec des codes de référence
// (testdata/reference-m.txt, mode octet, niveau M) : 5 produits par la bibliothèque Rust
// qrcode 0.14.1, 18 par la bibliothèque npm qrcode 1.5.4, qui reproduit au bit près les 23
// codes Rust d'origine. Le choix du masque dépend du calcul de pénalité propre à chaque
// bibliothèque : on impose celui de la référence, tout masque donnant un code valide.
func TestMatchesReferenceQRCode(t *testing.T) {
	f, err := os.Open("testdata/reference-m.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	n := 0
	for sc.Scan() {
		parts := strings.Fields(sc.Text())
		version, _ := strconv.Atoi(parts[0])
		data, flat := parts[1], parts[2]
		size := 4*version + 17
		if len(flat) != size*size {
			t.Fatalf("ligne %d : taille %d", n+1, len(flat))
		}
		ref := make([][]bool, size)
		for y := range size {
			ref[y] = make([]bool, size)
			for x := range size {
				ref[y][x] = flat[y*size+x] == '1'
			}
		}
		c, err := encode([]byte(data), formatOf(t, ref))
		if err != nil {
			t.Fatalf("v%d : %v", version, err)
		}
		if c.Version != version {
			t.Fatalf("%d octets : version %d, attendue %d", len(data), c.Version, version)
		}
		if !reflect.DeepEqual(c.modules, ref) {
			t.Errorf("v%d (%d octets, masque %d) : matrice différente", version, len(data), c.Mask)
		}
		// Le masque choisi librement donne la même version et un code complet.
		if free, err := Encode([]byte(data)); err != nil || free.Version != version {
			t.Errorf("v%d : choix libre du masque : %v %v", version, free, err)
		}
		n++
	}
	if n < 20 {
		t.Fatalf("%d vecteurs seulement", n)
	}
}

func TestTooLong(t *testing.T) {
	if _, err := Encode(make([]byte, 667)); err != ErrTooLong {
		t.Fatalf("erreur = %v", err)
	}
	if c, err := Encode(make([]byte, 666)); err != nil || c.Version != 20 {
		t.Fatalf("666 octets : %v %v", c, err)
	}
}

func TestDataURI(t *testing.T) {
	uri, err := DataURI("otpauth://totp/john?secret=JBSWY3DPEHPK3PXP&issuer=wpanel")
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "data:image/svg+xml;base64,"
	if !strings.HasPrefix(uri, prefix) {
		t.Fatalf("uri = %.40s", uri)
	}
	svg, err := base64.StdEncoding.DecodeString(uri[len(prefix):])
	if err != nil {
		t.Fatal(err)
	}
	// Version 4 (33 modules) + 2×4 de zone de silence.
	if !strings.HasPrefix(string(svg), `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 41 41"`) || !strings.HasSuffix(string(svg), "</svg>") {
		t.Fatalf("svg = %.120s", svg)
	}
}
