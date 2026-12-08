// Package qrcode produit des QR codes (ISO/IEC 18004) en mode octet, niveau de correction M,
// versions 1 à 20 (jusqu'à 666 octets), rendus en SVG. Il sert au QR code d'enrôlement de la
// double authentification (URI otpauth:// d'une centaine d'octets) ; le PHP utilisait
// endroid/qr-code (PNG), la réécriture Rust la bibliothèque qrcode (SVG).
package qrcode

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// MaxVersion : plus grande version prise en charge.
const MaxVersion = 20

// ErrTooLong : les données dépassent la capacité de la version 20-M.
var ErrTooLong = errors.New("qrcode : données trop longues")

// blocks : structure des blocs de correction du niveau M (ISO/IEC 18004, tableau 9) :
// codes de correction par bloc, puis (nombre de blocs, codes de données par bloc) des deux groupes.
var blocks = [MaxVersion + 1][5]int{
	{},
	{10, 1, 16, 0, 0}, {16, 1, 28, 0, 0}, {26, 1, 44, 0, 0}, {18, 2, 32, 0, 0},
	{24, 2, 43, 0, 0}, {16, 4, 27, 0, 0}, {18, 4, 31, 0, 0}, {22, 2, 38, 2, 39},
	{22, 3, 36, 2, 37}, {26, 4, 43, 1, 44}, {30, 1, 50, 4, 51}, {22, 6, 36, 2, 37},
	{22, 8, 37, 1, 38}, {24, 4, 40, 5, 41}, {24, 5, 41, 5, 42}, {28, 7, 45, 3, 46},
	{28, 10, 46, 1, 47}, {26, 9, 43, 4, 44}, {26, 3, 44, 11, 45}, {26, 3, 41, 13, 42},
}

// Code est une matrice de modules (true : module sombre).
type Code struct {
	Version int
	Mask    int
	Size    int
	modules [][]bool
}

// Dark indique si le module (x, y) est sombre.
func (c *Code) Dark(x, y int) bool { return c.modules[y][x] }

// dataCapacity renvoie la capacité en octets de données d'une version (niveau M).
func dataCapacity(v int) int { b := blocks[v]; return b[1]*b[2] + b[3]*b[4] }

// rawCodewords : nombre total de codes de la version (données et correction).
func rawCodewords(v int) int {
	n := (16*v+128)*v + 64
	if v >= 2 {
		a := v/7 + 2
		n -= (25*a-10)*a - 55
		if v >= 7 {
			n -= 36
		}
	}
	return n / 8
}

// Encode produit le QR code de data avec le masque de plus faible pénalité.
func Encode(data []byte) (*Code, error) { return encode(data, -1) }

// encode construit le code QR des données avec le masque donné.
func encode(data []byte, mask int) (*Code, error) {
	v := 1
	for ; v <= MaxVersion; v++ {
		countBits := 8
		if v >= 10 {
			countBits = 16
		}
		if 4+countBits+8*len(data) <= 8*dataCapacity(v) {
			break
		}
	}
	if v > MaxVersion {
		return nil, ErrTooLong
	}
	cw := interleave(v, dataCodewords(v, data))
	c := &Code{Version: v, Size: 4*v + 17}
	fn := c.functionPatterns()
	c.placeData(cw, fn)
	if mask < 0 {
		best := -1
		for m := 0; m < 8; m++ {
			c.applyMask(m, fn)
			c.formatBits(m)
			if p := c.penalty(); best < 0 || p < best {
				best, mask = p, m
			}
			c.applyMask(m, fn) // le masque est une bascule : on revient à l'état sans masque
		}
	}
	c.applyMask(mask, fn)
	c.formatBits(mask)
	c.Mask = mask
	return c, nil
}

// dataCodewords : indicateur de mode octet, longueur, données, terminateur et bourrage.
func dataCodewords(v int, data []byte) []byte {
	var bits []bool
	put := func(val, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, val>>i&1 == 1)
		}
	}
	put(0b0100, 4)
	if v >= 10 {
		put(len(data), 16)
	} else {
		put(len(data), 8)
	}
	for _, b := range data {
		put(int(b), 8)
	}
	capBits := 8 * dataCapacity(v)
	put(0, min(4, capBits-len(bits)))
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	out := make([]byte, 0, dataCapacity(v))
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			if bits[i+j] {
				b |= 1 << (7 - j)
			}
		}
		out = append(out, b)
	}
	for pad := byte(0xEC); len(out) < dataCapacity(v); pad ^= 0xEC ^ 0x11 {
		out = append(out, pad)
	}
	return out
}

// interleave découpe les données en blocs, calcule la correction Reed-Solomon de chacun et
// entrelace données puis corrections.
func interleave(v int, data []byte) []byte {
	b := blocks[v]
	gen := rsGenerator(b[0])
	var dataBlocks, ecBlocks [][]byte
	off := 0
	for g := 0; g < 2; g++ {
		for i := 0; i < b[1+2*g]; i++ {
			blk := data[off : off+b[2+2*g]]
			off += len(blk)
			dataBlocks = append(dataBlocks, blk)
			ecBlocks = append(ecBlocks, rsRemainder(blk, gen))
		}
	}
	out := make([]byte, 0, rawCodewords(v))
	for i := 0; i < max(b[2], b[4]); i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				out = append(out, blk[i])
			}
		}
	}
	for i := 0; i < b[0]; i++ {
		for _, blk := range ecBlocks {
			out = append(out, blk[i])
		}
	}
	return out
}

// gfMul : produit dans GF(256), polynôme 0x11D.
func gfMul(x, y byte) byte {
	var z byte
	for i := 7; i >= 0; i-- {
		hi := z & 0x80
		z <<= 1
		if hi != 0 {
			z ^= 0x1D
		}
		if y>>i&1 == 1 {
			z ^= x
		}
	}
	return z
}

// rsGenerator : coefficients (hors terme dominant) du polynôme générateur de degré n,
// racines α^0 … α^(n-1).
func rsGenerator(n int) []byte {
	g := make([]byte, n)
	g[n-1] = 1
	root := byte(1)
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			g[j] = gfMul(g[j], root)
			if j+1 < n {
				g[j] ^= g[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	return g
}

// rsRemainder calcule les octets de correction Reed-Solomon (reste de la division polynomiale).
func rsRemainder(data, gen []byte) []byte {
	r := make([]byte, len(gen))
	for _, b := range data {
		f := b ^ r[0]
		copy(r, r[1:])
		r[len(r)-1] = 0
		for i, g := range gen {
			r[i] ^= gfMul(g, f)
		}
	}
	return r
}

// alignmentPositions : centres des motifs d'alignement (lignes et colonnes).
func alignmentPositions(v int) []int {
	if v == 1 {
		return nil
	}
	n := v/7 + 2
	step := (v*8 + n*3 + 5) / (n*4 - 4) * 2
	pos := make([]int, n)
	pos[0] = 6
	for i, p := n-1, 4*v+10; i >= 1; i, p = i-1, p-step {
		pos[i] = p
	}
	return pos
}

// functionPatterns dessine les motifs fixes (et l'information de version dès la version 7)
// et renvoie la carte des modules réservés.
func (c *Code) functionPatterns() [][]bool {
	n := c.Size
	c.modules = make([][]bool, n)
	fn := make([][]bool, n)
	for i := range n {
		c.modules[i] = make([]bool, n)
		fn[i] = make([]bool, n)
	}
	set := func(x, y int, dark bool) { c.modules[y][x], fn[y][x] = dark, true }
	for i := range n {
		set(6, i, i%2 == 0)
		set(i, 6, i%2 == 0)
	}
	for _, o := range [][2]int{{3, 3}, {n - 4, 3}, {3, n - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := o[0]+dx, o[1]+dy
				if x < 0 || y < 0 || x >= n || y >= n {
					continue
				}
				d := max(absInt(dx), absInt(dy))
				set(x, y, d != 2 && d != 4)
			}
		}
	}
	al := alignmentPositions(c.Version)
	for i, ay := range al {
		for j, ax := range al {
			if (i == 0 && j == 0) || (i == 0 && j == len(al)-1) || (i == len(al)-1 && j == 0) {
				continue // recouvre un motif de positionnement
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					set(ax+dx, ay+dy, max(absInt(dx), absInt(dy)) != 1)
				}
			}
		}
	}
	// Zones d'information de format (réservées, écrites par formatBits) et module sombre.
	for i := 0; i < 9; i++ {
		fn[8][i], fn[i][8] = true, true
	}
	for i := 0; i < 8; i++ {
		fn[8][n-1-i], fn[n-1-i][8] = true, true
	}
	if c.Version >= 7 {
		rem := c.Version
		for i := 0; i < 12; i++ {
			rem = rem<<1 ^ (rem>>11)*0x1F25
		}
		bits := c.Version<<12 | rem
		for i := 0; i < 18; i++ {
			a, b := n-11+i%3, i/3
			set(a, b, bits>>i&1 == 1)
			set(b, a, bits>>i&1 == 1)
		}
	}
	return fn
}

// formatBits écrit les 15 bits d'information de format (niveau M, masque) et le module sombre.
func (c *Code) formatBits(mask int) {
	data := 0b00<<3 | mask // niveau M : 00
	rem := data
	for i := 0; i < 10; i++ {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	bits := (data<<10 | rem) ^ 0x5412
	n := c.Size
	bit := func(i int) bool { return bits>>i&1 == 1 }
	for i := 0; i <= 5; i++ {
		c.modules[i][8] = bit(i)
	}
	c.modules[7][8] = bit(6)
	c.modules[8][8] = bit(7)
	c.modules[8][7] = bit(8)
	for i := 9; i < 15; i++ {
		c.modules[8][14-i] = bit(i)
	}
	for i := 0; i < 8; i++ {
		c.modules[8][n-1-i] = bit(i)
	}
	for i := 8; i < 15; i++ {
		c.modules[n-15+i][8] = bit(i)
	}
	c.modules[n-8][8] = true
}

// placeData : parcours en zigzag par colonnes de deux modules, de droite à gauche.
func (c *Code) placeData(cw []byte, fn [][]bool) {
	n := c.Size
	i := 0
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < n; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = n - 1 - vert
				}
				if !fn[y][x] && i < len(cw)*8 {
					c.modules[y][x] = cw[i>>3]>>(7-i&7)&1 == 1
					i++
				}
			}
		}
	}
}

// maskBit indique si le masque m inverse le module (x, y).
func maskBit(m, x, y int) bool {
	switch m {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	default:
		return ((x+y)%2+x*y%3)%2 == 0
	}
}

// applyMask applique le masque aux modules de données (fn : modules de fonction protégés).
func (c *Code) applyMask(m int, fn [][]bool) {
	for y := range c.Size {
		for x := range c.Size {
			if !fn[y][x] && maskBit(m, x, y) {
				c.modules[y][x] = !c.modules[y][x]
			}
		}
	}
}

// penalty : règles N1 à N4 de la norme (séries, blocs 2×2, motifs 1:1:3:1:1, équilibre).
func (c *Code) penalty() int {
	n := c.Size
	p := 0
	at := func(x, y int, horizontal bool) bool {
		if horizontal {
			return c.modules[y][x]
		}
		return c.modules[x][y]
	}
	finder := [11]bool{true, false, true, true, true, false, true, false, false, false, false}
	for _, h := range []bool{true, false} {
		for y := range n {
			run := 1
			for x := 1; x <= n; x++ {
				if x < n && at(x, y, h) == at(x-1, y, h) {
					run++
					continue
				}
				if run >= 5 {
					p += 3 + run - 5
				}
				run = 1
			}
			for x := 0; x+11 <= n; x++ {
				fwd, rev := true, true
				for k := 0; k < 11; k++ {
					m := at(x+k, y, h)
					fwd = fwd && m == finder[k]
					rev = rev && m == finder[10-k]
				}
				if fwd {
					p += 40
				}
				if rev {
					p += 40
				}
			}
		}
	}
	dark := 0
	for y := range n {
		for x := range n {
			if c.modules[y][x] {
				dark++
			}
			if x+1 < n && y+1 < n {
				m := c.modules[y][x]
				if c.modules[y][x+1] == m && c.modules[y+1][x] == m && c.modules[y+1][x+1] == m {
					p += 3
				}
			}
		}
	}
	total := n * n
	k := (absInt(dark*20-total*10)+total-1)/total - 1
	return p + max(k, 0)*10
}

// absInt renvoie la valeur absolue de x.
func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// SVG rend le code en SVG (zone de silence de 4 modules ; un seul chemin, un rectangle par
// suite de modules sombres d'une ligne).
func (c *Code) SVG() string {
	const quiet = 4
	n := c.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, n, n)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n, n)
	for y := range c.Size {
		for x := 0; x < c.Size; {
			if !c.modules[y][x] {
				x++
				continue
			}
			start := x
			for x < c.Size && c.modules[y][x] {
				x++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", start+quiet, y+quiet, x-start, x-start)
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

// DataURI encode text et renvoie l'image SVG en URI data: (attribut src d'une balise img).
func DataURI(text string) (string, error) {
	c, err := Encode([]byte(text))
	if err != nil {
		return "", err
	}
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(c.SVG())), nil
}
