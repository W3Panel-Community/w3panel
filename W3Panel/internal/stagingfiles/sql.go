package stagingfiles

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Clause DEFINER d'un export MySQL ou MariaDB (vues, déclencheurs). Elle nomme l'utilisateur SQL de
// la production : l'import du Staging la refuserait (erreur 1227), et la vue ou le déclencheur
// manquerait. Retirée, l'objet appartient à l'utilisateur SQL qui importe. Seul le début d'une
// ligne est regardé : dans les données, un saut de ligne est toujours écrit « \n ».
var (
	viewDefinerRe    = regexp.MustCompile("^/\\*!50013 DEFINER=`[^`]*`@`[^`]*` ")
	triggerDefinerRe = regexp.MustCompile("^/\\*!50003 CREATE\\*/ /\\*!50017 DEFINER=`[^`]*`@`[^`]*`\\*/ ")
)

// StripDefiners réécrit le dump compressé src en dst, dans le dossier de travail, sans clause
// DEFINER.
func StripDefiners(home, src, dst string) error {
	for _, n := range []string{src, dst} {
		if n != filepath.Base(n) || !strings.HasSuffix(n, ".sql.gz") || strings.HasPrefix(n, ".") {
			return fmt.Errorf("invalid dump name %q", n)
		}
	}
	work := WorkDir(home)
	in, err := os.OpenFile(filepath.Join(work, src), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	zr, err := gzip.NewReader(in)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(filepath.Join(work, dst), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	zw, _ := gzip.NewWriterLevel(out, gzip.BestSpeed)
	return errors.Join(StripDefinersStream(zr, zw), zw.Close(), out.Close())
}

// StripDefinersStream copie un dump de r dans w sans clause DEFINER (aussi pour l'import depuis la
// page des bases, G-464).
func StripDefinersStream(r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64<<10)
	start := true // le morceau lu commence une ligne
	for {
		line, err := br.ReadSlice('\n')
		if start {
			if m := viewDefinerRe.Find(line); m != nil {
				line = append([]byte("/*!50013 "), line[len(m):]...)
			} else if m := triggerDefinerRe.Find(line); m != nil {
				line = append([]byte("/*!50003 CREATE*/ "), line[len(m):]...)
			}
		}
		if _, werr := w.Write(line); werr != nil {
			return werr
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			start = false
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		default:
			start = true
		}
	}
}
