package config

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"syscall"
)

// journalWriter met devant chaque ligne sa priorité (« <3> »), que journald retire et garde comme
// niveau : « journalctl -p err -u w3panel » trouve alors les erreurs du panneau. Sans cela, tout ce
// qu'écrit un service est au niveau info.
//
// slog écrit une ligne par appel, avec le niveau en deuxième position, avant tout texte libre.
type journalWriter struct{ w io.Writer }

var journalPriorities = []struct{ level, prefix string }{{"ERROR", "<3>"}, {"WARN", "<4>"}, {"DEBUG", "<7>"}}

func (j journalWriter) Write(p []byte) (int, error) {
	// Première occurrence seulement : la suite est le message, qui peut imiter un niveau.
	key := []byte(" level=")
	if bytes.HasPrefix(p, []byte("{")) {
		key = []byte(`"level":"`)
	}
	_, level, _ := bytes.Cut(p, key)
	prefix := "<6>"
	for _, x := range journalPriorities {
		if bytes.HasPrefix(level, []byte(x.level)) {
			prefix = x.prefix
		}
	}
	if _, err := j.w.Write(append([]byte(prefix), p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// forJournal rend w, avec les priorités si c'est la sortie que systemd relie à journald
// (JOURNAL_STREAM : périphérique et inode de cette sortie). Une commande lancée par un service
// hérite de la variable, pas de la sortie : elle n'est pas concernée.
func forJournal(w io.Writer) io.Writer {
	f, ok := w.(*os.File)
	if !ok {
		return w
	}
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil || os.Getenv("JOURNAL_STREAM") != fmt.Sprintf("%d:%d", st.Dev, st.Ino) {
		return w
	}
	return journalWriter{w}
}
