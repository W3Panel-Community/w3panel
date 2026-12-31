package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Priorité devant chaque ligne, en texte et en JSON ; un message qui imite un niveau n'y change rien.
func TestJournalPriorities(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		var b bytes.Buffer
		log := Log{Level: "debug", Format: format}.Logger(journalWriter{&b})
		log.Error("a\nb")
		log.Warn("b")
		log.Info("x level=ERROR", "level", "ERROR")
		log.Debug("d")
		var got []string
		for _, l := range strings.Split(strings.TrimSpace(b.String()), "\n") {
			got = append(got, l[:3])
		}
		if strings.Join(got, "") != "<3><4><6><7>" {
			t.Errorf("%s : %v\n%s", format, got, b.String())
		}
	}
}

// Seulement quand la sortie est celle de journald.
func TestForJournal(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JOURNAL_STREAM", fmt.Sprintf("%d:%d", st.Dev, st.Ino))
	if _, ok := forJournal(f).(journalWriter); !ok {
		t.Error("sortie de journald non reconnue")
	}
	if _, ok := forJournal(&bytes.Buffer{}).(journalWriter); ok {
		t.Error("tampon pris pour journald")
	}
	t.Setenv("JOURNAL_STREAM", "1:1") // hérité d'un service
	if _, ok := forJournal(f).(journalWriter); ok {
		t.Error("autre sortie prise pour journald")
	}
}
