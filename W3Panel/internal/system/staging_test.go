package system

import (
	"bytes"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Copie vers un Staging (G-451) : chaque commande tourne sous le compte de son site, jamais en
// root ; les mots de passe de la demande passent par l'entrée standard.
func TestStagingCommands(t *testing.T) {
	var out bytes.Buffer
	in := strings.NewReader("archive")
	cmd := func(c Cmd, err error) Cmd {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	e := &Exec{Sudo: "/usr/bin/sudo", UserPrograms: UserPrograms(), RootPrograms: RootPrograms(), lookupUID: func(string) (int, error) { return 1001, nil }}
	for _, tc := range []struct {
		c    Cmd
		args string
	}{
		{cmd(StagingScan("example", []byte("mdp"))), "staging-scan example"},
		{cmd(StagingPack("example", []byte("mdp"), &out)), "staging-pack example"},
		{cmd(StagingUnpack("staging-example", "staging.example.com", in)), "staging-unpack staging-example staging.example.com"},
		{cmd(StagingSwap("staging-example", "staging.example.com", "public")), "staging-swap staging-example staging.example.com public"},
		{cmd(StagingSwap("staging-example", "staging.example.com", "")), "staging-swap staging-example staging.example.com"},
		{cmd(StagingRollback("staging-example", "staging.example.com")), "staging-rollback staging-example staging.example.com"},
		{cmd(StagingSQL("staging-example", "a.sql.gz", "b.sql.gz")), "staging-sql staging-example a.sql.gz b.sql.gz"},
	} {
		if got := strings.Join(tc.c.Args, " "); got != tc.args || tc.c.As != tc.c.Args[1] || tc.c.Program != ProgRestoreFiles || tc.c.Timeout <= 0 || RootPrograms()[tc.c.Program] {
			t.Errorf("%+v", tc.c)
		}
		if err := e.validate(tc.c); err != nil {
			t.Errorf("%s : %v", tc.args, err)
		}
	}
	for _, bad := range []struct{ user, folder string }{{"root", "x"}, {"", "x"}, {"a;b", "x"}, {"example", ""}, {"example", "-x"}, {"example", "a\nb"}, {"wpanel", "x"}} {
		if _, err := StagingUnpack(bad.user, bad.folder, in); err == nil {
			t.Errorf("accepté : %+v", bad)
		}
	}
}

// Cmd.Input : entrée lue en flux, reliée à la sortie d'une autre commande par un tube ; l'arrêt
// de la lecture termine l'écriture.
func TestInputStream(t *testing.T) {
	e := direct()
	res, err := e.Run(ctx, Cmd{Name: "cat", Program: "/usr/bin/cat", Input: strings.NewReader("flux"), Timeout: time.Second})
	if err != nil || string(res.Stdout) != "flux" {
		t.Fatalf("%q %v", res.Stdout, err)
	}
	pipe := func(read Cmd) (Result, error, error) {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := e.Run(ctx, Cmd{Name: "écriture", Program: "/usr/bin/head", Args: []string{"-c", "3000000", "/dev/zero"}, Output: w, Timeout: 20 * time.Second})
			w.Close()
			done <- err
		}()
		read.Input, read.Timeout, read.MaxOutput = r, 20*time.Second, 4<<20
		res, rerr := e.Run(ctx, read)
		r.Close()
		select {
		case werr := <-done:
			return res, rerr, werr
		case <-time.After(15 * time.Second):
			t.Fatal("écriture bloquée")
		}
		return res, nil, nil
	}
	if res, rerr, werr := pipe(Cmd{Name: "cat", Program: "/usr/bin/cat"}); rerr != nil || werr != nil || len(res.Stdout) != 3000000 || slices.ContainsFunc(res.Stdout, func(b byte) bool { return b != 0 }) {
		t.Fatalf("%d octets, %v, %v", len(res.Stdout), rerr, werr)
	}
	if _, rerr, werr := pipe(Cmd{Name: "head", Program: "/usr/bin/head", Args: []string{"-c", "10"}}); rerr != nil || werr == nil || errors.Is(werr, io.EOF) {
		t.Fatalf("lecture arrêtée : %v, %v", rerr, werr)
	}
}
