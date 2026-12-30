package databases

import (
	"context"
	"errors"
	"testing"
	"time"

	"w3panel/internal/sitelock"
)

// ARC2-043 : modifier ou supprimer un utilisateur SQL attend le verrou du site, comme sa création.
func TestTakesSiteLock(t *testing.T) {
	s, fa, _ := setup(t)
	old := sitelock.Dir
	sitelock.Dir = t.TempDir()
	t.Cleanup(func() { sitelock.Dir = old })
	unlock, err := sitelock.Lock(ctx, "s", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	for name, op := range map[string]func(context.Context) error{
		"EditUser": func(c context.Context) error {
			_, err := s.EditUser(c, 1, "shopuser", "secret123456", "rw")
			return err
		},
		"DeleteUser": func(c context.Context) error { return s.DeleteUser(c, 1, "shopuser") },
	} {
		c, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
		if err := op(c); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s n'attend pas le verrou du site : %v", name, err)
		}
		cancel()
	}
	if len(fa.ops) != 0 {
		t.Fatalf("serveur SQL modifié sans le verrou : %v", fa.ops)
	}
}
