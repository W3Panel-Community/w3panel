package cli

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api/apikey"
	"w3panel/internal/store"
)

// user:delete passe par account.DeleteUser (G-211, AG-62) : la CLI supprimait le dernier
// administrateur actif et laissait ses clés d'API actives. Base de l'API absente (API jamais
// démarrée) : suppression sans message sur les clés.
func TestUserDeleteKeepsLastAdminAndRevokesKeys(t *testing.T) {
	h := newHarness(t)
	h.apiDB = filepath.Join(t.TempDir(), "absente.sq3")
	add := func(name string) {
		t.Helper()
		if code, out, _ := h.run("root", "", false, "user:add", "--userName="+name, "--email="+name+"@x.io", "--firstName=Ann", "--lastName=Bee", "--password=secret123", "--role=admin"); code != 0 {
			t.Fatalf("user:add %s : %d %q", name, code, out)
		}
	}
	add("ada")
	if code, out, _ := h.run("root", "", false, "user:delete", "--userName=ada", "--force"); code != 1 || out != account.MsgLastAdmin+"\n" {
		t.Fatalf("dernier administrateur supprimé : %d %q", code, out)
	}
	add("zoe")
	if code, out, _ := h.run("root", "", false, "user:delete", "--userName=zoe", "--force"); code != 0 || out != "User zoe has been deleted.\n" {
		t.Fatalf("sans base de l'API : %d %q", code, out)
	}

	// Base de l'API présente : clé d'ada révoquée, celle d'un autre compte gardée.
	h.apiDB = filepath.Join(t.TempDir(), "api.sq3")
	adb, err := store.Open(ctx, store.Options{Path: h.apiDB, Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer adb.Close()
	if err := apikey.Migrate(ctx, adb); err != nil {
		t.Fatal(err)
	}
	ada, err := account.Repo{DB: h.db}.ByUserName(ctx, "ada")
	if err != nil || ada == nil {
		t.Fatal(ada, err)
	}
	keys := &apikey.Store{DB: adb}
	lo := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	if _, _, err := keys.CreateForUserID(ctx, "ada-key", "", ada.ID, "ada", []string{apikey.ScopeSitesRead}, lo, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := keys.CreateForUserID(ctx, "other-key", "", ada.ID+100, "other", []string{apikey.ScopeSitesRead}, lo, nil); err != nil {
		t.Fatal(err)
	}
	add("max")
	code, out, _ := h.run("root", "", false, "user:delete", "--userName=ada", "--force")
	if code != 0 || out != "User ada has been deleted.\n1 API key(s) of the user revoked.\n" {
		t.Fatalf("suppression avec clés : %d %q", code, out)
	}
	// G-428 : la clé du compte supprimé est effacée ; celle de l'autre compte reste.
	var left string
	adb.QueryRow(`SELECT group_concat(name) FROM api_key`).Scan(&left)
	if left != "other-key" {
		t.Fatalf("clés restantes : %q", left)
	}
	var events int
	h.db.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'API_KEY_REVOKE'`).Scan(&events)
	if events != 1 {
		t.Fatalf("événement API_KEY_REVOKE : %d", events)
	}
}
