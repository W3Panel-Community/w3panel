package siteusers

import (
	"errors"
	"testing"

	"w3panel/internal/site"
)

// List et Find (API /sites/{site}/accounts) : comptes des trois types d'un site, par nom ; un
// nom désigne un seul compte, jamais celui d'un autre site.
func TestListAndFind(t *testing.T) {
	f := setup(t)
	key := edKey(t)
	create := func(kind string, st *site.Site, in Input) {
		t.Helper()
		if v, err := f.svc.Create(ctx, kind, st, in); err != nil || len(v) > 0 {
			t.Fatalf("%s %s : %v %v", kind, in.UserName, v, err)
		}
	}
	other, _ := site.Repo{DB: f.db}.ByDomain(ctx, "other.org")
	create(SSH, f.site, Input{UserName: "zoe-ssh", Password: "Un-mot-de-passe-long", SSHKeys: key + "\n" + key})
	create(SFTP, f.site, Input{UserName: "bob-sftp", SSHKeys: key})
	create(FTP, f.site, Input{UserName: "ann-ftp", Password: "Un-mot-de-passe-long", HomeDirectory: "/home/example/htdocs/media"})
	create(FTP, other, Input{UserName: "eve-ftp", Password: "Un-mot-de-passe-long", HomeDirectory: "/home/other/htdocs"})

	list, err := f.svc.List(ctx, f.site)
	if err != nil || len(list) != 3 {
		t.Fatalf("%+v %v", list, err)
	}
	ann, bob, zoe := list[0], list[1], list[2]
	if ann.Kind != FTP || ann.UserName != "ann-ftp" || ann.HomeDirectory != "/home/example/htdocs/media/" || !ann.PasswordSet || ann.SSHKeys != "" || ann.CreatedAt.IsZero() || ann.SiteID != f.site.ID {
		t.Fatalf("ftp : %+v", ann)
	}
	if bob.Kind != SFTP || bob.UserName != "bob-sftp" || bob.PasswordSet || bob.SSHKeys != key || bob.HomeDirectory != "" {
		t.Fatalf("sftp : %+v", bob)
	}
	if zoe.Kind != SSH || zoe.UserName != "zoe-ssh" || !zoe.PasswordSet || zoe.SSHKeys != key+"\n"+key {
		t.Fatalf("ssh : %+v", zoe)
	}
	if l, err := f.svc.List(ctx, other); err != nil || len(l) != 1 || l[0].UserName != "eve-ftp" {
		t.Fatalf("autre site : %+v %v", l, err)
	}
	// Find : par le nom seul, quel que soit le type ; le compte lu sert tel quel à Update et Delete.
	a, err := f.svc.Find(ctx, f.site, "bob-sftp")
	if err != nil || a.Kind != SFTP || a.ID == 0 {
		t.Fatalf("%+v %v", a, err)
	}
	if got, err := f.svc.Get(ctx, SFTP, f.site, "bob-sftp"); err != nil || got.ID != a.ID || got.SSHKeys != a.SSHKeys {
		t.Fatalf("Find et Get diffèrent : %+v %+v %v", a.Account, got, err)
	}
	// Compte d'un autre site, compte inconnu : même erreur.
	for _, name := range []string{"eve-ftp", "personne", ""} {
		if _, err := f.svc.Find(ctx, f.site, name); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q : %v", name, err)
		}
	}
	if l, err := f.svc.List(ctx, &site.Site{ID: 999}); err != nil || l == nil || len(l) != 0 {
		t.Fatalf("site sans compte : %+v %v", l, err)
	}
}
