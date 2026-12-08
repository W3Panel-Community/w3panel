package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/siteusers"
)

// site:ftp-account:* (G-247, lot 2) : les règles sont essayées dans internal/siteusers ; ici, les
// sorties, le profil root, les messages de refus et le journal.
func TestFTPAccountCommands(t *testing.T) {
	w := newWebAccessHarness(t)
	w.h.db.Exec(`INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp) SELECT id, 1, 1, 'ftps' FROM site`)
	st, _ := site.Repo{DB: w.h.db}.ByDomain(ctx, "a.test")
	siteusers.RecordLogin(ctx, w.h.db, st.ID, siteusers.LoginInput{FTPPassword: "Mot-de-passe-principal-1"}, "2026-11-25 00:00:00")
	exec := func(caller string, args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: w.h.db, Caller: caller, Now: func() time.Time { return w.h.now }, Registry: Registry(),
			AppName: "W3Panel CLI", WebAccess: w.svc, Ops: &siteops.Ops{DB: w.h.db, Run: w.run}}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	if code, out := exec("wpanel", "site:ftp-account:list", "--domainName=a.test"); code != 1 || !strings.Contains(out, `Command "site:ftp-account:list" is not defined.`) {
		t.Fatalf("profil wpanel : %d %q", code, out)
	}
	code, out := exec("root", "site:ftp-account:add", "--domainName=a.test", "--name=graphiste", "--directory=medias", "--password=Mot-de-passe-graphiste-2")
	if code != 0 || !strings.Contains(out, "FTPS account example.graphiste has been added, in /home/example/htdocs/a.test/medias.") {
		t.Fatalf("ajout : %d %q", code, out)
	}
	code, out = exec("root", "site:ftp-account:list", "--domainName=a.test")
	if code != 0 || !strings.Contains(out, "example.ftp /home/example ") || !strings.Contains(out, " (main account)\n") ||
		!strings.Contains(out, "example.graphiste /home/example/htdocs/a.test/medias ") || !strings.Contains(out, "2 of 20 FTPS account(s).") {
		t.Fatalf("liste : %d\n%s", code, out)
	}
	// Refus : messages par champ, code 1.
	code, out = exec("root", "site:ftp-account:add", "--domainName=a.test", "--name=ftp", "--directory=/home/example/logs", "--password=Mot-de-passe-graphiste-2")
	for _, want := range []string{"directory: Choose a folder inside the web root of the site (htdocs/a.test).", "name: " + siteusers.MsgFTPAccountReserved, "password: " + siteusers.MsgFTPPasswordReused} {
		if code != 1 || !strings.Contains(out, want) {
			t.Errorf("refus, absent : %q\n%s", want, out)
		}
	}
	if code, out := exec("root", "site:ftp-account:password", "--domainName=a.test", "--name=graphiste", "--password=Nouveau-mot-de-passe-5"); code != 0 || !strings.Contains(out, "its open sessions were closed") {
		t.Fatalf("mot de passe : %d %q", code, out)
	}
	if code, out := exec("root", "site:ftp-account:directory", "--domainName=a.test", "--name=graphiste", "--directory=medias/2026"); code != 0 || !strings.Contains(out, "example.graphiste now uses /home/example/htdocs/a.test/medias/2026") {
		t.Fatalf("dossier : %d %q", code, out)
	}
	if code, out := exec("root", "site:ftp-account:delete", "--domainName=a.test", "--name=ftp"); code != 1 || !strings.Contains(out, siteusers.MsgFTPAccountMain) {
		t.Fatalf("suppression du principal : %d %q", code, out)
	}
	if code, out := exec("root", "site:ftp-account:delete", "--domainName=a.test", "--name=graphiste"); code != 0 || !strings.Contains(out, "FTPS account example.graphiste has been deleted") {
		t.Fatalf("suppression : %d %q", code, out)
	}
	if code, out := exec("root", "site:ftp-account:delete", "--domainName=nope.test", "--name=graphiste"); code != 1 || !strings.Contains(out, `Site "nope.test" does not exist.`) {
		t.Fatalf("site inconnu : %d %q", code, out)
	}
	// Journal : un événement par changement, jamais de mot de passe.
	rows, _ := w.h.db.Query(`SELECT event_name || ' ' || event_data FROM event WHERE event_name LIKE 'SITE_FTP_ACCOUNT_%' ORDER BY id`)
	var events []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		events = append(events, s)
	}
	rows.Close()
	got := strings.Join(events, "\n")
	for _, want := range []string{"SITE_FTP_ACCOUNT_ADD", "SITE_FTP_ACCOUNT_PASSWORD", "SITE_FTP_ACCOUNT_DIRECTORY", "SITE_FTP_ACCOUNT_DELETE", `"ftpUser":"example.graphiste"`} {
		if !strings.Contains(got, want) {
			t.Errorf("journal sans %q :\n%s", want, got)
		}
	}
	if len(events) != 4 || strings.Contains(got, "Mot-de-passe") || strings.Contains(got, "Nouveau-mot") {
		t.Fatalf("journal :\n%s", got)
	}
}

// G-263 (LP-AUDIT-164) : --password-stdin lit le mot de passe sur l'entrée standard (première
// ligne, fin de ligne retirée) ; les deux options ensemble, aucune, ou une entrée vide : refus.
func TestFTPAccountPasswordStdin(t *testing.T) {
	w := newWebAccessHarness(t)
	w.h.db.Exec(`INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp) SELECT id, 1, 1, 'ftps' FROM site`)
	st, _ := site.Repo{DB: w.h.db}.ByDomain(ctx, "a.test")
	siteusers.RecordLogin(ctx, w.h.db, st.ID, siteusers.LoginInput{FTPPassword: "Mot-de-passe-principal-1"}, "2026-11-25 00:00:00")
	exec := func(stdin string, args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(stdin), DB: w.h.db, Caller: "root", Now: func() time.Time { return w.h.now }, Registry: Registry(),
			AppName: "W3Panel CLI", WebAccess: w.svc, Ops: &siteops.Ops{DB: w.h.db, Run: w.run}}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	if code, out := exec("Mot-de-passe-graphiste-2\r\n", "site:ftp-account:add", "--domainName=a.test", "--name=graphiste", "--directory=medias", "--password-stdin"); code != 0 {
		t.Fatalf("ajout : %d %q", code, out)
	}
	var hash string
	w.h.db.QueryRow(`SELECT password_hash FROM w3panel_ftp_account WHERE name = 'graphiste'`).Scan(&hash)
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte("Mot-de-passe-graphiste-2")) != nil {
		t.Fatal("mot de passe lu sur l'entrée standard pas enregistré tel quel")
	}
	if code, out := exec("Nouveau-mot-de-passe-5\n", "site:ftp-account:password", "--domainName=a.test", "--name=graphiste", "--password-stdin"); code != 0 {
		t.Fatalf("changement : %d %q", code, out)
	}
	for name, c := range map[string]struct {
		stdin string
		args  []string
		want  string
	}{
		"les deux":      {"x\n", []string{"--password=Autre-mot-de-passe-9", "--password-stdin"}, "not both"},
		"aucune":        {"", nil, "The password is required"},
		"entrée vide":   {"\n", []string{"--password-stdin"}, "No password on the standard input."},
		"entrée fermée": {"", []string{"--password-stdin"}, "No password on the standard input."},
	} {
		args := append([]string{"site:ftp-account:password", "--domainName=a.test", "--name=graphiste"}, c.args...)
		if code, out := exec(c.stdin, args...); code != 1 || !strings.Contains(out, c.want) {
			t.Errorf("%s : %d %q", name, code, out)
		}
	}
}
