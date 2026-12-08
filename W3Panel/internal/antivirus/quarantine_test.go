package antivirus

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/rootop"
	"w3panel/internal/site"
	"w3panel/internal/system"
)

const qid = "0123456789abcdef0123456789abcdef"

// quarantineFixture : site « a.test » (compte ua) et réponses de w3panel-root par opération.
type quarantineFixture struct {
	*scanFixture
	q     *Quarantine
	site  *site.Site
	codes map[string]int // code de sortie par nom de commande (0 : succès)
	purge string
}

func newQuarantineFixture(t *testing.T) *quarantineFixture {
	f := &quarantineFixture{scanFixture: newScanFixture(t), codes: map[string]int{}}
	id := f.addSite(t, "a.test", "ua")
	f.site = &site.Site{ID: id, DomainName: "a.test", User: "ua"}
	scan := f.run.fn
	f.run.fn = func(c system.Cmd) (system.Result, error) {
		if c.Program != system.ProgRoot {
			return scan(c)
		}
		if code := f.codes[c.Name]; code != 0 {
			return system.Result{Code: code}, &system.Error{Name: c.Name, Code: code}
		}
		switch c.Name {
		case "antivirus quarantine":
			return system.Result{Stdout: []byte(`{"id":"` + qid + `","sha256":"abc","size":3}` + "\n")}, nil
		case "antivirus purge":
			return system.Result{Stdout: []byte(f.purge)}, nil
		}
		return system.Result{}, nil
	}
	f.q = &Quarantine{DB: f.db, Run: f.run, Now: func() time.Time { return f.clock }}
	return f
}

func (f *quarantineFixture) addFinding(t *testing.T, path, sig, status string) int64 {
	t.Helper()
	res, err := f.db.Exec(`INSERT INTO antivirus_finding (site_id, path, signature, status, first_seen_at, last_seen_at, updated_at) VALUES (?, ?, ?, ?, '2026-11-23 01:30:00', '2026-11-23 01:30:00', '2026-11-23 01:30:00')`,
		f.site.ID, path, sig, status)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func (f *quarantineFixture) state(t *testing.T, id int64) string {
	t.Helper()
	var st, q string
	f.db.QueryRow(`SELECT status, COALESCE(quarantine_id, '') FROM antivirus_finding WHERE id = ?`, id).Scan(&st, &q)
	return strings.TrimSpace(st + " " + q)
}

// Mise en quarantaine : commande root avec le compte et le chemin relatif seulement ; toutes les
// détections ouvertes du fichier suivent ; restauration puis plus de signalement pour cette
// signature ; une détection n'est traitée qu'une fois.
func TestQuarantineRestoreFlow(t *testing.T) {
	f := newQuarantineFixture(t)
	a := f.addFinding(t, "htdocs/a.test/up/x.php", "Php.Webshell-1", FindingDetected)
	b := f.addFinding(t, "htdocs/a.test/up/x.php", "Php.Other-2", FindingDetected)
	c := f.addFinding(t, "htdocs/a.test/autre.php", "Php.Webshell-1", FindingDetected)

	got, err := f.q.Handle(ctx, f.site, a, ActionQuarantine)
	if err != nil || got.Path != "htdocs/a.test/up/x.php" {
		t.Fatalf("quarantine : %+v %v", got, err)
	}
	call := f.run.calls[len(f.run.calls)-1]
	if call.Program != system.ProgRoot || call.As != system.AsRoot || !slices.Equal(call.Args, []string{"antivirus", "quarantine", "ua", "htdocs/a.test/up/x.php"}) {
		t.Fatalf("commande : %+v", call)
	}
	if f.state(t, a) != "quarantined "+qid || f.state(t, b) != "quarantined "+qid || f.state(t, c) != "detected" {
		t.Fatalf("états : %q %q %q", f.state(t, a), f.state(t, b), f.state(t, c))
	}
	if _, err := f.q.Handle(ctx, f.site, a, ActionQuarantine); !errors.Is(err, ErrFindingHandled) {
		t.Errorf("seconde mise en quarantaine : %v", err)
	}
	if _, err := f.q.Handle(ctx, f.site, a, ActionIgnore); !errors.Is(err, ErrFindingHandled) {
		t.Errorf("ignorer une détection en quarantaine : %v", err)
	}

	if _, err := f.q.Handle(ctx, f.site, b, ActionRestore); err != nil {
		t.Fatal(err)
	}
	call = f.run.calls[len(f.run.calls)-1]
	if !slices.Equal(call.Args, []string{"antivirus", "restore", "ua", qid}) {
		t.Fatalf("commande : %+v", call)
	}
	if f.state(t, a) != "restored" || f.state(t, b) != "restored" {
		t.Fatalf("états après restauration : %q %q", f.state(t, a), f.state(t, b))
	}
	if _, err := f.q.Handle(ctx, f.site, a, ActionDelete); !errors.Is(err, ErrFindingHandled) {
		t.Errorf("suppression d'un fichier restauré : %v", err)
	}

	// Analyse suivante : le fichier restauré n'est plus signalé pour ses signatures ; l'autre
	// fichier l'est toujours ; un fichier ignoré non plus.
	if _, err := f.q.Handle(ctx, f.site, c, ActionIgnore); err != nil || f.state(t, c) != "ignored" {
		t.Fatalf("ignorer : %v %q", err, f.state(t, c))
	}
	old := f.clock.Add(-48 * time.Hour)
	f.listing["ua"] = entry(old, old, 3, "/home/ua/htdocs/a.test/up/x.php") + entry(old, old, 3, "/home/ua/htdocs/a.test/autre.php") + entry(old, old, 3, "/home/ua/htdocs/a.test/new.php")
	f.scanOut["ua"] = "/home/ua/htdocs/a.test/up/x.php: Php.Webshell-1 FOUND\n/home/ua/htdocs/a.test/autre.php: Php.Webshell-1 FOUND\n"
	if sum, err := f.sc.Scan(ctx, f.svc, Options{Full: true}); err != nil || sum.Infected != 0 {
		t.Fatalf("analyse : %+v %v", sum, err)
	}
	if notifications(t, f.db, "Malware detected on a.test") != 0 || len(f.findings(t, f.site.ID)) != 3 {
		t.Errorf("fichiers jugés sains signalés : %v", f.findings(t, f.site.ID))
	}
	if rows := f.scanRows(t, f.site.ID); len(rows) != 1 || !strings.HasPrefix(rows[0], "full clean 3/0/0") {
		t.Errorf("analyse : %v", rows)
	}
	// Nouvelle signature sur le fichier restauré : signalée.
	f.scanOut["ua"] = "/home/ua/htdocs/a.test/up/x.php: Php.Nouvelle-3 FOUND\n"
	if sum, _ := f.sc.Scan(ctx, f.svc, Options{Full: true}); sum.Infected != 1 {
		t.Errorf("nouvelle signature : %+v", sum)
	}
}

// Refus de w3panel-root traduits ; rien ne change en base.
func TestQuarantineRootRefusals(t *testing.T) {
	f := newQuarantineFixture(t)
	a := f.addFinding(t, "htdocs/a.test/x.php", "Sig", FindingDetected)
	for code, want := range map[int]error{rootop.CodeAVMissing: ErrFileMissing, rootop.CodeAVChanged: ErrFileChanged} {
		f.codes["antivirus quarantine"] = code
		if _, err := f.q.Handle(ctx, f.site, a, ActionQuarantine); !errors.Is(err, want) || f.state(t, a) != "detected" {
			t.Errorf("code %d : %v, %q", code, err, f.state(t, a))
		}
	}
	f.codes["antivirus quarantine"] = rootop.CodeRefused
	if _, err := f.q.Handle(ctx, f.site, a, ActionQuarantine); err == nil || f.state(t, a) != "detected" {
		t.Errorf("refus : %v", err)
	}
	delete(f.codes, "antivirus quarantine")
	f.q.Handle(ctx, f.site, a, ActionQuarantine)

	f.codes["antivirus restore"] = rootop.CodeAVExists
	if _, err := f.q.Handle(ctx, f.site, a, ActionRestore); !errors.Is(err, ErrRestoreExists) || f.state(t, a) != "quarantined "+qid {
		t.Errorf("restauration sur un fichier présent : %v %q", err, f.state(t, a))
	}
	f.codes["antivirus restore"] = rootop.CodeAVMissing
	if _, err := f.q.Handle(ctx, f.site, a, ActionRestore); !errors.Is(err, ErrRestoreMissing) || f.state(t, a) != "quarantined "+qid {
		t.Errorf("restauration impossible : %v %q", err, f.state(t, a))
	}
	// Suppression d'une copie déjà vidée : la détection le dit.
	f.codes["antivirus delete"] = rootop.CodeAVMissing
	if _, err := f.q.Handle(ctx, f.site, a, ActionDelete); err != nil || f.state(t, a) != "deleted" {
		t.Errorf("suppression d'une copie absente : %v %q", err, f.state(t, a))
	}
	// Détection d'un autre site, action inconnue.
	other := f.addSite(t, "b.test", "ub")
	if _, err := f.q.Handle(ctx, &site.Site{ID: other, User: "ub"}, a, ActionIgnore); !errors.Is(err, ErrFindingNotFound) {
		t.Errorf("détection d'un autre site : %v", err)
	}
	b := f.addFinding(t, "htdocs/a.test/y.php", "Sig", FindingDetected)
	if _, err := f.q.Handle(ctx, f.site, b, "unlink"); err == nil || f.state(t, b) != "detected" {
		t.Errorf("action inconnue : %v", err)
	}
}

// Vidage : les copies retirées par root passent à « deleted », seulement pour le compte du site
// qui les avait.
func TestQuarantinePurge(t *testing.T) {
	f := newQuarantineFixture(t)
	a := f.addFinding(t, "tmp/a.php", "Sig", FindingDetected)
	f.q.Handle(ctx, f.site, a, ActionQuarantine)
	f.purge = "autre " + qid + "\n"
	if n, err := f.q.Purge(ctx); err != nil || n != 1 || f.state(t, a) != "quarantined "+qid {
		t.Fatalf("purge d'un autre compte : %d %v %q", n, err, f.state(t, a))
	}
	f.purge = "ancien ffffffffffffffffffffffffffffffff\nua " + qid + "\n"
	if n, err := f.q.Purge(ctx); err != nil || n != 2 || f.state(t, a) != "deleted" {
		t.Fatalf("purge : %d %v %q", n, err, f.state(t, a))
	}
}

// Commandes : compte et chemin ou identifiant contrôlés avant l'appel.
func TestQuarantineCommandsChecked(t *testing.T) {
	for _, bad := range [][2]string{{"root", "htdocs/x"}, {"ua", "/etc/passwd"}, {"ua", "htdocs/../../etc"}, {"ua", "logs/x"}, {"ua", "htdocs/a\nb"}} {
		if _, err := system.AntivirusQuarantine(bad[0], bad[1]); err == nil {
			t.Errorf("quarantine %q accepté", bad)
		}
	}
	for _, bad := range []string{"", "../x", strings.Repeat("A", 32), qid + "0"} {
		if _, err := system.AntivirusRestore("ua", bad); err == nil {
			t.Errorf("restore %q accepté", bad)
		}
	}
	if _, err := system.AntivirusDelete("root", qid); err == nil {
		t.Error("delete root accepté")
	}
}
