package siteusers

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// LP-AUDIT-146 : au plus 5 changements de mot de passe par minute et par site, refusés avant
// toute comparaison bcrypt, pour le compte du site (SSH/SFTP, FTPS principal) comme pour les
// autres comptes FTPS ; un autre site n'est pas touché ; la minute passée, de nouveau permis.
// Sans limite active (wpanelctl, tests), rien n'est refusé.
func TestPasswordChangesLimitedPerSite(t *testing.T) {
	f := setup(t)
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	f.svc.Now = func() time.Time { return now }
	old := SetPasswordLimiter(NewPasswordLimiter(PasswordChecksPerMinute, time.Minute))
	defer SetPasswordLimiter(old)
	RecordLogin(ctx, f.db, f.site.ID, LoginInput{}, "2026-11-25 00:00:00")
	pw := func(i int) string { return "Mot-de-passe-FTPS-" + strings.Repeat("x", i+1) }
	for i := range PasswordChecksPerMinute - 1 {
		if v, err := f.svc.SaveFTPPassword(ctx, f.site, pw(i)); err != nil || len(v) > 0 {
			t.Fatalf("changement %d : %v %v", i+1, v, err)
		}
	}
	if v, err := f.svc.CreateFTPAccount(ctx, f.site, FTPAccountInput{Name: "photos", Password: "Mot-de-passe-photos-33"}); err != nil || len(v) > 0 {
		t.Fatalf("5e changement : %v %v", v, err)
	}
	if v, _ := f.svc.SaveFTPPassword(ctx, f.site, pw(10)); strings.Join(v["ftpPassword"], "") != MsgPasswordRateLimited {
		t.Fatalf("6e changement (FTPS principal) : %v", v)
	}
	if v, _ := f.svc.SetFTPAccountPassword(ctx, f.site, "photos", "Mot-de-passe-photos-44"); strings.Join(v["password"], "") != MsgPasswordRateLimited {
		t.Fatalf("6e changement (autre compte) : %v", v)
	}
	if v, _ := f.svc.SaveSiteLogin(ctx, f.site, LoginInput{Password: "Mot-de-passe-SSH-long-1"}); strings.Join(v["password"], "") != MsgPasswordRateLimited {
		t.Fatalf("6e changement (SSH/SFTP) : %v", v)
	}
	// Un autre site garde sa propre limite.
	if l := passwordLimit.l; !l.allow("autre", now) {
		t.Fatal("autre site limité")
	}
	now = now.Add(time.Minute)
	if v, err := f.svc.SaveFTPPassword(ctx, f.site, pw(11)); err != nil || len(v) > 0 {
		t.Fatalf("minute suivante : %v %v", v, err)
	}
	SetPasswordLimiter(nil)
	for i := range PasswordChecksPerMinute + 1 {
		if v, err := f.svc.SaveFTPPassword(ctx, f.site, pw(20+i)); err != nil || len(v) > 0 {
			t.Fatalf("sans limite, changement %d : %v %v", i+1, v, err)
		}
	}
}

// LP-AUDIT-146 : une seule comparaison bcrypt à la fois dans le processus : place prise,
// une comparaison attend ; place rendue, elle se fait.
func TestBcryptComparisonsSerialized(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte("Mot-de-passe-1"), 4)
	if cap(bcryptSlot) != 1 {
		t.Fatalf("places : %d", cap(bcryptSlot))
	}
	bcryptSlot <- struct{}{}
	done := make(chan bool, 1)
	go func() { done <- matches(string(hash), "Mot-de-passe-1") }()
	select {
	case <-done:
		t.Fatal("comparaison faite pendant une autre")
	case <-time.After(150 * time.Millisecond):
	}
	<-bcryptSlot
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("comparaison fausse")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("comparaison jamais faite")
	}
	// Hachage vide ou mot de passe vide : pas de comparaison, pas d'attente.
	bcryptSlot <- struct{}{}
	if matches("", "x") || matches(string(hash), "") {
		t.Fatal("vide accepté")
	}
	<-bcryptSlot
}
