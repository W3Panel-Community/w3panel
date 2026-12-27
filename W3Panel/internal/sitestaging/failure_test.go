package sitestaging

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"w3panel/internal/module"
	"w3panel/internal/system"
)

// Un échec, puis un arrêt brutal du service, à chaque commande d'une opération (todo, essais de C1).
// Quel que soit l'endroit : la production est intacte, et l'état précédent du Staging revient, tout
// de suite après un échec, au début de l'opération suivante après un arrêt.

// crash : arrêt brutal. Aucune ligne de code de l'opération ne s'exécute après.
type crash struct{}

// failAt fait échouer ou arrête la commande numéro n (à partir de 0). Le numéro atteint est rendu
// par reached. Après un arrêt, plus aucune commande ne passe.
func (f fixture) failAt(n int, kill bool) (reached func() bool) {
	seen, hit := 0, false
	f.m.setHook(func(c system.Cmd) error {
		if c.Name == "staging-pack" { // tourne à côté de l'extraction : essayée à part
			return nil
		}
		seen++
		if seen-1 != n {
			return nil
		}
		hit = true
		if kill {
			panic(crash{})
		}
		return fmt.Errorf("échec simulé de %s", c.Name)
	})
	return func() bool { return hit }
}

// run lance op ; un arrêt simulé est rendu comme une erreur.
func run(op func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(crash); !ok {
				panic(r)
			}
			err = errors.New("arrêt")
		}
	}()
	return op()
}

// shards : parts d'une suite, jouées en parallèle ; ensemble elles couvrent chaque commande.
const shards = 4

func eachStep(t *testing.T, body func(t *testing.T, n int) (more bool)) {
	for shard := range shards {
		t.Run(fmt.Sprintf("part %d", shard), func(t *testing.T) {
			t.Parallel()
			n := shard
			for ; body(t, n) && !t.Failed(); n += shards {
			}
			if n < 2*shards {
				t.Errorf("seulement %d commandes", n)
			}
		})
	}
}

// wordPressSite : production dont la copie passe par toutes les étapes.
func wordPressSite(f fixture) int64 {
	id := f.site("php", "WordPress", "example.com", map[string]string{"index.php": "wp", "wp-config.php": "prod", "wp-includes/version.php": "7", ".env": "x"})
	f.database(id, 1, "wpdb01", "wpus01", "https://example.com")
	f.database(id, 2, "statdb", "status", "pg")
	f.m.wp["example DB_NAME"], f.m.wp["example table_prefix"] = "wpdb01", "wp_"
	return id
}

func TestCreateFailsAtEachStep(t *testing.T) {
	t.Parallel()
	for _, kill := range []bool{false, true} {
		t.Run(map[bool]string{false: "échec", true: "arrêt"}[kill], func(t *testing.T) {
			eachStep(t, func(t *testing.T, n int) bool {
				f := setup(t)
				id := wordPressSite(f)
				before := f.state()
				reached := f.failAt(n, kill)
				err := run(func() error { _, err := f.Create(ctx, createRequest(id)); return err })
				f.m.setHook(nil)
				if !reached() {
					if err != nil {
						t.Errorf("sans échec : %v", err)
					}
					return false
				}
				if !maps.Equal(f.tree("example"), before.prod) || f.m.sql["wpdb01"] != before.sql["wpdb01"] {
					t.Errorf("commande %d : production modifiée", n)
				}
				if !kill && err != nil {
					if d := before.diff(f.state()); d != "" {
						t.Errorf("commande %d (%v) : reste de la création : %s", n, err, d)
					}
				}
				if err == nil {
					return true // échec sans conséquence (étape facultative)
				}
				// L'opération suivante repart de zéro et réussit.
				if _, err := f.Create(ctx, createRequest(id)); err != nil {
					t.Errorf("commande %d : création suivante : %v", n, err)
					return true
				}
				after := f.state()
				if after.sql["staging-wpdb01"] != "https://staging.example.com" || strings.Contains(after.rows, "staging_pending") || len(after.staging) != 3 {
					t.Errorf("commande %d : création suivante incomplète : %+v", n, after)
				}
				return true
			})
		})
	}
}

func TestRefreshFailsAtEachStep(t *testing.T) {
	t.Parallel()
	var finished atomic.Int32
	t.Cleanup(func() {
		if n := finished.Load(); n != 1 {
			t.Errorf("%d arrêts après la fin de l'actualisation, au lieu d'un seul", n)
		}
	})
	for _, kill := range []bool{false, true} {
		t.Run(map[bool]string{false: "échec", true: "arrêt"}[kill], func(t *testing.T) {
			eachStep(t, func(t *testing.T, n int) bool {
				f := setup(t)
				id := wordPressSite(f)
				res, err := f.Create(ctx, createRequest(id))
				if err != nil {
					t.Error(err)
					return false
				}
				f.write("/home/staging-example/htdocs/staging.example.com/.env", "STAGING")
				f.write("/home/staging-example/htdocs/staging.example.com/index.php", "modifié")
				f.m.sql["staging-wpdb01"], f.m.sql["staging-statdb"] = "essais du Staging", "autres essais"
				f.write("/home/example/htdocs/example.com/new.php", "n")
				f.database(id, 1, "newbase", "newuser", "neuf")
				before := f.state()
				r := module.StagingRefresh{ProductionID: id, StagingID: res.StagingID}
				reached := f.failAt(n, kill)
				err = run(func() error { _, err := f.Refresh(ctx, r); return err })
				f.m.setHook(nil)
				if !reached() {
					if err != nil {
						t.Errorf("sans échec : %v", err)
					}
					return false
				}
				if err == nil {
					return true
				}
				if st := f.state(); kill && !strings.Contains(st.rows, "staging_pending") && st.sql["staging-newbase"] == "neuf" {
					// Arrêt pendant le ménage : l'actualisation était finie, et entière.
					if st.sql["staging-wpdb01"] != "https://staging.example.com" || st.sql["staging-statdb"] != "pg" || st.staging["htdocs/staging.example.com/new.php"] != "n" {
						t.Errorf("commande %d : actualisation dite finie, mais incomplète : %+v", n, st)
					}
					finished.Add(1)
					return true
				}
				if kill {
					// Ce que fait d'abord l'opération suivante.
					if err := f.recover(ctx, "staging-example", func(string) {}); err != nil {
						t.Errorf("commande %d : reprise : %v", n, err)
					}
				}
				got := f.state()
				if kill { // le dossier de travail et une base neuve, encore vide, peuvent rester
					maps.DeleteFunc(got.staging, func(k, _ string) bool { return strings.HasPrefix(k, ".w3panel-staging/") })
					if v, ok := got.sql["staging-newbase"]; ok && v == "" {
						delete(got.sql, "staging-newbase")
						delete(got.users, "staging-newuser")
						got.rows = before.rows
					}
				}
				if d := before.diff(got); d != "" {
					t.Errorf("commande %d (%v) : Staging pas remis : %s", n, err, d)
				}
				if _, err := f.Refresh(ctx, r); err != nil {
					t.Errorf("commande %d : actualisation suivante : %v", n, err)
					return true
				}
				st := f.state()
				if st.sql["staging-wpdb01"] != "https://staging.example.com" || st.sql["staging-newbase"] != "neuf" || st.staging["htdocs/staging.example.com/.env"] != "STAGING" ||
					st.staging["htdocs/staging.example.com/new.php"] != "n" || strings.Contains(st.rows, "staging_pending") {
					t.Errorf("commande %d : actualisation suivante incomplète : %+v", n, st)
				}
				return true
			})
		})
	}
}

// Lecture de la production coupée : la copie n'est pas prise pour complète.
func TestPackFailure(t *testing.T) {
	t.Parallel()
	f := setup(t)
	id := wordPressSite(f)
	before := f.state()
	f.m.setHook(func(c system.Cmd) error {
		if c.Name == "staging-pack" {
			return errors.New("lecture coupée")
		}
		return nil
	})
	_, err := f.Create(ctx, createRequest(id))
	if err == nil || !strings.Contains(err.Error(), "lecture coupée") {
		t.Fatalf("%v", err)
	}
	if d := before.diff(f.state()); d != "" {
		t.Fatal(d)
	}
}

// Retour arrière lui-même en échec : la note reste, l'opération suivante le reprend.
func TestRollbackIsRetried(t *testing.T) {
	t.Parallel()
	f := setup(t)
	id := wordPressSite(f)
	res, err := f.Create(ctx, createRequest(id))
	if err != nil {
		t.Fatal(err)
	}
	f.write("/home/staging-example/htdocs/staging.example.com/index.php", "modifié")
	f.m.sql["staging-wpdb01"] = "essais"
	before := f.state()
	r := module.StagingRefresh{ProductionID: id, StagingID: res.StagingID}
	f.m.setHook(func(c system.Cmd) error {
		if slices.Contains([]string{system.ProgPGImport, system.ProgDBImport}, c.Program) || c.Name == "staging-rollback" {
			return errors.New("serveur SQL arrêté")
		}
		return nil
	})
	if _, err := f.Refresh(ctx, r); err == nil || !strings.Contains(err.Error(), "the next operation will try again") {
		t.Fatalf("%v", err)
	}
	if in, err := f.Interrupted(ctx, id); err != nil || in == nil || in.Creation {
		t.Fatalf("%+v %v", in, err)
	}
	f.m.setHook(nil)
	for range 2 { // la seconde fois, il n'y a plus rien à défaire
		if err := f.Recover(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if d := before.diff(f.state()); d != "" {
		t.Fatal(d)
	}
	if in, err := f.Interrupted(ctx, id); err != nil || in != nil {
		t.Fatalf("%+v %v", in, err)
	}
}
