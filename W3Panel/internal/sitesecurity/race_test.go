package sitesecurity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/phpfpm"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
)

// locks : verrous de site et de nginx dans des dossiers de l'essai.
func locks(t *testing.T) {
	t.Helper()
	nginx := filepath.Join(t.TempDir(), "nginx.lock")
	if err := os.WriteFile(nginx, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	oldNginx, oldDir := system.NginxLockFile, sitelock.Dir
	system.NginxLockFile, sitelock.Dir = nginx, t.TempDir()
	t.Cleanup(func() { system.NginxLockFile, sitelock.Dir = oldNginx, oldDir })
}

// load : le site tel qu'une requête le charge, avant de prendre son verrou.
func (f *fixture) load(t *testing.T) *site.Site {
	t.Helper()
	s, err := site.Repo{DB: f.db}.ByDomain(ctx, "www.example.com")
	if err != nil || s == nil {
		t.Fatal(err)
	}
	return s
}

// during lance second pendant le premier « nginx -t » de first : les deux opérations se croisent
// sur le même site, chacune avec sa copie chargée avant.
func (f *fixture) during(t *testing.T, first, second func() error) {
	t.Helper()
	done, launched := make(chan error, 1), false
	f.run.OnRun = func(c system.Cmd) {
		if c.Name != system.NginxTest().Name || launched {
			return
		}
		launched = true
		go func() { done <- second() }()
		time.Sleep(300 * time.Millisecond) // second a lu son site et attend le verrou
	}
	if err := first(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func violations(v Violations, err error) error {
	if err == nil && len(v) > 0 {
		return errors.New("saisie refusée")
	}
	return err
}

// ARC2-042, ARC2-043 : deux opérations simultanées sur un site ne s'annulent plus. Le vhost de la
// seconde contenait l'état lu avant la première : site suspendu servi de nouveau, protection
// annoncée active mais absente de nginx.
func TestSimultaneousOperationsKeepBoth(t *testing.T) {
	t.Run("suspension et adresse bloquée", func(t *testing.T) {
		f := setup(t)
		locks(t)
		s1, s2 := f.load(t), f.load(t)
		f.during(t, func() error { _, err := f.ops.Suspend(ctx, s1, "admin"); return err },
			func() error { _, v, err := f.svc.Add(ctx, BlockedIPs, s2, "203.0.113.9"); return violations(v, err) })
		v := f.vhost(t)
		if !strings.Contains(v, "return 503") || !strings.Contains(v, "203.0.113.9") {
			t.Fatalf("503 ou adresse bloquée absente du vhost :\n%s", v)
		}
	})
	t.Run("authentification et Cloudflare seulement", func(t *testing.T) {
		f := setup(t)
		locks(t)
		s1, s2 := f.load(t), f.load(t)
		f.during(t, func() error {
			return violations(f.svc.SaveBasicAuth(ctx, s1, BasicAuthInput{Active: true, UserName: "john", Password: "Secret-123456"}))
		}, func() error { return f.svc.SetCloudflareOnly(ctx, s2, true) })
		v := f.vhost(t)
		if !strings.Contains(v, "auth_basic ") || !strings.Contains(v, vhost.CloudflareOnlyRule) {
			t.Fatalf("une des deux protections manque au vhost :\n%s", v)
		}
	})
	t.Run("modèle de vhost et dossier racine", func(t *testing.T) {
		f := setup(t)
		locks(t)
		s1, s2 := f.load(t), f.load(t)
		f.during(t, func() error {
			_, err := f.ops.UpdateVhostTemplate(ctx, s1, "server {\n# nouveau\n{{settings}}\n}")
			return err
		}, func() error { return f.ops.UpdateRootDirectory(ctx, s2, "public") })
		if v := f.vhost(t); !strings.Contains(v, "# nouveau") {
			t.Fatalf("ancien modèle remis en service :\n%s", v)
		}
	})
	t.Run("version de PHP et Cloudflare seulement", func(t *testing.T) {
		f := setup(t)
		locks(t)
		for _, q := range []string{
			"UPDATE site SET type = 'php', vhost_template = 'server {\n{{settings}}\n  fastcgi_pass 127.0.0.1:{{php_fpm_port}};\n}'",
			`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
				SELECT id, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.3', 17005, '512M', '60', '60', '10000', '64M', '64M', '' FROM site WHERE domain_name = 'www.example.com'`,
		} {
			if _, err := f.db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		f.ops.PHPRoot, f.ops.FPMDir = t.TempDir(), t.TempDir()
		for _, v := range []string{"8.3", "8.4"} {
			if err := errors.Join(os.MkdirAll(filepath.Join(f.ops.PHPRoot, v, "fpm", "pool.d"), 0o755), os.MkdirAll(filepath.Join(f.ops.FPMDir, v), 0o755)); err != nil {
				t.Fatal(err)
			}
		}
		s1, s2 := f.load(t), f.load(t)
		cur, err := site.Repo{DB: f.db}.PHPSettingsOf(ctx, s1.ID)
		if err != nil {
			t.Fatal(err)
		}
		next := *cur
		next.PHPVersion = "8.4"
		f.during(t, func() error { return f.ops.UpdatePHPSettings(ctx, s1, next) }, func() error { return f.svc.SetCloudflareOnly(ctx, s2, true) })
		v := f.vhost(t)
		if !strings.Contains(v, phpfpm.SocketPath("example", "8.4")) || strings.Contains(v, "-8.3.sock") || !strings.Contains(v, vhost.CloudflareOnlyRule) {
			t.Fatalf("vhost sur l'ancien socket :\n%s", v)
		}
	})
}

// ARC2-043 : chaque protection qui réécrit le vhost attend le verrou du site et ne fait rien
// sans lui.
func TestProtectionsTakeSiteLock(t *testing.T) {
	f := setup(t)
	locks(t)
	unlock, err := sitelock.Lock(ctx, f.site.User, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	for name, op := range map[string]func(context.Context) error{
		"SaveBasicAuth": func(c context.Context) error {
			_, err := f.svc.SaveBasicAuth(c, f.site, BasicAuthInput{Active: true, UserName: "john", Password: "Secret-123456"})
			return err
		},
		"SetCloudflareOnly": func(c context.Context) error { return f.svc.SetCloudflareOnly(c, f.site, true) },
		"Add":               func(c context.Context) error { _, _, err := f.svc.Add(c, BlockedBots, f.site, "FatBot"); return err },
		"Delete":            func(c context.Context) error { _, err := f.svc.Delete(c, BlockedBots, f.site, 1); return err },
		"SaveLoginLimit": func(c context.Context) error {
			_, _, err := f.svc.SaveLoginLimit(c, f.site, LoginLimit{Enabled: true, Path: "/login", Attempts: DefaultLoginAttempts})
			return err
		},
	} {
		c, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
		if err := op(c); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s n'attend pas le verrou du site : %v", name, err)
		}
		cancel()
	}
	if n := f.run.Names(); len(n) != 0 {
		t.Fatalf("commandes lancées sans le verrou : %v", n)
	}
}
