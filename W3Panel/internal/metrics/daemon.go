package metrics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"w3panel/internal/store"
)

// Tables : tables instance_* écrites par Write et exigées par CheckTables.
var Tables = []string{"instance_cpu", "instance_memory", "instance_load_average", "instance_disk_usage"}

// Sample : mesures d'une minute. Une mesure illisible est absente et n'est pas écrite.
type Sample struct {
	At     time.Time // début de la minute, UTC
	CPU    *int64
	Memory *int64
	Load   *Load
	Disks  map[string]int64
	Sites  []SiteSample // mesures par site (G-068) ; vide si désactivées
}

// Empty : aucune mesure n'a pu être relevée.
func (s Sample) Empty() bool {
	return s.CPU == nil && s.Memory == nil && s.Load == nil && len(s.Disks) == 0 && len(s.Sites) == 0
}

// Collector relève les mesures. Il garde le dernier relevé CPU pour mesurer l'utilisation
// sur toute la minute écoulée.
type Collector struct {
	Src   Source
	Disks []string // défaut : Disks
	Log   *slog.Logger

	prev    CPUTimes
	hasPrev bool
}

// logger renvoie le journal du collecteur (journal par défaut sinon).
func (c *Collector) logger() *slog.Logger {
	if c.Log == nil {
		return slog.Default()
	}
	return c.Log
}

// Prime fait le premier relevé CPU : la première minute est mesurée depuis ce point.
func (c *Collector) Prime() {
	if t, err := c.Src.CPU(); err == nil {
		c.prev, c.hasPrev = t, true
	} else {
		c.logger().Warn("CPU illisible", "erreur", err)
	}
}

// Collect relève les mesures de la minute de at. Les erreurs de lecture sont journalisées
// et la mesure concernée est omise.
func (c *Collector) Collect(at time.Time) Sample {
	s := Sample{At: Minute(at), Disks: map[string]int64{}}
	if t, err := c.Src.CPU(); err != nil {
		c.logger().Warn("CPU illisible", "erreur", err)
	} else {
		if c.hasPrev {
			if p, ok := CPUPercent(c.prev, t); ok {
				s.CPU = &p
			}
		}
		c.prev, c.hasPrev = t, true
	}
	if m, err := c.Src.Memory(); err != nil {
		c.logger().Warn("mémoire illisible", "erreur", err)
	} else if p, ok := MemoryPercent(m); ok {
		s.Memory = &p
	}
	if l, err := c.Src.Load(); err != nil {
		c.logger().Warn("charge illisible", "erreur", err)
	} else {
		s.Load = &l
	}
	disks := c.Disks
	if disks == nil {
		disks = Disks
	}
	for _, path := range disks {
		d, err := c.Src.Disk(path)
		if err != nil {
			c.logger().Warn("disque illisible", "disque", path, "erreur", err)
			continue
		}
		if p, ok := DiskPercent(d); ok {
			s.Disks[path] = p
		}
	}
	return s
}

// Write écrit les mesures dans une seule transaction (BEGIN IMMEDIATE, busy_timeout de la
// base : une écriture concurrente du panneau fait attendre, sans perte).
func Write(ctx context.Context, db *store.DB, s Sample) error {
	if s.Empty() {
		return nil
	}
	at := store.FormatTime(s.At)
	return db.InTx(ctx, func(tx *sql.Tx) error {
		if s.CPU != nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO instance_cpu (created_at, value) VALUES (?, ?)`, at, *s.CPU); err != nil {
				return fmt.Errorf("instance_cpu : %w", err)
			}
		}
		if s.Memory != nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO instance_memory (created_at, value) VALUES (?, ?)`, at, *s.Memory); err != nil {
				return fmt.Errorf("instance_memory : %w", err)
			}
		}
		if s.Load != nil {
			for _, p := range LoadPeriods {
				// Écriture en texte « %0.2f », converti en nombre par
				// l'affinité NUMERIC de la colonne.
				if _, err := tx.ExecContext(ctx, `INSERT INTO instance_load_average (created_at, period, value) VALUES (?, ?, ?)`,
					at, p, fmt.Sprintf("%0.2f", s.Load.Value(p))); err != nil {
					return fmt.Errorf("instance_load_average : %w", err)
				}
			}
		}
		for _, path := range Disks {
			v, ok := s.Disks[path]
			if !ok {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO instance_disk_usage (created_at, disk, value) VALUES (?, ?, ?)`, at, path, v); err != nil {
				return fmt.Errorf("instance_disk_usage : %w", err)
			}
		}
		// Un site supprimé depuis la lecture des comptes est ignoré (WHERE EXISTS) : la clé
		// étrangère ferait échouer toute la minute, mesures du serveur comprises.
		for _, site := range s.Sites {
			if site.CPU != nil {
				if _, err := tx.ExecContext(ctx, `INSERT INTO w3panel_site_cpu (site_id, created_at, value)
					SELECT ?, ?, ? WHERE EXISTS (SELECT 1 FROM site WHERE id = ?)`, site.SiteID, at, *site.CPU, site.SiteID); err != nil {
					return fmt.Errorf("w3panel_site_cpu : %w", err)
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO w3panel_site_memory (site_id, created_at, value)
				SELECT ?, ?, ? WHERE EXISTS (SELECT 1 FROM site WHERE id = ?)`, site.SiteID, at, site.Memory, site.SiteID); err != nil {
				return fmt.Errorf("w3panel_site_memory : %w", err)
			}
		}
		return nil
	})
}

// CheckTables vérifie que les tables instance_* existent (base migrée).
func CheckTables(ctx context.Context, db *store.DB) error {
	var missing []string
	for _, t := range Tables {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, t).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			missing = append(missing, t)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("base %s : tables absentes %v (w3panel db migrate)", db.Path, missing)
	}
	return nil
}

// Daemon écrit une mesure au début de chaque minute.
type Daemon struct {
	DB        *store.DB
	Collector *Collector
	// Sites : mesures par site (G-068) ; nil : désactivées (tables absentes).
	Sites *SiteCollector
	Log   *slog.Logger
	// Now et Wait sont remplacés dans les tests. Wait attend jusqu'à until ou l'annulation.
	Now  func() time.Time
	Wait func(ctx context.Context, until time.Time) error

	last time.Time
}

// now renvoie l'heure courante (horloge du test si fournie).
func (d *Daemon) now() time.Time {
	if d.Now == nil {
		return time.Now()
	}
	return d.Now()
}

// wait attend l'heure donnée, ou l'arrêt du démon.
func (d *Daemon) wait(ctx context.Context, until time.Time) error {
	if d.Wait != nil {
		return d.Wait(ctx, until)
	}
	t := time.NewTimer(time.Until(until))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Tick relève et écrit les mesures de la minute en cours. Une minute déjà écrite par ce
// processus (réveil en avance, horloge reculée) est ignorée.
func (d *Daemon) Tick(ctx context.Context) (Sample, error) {
	s := d.Collector.Collect(d.now())
	if d.Sites != nil {
		accounts, err := d.Sites.Accounts(ctx, d.DB)
		if err != nil {
			d.Sites.logger().Warn("liste des sites illisible", "erreur", err)
		} else {
			s.Sites = d.Sites.Collect(accounts)
		}
	}
	if !d.last.IsZero() && !s.At.After(d.last) {
		return Sample{}, nil
	}
	if err := Write(ctx, d.DB, s); err != nil {
		return s, err
	}
	d.last = s.At
	return s, nil
}

// Prime fait les premiers relevés (serveur et sites) : la première minute est mesurée
// depuis ce point.
func (d *Daemon) Prime() {
	d.Collector.Prime()
	if d.Sites != nil {
		d.Sites.Prime()
	}
}

// Run bloque jusqu'à l'annulation de ctx. Les premiers relevés (Prime) sont faits au
// démarrage ; les mesures sont ensuite écrites à chaque minute pleine. Une erreur
// d'écriture est journalisée, la minute suivante est tentée.
func (d *Daemon) Run(ctx context.Context) error {
	log := d.Log
	if log == nil {
		log = slog.Default()
	}
	d.Prime()
	for {
		next := Minute(d.now()).Add(time.Minute)
		if err := d.wait(ctx, next); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			return err
		}
		s, err := d.Tick(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			log.Error("écriture des mesures", "minute", store.FormatTime(s.At), "erreur", err)
			continue
		}
		if !s.At.IsZero() {
			log.Debug("mesures écrites", "minute", store.FormatTime(s.At), "cpu", nullableInt(s.CPU), "memoire", nullableInt(s.Memory), "disques", s.Disks)
		}
	}
}

// nullableInt convertit un entier facultatif pour le journal (nil si absent).
func nullableInt(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}
