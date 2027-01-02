package siteops

// Domaines associés d'un site (todo_domaines-multiples.md, lot D2, G-345) : ajout,
// modification et suppression, servis par le vhost du site (pas de vhost en plus). Chaque
// opération tient le verrou du site, applique le vhost (nginx -t, rechargement, retour arrière
// de ApplyVhost) puis enregistre en base dans une transaction qui refait le contrôle des noms ;
// si l'écriture en base échoue, l'ancien vhost est remis.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"w3panel/internal/site"
	"w3panel/internal/sitedomain"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/validate"
	"w3panel/internal/vhost"
)

// Messages des domaines associés (anglais, traduits sur demande).
const (
	MsgAliasLimit      = "A site can have at most %limit% associated domains."
	MsgAliasWildcard   = "Wildcard domains need ACME-DNS (Settings > ACME-DNS): their certificate can only be obtained by DNS."
	MsgAliasServerName = "The vhost of the site no longer contains {{server_name}}: put the placeholder back to serve associated domains."
	MsgAliasUnknown    = "This domain is not an associated domain of the site."
	MsgAliasExists     = "This value already exists."
	MsgAliasUsedBy     = "This domain is already used by the site %site%."
	MsgAliasPanel      = "This domain is the domain of the panel."
	// Domaine principal (todo_identifiant-site.md, lot P1, G-361).
	MsgPrimaryNotMigrated = "The files of this site are still named after its domain: run « wpanelctl site:names:migrate » first."
	MsgPrimaryRedirected  = "Only an associated domain that the site serves can become its primary domain (not a 301 redirect)."
	MsgPrimaryWildcard    = "A wildcard domain cannot become the primary domain."
)

// AliasError : saisie refusée. Conflict est renseigné pour un nom déjà servi : le panneau
// nomme le site en conflit pour l'administrateur et le gestionnaire de sites seulement.
type AliasError struct {
	Msg      string
	Params   map[string]string
	Conflict *sitedomain.Conflict
}

func (e *AliasError) Error() string { return e.Msg }

// aliasErr : erreur de saisie simple.
func aliasErr(msg string) error { return &AliasError{Msg: msg} }

// Aliases : domaines associés d'un site.
func (o *Ops) Aliases(ctx context.Context, s *site.Site) ([]sitedomain.Alias, error) {
	return sitedomain.Aliases(ctx, o.DB, s.ID)
}

// WildcardsAllowed : jokers permis (décision 6 du plan) : ACME-DNS actif sur le serveur.
func (o *Ops) WildcardsAllowed(ctx context.Context) (bool, error) {
	var v sql.NullString
	err := o.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = 'acmedns_enabled'`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return v.String == "1", err
}

// checkAliasName : forme du nom (jokers selon ACME-DNS) ; nom normalisé.
func (o *Ops) checkAliasName(ctx context.Context, raw string) (string, error) {
	name := sitedomain.Normalize(raw)
	if name == "" {
		return "", aliasErr(validate.MsgNotBlank)
	}
	wild, err := o.WildcardsAllowed(ctx)
	if err != nil {
		return "", err
	}
	if sitedomain.IsWildcard(name) && !wild {
		if sitedomain.Valid(name, true) {
			return "", aliasErr(MsgAliasWildcard)
		}
		return "", aliasErr(validate.MsgNotValid)
	}
	if !sitedomain.Valid(name, wild) {
		return "", aliasErr(validate.MsgNotValid)
	}
	return name, nil
}

// conflictErr : erreur d'un nom déjà servi.
func conflictErr(c *sitedomain.Conflict) error {
	if c.Panel {
		return &AliasError{Msg: MsgAliasPanel, Conflict: c}
	}
	return &AliasError{Msg: MsgAliasExists, Conflict: c}
}

// AddAlias ajoute un domaine associé au site. redirect : redirigé en 301 vers le principal.
func (o *Ops) AddAlias(ctx context.Context, s *site.Site, raw string, redirect bool) (string, error) {
	return o.changeAlias(ctx, s, "", raw, redirect)
}

// UpdateAlias remplace le domaine associé old par raw (ou change seulement sa redirection),
// en une seule application du vhost.
func (o *Ops) UpdateAlias(ctx context.Context, s *site.Site, old, raw string, redirect bool) (string, error) {
	return o.changeAlias(ctx, s, sitedomain.Normalize(old), raw, redirect)
}

// DeleteAlias retire un domaine associé du site.
func (o *Ops) DeleteAlias(ctx context.Context, s *site.Site, raw string) error {
	name := sitedomain.Normalize(raw)
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // site relu : ARC2-042
	if err != nil {
		return err
	}
	defer unlock()
	current, err := o.Aliases(ctx, s)
	if err != nil {
		return err
	}
	next, found := withoutAlias(current, name)
	if !found {
		return aliasErr(MsgAliasUnknown)
	}
	return o.applyAliases(ctx, s, current, next, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM w3panel_site_domain WHERE site_id = ? AND name = ?`, s.ID, name)
		return err
	})
}

// changeAlias : ajout (old vide) ou remplacement.
func (o *Ops) changeAlias(ctx context.Context, s *site.Site, old, raw string, redirect bool) (string, error) {
	name, err := o.checkAliasName(ctx, raw)
	if err != nil {
		return "", err
	}
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // site relu : ARC2-042
	if err != nil {
		return "", err
	}
	defer unlock()
	current, err := o.Aliases(ctx, s)
	if err != nil {
		return "", err
	}
	next := current
	if old != "" {
		var found bool
		if next, found = withoutAlias(current, old); !found {
			return "", aliasErr(MsgAliasUnknown)
		}
	}
	if sitedomain.Count(s.DomainName, next) >= sitedomain.MaxAliases {
		return "", &AliasError{Msg: MsgAliasLimit, Params: map[string]string{"%limit%": fmt.Sprint(sitedomain.MaxAliases)}}
	}
	if !vhost.HasServerName(s.VhostTemplate, s.DomainName) {
		return "", aliasErr(MsgAliasServerName)
	}
	// Le nom remplacé ne compte pas comme un conflit avec lui-même ; la forme www ou sans www du
	// domaine principal peut être ajoutée si le vhost ne la sert pas.
	scope := sitedomain.Scope{SiteID: s.ID, OwnForm: !servesOther(s.VhostTemplate, name)}
	if name != old {
		c, err := sitedomain.Check(ctx, o.DB, name, scope)
		if err != nil {
			return "", err
		}
		if c != nil {
			return "", conflictErr(c)
		}
	}
	next = append(append([]sitedomain.Alias{}, next...), sitedomain.Alias{Name: name, Redirect: redirect})
	err = o.applyAliases(ctx, s, current, next, func(tx *sql.Tx) error {
		if old != "" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM w3panel_site_domain WHERE site_id = ? AND name = ?`, s.ID, old); err != nil {
				return err
			}
		}
		if name != old {
			c, err := sitedomain.Check(ctx, tx, name, scope)
			if err != nil {
				return err
			}
			if c != nil {
				return conflictErr(c)
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO w3panel_site_domain (site_id, name, redirect, created_at) VALUES (?, ?, ?, ?)`,
			s.ID, name, redirect, store.FormatTime(o.Now()))
		return err
	})
	return name, err
}

// withoutAlias : liste sans le nom ; found si le nom y était.
func withoutAlias(list []sitedomain.Alias, name string) ([]sitedomain.Alias, bool) {
	out := make([]sitedomain.Alias, 0, len(list))
	found := false
	for _, a := range list {
		if a.Name == name {
			found = true
			continue
		}
		out = append(out, a)
	}
	return out, found
}

// applyAliases applique le vhost avec la liste next, puis enregistre (write, dans une
// transaction) ; si l'enregistrement échoue, le vhost de la liste current est remis.
func (o *Ops) applyAliases(ctx context.Context, s *site.Site, current, next []sitedomain.Alias, write func(*sql.Tx) error) error {
	vs, err := o.VhostSite(ctx, s)
	if err != nil {
		return err
	}
	setAliases(vs, next, s.VhostTemplate)
	if err := o.ApplyVhost(ctx, s, vs); err != nil {
		return err
	}
	if err := o.DB.InTx(ctx, write); err != nil {
		setAliases(vs, current, s.VhostTemplate)
		if rerr := o.ApplyVhost(ctx, s, vs); rerr != nil {
			return errors.Join(err, fmt.Errorf("retour au vhost précédent : %w", rerr))
		}
		return err
	}
	_, err = o.DB.ExecContext(ctx, `UPDATE site SET updated_at = ? WHERE id = ?`, store.FormatTime(o.Now()), s.ID)
	return err
}

// setAliases range une liste d'alias dans les données de rendu (servis ou redirigés).
func setAliases(vs *vhost.Site, list []sitedomain.Alias, template string) {
	vs.Aliases, vs.RedirectAliases, vs.RedirectTemplate = nil, nil, ""
	for _, a := range list {
		if a.Redirect {
			vs.RedirectAliases = append(vs.RedirectAliases, a.Name)
		} else {
			vs.Aliases = append(vs.Aliases, a.Name)
		}
	}
	if len(vs.RedirectAliases) > 0 {
		vs.RedirectTemplate = RedirectTemplate(template)
	}
}

// MakePrimary : le domaine associé raw devient le domaine principal du site
// (todo_identifiant-site.md, lot P1, G-361). L'ancien principal, avec sa forme www ou sans www,
// devient domaine associé redirigé en 301 vers lui (décision 2) ; la forme www ou sans www du
// nouveau aussi, si le vhost enregistré ne la sert pas déjà (ARC2-040 : le bloc de redirection
// écrit à la création ne porte que les noms du domaine d'origine). Aucun fichier n'est renommé : ils portent le nom du compte (G-358), et le dossier
// racine reste le même (décision 6). Rend l'ancien domaine principal.
func (o *Ops) MakePrimary(ctx context.Context, s *site.Site, raw string) (string, error) {
	name := sitedomain.Normalize(raw)
	ctx, unlock, err := site.Repo{DB: o.DB}.Lock(ctx, s) // site relu : ARC2-042
	if err != nil {
		return "", err
	}
	defer unlock()
	if !s.NamesByAccount {
		return "", aliasErr(MsgPrimaryNotMigrated)
	}
	current, err := o.Aliases(ctx, s)
	if err != nil {
		return "", err
	}
	var target *sitedomain.Alias
	for i := range current {
		if current[i].Name == name {
			target = &current[i]
		}
	}
	switch {
	case target == nil:
		return "", aliasErr(MsgAliasUnknown)
	case sitedomain.IsWildcard(name):
		return "", aliasErr(MsgPrimaryWildcard)
	case target.Redirect:
		return "", aliasErr(MsgPrimaryRedirected)
	}
	if !vhost.HasServerName(s.VhostTemplate, s.DomainName) {
		return "", aliasErr(MsgAliasServerName)
	}
	old := s.DomainName
	// Redirigés vers le nouveau principal : l'ancien, puis les formes www ou sans www des deux.
	// Une forme n'est ajoutée que si le vhost enregistré ne la sert pas déjà en toutes lettres
	// (elle serait servie deux fois).
	own := sitedomain.Implicit(name)[1:]
	add := []string{old}
	for _, n := range append(sitedomain.Implicit(old)[1:], own...) {
		if n != name && !slices.Contains(add, n) && !servesOther(s.VhostTemplate, n) {
			add = append(add, n)
		}
	}
	drop := append([]string{name}, append(slices.Clone(own), add...)...) // lignes retirées ou remplacées
	next := []sitedomain.Alias{}
	for _, a := range current {
		if !slices.Contains(drop, a.Name) {
			next = append(next, a)
		}
	}
	for _, n := range add {
		next = append(next, sitedomain.Alias{Name: n, Redirect: true})
	}
	if sitedomain.Count(name, next) > sitedomain.MaxAliases {
		return "", &AliasError{Msg: MsgAliasLimit, Params: map[string]string{"%limit%": fmt.Sprint(sitedomain.MaxAliases)}}
	}
	// La forme www ou sans www du nouveau principal ne doit être à aucun autre site (déjà domaine
	// associé de ce site, ou son ancien principal : pas de conflit).
	var check []string
	for _, n := range own {
		if n != old && !slices.ContainsFunc(current, func(a sitedomain.Alias) bool { return a.Name == n }) {
			check = append(check, n)
		}
	}
	if c, err := sitedomain.CheckAll(ctx, o.DB, check, sitedomain.Scope{SiteID: s.ID}); err != nil {
		return "", err
	} else if c != nil {
		return "", conflictErr(c)
	}
	// PHP-FPM encore au nom du domaine (décision 7 de todo_identifiant-site.md) : passé au nom du
	// compte avant le changement, sinon pool et service resteraient sous l'ancien domaine, hors
	// d'atteinte de la suppression du site, des réglages PHP et de php:pools:sync (L366).
	if !s.FPMByAccount {
		if err := o.fpmToAccount(ctx, s); err != nil {
			return "", err
		}
	}
	ns := *s
	ns.DomainName = name
	ns.VhostTemplate = vhost.ServerNameToken(s.VhostTemplate, old)
	vs, err := o.VhostSite(ctx, &ns)
	if err != nil {
		return "", err
	}
	setAliases(vs, next, ns.VhostTemplate)
	if err := o.ApplyVhost(ctx, &ns, vs); err != nil {
		return "", err
	}
	write := func(tx *sql.Tx) error {
		if c, err := sitedomain.CheckAll(ctx, tx, check, sitedomain.Scope{SiteID: s.ID}); err != nil {
			return err
		} else if c != nil {
			return conflictErr(c)
		}
		for _, n := range drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM w3panel_site_domain WHERE site_id = ? AND name = ?`, s.ID, n); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE site SET domain_name = ?, vhost_template = ?, updated_at = ? WHERE id = ?`,
			name, ns.VhostTemplate, store.FormatTime(o.Now()), s.ID); err != nil {
			return err
		}
		for _, n := range add {
			if _, err := tx.ExecContext(ctx, `INSERT INTO w3panel_site_domain (site_id, name, redirect, created_at) VALUES (?, ?, 1, ?)`,
				s.ID, n, store.FormatTime(o.Now())); err != nil {
				return err
			}
		}
		return nil
	}
	if err := o.DB.InTx(ctx, write); err != nil {
		prev, verr := o.VhostSite(ctx, s)
		if verr == nil {
			setAliases(prev, current, s.VhostTemplate)
			verr = o.ApplyVhost(ctx, s, prev)
		}
		if verr != nil {
			return "", errors.Join(err, fmt.Errorf("retour au vhost précédent : %w", verr))
		}
		return "", err
	}
	s.DomainName, s.VhostTemplate = name, ns.VhostTemplate
	return old, nil
}

// fpmToAccount passe le PHP-FPM d'un site du nom de son domaine au nom de son compte (G-358) :
// ancien pool arrêté et retiré, puis pool au nom du compte écrit et lancé, enfin fpm_by_account
// enregistré. Les deux pools ont le même socket (compte et version) et un maître PHP-FPM qui
// s'arrête retire son socket : ils ne peuvent pas tourner ensemble, le PHP du site est coupé une
// à deux secondes. Échec : l'ancien pool est remis. Site sans PHP : rien à faire.
func (o *Ops) fpmToAccount(ctx context.Context, s *site.Site) error {
	php, err := site.Repo{DB: o.DB}.PHPSettingsOf(ctx, s.ID)
	if err != nil || php == nil {
		return err
	}
	limits := poolLimits(*php)
	renamed := *s
	renamed.FPMByAccount = true
	if err := o.RemovePool(ctx, s.FPMKey(), php.PHPVersion); err != nil {
		return err
	}
	restore := func(err error) error {
		undo, cancel := system.UndoContext(ctx)
		defer cancel()
		var errs []error
		if rerr := o.RemovePool(undo, renamed.FPMKey(), php.PHPVersion); rerr != nil {
			errs = append(errs, rerr)
		}
		if rerr := o.CreatePool(undo, s, php.PHPVersion, limits); rerr != nil {
			errs = append(errs, fmt.Errorf("ancien pool non remis : %w", rerr))
		}
		return errors.Join(append([]error{err}, errs...)...)
	}
	if err := o.CreatePool(ctx, &renamed, php.PHPVersion, limits); err != nil {
		return restore(err)
	}
	if _, err := o.DB.ExecContext(ctx, `UPDATE site SET fpm_by_account = 1 WHERE id = ?`, s.ID); err != nil {
		return restore(err)
	}
	s.FPMByAccount = true
	return nil
}

// servesOther : le vhost enregistré sert name, forme www ou sans www d'un domaine principal : en
// toutes lettres, ou par le jeton {{redirect_server_name}} d'un vhost écrit à la main.
func servesOther(template, name string) bool {
	return strings.Contains(template, "{{redirect_server_name}}") || servesName(template, name)
}

// RedirectedForm : forme www ou sans www du domaine principal que le vhost du site redirige
// lui-même (vide : aucune, ou c'est un domaine associé).
func RedirectedForm(s *site.Site) []string {
	var out []string
	for _, n := range sitedomain.Implicit(s.DomainName)[1:] {
		if servesOther(s.VhostTemplate, n) {
			out = append(out, n)
		}
	}
	return out
}

// servesName : le vhost enregistré cite name dans une directive server_name (nom entier, pas
// une partie d'un autre : « example.com » n'est pas dans « server_name www.example.com; »).
func servesName(template, name string) bool {
	return regexp.MustCompile(`server_name(\s[^;]*)?\s` + regexp.QuoteMeta(name) + `[\s;]`).MatchString(template)
}
