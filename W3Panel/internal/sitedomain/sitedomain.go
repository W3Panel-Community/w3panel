// Package sitedomain : noms servis par les sites (todo_domaines-multiples.md, lot D0, G-343).
//
// Un site sert son domaine principal (site.domain_name), la forme redirigée qui en découle
// (« www.<domaine> » pour un domaine nu, le domaine nu pour « www.<domaine> ») et ses domaines
// associés (alias, table w3panel_site_domain), éventuellement des jokers « *.<domaine> ».
// Un nom n'appartient qu'à un seul site, et jamais au domaine du panneau : un site à ce nom
// recevrait, sur le port 443, le cookie de session du panneau (AM-20).
//
// Le contrôle est fait ici pour tout le monde (création d'un site, ajout d'un alias, domaine
// du panneau). Les noms implicites ne sont pas enregistrés : ils sont déduits de la table site,
// et le contrôle est refait dans la transaction d'écriture (transactions « immediate » de la
// base : sérialisées entre le panneau et l'API), ce qui ferme la course entre deux écritures.
//
// Jokers : nginx sert un nom exact avant un joker, et « *.<base> » couvre tous les niveaux sous
// <base> (pas <base> lui-même). Pour qu'un site ne capte jamais les noms d'un autre, un joker
// est refusé si <base> ou un nom sous <base> appartient à un autre site, et un nom exact est
// refusé si le joker d'un autre site le couvre ou porte sur lui.
package sitedomain

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"

	"w3panel/internal/psl"
)

// MaxAliases : domaines associés au plus par site (décision 7 du plan).
const MaxAliases = 10

// MaxLength : longueur d'un nom (comme le domaine d'un site, sitecreate).
const MaxLength = 128

// WildcardPrefix : préfixe d'un joker.
const WildcardPrefix = "*."

// panelConfigKey : domaine du panneau dans la table config (customdomain.ConfigKey ; ce
// paquet ne l'importe pas pour rester une feuille).
const panelConfigKey = "custom_domain"

// nameRe : même forme que le domaine d'un site (sitecreate.domainRe), en minuscules.
var nameRe = regexp.MustCompile(`^(?:[-a-z0-9]+\.)+[a-z]{2,14}$`)

// Normalize : forme enregistrée d'un nom saisi (minuscules, sans espaces ni point final).
func Normalize(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
}

// IsWildcard : le nom est un joker « *.<base> ».
func IsWildcard(name string) bool { return strings.HasPrefix(name, WildcardPrefix) }

// Valid : nom (déjà normalisé) de la bonne forme, sous un domaine enregistrable connu (pas
// un suffixe public). Un joker n'est valable que si wildcard est vrai, et sa base doit être un
// domaine enregistrable ou un nom sous lui (« *.co.uk » est refusé).
func Valid(name string, wildcard bool) bool {
	base := name
	if IsWildcard(name) {
		if !wildcard {
			return false
		}
		base = strings.TrimPrefix(name, WildcardPrefix)
	}
	if len(name) > MaxLength || !nameRe.MatchString(base) {
		return false
	}
	parts, err := psl.Resolve(base)
	return err == nil && parts.RegistrableDomain != ""
}

// Implicit : noms servis par un site de ce domaine sans alias : le domaine, puis la forme
// redirigée (domaine nu ou en www., comme le bloc de redirection du vhost).
func Implicit(domain string) []string {
	out := []string{domain}
	if other := otherForm(domain); other != "" {
		out = append(out, other)
	}
	return out
}

// Count : domaines associés qui comptent dans la limite MaxAliases : tous, sauf la forme redirigée
// du domaine principal (elle l'accompagne, associée ou non).
func Count(domain string, list []Alias) int {
	n, other := len(list), otherForm(domain)
	for _, a := range list {
		if a.Name == other {
			n--
		}
	}
	return n
}

// otherForm : forme redirigée d'un nom (« www.<x> » pour un domaine nu, le domaine nu pour
// « www.<x> ») ; vide pour un autre sous-domaine ou un nom inconnu.
func otherForm(name string) string {
	parts, err := psl.Resolve(name)
	if err != nil || parts.RegistrableDomain == "" {
		return ""
	}
	switch parts.Subdomain {
	case "":
		return "www." + parts.RegistrableDomain
	case "www":
		return parts.RegistrableDomain
	}
	return ""
}

// Querier : *sql.DB, *store.DB ou *sql.Tx.
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Conflict : nom déjà servi. Panel : le domaine du panneau ; sinon SiteID et Site (domaine
// principal) du site qui le sert ou le couvre.
type Conflict struct {
	Name   string
	Panel  bool
	SiteID int64
	Site   string
}

// Scope : qui demande le nom. SiteID : site qui le recevra (0 : site pas encore créé) ; ses
// propres jokers et noms ne comptent pas pour la couverture, mais un doublon exact reste un
// conflit. IgnorePanel : contrôle du domaine du panneau lui-même. OwnForm : la forme redirigée du
// domaine principal de SiteID ne compte pas comme prise (son vhost ne la sert pas, ARC2-040).
type Scope struct {
	SiteID      int64
	IgnorePanel bool
	OwnForm     bool
}

// Check : conflit éventuel pour un nom valide (Valid) ; nil si le nom est libre.
func Check(ctx context.Context, q Querier, name string, sc Scope) (*Conflict, error) {
	if IsWildcard(name) {
		return checkWildcard(ctx, q, name, sc)
	}
	return checkExact(ctx, q, name, sc)
}

// CheckAll : premier conflit parmi plusieurs noms (ceux d'un nouveau site : Implicit).
func CheckAll(ctx context.Context, q Querier, names []string, sc Scope) (*Conflict, error) {
	for _, n := range names {
		c, err := Check(ctx, q, n, sc)
		if c != nil || err != nil {
			return c, err
		}
	}
	return nil, nil
}

// panelDomain : domaine du panneau (vide sans domaine).
func panelDomain(ctx context.Context, q Querier) (string, error) {
	var v sql.NullString
	err := q.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, panelConfigKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return Normalize(v.String), err
}

// owner : site dont le domaine principal ou la forme redirigée est name.
func owner(ctx context.Context, q Querier, name string) (int64, string, error) {
	other := otherForm(name)
	if other == "" {
		other = name
	}
	var id int64
	var domain string
	err := q.QueryRowContext(ctx, `SELECT id, domain_name FROM site WHERE domain_name IN (?, ?) ORDER BY id LIMIT 1`, name, other).Scan(&id, &domain)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	return id, domain, err
}

// aliasOwner : site qui a l'alias name (exact, joker compris).
func aliasOwner(ctx context.Context, q Querier, name string) (int64, string, error) {
	var id int64
	var domain string
	err := q.QueryRowContext(ctx, `SELECT s.id, s.domain_name FROM w3panel_site_domain d JOIN site s ON s.id = d.site_id WHERE d.name = ?`, name).Scan(&id, &domain)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	return id, domain, err
}

// wildcard : joker d'un site.
type wildcard struct {
	base   string
	siteID int64
	site   string
}

// otherWildcards : jokers des autres sites que siteID.
func otherWildcards(ctx context.Context, q Querier, siteID int64) ([]wildcard, error) {
	rows, err := q.QueryContext(ctx, `SELECT d.name, s.id, s.domain_name FROM w3panel_site_domain d JOIN site s ON s.id = d.site_id
		WHERE d.name LIKE '*.%' AND d.site_id <> ? ORDER BY d.name`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []wildcard
	for rows.Next() {
		var w wildcard
		var name string
		if err := rows.Scan(&name, &w.siteID, &w.site); err != nil {
			return nil, err
		}
		w.base = strings.TrimPrefix(name, WildcardPrefix)
		out = append(out, w)
	}
	return out, rows.Err()
}

// under : name est sous base (couvert par « *.<base> »).
func under(name, base string) bool { return strings.HasSuffix(name, "."+base) }

// checkExact : nom exact.
func checkExact(ctx context.Context, q Querier, name string, sc Scope) (*Conflict, error) {
	if !sc.IgnorePanel {
		pd, err := panelDomain(ctx, q)
		if err != nil {
			return nil, err
		}
		if pd != "" && pd == name {
			return &Conflict{Name: name, Panel: true}, nil
		}
	}
	if id, d, err := owner(ctx, q, name); err != nil || (id != 0 && !(sc.OwnForm && id == sc.SiteID && d != name)) {
		return conflict(name, id, d, err)
	}
	if id, d, err := aliasOwner(ctx, q, name); err != nil || id != 0 {
		return conflict(name, id, d, err)
	}
	// Joker d'un autre site qui couvre le nom, ou qui porte sur lui (« *.<nom> »).
	ws, err := otherWildcards(ctx, q, sc.SiteID)
	if err != nil {
		return nil, err
	}
	for _, w := range ws {
		if under(name, w.base) || w.base == name {
			return &Conflict{Name: name, SiteID: w.siteID, Site: w.site}, nil
		}
	}
	return nil, nil
}

// checkWildcard : joker « *.<base> ».
func checkWildcard(ctx context.Context, q Querier, name string, sc Scope) (*Conflict, error) {
	base := strings.TrimPrefix(name, WildcardPrefix)
	if !sc.IgnorePanel {
		pd, err := panelDomain(ctx, q)
		if err != nil {
			return nil, err
		}
		if pd != "" && under(pd, base) {
			return &Conflict{Name: name, Panel: true}, nil
		}
	}
	// Doublon exact (même site compris).
	if id, d, err := aliasOwner(ctx, q, name); err != nil || id != 0 {
		return conflict(name, id, d, err)
	}
	// La base ou un nom sous elle appartient à un autre site : domaine principal, forme
	// redirigée, alias exact ou joker plus précis.
	if id, d, err := owner(ctx, q, base); err != nil || (id != 0 && id != sc.SiteID) {
		return conflict(name, id, d, err)
	}
	var id int64
	var d string
	err := q.QueryRowContext(ctx, `SELECT id, domain_name FROM site WHERE domain_name LIKE ? AND id <> ? ORDER BY id LIMIT 1`, "%."+base, sc.SiteID).Scan(&id, &d)
	if err == nil {
		return &Conflict{Name: name, SiteID: id, Site: d}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	err = q.QueryRowContext(ctx, `SELECT s.id, s.domain_name FROM w3panel_site_domain a JOIN site s ON s.id = a.site_id
		WHERE (a.name = ? OR a.name LIKE ?) AND a.site_id <> ? ORDER BY a.name LIMIT 1`, base, "%."+base, sc.SiteID).Scan(&id, &d)
	if err == nil {
		return &Conflict{Name: name, SiteID: id, Site: d}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// Joker d'un autre site, moins précis, qui couvre déjà la base.
	ws, err := otherWildcards(ctx, q, sc.SiteID)
	if err != nil {
		return nil, err
	}
	for _, w := range ws {
		if under(base, w.base) {
			return &Conflict{Name: name, SiteID: w.siteID, Site: w.site}, nil
		}
	}
	return nil, nil
}

// conflict : résultat d'une recherche de propriétaire.
func conflict(name string, id int64, site string, err error) (*Conflict, error) {
	if err != nil {
		return nil, err
	}
	return &Conflict{Name: name, SiteID: id, Site: site}, nil
}

// Alias : domaine associé d'un site.
type Alias struct {
	Name     string
	Redirect bool // redirigé en 301 vers le domaine principal
}

// Aliases : domaines associés d'un site, par nom.
func Aliases(ctx context.Context, q Querier, siteID int64) ([]Alias, error) {
	rows, err := q.QueryContext(ctx, `SELECT name, redirect FROM w3panel_site_domain WHERE site_id = ? ORDER BY name`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alias
	for rows.Next() {
		var a Alias
		if err := rows.Scan(&a.Name, &a.Redirect); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
