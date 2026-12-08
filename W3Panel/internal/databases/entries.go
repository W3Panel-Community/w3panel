package databases

import (
	"context"

	"w3panel/internal/store"
)

// EntryUser : utilisateur SQL d'une base (nom et droits, jamais le mot de passe).
type EntryUser struct {
	UserName    string
	Permissions string
}

// Entry : base enregistrée, avec son site, son serveur SQL et ses utilisateurs (lecture pour
// l'API REST). Serveur vide si la base n'est plus rattachée à un serveur enregistré.
type Entry struct {
	ID, SiteID int64
	Name       string
	Domain     string
	Host       string
	Port       int
	Engine     string
	Users      []EntryUser
}

// Entries : bases enregistrées, par nom, avec leurs utilisateurs SQL par nom. name non vide :
// cette base seulement (liste vide si elle n'existe pas). Lecture de la base du panneau, sans
// le secret applicatif : fonction du paquet et non du service.
func Entries(ctx context.Context, db *store.DB, name string) ([]Entry, error) {
	where, args := "", []any{}
	if name != "" {
		where, args = ` WHERE d.name = ?`, []any{name}
	}
	rows, err := db.QueryContext(ctx, `SELECT d.id, s.id, d.name, s.domain_name, COALESCE(sv.host, ''), COALESCE(sv.port, 0), COALESCE(sv.engine, '')
		FROM "database" d JOIN site s ON s.id = d.site_id LEFT JOIN database_server sv ON sv.id = d.database_server_id`+where+` ORDER BY d.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	index := map[int64]int{}
	for rows.Next() {
		e := Entry{Users: []EntryUser{}}
		if err := rows.Scan(&e.ID, &e.SiteID, &e.Name, &e.Domain, &e.Host, &e.Port, &e.Engine); err != nil {
			return nil, err
		}
		index[e.ID] = len(out)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	// Une seule lecture des utilisateurs, rattachés ensuite à leur base.
	urows, err := db.QueryContext(ctx, `SELECT du.database_id, du.user_name, du.permissions FROM database_user du JOIN "database" d ON d.id = du.database_id`+where+` ORDER BY du.user_name`, args...)
	if err != nil {
		return nil, err
	}
	defer urows.Close()
	for urows.Next() {
		var dbID int64
		var u EntryUser
		if err := urows.Scan(&dbID, &u.UserName, &u.Permissions); err != nil {
			return nil, err
		}
		if i, ok := index[dbID]; ok {
			out[i].Users = append(out[i].Users, u)
		}
	}
	return out, urows.Err()
}

// SiteDatabaseNames : noms des bases d'un site, par nom (lecture sans le secret applicatif).
func SiteDatabaseNames(ctx context.Context, db *store.DB, siteID int64) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM "database" WHERE site_id = ? ORDER BY name`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}
