package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"w3panel/internal/backup"

	"w3panel/internal/account"
	"w3panel/internal/api/apikey"
	"w3panel/internal/auth"
	"w3panel/internal/databases"
	"w3panel/internal/module"
	"w3panel/internal/notify"
	"w3panel/internal/secret"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sitemetrics"
	"w3panel/internal/sqlserver"
	"w3panel/internal/store"
	"w3panel/internal/taskstate"
)

var (
	root   = []string{ProfileRoot}
	wpanel = []string{ProfileWpanel}
	all    = []string{ProfileRoot, ProfileWpanel, ProfileUser}
)

// Registry renvoie toutes les commandes de wpanelctl, y compris celles des instantanés
// cloud. Run répond « Command "x" is not defined. » à un nom absent de la liste.
func Registry() []*Command {
	return append([]*Command{
		{Name: "app:list", Description: "List commands", Profiles: all, Run: listCommand},
		{Name: "announcement:check", Description: "wpanelctl announcement:check", Profiles: wpanel, Run: announcementCheck},
		{Name: "app:clean-up:sessions", Description: "wpanelctl app:clean-up:sessions", Profiles: wpanel, Run: cleanUpSessions},
		{Name: "app:get:config-value", Description: "wpanelctl app:get:config-value 'cloud'", Profiles: wpanel, Args: []string{"key"}, Run: getConfigValue},
		{Name: "app:set:config-value", Description: "wpanelctl app:set:config-value 'key' 'value'", Profiles: wpanel, Args: []string{"key", "value"}, Run: setConfigValue},
		{Name: "wpanel:set:release-channel", Description: "wpanelctl wpanel:set:release-channel --channel='test'", Profiles: root,
			Options: []Option{{Name: "channel", Required: true}}, Run: setReleaseChannel},
		{Name: "db:add", Description: "wpanelctl db:add --domainName=www.domain.com --databaseName=my-database --databaseUserName=john --databaseUserPassword='!secretPassword!' [--engine=postgresql]", Profiles: root,
			Options: []Option{{Name: "domainName", Required: true}, {Name: "databaseName", Required: true}, {Name: "databaseUserName"}, {Name: "databaseUserPassword"}, {Name: "engine", Default: sqlserver.FamilyMySQL}}, Run: dbAdd},
		{Name: "database:users:connections", Description: "wpanelctl database:users:connections [--set=30]", Profiles: rootAndWpanel,
			Options: []Option{{Name: "set"}}, Run: databaseUsersConnections},
		{Name: "db:backup", Description: "wpanelctl db:backup --ignoreDatabases='db1,db2' --retentionPeriod=7", Profiles: wpanel,
			Options: []Option{{Name: "ignoreDatabases"}, {Name: "retentionPeriod", Default: "7"}}, Run: dbBackup},
		{Name: "db:delete", Description: "wpanelctl db:delete --databaseName=my-database", Profiles: root,
			Options: []Option{{Name: "databaseName", Required: true}, {Name: "force", Flag: true}}, Run: dbDelete},
		{Name: "db:show:master-credentials", Description: "wpanelctl db:show:master-credentials", Profiles: root, Run: showMasterCredentials},
		{Name: "monitoring:data:clean", Description: "Cleans up monitoring data", Profiles: wpanel, Run: monitoringDataClean},
		{Name: "site:add:nodejs", Comment: "Adding a Node.js Site", Description: "wpanelctl site:add:nodejs --domainName=www.domain.com --siteUser=shop --nodejsVersion=22 [--appListen=socket|port] [--appPort=3000] [--sshKey='ssh-ed25519 AAAA... name']", Profiles: root,
			Options: siteOptions("nodejsVersion", "appListen", "appPort"), Run: siteAdd(site.TypeNodejs)},
		{Name: "site:add:php", Comment: "Adding a PHP Site", Description: "wpanelctl site:add:php --domainName=www.domain.com --siteUser=shop --phpVersion=8.3 --vhostTemplate='Generic' [--sshKey='ssh-ed25519 AAAA... name']", Profiles: root,
			Options: siteOptions("phpVersion", "vhostTemplate"), Run: siteAdd(site.TypePHP)},
		{Name: "site:add:python", Comment: "Adding a Python Site", Description: "wpanelctl site:add:python --domainName=www.domain.com --siteUser=shop --pythonVersion=3.12 [--appListen=socket|port] [--appPort=8080] [--sshKey='ssh-ed25519 AAAA... name']", Profiles: root,
			Options: siteOptions("pythonVersion", "appListen", "appPort"), Run: siteAdd(site.TypePython)},
		{Name: "site:add:reverse-proxy", Comment: "Adding a Reverse Proxy", Description: "wpanelctl site:add:reverse-proxy --domainName=www.domain.com --siteUser=shop --reverseProxyUrl='http://127.0.0.1:8000' [--sshKey='ssh-ed25519 AAAA... name']", Profiles: root,
			Options: siteOptions("reverseProxyUrl"), Run: siteAdd(site.TypeReverseProxy)},
		{Name: "site:add:static", Comment: "Adding a Static HTML Site", Description: "wpanelctl site:add:static --domainName=www.domain.com --siteUser=shop [--sshKey='ssh-ed25519 AAAA... name']", Profiles: root,
			Options: siteOptions(), Run: siteAdd(site.TypeStatic)},
		{Name: "test:test", Description: "wpanelctl test:test", Profiles: wpanel, Run: func(context.Context, *Env, *Input) int { return 0 }},
		{Name: "user:add", Description: "wpanelctl user:add --userName='john.doe' --email='john.doe@domain.com' --firstName='John' --lastName='Doe' --password-stdin --role='user' --sites='domain.com,domain.io' --timezone='Europe/Berlin' --status='1'", Profiles: root,
			Options: []Option{{Name: "userName", Required: true}, {Name: "email", Required: true}, {Name: "firstName", Required: true}, {Name: "lastName", Required: true}, {Name: "password"}, {Name: "password-stdin", Flag: true},
				{Name: "role", Default: "User"}, {Name: "sites"}, {Name: "timezone", Default: "UTC"}, {Name: "status", Default: "1"}}, Run: userAdd},
		{Name: "user:delete", Description: "wpanelctl user:delete --userName='john.doe'", Profiles: root,
			Options: []Option{{Name: "userName", Required: true}, {Name: "force", Flag: true}}, Run: userDelete},
		{Name: "user:disable:mfa", Description: "wpanelctl user:disable:mfa --userName='john.doe'", Profiles: root,
			Options: []Option{{Name: "userName", Required: true}}, Run: userDisableMFA},
		{Name: "user:list", Description: "wpanelctl user:list", Profiles: root, Run: userList},
		{Name: "user:reset:password", Description: "wpanelctl user:reset:password --userName='john.doe' --password-stdin", Profiles: root,
			Options: []Option{{Name: "userName", Required: true}, {Name: "password"}, {Name: "password-stdin", Flag: true}}, Run: userResetPassword},
	}, append(append(append(append(append(vhostCommands(), certificateCommands()...), cloudflareCommands()...), append(maintenanceCommands(), logsCommands()...)...), cloudCommands()...), append(append(append(wafCommands(), siteSecurityCommands()...), sftpCommands()...), append(append(append(antivirusCommands(), webAccessCommands()...), singleAccountCommands()...), append(append(append(append(append(append(ftpAccountCommands(), append(siteDomainCommands(), append(siteSuspendCommands(), siteProxyCommands()...)...)...), limitsCommands()...), quotaCommands()...), hostRebuildCommands()...), append(append(append(moduleAdminCommands(), extModuleCommands()...), siteNamesCommands()...), loginProtectionCommands()...)...), moduleCommands(module.Default)...)...)...)...)...)
}

// announcementCheck : service d'annonces de l'éditeur, désactivé (ADR-010) : aucune
// sortie, code 0 (le PHP dormait jusqu'à 180 s puis interrogeait le service de l'éditeur).
func announcementCheck(context.Context, *Env, *Input) int { return 0 }

// cleanUpSessions : sessions inactives depuis plus de 2 jours (le PHP supprimait les
// fichiers de var/sessions/ modifiés il y a 2 jours ou plus).
func cleanUpSessions(ctx context.Context, e *Env, _ *Input) int {
	st := session.NewStore(e.DB)
	st.Now = e.Now
	if _, err := st.CleanUp(ctx, 48*time.Hour); err != nil {
		return e.Error(err.Error())
	}
	return 0
}

// configValue lit une valeur de la table config (ok : présente).
func configValue(ctx context.Context, db *store.DB, key string) (string, bool, error) {
	var v string
	err := db.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

// setConfig enregistre (ou remplace) une valeur de la table config.
func setConfig(ctx context.Context, db *store.DB, key, value string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?) ON CONFLICT("key") DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// getConfigValue : valeur brute sans saut de ligne, chaîne vide si la clé est absente.
func getConfigValue(ctx context.Context, e *Env, in *Input) int {
	v, _, err := configValue(ctx, e.DB, strings.TrimSpace(in.Args["key"]))
	if err != nil {
		return e.Error(fmt.Sprintf("An error has occurred: \"%s\"", err))
	}
	fmt.Fprint(e.Out, strings.TrimSpace(v))
	return 0
}

// settableKeys : clés modifiables par app:set:config-value. Le PHP acceptait toute clé
// (jetons cloud, clé Let's Encrypt…) ; liste fermée (écart documenté).
var settableKeys = map[string]bool{"cloud": true, "app_version": true, "release_channel": true, "timezone": true, "public_ipv4": true, "public_ipv6": true, "dns_resolver": true}

// setConfigValue : app:set:config-value (clé de settableKeys et valeur, trim ; clé vide
// ignorée).
func setConfigValue(ctx context.Context, e *Env, in *Input) int {
	key, value := strings.TrimSpace(in.Args["key"]), strings.TrimSpace(in.Args["value"])
	if key == "" {
		return 0 // clé vide ignorée, comme le PHP
	}
	if !settableKeys[key] {
		return e.Error(fmt.Sprintf("Key \"%s\" cannot be changed.", key))
	}
	if err := setConfig(ctx, e.DB, key, value); err != nil {
		return e.Error(fmt.Sprintf("An error has occurred: \"%s\"", err))
	}
	return 0
}

// setReleaseChannel : commande wpanel:set:release-channel (stable ou test).
func setReleaseChannel(ctx context.Context, e *Env, in *Input) int {
	ch := strings.TrimSpace(in.Opt("channel"))
	if ch != "stable" && ch != "test" {
		return e.Error("Channel is not available, available channels: stable, test")
	}
	if err := setConfig(ctx, e.DB, "release_channel", ch); err != nil {
		return e.Error(err.Error())
	}
	return 0
}

// escapeShellArg : escapeshellarg de PHP (affichage de la commande de connexion).
func escapeShellArg(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// showMasterCredentials : commande db:show:master-credentials.
func showMasterCredentials(ctx context.Context, e *Env, _ *Input) int {
	var host, user, enc string
	var port int
	err := e.DB.QueryRowContext(ctx, `SELECT host, user_name, password, port FROM database_server WHERE is_active = 1 ORDER BY id LIMIT 1`).Scan(&host, &user, &enc, &port)
	if errors.Is(err, sql.ErrNoRows) {
		return 0
	}
	if err != nil {
		return e.Error(err.Error())
	}
	c, err := secret.New(e.Secret)
	if err != nil {
		return e.Error(err.Error())
	}
	pass, err := c.Decrypt(enc)
	if err != nil {
		return e.Error(err.Error())
	}
	p := strconv.Itoa(port)
	Table(e.Out, []string{"Name", "Value"}, [][]string{{"Host", host}, {"User Name", user}, {"Password", pass}, {"Port", p}})
	e.Println("")
	e.Println(fmt.Sprintf("Connect Command: mysql -h%s -P%s -u%s -p%s -A", escapeShellArg(host), escapeShellArg(p), escapeShellArg(user), escapeShellArg(pass)))
	e.Println("")
	return 0
}

// monitoringDataClean : supprime les mesures de plus de 24 h, serveur et
// sites (G-068 : même rétention, sauf la dernière mesure du disque de chaque site).
func monitoringDataClean(ctx context.Context, e *Env, _ *Input) int {
	before := e.Now().Add(-24 * time.Hour)
	limit := store.FormatTime(before)
	for _, t := range []string{"instance_cpu", "instance_memory", "instance_disk_usage", "instance_load_average"} {
		if _, err := e.DB.DeleteInBatches(ctx, t, `created_at < ?`, limit); err != nil {
			return e.Error(err.Error())
		}
	}
	if err := sitemetrics.Clean(ctx, e.DB, before); err != nil {
		return e.Error(err.Error())
	}
	return 0
}

// userList : commande user:list (tableau des utilisateurs du panneau).
func userList(ctx context.Context, e *Env, _ *Input) int {
	users, err := account.Repo{DB: e.DB}.List(ctx)
	if err != nil {
		return e.Error(err.Error())
	}
	if len(users) == 0 {
		return 0
	}
	names := map[string]string{account.RoleAdmin: "Admin", account.RoleSiteManager: "Site Manager", account.RoleUser: "User"}
	var rows [][]string
	for _, u := range users {
		role := u.Role
		if n, ok := names[role]; ok {
			role = n
		}
		status := "Not Active"
		if u.Active {
			status = "Active"
		}
		rows = append(rows, []string{u.UserName, u.FirstName, u.LastName, u.Email, role, status})
	}
	Table(e.Out, []string{"User Name", "First Name", "Last Name", "E-Mail", "Role", "Status"}, rows)
	return 0
}

// phpBool : cast (bool) d'une chaîne PHP ("" et "0" sont faux).
func phpBool(s string) bool { return s != "" && s != "0" }

// audit enregistre un événement du journal d'audit au nom de l'appelant de la CLI.
func (e *Env) audit(ctx context.Context, name string, data map[string]any) error {
	return account.RecordEvent(ctx, e.DB, account.Event{Name: name, UserName: e.Caller, UserRole: "", Data: data, UserAgent: "wpanelctl", Time: e.Now()})
}

// userAdd : commande user:add.
func userAdd(ctx context.Context, e *Env, in *Input) int {
	pass, err := passwordOption(e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	repo := account.Repo{DB: e.DB}
	role := "ROLE_" + strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(in.Opt("role")), "-", "_"))
	var domains []string
	for _, d := range strings.Split(strings.TrimSpace(in.Opt("sites")), ",") {
		if d = strings.TrimSpace(d); d != "" {
			domains = append(domains, d)
		}
	}
	tzName := strings.TrimSpace(in.Opt("timezone"))
	tzID, err := repo.TimezoneID(ctx, tzName)
	if err != nil {
		return e.Error(err.Error())
	}
	if tzID == 0 {
		return e.Error(fmt.Sprintf("Timezone \"%s\" is not a valid timezone", tzName))
	}
	if role != account.RoleUser && role != account.RoleSiteManager && role != account.RoleAdmin {
		return e.Error(fmt.Sprintf("Role \"%s\" is not valid, valid roles: ROLE_USER, ROLE_SITE_MANAGER, ROLE_ADMIN", role))
	}
	if role == account.RoleUser && len(domains) == 0 {
		return e.Error("Sites cannot be empty.")
	}
	if role != account.RoleUser {
		domains = nil // le PHP n'attache des sites qu'au rôle user
	}
	n := account.NewUser{
		UserName: strings.ToLower(strings.TrimSpace(in.Opt("userName"))), Email: strings.ToLower(strings.TrimSpace(in.Opt("email"))),
		FirstName: strings.TrimSpace(in.Opt("firstName")), LastName: strings.TrimSpace(in.Opt("lastName")),
		Password: strings.TrimSpace(pass), TimezoneID: tzID, Role: role,
	}
	viol, err := n.Validate(ctx, e.DB)
	if err != nil {
		return e.Error(err.Error())
	}
	if len(viol) > 0 {
		for _, field := range []string{"userName", "firstName", "lastName", "email", "plainPassword", "timezone"} {
			for _, m := range viol[field] {
				prop := field
				if field == "plainPassword" {
					prop = "password"
				}
				e.Println(fmt.Sprintf("%s: %s", prop, m))
			}
		}
		return 1
	}
	if _, err := account.CreateUser(ctx, e.DB, n, phpBool(in.Opt("status")), domains, e.Now()); err != nil {
		return e.Error(err.Error())
	}
	_ = e.audit(ctx, account.EventAdminUserAdd, map[string]any{"userName": n.UserName, "firstName": n.FirstName, "lastName": n.LastName, "email": n.Email, "role": n.Role, "sites": strings.Join(domains, ", ")})
	e.Println(fmt.Sprintf("User \"%s\" has been added.", n.UserName))
	return 0
}

// apiKeys ouvre la base de l'API pour révoquer les clés d'un compte supprimé (G-211). Base
// absente (API jamais démarrée) : aucune clé à révoquer, keys nil et pas d'erreur.
func (e *Env) apiKeys(ctx context.Context) (account.KeyRevoker, func(), error) {
	none := func() {}
	if e.APIDatabase == "" {
		return nil, none, nil
	}
	db, err := store.Open(ctx, store.Options{Path: e.APIDatabase, BusyTimeout: e.BusyTimeout})
	if errors.Is(err, store.ErrMissing) {
		return nil, none, nil
	}
	if err != nil {
		return nil, none, err
	}
	return &apikey.Store{DB: db}, func() { db.Close() }, nil
}

// userDelete : commande user:delete.
func userDelete(ctx context.Context, e *Env, in *Input) int {
	name := strings.TrimSpace(in.Opt("userName"))
	if !in.Has("force") {
		if !in.Interactive {
			// Le PHP rendait 0 sans rien supprimer (réponse par défaut « non ») : écart.
			return e.Error(fmt.Sprintf("User \"%s\" has not been deleted: confirmation required, use --force.", name))
		}
		if !e.Confirm(fmt.Sprintf("Confirm to delete the user: %s (yes/no): ", name)) {
			return 0
		}
	}
	repo := account.Repo{DB: e.DB}
	u, err := repo.ByUserName(ctx, name)
	if err != nil {
		return e.Error(err.Error())
	}
	if u == nil {
		return e.Error(fmt.Sprintf("User \"%s\" does not exist.", name))
	}
	// Cas d'usage commun au panneau et à l'API (G-211, AG-62) : la CLI supprimait le dernier
	// administrateur et laissait ses clés d'API actives dans la liste.
	keys, closeKeys, kerr := e.apiKeys(ctx)
	defer closeKeys()
	res, err := repo.DeleteUser(ctx, u.ID, keys)
	if err != nil {
		return e.Error(err.Error()) // ErrLastAdmin : « At least one active administrator is required. »
	}
	_ = e.audit(ctx, account.EventAdminUserDelete, map[string]any{"userName": u.UserName, "firstName": u.FirstName, "lastName": u.LastName, "email": u.Email, "role": u.Role})
	e.Println(fmt.Sprintf("User %s has been deleted.", name))
	switch {
	case kerr != nil:
		e.Println("<comment>API keys of the user not revoked: " + kerr.Error() + "</comment>")
	case res.KeysErr != nil:
		e.Println("<comment>API keys of the user not revoked: " + res.KeysErr.Error() + "</comment>")
	case res.RevokedKeys > 0:
		_ = e.audit(ctx, "API_KEY_REVOKE", map[string]any{"user": u.UserName, "count": res.RevokedKeys, "reason": "user deleted"})
		e.Println(fmt.Sprintf("%d API key(s) of the user revoked.", res.RevokedKeys))
	}
	return 0
}

// userDisableMFA : commande user:disable:mfa.
func userDisableMFA(ctx context.Context, e *Env, in *Input) int {
	name := strings.TrimSpace(in.Opt("userName"))
	repo := account.Repo{DB: e.DB}
	u, err := repo.ByUserName(ctx, name)
	if err != nil {
		return e.Error(err.Error())
	}
	if u == nil {
		return e.Error(fmt.Sprintf("User \"%s\" does not exist", name))
	}
	if err := repo.SetMFA(ctx, u.ID, false, e.Now()); err != nil {
		return e.Error(err.Error())
	}
	_ = e.audit(ctx, account.EventAdminUserUpdate, map[string]any{"userName": u.UserName, "mfa": 0}) // G-271, comme l'API
	e.Println(fmt.Sprintf("Two-Factor authentication for \"%s\" has been disabled.", name))
	return 0
}

// userResetPassword : commande user:reset:password.
func userResetPassword(ctx context.Context, e *Env, in *Input) int {
	name := strings.TrimSpace(in.Opt("userName"))
	pass, err := passwordOption(e, in)
	if err != nil {
		return e.Error(err.Error())
	}
	pass = strings.TrimSpace(pass) // trim, comme le PHP
	repo := account.Repo{DB: e.DB}
	u, err := repo.ByUserName(ctx, name)
	if err != nil {
		return e.Error(err.Error())
	}
	if u == nil {
		return e.Error(fmt.Sprintf("User \"%s\" does not exist.", name))
	}
	if n := len([]rune(pass)); n < account.PasswordMinLength || n > account.PasswordMaxLength {
		// Le PHP n'imposait aucune longueur en CLI (écart voulu).
		return e.Error(fmt.Sprintf("password: The password must be between %d and %d characters long.", account.PasswordMinLength, account.PasswordMaxLength))
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		return e.Error(err.Error())
	}
	if err := repo.SetPasswordHash(ctx, u.ID, hash, e.Now()); err != nil {
		return e.Error(err.Error())
	}
	// APP-4 (G-380) : sessions du compte fermées, comme par le panneau et l'API. La commande sert
	// à reprendre un compte compromis : une session volée ne doit pas survivre.
	if _, err := session.NewStore(e.DB).DestroyAll(ctx, u.ID); err != nil {
		return e.Error("Password reset, but the sessions could not be closed: " + err.Error())
	}
	_ = e.audit(ctx, account.EventAdminUserUpdate, map[string]any{"userName": u.UserName, "password": "changed"}) // G-271, comme l'API
	e.Println(fmt.Sprintf("Password for \"%s\" has been reset.", name))
	return 0
}

// databasesService renvoie le service des bases (code de sortie 1 si la clé de chiffrement manque).
func (e *Env) databasesService() (*databases.Service, int) {
	if e.Databases == nil {
		return nil, e.Error("APP_SECRET unreadable: database passwords cannot be decrypted.")
	}
	return e.Databases, 0
}

// databaseUsersConnections : plafond de connexions simultanées des utilisateurs SQL des sites
// (ARC-17 de l'audit du 3 déc. 2026), réappliqué à tous les utilisateurs existants ; --set le
// change d'abord (0 : sans plafond). Lancé par w3panel-setup à chaque mise à jour.
func databaseUsersConnections(ctx context.Context, e *Env, in *Input) int {
	svc, code := e.databasesService()
	if svc == nil {
		return code
	}
	var (
		n   int
		err error
	)
	if raw := strings.TrimSpace(in.Opt("set")); raw != "" {
		v, perr := strconv.Atoi(raw)
		if perr != nil {
			return e.Error(fmt.Sprintf("The \"--set\" option must be a number of connections, \"%s\" given.", raw))
		}
		n, err = svc.SetMaxUserConnections(ctx, v)
		if err == nil {
			_ = e.audit(ctx, "DATABASE_MAX_USER_CONNECTIONS", map[string]any{"connections": v, "users": n})
		}
	} else {
		n, err = svc.ApplyMaxUserConnections(ctx)
	}
	if err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>Connection limit (%d, 0 = unlimited) applied to %d database user(s).</info>", svc.MaxUserConnections(ctx), n))
	return 0
}

// dbAdd : DatabaseAddCommand (base et utilisateur en lecture-écriture sur le serveur actif).
func dbAdd(ctx context.Context, e *Env, in *Input) int {
	svc, code := e.databasesService()
	if svc == nil {
		return code
	}
	domain := strings.TrimSpace(in.Opt("domainName"))
	name := strings.TrimSpace(in.Opt("databaseName"))
	user := strings.TrimSpace(in.Opt("databaseUserName"))
	pass := strings.TrimSpace(in.Opt("databaseUserPassword"))
	var siteID int64
	err := e.DB.QueryRowContext(ctx, `SELECT id FROM site WHERE domain_name = ?`, domain).Scan(&siteID)
	if errors.Is(err, sql.ErrNoRows) {
		return e.Error(fmt.Sprintf("DomainName \"%s\" does not exist.", domain))
	}
	if err != nil {
		return e.Error(err.Error())
	}
	engine := strings.TrimSpace(in.Opt("engine"))
	if !sqlserver.ValidFamily(engine) {
		return e.Error(fmt.Sprintf("Engine \"%s\" is not valid, valid engines: %s, %s", engine, sqlserver.FamilyMySQL, sqlserver.FamilyPostgreSQL))
	}
	v, err := svc.AddDatabaseOn(ctx, engine, siteID, name, user, pass)
	if err != nil {
		return e.Error(err.Error())
	}
	if len(v) > 0 {
		// Command::renderConstraints : « propriété: message ».
		for _, field := range []string{"name", "userName", "userPassword"} {
			prop := map[string]string{"name": "name", "userName": "userName", "userPassword": "password"}[field]
			for _, m := range v[field] {
				e.Println(fmt.Sprintf("%s: %s", prop, m))
			}
		}
		return 1
	}
	_ = e.audit(ctx, "SITE_DATABASE_ADD", map[string]any{"site": domain, "database": name, "databaseUserName": user})
	e.Println(fmt.Sprintf("Database %s has been added.", name))
	return 0
}

// dbDelete : DatabaseDeleteCommand (confirmation sauf --force ; sans terminal : refus).
func dbDelete(ctx context.Context, e *Env, in *Input) int {
	svc, code := e.databasesService()
	if svc == nil {
		return code
	}
	name := strings.TrimSpace(in.Opt("databaseName"))
	var siteID int64
	var domain string
	err := e.DB.QueryRowContext(ctx, `SELECT s.id, s.domain_name FROM "database" d JOIN site s ON s.id = d.site_id WHERE d.name = ?`, name).Scan(&siteID, &domain)
	if errors.Is(err, sql.ErrNoRows) {
		return e.Error(fmt.Sprintf("Database \"%s\" does not exist.", name))
	}
	if err != nil {
		return e.Error(err.Error())
	}
	if !in.Has("force") {
		if !in.Interactive {
			return e.Error(fmt.Sprintf("Database \"%s\" has not been deleted: confirmation required, use --force.", name))
		}
		if !e.Confirm(fmt.Sprintf("Confirm to delete the database: %s (yes/no): ", name)) {
			return 0
		}
	}
	if err := svc.DeleteDatabase(ctx, siteID, name); err != nil {
		return e.Error(err.Error())
	}
	_ = e.audit(ctx, "SITE_DATABASE_DELETE", map[string]any{"site": domain, "database": name})
	e.Println(fmt.Sprintf("Database %s has been deleted.", name))
	return 0
}

// dbBackup : db:backup (--retentionPeriod : entier ≥ 0, 7 jours par défaut). Aucune sortie si tout réussit ; une base en échec est
// signalée sur la sortie d'erreur et le code de retour vaut 1 (le PHP journalisait l'erreur
// et répondait 0).
func dbBackup(ctx context.Context, e *Env, in *Input) int {
	if e.Backup == nil || e.Backup.Databases == nil {
		return e.Error("Database backups are not available.")
	}
	raw := strings.TrimSpace(in.Opt("retentionPeriod"))
	retention := backup.DefaultRetentionDays
	if raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return e.Error(fmt.Sprintf("The \"--retentionPeriod\" option must be a number of days, \"%s\" given.", raw))
		}
		retention = n
	}
	res, err := e.Backup.Backup(ctx, strings.Split(in.Opt("ignoreDatabases"), ","), retention)
	if err != nil {
		e.notifyCritical(ctx, DBBackupFailedSubject, err.Error())
		return e.Error(err.Error())
	}
	if len(res.Failed) > 0 {
		names := make([]string, 0, len(res.Failed))
		var lines []string
		for n := range res.Failed {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			fmt.Fprintf(e.Err, "Database \"%s\": %s\n", n, res.Failed[n])
			lines = append(lines, fmt.Sprintf("%s: %s", n, res.Failed[n]))
		}
		// Échec notifié (G-267, LP-AUDIT-149) : la tâche de nuit écrit vers /dev/null.
		e.notifyCritical(ctx, DBBackupFailedSubject, fmt.Sprintf("%d database dump(s) failed: %s", len(names), strings.Join(lines, "; ")))
		return 1
	}
	_ = taskstate.Succeeded(ctx, e.DB, taskstate.DatabaseDumps, e.Now()) // fraîcheur (G-267)
	return 0
}

// DBBackupFailedSubject : sujet de la notification d'un échec des dumps locaux (G-267).
const DBBackupFailedSubject = "Local database dumps failed"

// notifyCritical crée une notification critique (erreur de la notification sur la sortie
// d'erreur : la commande rend déjà un échec).
func (e *Env) notifyCritical(ctx context.Context, subject, msg string) {
	if e.DB == nil {
		return
	}
	if _, err := notify.Add(ctx, e.DB, notify.SeverityCritical, subject, msg, e.Now()); err != nil {
		fmt.Fprintln(e.Err, "notification: "+err.Error())
	}
}
