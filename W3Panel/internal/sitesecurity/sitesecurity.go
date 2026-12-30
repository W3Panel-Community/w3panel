// Package sitesecurity : sécurité d'un site (basic auth, « Cloudflare seulement », IP et
// robots bloqués) et liste des IP de Cloudflare (cloudflare:update:ips).
//
// Chaque valeur écrite dans le vhost est contrôlée strictement (sinon « 1.2.3.4/24;… » ou un
// nom de robot quelconque injecterait des directives nginx arbitraires) ; le vhost est appliqué (nginx -t, retour arrière) avant l'enregistrement en
// base ; le mot de passe de la basic auth est enregistré haché.
package sitesecurity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"w3panel/internal/htpasswd"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/validate"
	"w3panel/internal/vhost"
)

// MsgExists : IP ou robot déjà bloqué pour ce site.
const MsgExists = "This value already exists."

// BasicAuthDir : dossier des fichiers de mots de passe.
const BasicAuthDir = "/etc/nginx/basic-auth"

// Violations : champ → messages.
type Violations map[string][]string

// add ajoute un message de validation au champ.
func (v Violations) add(field, msg string) { v[field] = append(v[field], msg) }

// Service regroupe les dépendances ; Now nil : time.Now.
type Service struct {
	Ops *siteops.Ops
	Now func() time.Time
	// Cloudflare : liste des adresses de Cloudflare, contrôlée (et téléchargée si besoin)
	// avant d'activer « Cloudflare seulement » (G-063). nil : aucun contrôle.
	Cloudflare *Cloudflare
}

// ErrCloudflareIPsMissing : « Cloudflare seulement » refusé, la liste des adresses de
// Cloudflare est vide et n'a pas pu être téléchargée : l'include du vhost n'aurait rien
// restreint (G-063).
var ErrCloudflareIPsMissing = errors.New("the list of Cloudflare IP addresses is empty and could not be downloaded, traffic would not be restricted; try again later")

// now renvoie l'heure courante (horloge du test si fournie).
func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// NormalizeAddress : adresse IP seule, forme canonique (celle de $remote_addr et de
// l'en-tête CF-Connecting-IP, comparés par expression régulière dans le vhost). Les plages
// CIDR sont refusées : le vhost compare des chaînes, une plage n'y bloquait rien (le PHP
// l'acceptait sans effet).
func NormalizeAddress(raw string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}

// NormalizeAllowList : liste « ip[/masque],… » de la basic auth (directives allow) ;
// éléments vides retirés, forme canonique ; false si un élément est invalide.
func NormalizeAllowList(raw string) (string, bool) {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil || p.Addr().Zone() != "" {
				return "", false
			}
			out = append(out, p.String())
			continue
		}
		a, ok := NormalizeAddress(item)
		if !ok {
			return "", false
		}
		out = append(out, a)
	}
	return strings.Join(out, ","), true
}

// botRe : nom de robot (fragment de l'expression régulière « $http_user_agent ~* (…) » du
// vhost) : lettres et chiffres ASCII, espace, point, tiret, soulignement.
var botRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]*$`)

// ValidBotName : nom utilisable sans modifier la syntaxe du vhost.
func ValidBotName(name string) bool { return botRe.MatchString(name) }

// BasicAuth : réglages actuels (mot de passe jamais renvoyé).
type BasicAuth struct {
	ID             int64
	Active         bool
	UserName       string
	HasPassword    bool
	WhitelistedIPs string
	stored         string // mot de passe enregistré (haché, ou en clair pour une base PHP)
}

// GetBasicAuth lit la basic auth du site (zéro si absente).
func (s *Service) GetBasicAuth(ctx context.Context, siteID int64) (*BasicAuth, error) {
	b := &BasicAuth{}
	var user, pass, ips sql.NullString
	err := s.Ops.DB.QueryRowContext(ctx, `SELECT b.id, b.is_active, b.user_name, b.password, b.whitelisted_ips FROM site s JOIN basic_auth b ON b.id = s.basic_auth_id WHERE s.id = ?`, siteID).
		Scan(&b.ID, &b.Active, &user, &pass, &ips)
	if errors.Is(err, sql.ErrNoRows) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	b.UserName, b.stored, b.WhitelistedIPs = user.String, pass.String, ips.String
	b.HasPassword = b.stored != ""
	return b, nil
}

// BasicAuthInput : saisie du formulaire de basic auth. Password vide : mot de passe actuel
// conservé (le PHP réaffichait le mot de passe enregistré en clair dans le champ).
type BasicAuthInput struct {
	Active         bool
	UserName       string
	Password       string
	WhitelistedIPs string
}

var userNameRe = regexp.MustCompile(`^[^:\s]+$`)

// SaveBasicAuth : contrôles (125 caractères au plus, IP strictes, nom sans « : » ni espace,
// mot de passe sans caractère de contrôle ; nom et mot de passe exigés pour l'activer),
// fichier de mots de passe (si active), vhost (fichier remis s'il est refusé), puis base.
// Un mot de passe resté en clair est haché au passage. Renvoie les violations sans rien
// modifier s'il y en a.
func (s *Service) SaveBasicAuth(ctx context.Context, st *site.Site, in BasicAuthInput) (Violations, error) {
	ctx, unlock, err := site.Repo{DB: s.Ops.DB}.Lock(ctx, st) // ARC2-043
	if err != nil {
		return nil, err
	}
	defer unlock()
	cur, err := s.GetBasicAuth(ctx, st.ID)
	if err != nil {
		return nil, err
	}
	in.UserName = strings.TrimSpace(in.UserName)
	ips, v := checkBasicAuth(cur, in)
	if len(v) > 0 {
		return v, nil
	}
	stored := cur.stored
	if in.Password != "" {
		if stored, err = htpasswd.Hash(in.Password); err != nil {
			return nil, err
		}
	} else if stored != "" && !htpasswd.IsHash(stored) {
		if stored, err = htpasswd.Hash(stored); err != nil { // mot de passe en clair d'une base PHP
			return nil, err
		}
	}
	return s.applyBasicAuth(ctx, st, cur, in, ips, stored)
}

// CheckBasicAuth : contrôles de SaveBasicAuth, sans rien modifier (API REST : toutes les
// rubriques d'une requête sont contrôlées avant que la première soit appliquée).
func (s *Service) CheckBasicAuth(ctx context.Context, st *site.Site, in BasicAuthInput) (Violations, error) {
	cur, err := s.GetBasicAuth(ctx, st.ID)
	if err != nil {
		return nil, err
	}
	in.UserName = strings.TrimSpace(in.UserName)
	_, v := checkBasicAuth(cur, in)
	return v, nil
}

// checkBasicAuth : contrôles de la saisie (nom déjà nettoyé) face à la basic auth enregistrée ;
// rend la liste d'adresses normalisée et les violations.
func checkBasicAuth(cur *BasicAuth, in BasicAuthInput) (string, Violations) {
	v := Violations{}
	for field, val := range map[string]string{"userName": in.UserName, "password": in.Password} {
		for _, m := range validate.Check(validate.Of(val), validate.MaxLength(125)) {
			v.add(field, m)
		}
	}
	ips, ok := NormalizeAllowList(in.WhitelistedIPs)
	if !ok {
		v.add("whitelistedIps", validate.MsgNotValid)
	}
	if in.UserName != "" && !userNameRe.MatchString(in.UserName) {
		v.add("userName", validate.MsgNotValid)
	}
	if strings.ContainsFunc(in.Password, func(r rune) bool { return r < 0x20 || r == 0x7f }) || !utf8.ValidString(in.Password) {
		v.add("password", validate.MsgNotValid)
	}
	if in.Active {
		if in.UserName == "" {
			v.add("userName", validate.MsgNotValid)
		}
		if in.Password == "" && cur.stored == "" {
			v.add("password", validate.MsgNotValid)
		}
	}
	return ips, v
}

// applyBasicAuth : fichier de mots de passe (si active), vhost (fichier remis s'il est refusé),
// puis base ; saisie déjà contrôlée, stored : mot de passe haché à enregistrer.
func (s *Service) applyBasicAuth(ctx context.Context, st *site.Site, cur *BasicAuth, in BasicAuthInput, ips, stored string) (Violations, error) {
	file := BasicAuthDir + "/" + st.FileKey() // compte, ou domaine non migré (G-358)
	if in.Active {
		if err := s.writeFile(ctx, file, in.UserName, stored); err != nil {
			return nil, err
		}
	}
	vs, err := s.Ops.VhostSite(ctx, st)
	if err != nil {
		return nil, err
	}
	// Le vhost ne lit que l'état et les IP autorisées.
	vs.BasicAuth = &vhost.BasicAuth{Active: in.Active, WhitelistedIPs: ips}
	if err := s.Ops.ApplyVhost(ctx, st, vs); err != nil {
		if in.Active {
			s.restoreFile(ctx, file, cur)
		}
		return nil, err
	}
	err = s.Ops.DB.InTx(ctx, func(tx *sql.Tx) error {
		ts := store.FormatTime(s.now())
		if cur.ID == 0 {
			res, err := tx.ExecContext(ctx, `INSERT INTO basic_auth (created_at, updated_at, is_active, user_name, password, whitelisted_ips) VALUES (?, ?, ?, ?, ?, ?)`,
				ts, ts, in.Active, nullable(in.UserName), nullable(stored), nullable(ips))
			if err != nil {
				return err
			}
			id, _ := res.LastInsertId()
			_, err = tx.ExecContext(ctx, `UPDATE site SET basic_auth_id = ?, updated_at = ? WHERE id = ?`, id, ts, st.ID)
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE basic_auth SET updated_at = ?, is_active = ?, user_name = ?, password = ?, whitelisted_ips = ? WHERE id = ?`,
			ts, in.Active, nullable(in.UserName), nullable(stored), nullable(ips), cur.ID)
		return err
	})
	return nil, err
}

// writeFile écrit le fichier d'identifiants de l'authentification de base du site, lisible
// par nginx seulement (root:www-data 0640) : en 0644, tout compte local, dont les autres
// sites, pouvait lire les empreintes des mots de passe (revue AI-16).
func (s *Service) writeFile(ctx context.Context, file, user, hash string) error {
	return system.WriteFile(ctx, s.Ops.Run, system.File{Path: file, Content: []byte(htpasswd.Line(user, hash) + "\n"), Mode: "640", Owner: "root", Group: system.WebServerUser, As: system.AsRoot})
}

// restoreFile : fichier remis selon la basic auth enregistrée si le vhost est refusé.
func (s *Service) restoreFile(ctx context.Context, file string, cur *BasicAuth) {
	if cur.Active && cur.UserName != "" && cur.stored != "" {
		hash := cur.stored
		if !htpasswd.IsHash(hash) {
			hash, _ = htpasswd.Hash(hash)
		}
		_ = s.writeFile(ctx, file, cur.UserName, hash)
	}
}

// nullable convertit une chaîne vide en NULL SQL.
func nullable(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// SetCloudflareOnly active ou désactive « Cloudflare seulement » (vhost puis base). À
// l'activation, la liste des adresses de Cloudflare doit être prête : sinon elle est
// téléchargée, et l'activation est refusée si c'est impossible (ErrCloudflareIPsMissing,
// G-063).
func (s *Service) SetCloudflareOnly(ctx context.Context, st *site.Site, on bool) error {
	if on {
		if err := s.ensureCloudflareIPs(ctx); err != nil {
			return err
		}
	}
	ctx, unlock, err := site.Repo{DB: s.Ops.DB}.Lock(ctx, st) // ARC2-043
	if err != nil {
		return err
	}
	defer unlock()
	vs, err := s.Ops.VhostSite(ctx, st)
	if err != nil {
		return err
	}
	vs.CloudflareOnly = on
	if err := s.Ops.ApplyVhost(ctx, st, vs); err != nil {
		return err
	}
	if _, err = s.Ops.DB.ExecContext(ctx, `UPDATE site SET allow_traffic_from_cloudflare_only = ?, updated_at = ? WHERE id = ?`, on, store.FormatTime(s.now()), st.ID); err != nil {
		return err
	}
	st.CloudflareOnly = on
	return nil
}

// ensureCloudflareIPs télécharge la liste des adresses de Cloudflare si le fichier n'en a
// pas (fichier vide créé par l'installation, téléchargement de l'installation en échec).
func (s *Service) ensureCloudflareIPs(ctx context.Context) error {
	if s.Cloudflare == nil || s.Cloudflare.Ready() {
		return nil
	}
	ok, err := s.Cloudflare.Update(ctx)
	if err != nil {
		return fmt.Errorf("%w (%v)", ErrCloudflareIPsMissing, err)
	}
	if !ok {
		return ErrCloudflareIPsMissing
	}
	return nil
}

// Entry : IP ou robot bloqué.
type Entry struct {
	ID    int64
	Value string
}

// Kind : table et colonne d'une liste de blocage.
type Kind struct{ table, column string }

// Listes de blocage.
var (
	BlockedIPs  = Kind{"blocked_ip", "ip"}
	BlockedBots = Kind{"blocked_bot", "name"}
)

// List : entrées du site par valeur croissante.
func (s *Service) List(ctx context.Context, k Kind, siteID int64) ([]Entry, error) {
	rows, err := s.Ops.DB.QueryContext(ctx, fmt.Sprintf(`SELECT id, %s FROM %s WHERE site_id = ? ORDER BY %s ASC`, k.column, k.table, k.column), siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.Value); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ErrNotFound : entrée absente ou d'un autre site.
var ErrNotFound = errors.New("entrée inconnue pour ce site")

// Add bloque une IP (adresse seule, sans plage) ou un robot : contrôles, vhost appliqué,
// puis base. Renvoie la valeur enregistrée (forme canonique de l'IP) ou des violations.
func (s *Service) Add(ctx context.Context, k Kind, st *site.Site, raw string) (string, Violations, error) {
	value := strings.TrimSpace(raw)
	v := Violations{}
	field := k.column
	if msgs := validate.Check(validate.Of(value), validate.NotBlank, validate.MaxLength(125)); len(msgs) > 0 {
		v[field] = msgs
		return "", v, nil
	}
	switch k {
	case BlockedIPs:
		ip, ok := NormalizeAddress(value)
		if !ok {
			v.add(field, validate.MsgNotValid)
			return "", v, nil
		}
		value = ip
	case BlockedBots:
		if !ValidBotName(value) {
			v.add(field, validate.MsgNotValid)
			return "", v, nil
		}
	}
	ctx, unlock, err := site.Repo{DB: s.Ops.DB}.Lock(ctx, st) // ARC2-043
	if err != nil {
		return "", nil, err
	}
	defer unlock()
	var one int
	err = s.Ops.DB.QueryRowContext(ctx, fmt.Sprintf(`SELECT 1 FROM %s WHERE site_id = ? AND %s = ?`, k.table, k.column), st.ID, value).Scan(&one)
	if err == nil {
		v.add(field, MsgExists)
		return "", v, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", nil, err
	}
	vs, err := s.Ops.VhostSite(ctx, st)
	if err != nil {
		return "", nil, err
	}
	setList(vs, k, func(l []string) []string { l = append(l, value); sort.Strings(l); return l })
	if err := s.Ops.ApplyVhost(ctx, st, vs); err != nil {
		return "", nil, err
	}
	ts := store.FormatTime(s.now())
	_, err = s.Ops.DB.ExecContext(ctx, fmt.Sprintf(`INSERT INTO %s (site_id, created_at, updated_at, %s) VALUES (?, ?, ?, ?)`, k.table, k.column), st.ID, ts, ts, value)
	return value, nil, err
}

// Delete débloque une IP ou un robot du site (vhost appliqué, puis base). Renvoie la valeur
// supprimée ; ErrNotFound si l'entrée est absente ou d'un autre site.
func (s *Service) Delete(ctx context.Context, k Kind, st *site.Site, id int64) (string, error) {
	ctx, unlock, err := site.Repo{DB: s.Ops.DB}.Lock(ctx, st) // ARC2-043
	if err != nil {
		return "", err
	}
	defer unlock()
	var value string
	err = s.Ops.DB.QueryRowContext(ctx, fmt.Sprintf(`SELECT %s FROM %s WHERE id = ? AND site_id = ?`, k.column, k.table), id, st.ID).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	vs, err := s.Ops.VhostSite(ctx, st)
	if err != nil {
		return "", err
	}
	setList(vs, k, func(l []string) []string {
		for i, x := range l {
			if x == value {
				return append(l[:i:i], l[i+1:]...)
			}
		}
		return l
	})
	if err := s.Ops.ApplyVhost(ctx, st, vs); err != nil {
		return "", err
	}
	_, err = s.Ops.DB.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE id = ?`, k.table), id)
	return value, err
}

// setList met à jour une liste de blocages du vhost (adresses IP ou robots).
func setList(vs *vhost.Site, k Kind, f func([]string) []string) {
	if k == BlockedIPs {
		vs.BlockedIPs = f(append([]string(nil), vs.BlockedIPs...))
	} else {
		vs.BlockedBots = f(append([]string(nil), vs.BlockedBots...))
	}
}

// RewriteBasicAuth réécrit le fichier d'identifiants de l'authentification de base du site
// depuis la base (reconstruction après la perte du serveur, LP-AUDIT-181) ; sans
// authentification active ou sans mot de passe : rien.
func (s *Service) RewriteBasicAuth(ctx context.Context, st *site.Site) error {
	ba, err := s.GetBasicAuth(ctx, st.ID)
	if err != nil || ba == nil || !ba.Active || ba.UserName == "" || ba.stored == "" {
		return err
	}
	hash := ba.stored
	if !htpasswd.IsHash(hash) {
		if hash, err = htpasswd.Hash(hash); err != nil {
			return err
		}
	}
	return s.writeFile(ctx, BasicAuthDir+"/"+st.FileKey(), ba.UserName, hash)
}
