// Package remotebackup : sauvegarde distante par rclone (Admin\RemoteBackupController,
// App\Backup\Rclone, gabarits de configuration rclone, validateurs *Credentials et
// RemoteBackupCreateCommand).
//
// rclone n'est lancé que par le script fixe w3panel-rclone (packaging/libexec), seul
// autorisé en root par le sudoers : le panneau ne peut lui passer ni fichier local, ni
// option libre. Les réglages restent dans la table config sous les clés remote_backup_*.
package remotebackup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/backupexcludes"
	"w3panel/internal/rootop"
	"w3panel/internal/secret"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/validate"
)

// Fournisseurs (StorageProvider), dans l'ordre de la liste de choix.
const (
	AmazonS3           = "amazon-s3"
	Wasabi             = "wasabi"
	DigitalOceanSpaces = "digital-ocean-spaces"
	Dropbox            = "dropbox"
	GoogleDrive        = "google-drive"
	SFTP               = "sftp"
	CustomRclone       = "custom-rclone"
)

// Provider : valeur et libellé d'un fournisseur.
type Provider struct{ Slug, Label string }

// Providers : AdminRemoteBackupStorageProviderType.
var Providers = []Provider{
	{AmazonS3, "Amazon S3"}, {Wasabi, "Wasabi"}, {DigitalOceanSpaces, "Digital Ocean Spaces"}, {Dropbox, "Dropbox"},
	{GoogleDrive, "Google Drive"}, {SFTP, "SFTP"}, {CustomRclone, "Custom Rclone Config"},
}

// KnownProvider indique si slug est un fournisseur.
func KnownProvider(slug string) bool {
	for _, p := range Providers {
		if p.Slug == slug {
			return true
		}
	}
	return false
}

// Choice : libellé et valeur d'une liste.
type Choice struct{ Label, Value string }

// Frequencies : Backup\Frequency.
var Frequencies = []Choice{{"Daily", "daily"}, {"Every Three Hours", "3"}, {"Every Six Hours", "6"}, {"Every Twelve Hours", "12"}}

// RetentionPeriods : durées de conservation proposées (jours). « 0 » (LP-AUDIT-187) : le panneau
// ne supprime jamais rien sur le stockage ; la conservation est confiée au stockage (règle de
// cycle de vie, versions, Object Lock), et les identifiants peuvent alors ne pas avoir le droit
// de suppression : un serveur ou un panneau compromis ne peut plus effacer les sauvegardes.
var RetentionPeriods = []string{"3", "7", "14", "21", "30", NoPurgeRetention}

// NoPurgeRetention : choix « jamais supprimées par le panneau ».
const NoPurgeRetention = "0"

// AWSRegions : AwsRegions::getRegions (libellé, valeur).
var AWSRegions = []Choice{
	{"US East (N. Virginia)", "us-east-1"}, {"US East (Ohio)", "us-east-2"}, {"US West (N. California)", "us-west-1"}, {"US West (Oregon)", "us-west-2"},
	{"Africa (Cape Town)", "af-south-1"}, {"Asia Pacific (Hong Kong)", "ap-east-1"}, {"Asia Pacific (Hyderabad)", "ap-south-2"},
	{"Asia Pacific (Jakarta)", "ap-southeast-3"}, {"Asia Pacific (Malaysia)", "ap-southeast-5"}, {"Asia Pacific (Mumbai)", "ap-south-1"},
	{"Asia Pacific (Osaka)", "ap-northeast-3"}, {"Asia Pacific (Seoul)", "ap-northeast-2"}, {"Asia Pacific (Singapore)", "ap-southeast-1"},
	{"Asia Pacific (Sydney)", "ap-southeast-2"}, {"Asia Pacific (Tokyo)", "ap-northeast-1"}, {"Canada (Central)", "ca-central-1"},
	{"Canada (Calgary)", "ca-west-1"}, {"Europe (Frankfurt)", "eu-central-1"}, {"Europe (Ireland)", "eu-west-1"}, {"Europe (London)", "eu-west-2"},
	{"Europe (Milan)", "eu-south-1"}, {"Europe (Paris)", "eu-west-3"}, {"Europe (Spain)", "eu-south-2"}, {"Europe (Stockholm)", "eu-north-1"},
	{"Europe (Zurich)", "eu-central-2"}, {"Middle East (Bahrain)", "me-south-1"}, {"Middle East (UAE)", "me-central-1"},
	{"Israel (Tel Aviv)", "il-central-1"}, {"South America (São Paulo)", "sa-east-1"},
}

// WasabiRegions : régions de AdminRemoteBackupWasabiType.
var WasabiRegions = []Choice{
	{"Tokyo (ap-northeast-1)", "ap-northeast-1"}, {"Osaka (ap-northeast-2)", "ap-northeast-2"}, {"Singapore (ap-southeast-1)", "ap-southeast-1"},
	{"Sydney (ap-southeast-2)", "ap-southeast-2"}, {"Toronto (ca-central-1)", "ca-central-1"}, {"Amsterdam (eu-central-1)", "eu-central-1"},
	{"Frankfurt (eu-central-2)", "eu-central-2"}, {"London (eu-west-1)", "eu-west-1"}, {"Paris (eu-west-2)", "eu-west-2"},
	{"Oregon (us-west-1)", "us-west-1"}, {"Texas (us-central-1)", "us-central-1"}, {"N. Virginia (us-east-1)", "us-east-1"},
	{"N. Virginia (us-east-2)", "us-east-2"},
}

// inChoices indique si la valeur fait partie des choix.
func inChoices(v string, list []Choice) bool {
	for _, c := range list {
		if c.Value == v {
			return true
		}
	}
	return false
}

// Fichiers système (App\Backup\Rclone).
const (
	ConfigDir   = "/root/.config/rclone"
	ConfigFile  = "/root/.config/rclone/rclone.conf"
	CronFile    = "/etc/cron.d/wpanel-rclone"
	LegacyCreds = "/opt/w3panel/.config/rclone/credentials" // compte de service Google Drive du PHP (dossier du panneau, G-313)
	// Clés épinglées du serveur SFTP (G-067) : fichier de rclone, et copie candidate le temps
	// de vérifier une nouvelle configuration.
	KnownHostsFile      = "/root/.config/rclone/known_hosts"
	KnownHostsCandidate = "/root/.config/rclone/known_hosts.candidate"
	// AgeProgram : programme age (paquet age), nécessaire au chiffrement des archives.
	AgeProgram = "/usr/bin/age"
)

// Événements d'audit (EventQueue::EVENT_REMOTE_BACKUP_*).
const (
	EventCreate = "REMOTE_BACKUP_CREATE"
	EventEdit   = "REMOTE_BACKUP_EDIT"
	EventDelete = "REMOTE_BACKUP_DELETE"
	EventRun    = "REMOTE_BACKUP_RUN" // lancement à la main (bouton « Create Backup »)
)

// MsgCredentials : message des validateurs *Credentials.
const MsgCredentials = "The credentials are not valid."

// ErrDropboxRelay : Dropbox exige le relais OAuth de l'éditeur (service de l'éditeur),
// désactivé comme les autres services de l'éditeur (G-006, ADR-010).
var ErrDropboxRelay = errors.New("Dropbox cannot be configured: it requires the vendor's authorization relay, which is disabled.")

// Settings : réglages enregistrés (clés remote_backup_*). Password est la forme obscurcie
// par rclone.
type Settings struct {
	Provider         string
	Enabled          bool
	Frequency        string
	ExecutionTime    int
	Retention        int
	StorageDirectory string
	Excludes         []string
	Bucket, Region   string
	AccessKey        string
	SecretAccessKey  string
	Space            string
	SpaceEndpoint    string
	Email            string
	ServiceAccount   string
	AuthMethod       string
	Host, User, Port string
	Password         string
	KeyFile          string
	RefreshToken     string
	// AgeRecipient : clé publique age (« age1… ») ; non vide, les archives sont chiffrées
	// (backup.tar.age). La clé privée n'est jamais enregistrée (G-067).
	AgeRecipient string
	// HostKey : clés publiques épinglées du serveur SFTP (« <type> <base64> », une par ligne),
	// écrites dans known_hosts pour rclone : connexion refusée si le serveur en change.
	HostKey string
}

// Account : compte passé à --drive-impersonate (Google Drive seulement).
func (s *Settings) Account() string {
	if s.Provider == GoogleDrive {
		return s.Email
	}
	return ""
}

// Input : saisie d'un formulaire. Les secrets vides d'une modification gardent la valeur
// enregistrée ; PlainPassword est le mot de passe SFTP en clair.
type Input struct {
	Settings
	PlainPassword string
	ExcludesText  string
	AccessCode    string
}

// Violations : messages par champ du formulaire ("" : erreur globale).
type Violations map[string][]string

// add ajoute un message de validation au champ.
func (v Violations) add(field, msg string) { v[field] = append(v[field], msg) }

// Service : réglages, sauvegarde, catalogue et restauration de la sauvegarde distante.
type Service struct {
	DB     *store.DB
	System system.Runner
	Now    func() time.Time
	Log    *slog.Logger
	// DBBackup : sauvegarde locale des bases lancée avant l'envoi (db:backup) ; nil : aucune.
	DBBackup func(ctx context.Context) error
	// SiteDBBackup : sauvegarde locale des bases d'un seul site (utilisateur), lancée avant
	// l'envoi de BackupSite ; nil : aucune.
	SiteDBBackup func(ctx context.Context, user string) error
	// LockFile : verrou partagé par la CLI et le panneau (une seule sauvegarde ou
	// restauration à la fois).
	LockFile string
	// AgePath : programme age dont la présence est vérifiée (AgeProgram si vide).
	AgePath string
	// ImportDump : rechargement d'une base depuis un dump, sous l'identité du site (scripts
	// d'import du paquet) ; nil : restauration des bases impossible.
	ImportDump func(ctx context.Context, database string, serverID int64, siteUser, file string) error
	// ExportDump : copie d'une base vers un fichier du site, sous l'identité du site (scripts
	// d'export du paquet), faite avant chaque restauration (OPS-04, G-374) ; nil : restauration
	// des bases refusée.
	ExportDump func(ctx context.Context, database string, serverID int64, siteUser, file string) error
	// Cipher : chiffrement des réglages secrets en base (G-205, AG-10) ; nil (secret applicatif
	// illisible) : enregistrés en clair, chiffrés au premier passage où il est lisible.
	Cipher *secret.Cipher
	// Spawn lance une tâche de fond (sauvegarde du bouton, restauration). Panneau : suivi de
	// lifecycle, annulé puis attendu à l'arrêt (OPS-01, G-371) ; nil : goroutine simple.
	Spawn func(func(ctx context.Context))
	// restore : restauration en cours dans ce processus (G-067).
	restore restoreState
}

const keyPrefix = "remote_backup_"

// secretKeys : réglages secrets de la sauvegarde distante, chiffrés en base par le secret
// applicatif (G-205, AG-10 : clé S3, JSON du compte Google, mot de passe SFTP obscurci par
// rclone, jeton Dropbox, en clair jusque-là). Le fichier de rclone, écrit en root (0600), les
// garde en clair : rclone les lit.
var secretKeys = map[string]bool{"secret_access_key": true, "service_account": true, "password": true, "refresh_token": true}

// SecretKeys : clés de config de ces réglages, pour « w3panel db encrypt-secrets ».
func SecretKeys() []string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(secretKeys)) {
		out = append(out, keyPrefix+k)
	}
	return out
}

// encPrefix : valeur chiffrée (sinon : valeur en clair d'avant G-205).
const encPrefix = "enc:"

// ErrSecretUnavailable : réglage chiffré, secret applicatif illisible.
var ErrSecretUnavailable = errors.New("remote backup settings are encrypted and the application secret is unavailable")

// Load lit les réglages ; nil si aucun fournisseur n'est configuré.
func (s *Service) Load(ctx context.Context) (*Settings, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT "key", COALESCE(value, '') FROM config WHERE "key" LIKE 'remote\_backup\_%' ESCAPE '\'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	kv := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		kv[strings.TrimPrefix(k, keyPrefix)] = v
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if kv["storage_provider"] == "" {
		return nil, nil
	}
	legacy := false
	for k := range secretKeys {
		v := kv[k]
		switch {
		case strings.HasPrefix(v, encPrefix):
			if s.Cipher == nil {
				return nil, ErrSecretUnavailable
			}
			plain, err := s.Cipher.Decrypt(strings.TrimPrefix(v, encPrefix))
			if err != nil {
				return nil, fmt.Errorf("remote backup setting %s: %w", k, err)
			}
			kv[k] = plain
		case v != "":
			legacy = true
		}
	}
	st := &Settings{
		Provider: kv["storage_provider"], Enabled: phpBool(kv["enabled"]), Frequency: kv["frequency"], StorageDirectory: kv["storage_directory"],
		Bucket: kv["bucket"], Region: kv["region"], AccessKey: kv["access_key"], SecretAccessKey: kv["secret_access_key"],
		Space: kv["space"], SpaceEndpoint: kv["space_endpoint"], Email: kv["email"], ServiceAccount: kv["service_account"],
		AuthMethod: kv["authentication_method"], Host: kv["host"], User: kv["user"], Port: kv["port"], Password: kv["password"],
		KeyFile: kv["key_file"], RefreshToken: kv["refresh_token"], AgeRecipient: kv["age_recipient"], HostKey: kv["host_key"],
	}
	st.ExecutionTime, _ = strconv.Atoi(kv["execution_time"])
	st.Retention, _ = strconv.Atoi(kv["retention_period"])
	if raw := kv["excludes"]; raw != "" {
		_ = json.Unmarshal([]byte(raw), &st.Excludes)
	}
	// Secrets encore en clair (avant G-205) : chiffrés tout de suite (réglages réécrits à
	// l'identique) ; un échec n'empêche pas la lecture.
	if legacy && s.Cipher != nil {
		if err := s.store(ctx, st); err != nil && s.Log != nil {
			s.Log.Error("sauvegarde distante : chiffrement des secrets", "err", err)
		}
	}
	return st, nil
}

// phpBool lit un booléen enregistré à la manière du PHP (« 1 », « 0 » ou vide).
func phpBool(s string) bool { return s != "" && s != "0" }

// ExcludesText : exclusions une par ligne (formulaire de modification).
func (s *Settings) ExcludesText() string { return strings.Join(s.Excludes, "\n") }

// --- Validation -------------------------------------------------------------------------------

var (
	hostRe     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	bucketRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	emailRe    = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	sftpUserRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
)

// iniSafe : valeur utilisable sur une ligne de rclone.conf (le PHP permettait d'injecter des
// clés dans la section [remote] par un saut de ligne).
func iniSafe(v string) bool {
	return !strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// validHost vérifie un nom d'hôte ou une adresse IP.
func validHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	return hostRe.MatchString(h)
}

// SplitExcludes : lignes non vides, sans espaces autour (array_filter + trim du PHP).
func SplitExcludes(text string) []string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// siteUsers : utilisateurs des sites (exclusions acceptées sous leur dossier).
func (s *Service) siteUsers(ctx context.Context) (map[string]bool, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT user FROM site`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out[u] = true
	}
	return out, rows.Err()
}

// validateExcludes : chaque ligne est le dossier d'un site (/home/<u>, site exclu) ou un
// chemin sous ce dossier. Le PHP testait l'existence de chaque chemin en root (`sudo test
// -e`), ce qui révélait l'existence de tout fichier ; un chemin hors des sites était accepté
// puis ignoré.
func (s *Service) validateExcludes(ctx context.Context, lines []string, v Violations) error {
	users, err := s.siteUsers(ctx)
	if err != nil {
		return err
	}
	for _, l := range lines {
		ok := iniSafe(l) && !strings.Contains(l, "..") && strings.HasPrefix(l, "/home/")
		if ok {
			rest := strings.TrimPrefix(l, "/home/")
			user, _, _ := strings.Cut(rest, "/")
			ok = users[user]
		}
		if !ok {
			v.add("excludes", fmt.Sprintf("%s is not valid.", l))
		}
	}
	return nil
}

// validateCommon : champs communs à tous les fournisseurs.
func (s *Service) validateCommon(ctx context.Context, in *Input, v Violations) error {
	ok := false
	for _, f := range Frequencies {
		ok = ok || f.Value == in.Frequency
	}
	if !ok {
		v.add("frequency", validate.MsgChoice)
	}
	if in.ExecutionTime < 0 || in.ExecutionTime > 23 {
		v.add("executionTime", validate.MsgChoice)
	}
	ok = false
	for _, r := range RetentionPeriods {
		ok = ok || r == strconv.Itoa(in.Retention)
	}
	if !ok {
		v.add("retentionPeriod", validate.MsgChoice)
	}
	in.StorageDirectory = strings.TrimSpace(in.StorageDirectory)
	switch {
	case strings.Trim(in.StorageDirectory, "/") == "":
		v.add("storageDirectory", validate.MsgNotBlank)
	case !iniSafe(in.StorageDirectory) || system.RclonePath(in.StorageDirectory) != nil:
		v.add("storageDirectory", validate.MsgNotValid)
	}
	in.AgeRecipient = strings.TrimSpace(in.AgeRecipient)
	if in.AgeRecipient != "" {
		if !system.AgeRecipientRe.MatchString(in.AgeRecipient) {
			v.add("ageRecipient", MsgAgeRecipient)
		} else if !s.ageInstalled() {
			v.add("ageRecipient", MsgAgeMissing)
		}
	}
	in.Excludes = SplitExcludes(in.ExcludesText)
	return s.validateExcludes(ctx, in.Excludes, v)
}

// Messages du chiffrement et de l'épinglage (G-067).
const (
	// Clés d'accès des stockages S3 (Amazon S3, Wasabi, DigitalOcean Spaces) et compte de
	// service Google : format contrôlé à l'enregistrement, avec un exemple (24 nov. 2026).
	MsgAccessKeyFormat = "This access key is not valid: 16 to 128 letters and digits are expected, for example AKIAIOSFODNN7EXAMPLE."
	MsgSecretKeyFormat = "This secret key is not valid: 20 to 128 letters, digits and the characters + / = are expected, for example wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY."
	MsgServiceAccount  = "This service account key is not valid: paste the whole JSON key file created in Google Cloud, for example {\"type\": \"service_account\", \"project_id\": \"…\", \"private_key\": \"-----BEGIN PRIVATE KEY-----…\", \"client_email\": \"…@….iam.gserviceaccount.com\", …}."
	MsgAgeRecipient    = "This value is not a valid age public key (age1…)."
	// MsgStorageNotWritable : identifiants bons, dossier de stockage impossible à écrire (L184).
	MsgStorageNotWritable = "Nothing can be written in this storage directory with these settings. For SFTP, the path starts at the root of the server: enter the full path of a folder that the account can write, for example /home/backup-user/backups."
	// MsgKeyFilePath : chemin de la clé privée SFTP mal formé ou hors de rootop.RcloneKeysDir.
	MsgKeyFilePath = "This value is not valid: the private key must be a file of /root/.config/rclone/keys/ on this server, for example /root/.config/rclone/keys/backup."
	MsgAgeMissing  = "The age program is not installed: install the age package."
	MsgHostKey     = "Fetch the host key of the server, check its fingerprint, then save."
	MsgHostKeyBad  = "This value is not a valid SSH host key (one \"type base64\" key per line)."
)

// ageInstalled : le programme age est présent et exécutable.
func (s *Service) ageInstalled() bool {
	p := s.AgePath
	if p == "" {
		p = AgeProgram
	}
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0
}

var (
	accessKeyRe = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)
	secretKeyRe = regexp.MustCompile(`^[A-Za-z0-9/+=]{20,128}$`)
)

// validateS3Keys : clé d'accès et clé secrète d'un stockage S3.
func validateS3Keys(v Violations, in *Input) {
	if requireValue(v, "accessKey", in.AccessKey) && !accessKeyRe.MatchString(in.AccessKey) {
		v.add("accessKey", MsgAccessKeyFormat)
	}
	if requireValue(v, "secretAccessKey", in.SecretAccessKey) && !secretKeyRe.MatchString(in.SecretAccessKey) {
		v.add("secretAccessKey", MsgSecretKeyFormat)
	}
}

// requireValue signale un champ obligatoire vide ; renvoie vrai si la valeur est présente.
func requireValue(v Violations, field, value string) bool {
	if strings.TrimSpace(value) == "" {
		v.add(field, validate.MsgNotBlank)
		return false
	}
	if !iniSafe(value) {
		v.add(field, validate.MsgNotValid)
		return false
	}
	return true
}

// validateProvider : champs propres au fournisseur ; les secrets vides d'une modification
// reprennent la valeur de prev.
func validateProvider(in *Input, prev *Settings, edit bool, v Violations) {
	keep := func(cur *string, old string) {
		if edit && strings.TrimSpace(*cur) == "" && prev != nil {
			*cur = old
		}
	}
	trim := func(p *string) { *p = strings.TrimSpace(*p) }
	switch in.Provider {
	case AmazonS3, Wasabi:
		trim(&in.AccessKey)
		trim(&in.SecretAccessKey)
		trim(&in.Bucket)
		keep(&in.SecretAccessKey, previousValue(prev, func(p *Settings) string { return p.SecretAccessKey }))
		validateS3Keys(v, in)
		if requireValue(v, "bucket", in.Bucket) && !bucketRe.MatchString(in.Bucket) {
			v.add("bucket", validate.MsgNotValid)
		}
		regions := AWSRegions
		if in.Provider == Wasabi {
			regions = WasabiRegions
		}
		if !inChoices(in.Region, regions) {
			v.add("region", validate.MsgChoice)
		}
	case DigitalOceanSpaces:
		trim(&in.AccessKey)
		trim(&in.SecretAccessKey)
		trim(&in.Space)
		trim(&in.SpaceEndpoint)
		keep(&in.SecretAccessKey, previousValue(prev, func(p *Settings) string { return p.SecretAccessKey }))
		validateS3Keys(v, in)
		if requireValue(v, "space", in.Space) && !bucketRe.MatchString(in.Space) {
			v.add("space", validate.MsgNotValid)
		}
		if requireValue(v, "spaceEndpoint", in.SpaceEndpoint) && !validHost(in.SpaceEndpoint) {
			v.add("spaceEndpoint", validate.MsgNotValid)
		}
	case GoogleDrive:
		trim(&in.Email)
		trim(&in.ServiceAccount)
		keep(&in.ServiceAccount, previousValue(prev, func(p *Settings) string { return p.ServiceAccount }))
		if requireValue(v, "email", in.Email) && !emailRe.MatchString(in.Email) {
			v.add("email", "This value is not a valid email address.")
		}
		if in.ServiceAccount == "" {
			v.add("serviceAccount", validate.MsgNotBlank)
		} else if _, err := compactServiceAccount(in.ServiceAccount); err != nil {
			v.add("serviceAccount", MsgServiceAccount)
		}
	case SFTP:
		trim(&in.Host)
		trim(&in.User)
		trim(&in.Port)
		trim(&in.KeyFile)
		if in.AuthMethod != "password" && in.AuthMethod != "key" {
			v.add("authenticationMethod", validate.MsgChoice)
		}
		if requireValue(v, "host", in.Host) && !validHost(in.Host) {
			v.add("host", validate.MsgNotValid)
		}
		if requireValue(v, "user", in.User) && !sftpUserRe.MatchString(in.User) {
			v.add("user", validate.MsgNotValid)
		}
		if p, err := strconv.Atoi(in.Port); err != nil || p < 1 || p > 65535 {
			v.add("port", validate.MsgNotValid)
		}
		in.HostKey = strings.TrimSpace(in.HostKey)
		if in.HostKey == "" {
			v.add("hostKey", MsgHostKey)
		} else if keys, err := ParseHostKeys(in.HostKey); err != nil {
			v.add("hostKey", MsgHostKeyBad)
		} else {
			in.HostKey = keys
		}
		switch in.AuthMethod {
		case "password":
			in.KeyFile = ""
			if in.PlainPassword == "" {
				if edit && prev != nil && prev.AuthMethod == "password" && prev.Password != "" {
					in.Password = prev.Password
				} else {
					v.add("password", validate.MsgNotBlank)
				}
			} else if !iniSafe(in.PlainPassword) {
				v.add("password", validate.MsgNotValid)
			}
		case "key":
			in.Password = ""
			// Clé sous le dossier des clés de rclone seulement (G-265, LP-AUDIT-142) : rclone
			// tourne en root, un chemin libre prêtait une clé de root (/root/.ssh/id_ed25519).
			if requireValue(v, "keyFile", in.KeyFile) && !ValidKeyFile(in.KeyFile) {
				v.add("keyFile", MsgKeyFilePath)
			}
		}
	case Dropbox:
		if !edit {
			v.add("accessCode", ErrDropboxRelay.Error())
		}
		if prev != nil {
			in.RefreshToken = prev.RefreshToken
		}
	}
}

// previousValue renvoie la valeur précédente du réglage (vide sans réglage précédent).
func previousValue(prev *Settings, f func(*Settings) string) string {
	if prev == nil {
		return ""
	}
	return f(prev)
}

// compactServiceAccount : compte de service JSON (objet de type service_account) ramené à
// une ligne pour service_account_credentials (le PHP l'écrivait dans un fichier lisible par
// le groupe wpanel).
func compactServiceAccount(raw string) (string, error) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return "", err
	}
	if t, _ := obj["type"].(string); t != "service_account" {
		return "", errors.New("type service_account attendu")
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// --- Configuration rclone et cron ----------------------------------------------------------

// RenderConfig : RcloneConfigBuilder (section [remote], « clé = valeur » dans l'ordre des
// gabarits du PHP). Google Drive : identifiants en ligne (service_account_credentials). SFTP
// avec clés épinglées : known_hosts_file (KnownHostsFile).
func RenderConfig(st *Settings) (string, error) { return renderConfig(st, KnownHostsFile) }

// renderConfig : RenderConfig avec le fichier known_hosts donné (copie candidate pendant la
// vérification d'une nouvelle configuration).
func renderConfig(st *Settings, knownHosts string) (string, error) {
	var kv [][2]string
	switch st.Provider {
	case AmazonS3:
		kv = [][2]string{{"type", "s3"}, {"provider", "AWS"}, {"env_auth", "true"}, {"acl", "bucket-owner-full-control"}, {"storage_class", "STANDARD"},
			{"region", st.Region}, {"access_key_id", st.AccessKey}, {"secret_access_key", st.SecretAccessKey}}
	case Wasabi:
		kv = [][2]string{{"type", "s3"}, {"provider", "Wasabi"}, {"env_auth", "true"}, {"acl", "private"},
			{"endpoint", "s3." + st.Region + ".wasabisys.com"}, {"access_key_id", st.AccessKey}, {"secret_access_key", st.SecretAccessKey}}
	case DigitalOceanSpaces:
		kv = [][2]string{{"type", "s3"}, {"provider", "DigitalOcean"}, {"acl", "bucket-owner-full-control"},
			{"endpoint", st.SpaceEndpoint}, {"access_key_id", st.AccessKey}, {"secret_access_key", st.SecretAccessKey}}
	case GoogleDrive:
		creds, err := compactServiceAccount(st.ServiceAccount)
		if err != nil {
			return "", err
		}
		kv = [][2]string{{"type", "drive"}, {"scope", "drive"}, {"service_account_credentials", creds}}
	case SFTP:
		kv = [][2]string{{"type", "sftp"}, {"shell_type", "unix"}, {"disable_hashcheck", "true"}, {"host", st.Host}, {"user", st.User}}
		if st.AuthMethod == "password" {
			kv = append(kv, [2]string{"pass", st.Password})
		} else {
			kv = append(kv, [2]string{"key_file", st.KeyFile})
		}
		kv = append(kv, [2]string{"port", st.Port})
		if st.HostKey != "" {
			kv = append(kv, [2]string{"known_hosts_file", knownHosts})
		}
	default:
		return "", fmt.Errorf("aucune configuration rclone générée pour %q", st.Provider)
	}
	var b strings.Builder
	b.WriteString("[remote]\n")
	for _, p := range kv {
		if !iniSafe(p[1]) {
			return "", fmt.Errorf("valeur invalide pour %s", p[0])
		}
		fmt.Fprintf(&b, "%s = %s\n", p[0], p[1])
	}
	return b.String(), nil
}

// RenderCron : Rclone::createCronJob, avec le saut de ligne final que le PHP obtenait par
// `echo` (cron ignore une dernière ligne qui n'en a pas).
// LowPriority : préfixe des tâches de nuit qui lisent tous les sites (G-382) : processeur à
// nice 10, disque au plus bas de la classe ordinaire (pas la classe « idle », qui peut ne jamais
// avancer sur un disque toujours occupé).
const LowPriority = "/usr/bin/nice -n 10 /usr/bin/ionice -c2 -n7 "

func RenderCron(frequency string, hour int) string {
	// Priorité réduite (PERF-09, G-382) : tar, age et rclone, lancés par la commande, en héritent.
	// Sortie dans le journal comme les autres tâches : « &> /dev/null » était lu par le sh de cron
	// comme « & > /dev/null » (commande en arrière-plan, OPS-15).
	cmd := `wpanel ` + LowPriority + `/usr/bin/wpanelctl remote-backup:create --delay=true 2>&1 | /usr/bin/systemd-cat -t w3panel-cron`
	if frequency == "daily" {
		return fmt.Sprintf("MAILTO=\"\"\n0 %d * * * %s\n", hour, cmd)
	}
	return fmt.Sprintf("MAILTO=\"\"\n0 */%s * * * %s\n", frequency, cmd)
}

// testPath : chemin listé pour vérifier les identifiants (le seau ou l'espace ; la racine
// pour Google Drive, SFTP et une configuration personnalisée : le PHP listait le dossier de
// stockage en SFTP, qui devait donc déjà exister).
func testPath(st *Settings) string {
	switch st.Provider {
	case AmazonS3, Wasabi:
		return st.Bucket + "/"
	case DigitalOceanSpaces:
		return st.Space + "/"
	}
	return ""
}

// commandRunner renvoie une fonction qui lance une commande construite, sauf si sa
// construction a échoué : s.commandRunner(ctx)(system.X(…)).
func (s *Service) commandRunner(ctx context.Context) func(system.Cmd, error) (system.Result, error) {
	return func(c system.Cmd, err error) (system.Result, error) {
		if err != nil {
			return system.Result{}, err
		}
		return s.System.Run(ctx, c)
	}
}

// checkRemote vérifie les identifiants auprès du stockage. Erreur renvoyée : panne locale.
func (s *Service) checkRemote(ctx context.Context, st *Settings, v Violations) error {
	field := map[string]string{AmazonS3: "accessKey", Wasabi: "accessKey", DigitalOceanSpaces: "accessKey", GoogleDrive: "serviceAccount",
		SFTP: "user", CustomRclone: "storageDirectory"}[st.Provider]
	if st.Provider == CustomRclone {
		// Configuration écrite à la main par l'administrateur dans rclone.conf.
		if _, err := s.commandRunner(ctx)(system.RcloneList("", "")); err != nil {
			v.add(field, "The rclone configuration is not valid: no working [remote] in "+ConfigFile+".")
		}
		return nil
	}
	conf, err := renderConfig(st, KnownHostsCandidate)
	if err != nil {
		v.add(field, MsgCredentials)
		return nil
	}
	if st.Provider == SFTP && st.HostKey != "" {
		known, err := KnownHostsContent(st.Host, st.Port, st.HostKey)
		if err != nil {
			v.add("hostKey", MsgHostKeyBad)
			return nil
		}
		if _, err := s.commandRunner(ctx)(system.Mkdir(ConfigDir, "700", "root", "root", system.AsRoot)); err != nil {
			return err
		}
		if err := system.WriteFile(ctx, s.System, system.File{Path: KnownHostsCandidate, Content: []byte(known), Mode: "600", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
			return err
		}
		defer func() {
			if c, err := system.Remove(KnownHostsCandidate, false, system.AsRoot); err == nil {
				_, _ = s.System.Run(context.WithoutCancel(ctx), c)
			}
		}()
	}
	if _, err := s.commandRunner(ctx)(system.RcloneTest(testPath(st), st.Account(), []byte(conf), StorageRoot(st))); err != nil {
		var se *system.Error
		if !errors.As(err, &se) {
			return err
		}
		if se.Code == system.RcloneTestWriteRefused {
			v.add("storageDirectory", MsgStorageNotWritable)
		} else {
			v.add(field, MsgCredentials)
		}
	}
	return nil
}

// Save : handleRemoteBackup*Form et *EditForm. Les champs sont contrôlés, les identifiants
// vérifiés auprès du stockage, puis rclone.conf (et known_hosts en SFTP) et la tâche cron
// sont écrits avant la base (remplacement de toutes les clés remote_backup_* dans une
// transaction). Renvoie les violations (rien n'est écrit) ou les réglages enregistrés.
func (s *Service) Save(ctx context.Context, in Input, edit bool) (Violations, *Settings, error) {
	v := Violations{}
	if !KnownProvider(in.Provider) {
		return nil, nil, fmt.Errorf("Storage Provider %s is not supported.", in.Provider)
	}
	prev, err := s.Load(ctx)
	if err != nil {
		return nil, nil, err
	}
	if prev != nil && prev.Provider != in.Provider {
		prev = nil
	}
	if err := s.validateCommon(ctx, &in, v); err != nil {
		return nil, nil, err
	}
	validateProvider(&in, prev, edit, v)
	if len(v) > 0 {
		return v, nil, nil
	}
	st := in.Settings
	if st.Provider == SFTP && st.AuthMethod == "password" && in.PlainPassword != "" {
		res, err := s.commandRunner(ctx)(system.RcloneObscure(in.PlainPassword), nil)
		if err != nil {
			return nil, nil, err
		}
		st.Password = strings.TrimSpace(string(res.Stdout))
		if st.Password == "" || !iniSafe(st.Password) {
			return nil, nil, errors.New("rclone obscure: unexpected output")
		}
	}
	if st.Provider != Dropbox {
		if err := s.checkRemote(ctx, &st, v); err != nil {
			return nil, nil, err
		}
		if len(v) > 0 {
			return v, nil, nil
		}
	}
	if err := s.writeConfigFiles(ctx, &st); err != nil {
		return nil, nil, err
	}
	if err := s.writeSchedule(ctx, &st); err != nil {
		return nil, nil, err
	}
	if err := s.store(ctx, &st); err != nil {
		return nil, nil, err
	}
	return nil, &st, nil
}

// writeConfigFiles écrit rclone.conf (et known_hosts en SFTP avec clés épinglées) pour les
// réglages st. Custom Rclone (fichier écrit à la main par l'administrateur) et Dropbox : rien.
func (s *Service) writeConfigFiles(ctx context.Context, st *Settings) error {
	if st.Provider == Dropbox || st.Provider == CustomRclone {
		return nil
	}
	conf, err := RenderConfig(st)
	if err != nil {
		return err
	}
	if _, err := s.commandRunner(ctx)(system.Mkdir(ConfigDir, "700", "root", "root", system.AsRoot)); err != nil {
		return err
	}
	if st.Provider == SFTP && st.HostKey != "" {
		known, err := KnownHostsContent(st.Host, st.Port, st.HostKey)
		if err != nil {
			return err
		}
		if err := system.WriteFile(ctx, s.System, system.File{Path: KnownHostsFile, Content: []byte(known), Mode: "600", Owner: "root", Group: "root", As: system.AsRoot}); err != nil {
			return err
		}
	}
	return system.WriteFile(ctx, s.System, system.File{Path: ConfigFile, Content: []byte(conf), Mode: "600", Owner: "root", Group: "root", As: system.AsRoot})
}

// writeSchedule écrit la tâche cron de la sauvegarde distante.
func (s *Service) writeSchedule(ctx context.Context, st *Settings) error {
	return system.WriteFile(ctx, s.System, system.File{Path: CronFile, Content: []byte(RenderCron(st.Frequency, st.ExecutionTime)), Mode: "644", Owner: "root", Group: "root", As: system.AsRoot})
}

// RestoreConfigFiles réécrit rclone.conf (et known_hosts) depuis les réglages enregistrés,
// sans rien vérifier ni enregistrer : reprise d'un serveur perdu (OPS-03, G-372), où la base
// du panneau revient de l'archive système mais pas ces fichiers. Custom Rclone et Dropbox :
// rien (le fichier de l'administrateur, ou le fichier de clé SFTP, est à remettre à la main).
// ErrNotConfigured sans réglages.
func (s *Service) RestoreConfigFiles(ctx context.Context) error {
	st, err := s.Load(ctx)
	if err != nil {
		return err
	}
	if st == nil {
		return ErrNotConfigured
	}
	return s.writeConfigFiles(ctx, st)
}

// RestoreSchedule réécrit la tâche cron de la sauvegarde distante depuis les réglages
// enregistrés (reprise d'un serveur, OPS-03, G-372 : seulement une fois les sites restaurés,
// sinon une sauvegarde de sites vides pourrait pousser les bonnes archives hors de la durée de
// conservation). ErrNotConfigured sans réglages.
func (s *Service) RestoreSchedule(ctx context.Context) error {
	st, err := s.Load(ctx)
	if err != nil {
		return err
	}
	if st == nil {
		return ErrNotConfigured
	}
	return s.writeSchedule(ctx, st)
}

// keys : clés enregistrées par fournisseur, dans l'ordre du PHP.
func keys(st *Settings) [][2]string {
	enabled := "0"
	if st.Enabled {
		enabled = "1"
	}
	excludes := backupexcludes.Encode(st.Excludes)
	kv := [][2]string{{"storage_provider", st.Provider}, {"enabled", enabled}, {"frequency", st.Frequency},
		{"execution_time", strconv.Itoa(st.ExecutionTime)}, {"retention_period", strconv.Itoa(st.Retention)}}
	switch st.Provider {
	case AmazonS3, Wasabi:
		kv = append(kv, [2]string{"bucket", st.Bucket}, [2]string{"region", st.Region}, [2]string{"access_key", st.AccessKey}, [2]string{"secret_access_key", st.SecretAccessKey})
	case DigitalOceanSpaces:
		kv = append(kv, [2]string{"space", st.Space}, [2]string{"space_endpoint", st.SpaceEndpoint}, [2]string{"access_key", st.AccessKey}, [2]string{"secret_access_key", st.SecretAccessKey})
	case GoogleDrive:
		kv = append(kv, [2]string{"email", st.Email}, [2]string{"service_account", st.ServiceAccount})
	case SFTP:
		kv = append(kv, [2]string{"authentication_method", st.AuthMethod}, [2]string{"host", st.Host}, [2]string{"user", st.User}, [2]string{"port", st.Port})
		if st.HostKey != "" {
			kv = append(kv, [2]string{"host_key", st.HostKey})
		}
		if st.AuthMethod == "password" {
			kv = append(kv, [2]string{"password", st.Password})
		} else {
			kv = append(kv, [2]string{"key_file", st.KeyFile})
		}
	}
	kv = append(kv, [2]string{"storage_directory", st.StorageDirectory}, [2]string{"excludes", excludes})
	if st.AgeRecipient != "" {
		kv = append(kv, [2]string{"age_recipient", st.AgeRecipient})
	}
	if st.Provider == Dropbox && st.RefreshToken != "" {
		kv = append(kv, [2]string{"refresh_token", st.RefreshToken})
	}
	return kv
}

// store remplace toutes les clés remote_backup_* par celles de st, dans une transaction.
func (s *Service) store(ctx context.Context, st *Settings) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM config WHERE "key" LIKE 'remote\_backup\_%' ESCAPE '\'`); err != nil {
		return err
	}
	for _, p := range keys(st) {
		value := p[1]
		if secretKeys[p[0]] && value != "" && s.Cipher != nil {
			enc, err := s.Cipher.Encrypt(value)
			if err != nil {
				return err
			}
			value = encPrefix + enc
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO config ("key", value) VALUES (?, ?)`, keyPrefix+p[0], value); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// EventData : données d'audit (mêmes clés que le PHP ; « e-mail » et « endpoint » aussi en
// modification, où le PHP écrivait « e-amil » et « spaceEndpoint » ; « encrypted » en plus).
func EventData(st *Settings) map[string]any {
	enabled := 0
	if st.Enabled {
		enabled = 1
	}
	var freq any = st.Frequency
	if n, err := strconv.Atoi(st.Frequency); err == nil {
		freq = n
	}
	d := map[string]any{"storageProvider": st.Provider, "remoteBackupEnabled": enabled, "frequency": freq, "executionTime": st.ExecutionTime}
	switch st.Provider {
	case AmazonS3, Wasabi:
		d["bucket"], d["region"] = st.Bucket, st.Region
	case DigitalOceanSpaces:
		d["space"], d["endpoint"] = st.Space, st.SpaceEndpoint
	case GoogleDrive:
		d["e-mail"] = st.Email
	case SFTP:
		d["authenticationMethod"], d["host"], d["user"], d["port"] = st.AuthMethod, st.Host, st.User, st.Port
	}
	d["storageDirectory"] = st.StorageDirectory
	d["encrypted"] = st.AgeRecipient != ""
	return d
}

// Delete : RemoteBackupController::delete. Clés, tâche cron et ancien dossier d'identifiants
// supprimés ; rclone.conf aussi (le PHP le laissait, secrets compris), sauf pour une
// configuration personnalisée écrite par l'administrateur.
func (s *Service) Delete(ctx context.Context) error {
	st, err := s.Load(ctx)
	if err != nil {
		return err
	}
	if _, err := s.commandRunner(ctx)(system.Remove(CronFile, false, system.AsRoot)); err != nil {
		return err
	}
	// Ancien fichier du PHP, dans le dossier du panneau : retiré sous son identité, plus en root.
	if _, err := s.commandRunner(ctx)(system.Remove(LegacyCreds, true, system.AsPanel)); err != nil {
		return err
	}
	for _, f := range []string{KnownHostsFile, KnownHostsCandidate} {
		if _, err := s.commandRunner(ctx)(system.Remove(f, false, system.AsRoot)); err != nil {
			return err
		}
	}
	if st != nil && st.Provider != CustomRclone {
		if _, err := s.commandRunner(ctx)(system.Remove(ConfigFile, false, system.AsRoot)); err != nil {
			return err
		}
	}
	_, err = s.DB.ExecContext(ctx, `DELETE FROM config WHERE "key" LIKE 'remote\_backup\_%' ESCAPE '\'`)
	return err
}

// configValue : valeur de la table config (vide si absente).
func (s *Service) configValue(ctx context.Context, key string) (string, error) {
	var v sql.NullString
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM config WHERE "key" = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v.String, err
}

// ValidKeyFile : clé privée d'une sauvegarde SFTP dans rootop.RcloneKeysDir, sans sous-dossier
// (même règle que w3panel-root, CheckRcloneConf).
func ValidKeyFile(path string) bool {
	name, ok := strings.CutPrefix(path, rootop.RcloneKeysDir+"/")
	return ok && keyNameRe.MatchString(name)
}

// keyNameRe : nom d'un fichier de clé (rootop.rcloneKeyNameRe).
var keyNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
