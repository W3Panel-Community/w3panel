package cloud

import (
	"regexp"
	"time"

	"w3panel/internal/system"
)

// Formes des valeurs d'accès des hébergeurs, contrôlées avant l'appel à l'API, avec un exemple
// dans le message (24 nov. 2026).
var (
	hetznerTokenRe = regexp.MustCompile(`^[A-Za-z0-9]{64}$`)
	vultrKeyRe     = regexp.MustCompile(`^[A-Z0-9]{30,40}$`)
	doTokenRe      = regexp.MustCompile(`^(do[a-z]_v1_)?[a-f0-9]{64}$`)
	awsAccessKeyRe = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	awsSecretKeyRe = regexp.MustCompile(`^[A-Za-z0-9/+=]{20,128}$`)
)

// Messages des valeurs d'accès mal formées.
const (
	MsgHetznerToken = "This API token is not valid: 64 letters and digits are expected, created in the Hetzner Cloud Console (Security > API Tokens), for example 9crEB30IharQZjZLa7DQEp1ktjysqYKoS24ClVZIxtrtQImooLgQImW5XOgiEmgZ."
	MsgVultrKey     = "This API key is not valid: about 36 uppercase letters and digits are expected, shown in the Vultr customer portal (Account > API), for example LMU3HMCA4NBZ6NQ3H6HYRJ7L6Z2XFTQS87GZ."
	MsgDOToken      = "This access token is not valid: a DigitalOcean personal access token is expected (API > Tokens), dop_v1_ followed by 64 hexadecimal characters, for example dop_v1_0123456789abcdef…."
	// MsgCredentialsUnreadable : le secret applicatif a changé (réinstallation, fichier perdu).
	MsgCredentialsUnreadable = "The saved credentials can no longer be read: enter them again."
	MsgAWSAccessKey          = "This access key ID is not valid: 16 to 128 uppercase letters and digits are expected, for example AKIAIOSFODNN7EXAMPLE."
	MsgAWSSecretKey          = "This secret access key is not valid: 20 to 128 letters, digits and the characters + / = are expected, for example wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY."
	MsgGCEServiceAccount     = "These service account keys are not valid: paste the whole JSON key file created in Google Cloud, for example {\"type\": \"service_account\", \"project_id\": \"…\", \"private_key\": \"-----BEGIN PRIVATE KEY-----…\", \"client_email\": \"…@….iam.gserviceaccount.com\", …}."
)

// tokenField : identifiant d'un seul jeton (Hetzner, Vultr, DigitalOcean).
func tokenField(name, key, label, placeholder string, format *regexp.Regexp, msg string) []CredField {
	return []CredField{{Name: name, Key: key, Label: label, Placeholder: placeholder, Secret: true, Mask: Mask, Audit: AuditMask, Format: format.MatchString, FormatMessage: msg}}
}

// Specs : fournisseurs livrés, avec leurs vrais points d'accès. now : horloge des noms datés.
func Specs(now func() time.Time) []*Spec {
	return []*Spec{
		{
			Cloud: "hetzner", Label: "Hetzner", Dir: "Hetzner", Noun: "Snapshot", EventPrefix: "HETZNER", Command: "hetzner:snapshot:create",
			AutoKey: "hetzner_automatic_snapshots", FreqKey: "hetzner_snapshots_frequency", RetKey: "hetzner_snapshots_retention_period",
			Creds:    tokenField("apiToken", "hetzner_api_token", "Api Token", "9crEB30IharQZjZLa7DQEp1ktjysqYKoS24ClVZIxtrtQImooLgQImW5XOgiEmgZ", hetznerTokenRe, MsgHetznerToken),
			CredForm: "apiTokenForm", CredEvent: "HETZNER_API_TOKEN_UPDATE",
			CredSaved: "Api Token has been saved.", CredInvalid: "Api Token is not valid.",
			Frequencies: Frequencies,
			New: func(cred []string, _ string) Provider {
				return &Hetzner{API: API{BaseURL: HetznerAPI, Token: cred[0]}, Metadata: Metadata{BaseURL: HetznerMetadata}, Now: now}
			},
		},
		{
			Cloud: "vultr", Label: "Vultr", Dir: "Vultr", Noun: "Snapshot", EventPrefix: "VULTR", Command: "vultr:snapshot:create",
			AutoKey: "vultr_automatic_snapshots", FreqKey: "vultr_snapshots_frequency", RetKey: "vultr_snapshots_retention_period",
			Creds:    tokenField("apiKey", "vultr_api_key", "Api Key", "LMU3HMCA4NBZ6NQ3H6HYRJ7L6Z2XFTQS87GZ", vultrKeyRe, MsgVultrKey),
			CredForm: "apiKeyForm", CredEvent: "VULTR_API_KEY_UPDATE",
			CredSaved: "Api Key has been saved.", CredInvalid: "Api Key is not valid.",
			Frequencies: Frequencies[1:], // pas « Every Hour » chez Vultr
			New: func(cred []string, _ string) Provider {
				return &Vultr{API: API{BaseURL: VultrAPI, Token: cred[0]}, Metadata: Metadata{BaseURL: VultrMetadata}}
			},
		},
		{
			Cloud: "do", Label: "Digital Ocean", Dir: "Do", Noun: "Snapshot", EventPrefix: "DO", Command: "do:snapshot:create",
			AutoKey: "do_automatic_snapshots", FreqKey: "do_snapshots_frequency", RetKey: "do_snapshots_retention_period",
			Creds:    tokenField("accessToken", "do_access_token", "Access Token", "dop_v1_0123456789abcdef…", doTokenRe, MsgDOToken),
			CredForm: "accessTokenForm", CredEvent: "DO_ACCESS_TOKEN_UPDATE",
			CredSaved: "Access Token has been saved.", CredInvalid: "Access Token is not valid.",
			Frequencies: Frequencies,
			New: func(cred []string, _ string) Provider {
				return &DigitalOcean{API: API{BaseURL: DigitalOceanAPI, Token: cred[0]}, Metadata: Metadata{BaseURL: DigitalOceanMetadata}, Now: now}
			},
		},
		{
			Cloud: "aws", Label: "Amazon Web Services", Dir: "Aws", Noun: "Image", EventPrefix: "AWS", Command: "aws:image:create",
			AutoKey: "aws_automatic_images", FreqKey: "aws_images_frequency", RetKey: "aws_images_retention_period",
			Creds: []CredField{
				// L'identifiant de clé n'est pas secret : réaffiché tel quel, comme le PHP.
				{Name: "accessKey", Key: "aws_access_key", Label: "AWS Access Key", Placeholder: "AKIAJPX1RHHVYWQ45NSA87", Audit: AuditMask, Format: awsAccessKeyRe.MatchString, FormatMessage: MsgAWSAccessKey},
				{Name: "secretAccessKey", Key: "aws_secret_access_key", Label: "AWS Secret Access Key", Secret: true, Placeholder: "lubkWMvb5f46GWoniX7oYbh1wq7XP+LUObym+HG1", Mask: Mask, Audit: AuditMask,
					Format: awsSecretKeyRe.MatchString, FormatMessage: MsgAWSSecretKey},
			},
			CredForm: "accessKeysForm", CredEvent: "AWS_ACCESS_KEYS_UPDATE",
			CredSaved: "AWS Access Keys have been saved.", CredInvalid: "AWS Access Keys are not valid.",
			CreateFailed: "Creating an AWS image failed", CleanFailed: "Cleaning old AWS images failed",
			Frequencies: Frequencies,
			New: func(cred []string, uid string) Provider {
				return &AWS{AccessKey: cred[0], SecretKey: cred[1], InstanceUID: uid, Metadata: Metadata{BaseURL: AWSMetadata}, Now: now}
			},
		},
		{
			Cloud: "gce", Label: "Google Compute Engine", Dir: "Gce", Noun: "Snapshot", EventPrefix: "GCE", Command: "gce:snapshot:create",
			AutoKey: "gce_automatic_snapshots", FreqKey: "gce_snapshots_frequency", RetKey: "gce_snapshots_retention_period",
			Creds: []CredField{
				// Clé JSON réaffichée sans private_key ni private_key_id ; absente du journal
				// d'audit (le PHP n'y écrivait rien non plus).
				{Name: "serviceAccountKeys", Key: "gce_service_account_keys", Label: "Service Account Keys", Textarea: true, Secret: true, Mask: MaskServiceAccount,
					Format: func(v string) bool { _, err := ParseServiceAccount(v); return err == nil }, FormatMessage: MsgGCEServiceAccount},
			},
			CredForm: "serviceAccountKeysForm", CredEvent: "GCE_SERVICE_ACCOUNTS_UPDATE",
			// Le PHP affichait « Server Account Keys are not valid. » (faute de frappe, sans
			// traduction) au formulaire et « Service Account Keys… » ailleurs.
			CredSaved: "Service Account Keys have been saved.", CredInvalid: "Service Account Keys are not valid.",
			Frequencies: Frequencies,
			New: func(cred []string, uid string) Provider {
				key, err := ParseServiceAccount(cred[0])
				if err != nil {
					return &GCE{InstanceUID: uid, Metadata: Metadata{BaseURL: GCEMetadata, Header: GCEMetadataHeader}, Now: now}
				}
				return &GCE{Key: key, InstanceUID: uid, Metadata: Metadata{BaseURL: GCEMetadata, Header: GCEMetadataHeader}, Now: now}
			},
		},
		{
			Cloud: ZFSCloud, Label: "ZFS Snapshot", Dir: "Zfs", Noun: "Snapshot", EventPrefix: "ZFS", Command: "zfs:snapshot:create",
			AutoKey: "zfs_automatic_snapshots", FreqKey: "zfs_snapshots_frequency", RetKey: "zfs_snapshots_retention_period",
			CreateFailed: "Creating a ZFS snapshot failed", CleanFailed: "Cleaning old ZFS snapshots failed",
			Frequencies: Frequencies,
			Dataset:     func() (string, bool) { return HomeDataset(ZFSMounts, ZFSTarget) },
			NewLocal: func(run system.Runner, clock func() time.Time) Provider {
				return &ZFS{Run: run, Now: clockOrNow(clock)}
			},
		},
	}
}

// SpecFor renvoie le fournisseur d'une liste (nil si absent).
func SpecFor(specs []*Spec, cloud string) *Spec {
	for _, s := range specs {
		if s.Cloud == cloud {
			return s
		}
	}
	return nil
}

// SecretKeys : clés de config des identifiants chiffrés en base (CredField.Secret).
func SecretKeys() []string {
	var out []string
	for _, sp := range Specs(time.Now) {
		for _, c := range sp.Creds {
			if c.Secret {
				out = append(out, c.Key)
			}
		}
	}
	return out
}
