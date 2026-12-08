package panel

import (
	"testing"

	"w3panel/internal/remotebackup"
)

// Sauvegarde distante en modification : les champs secrets laissés vides rappellent les 3
// derniers caractères du secret enregistré (jamais davantage) ; en création, l'exemple reste.
func TestRemoteBackupSecretHints(t *testing.T) {
	placeholder := func(provider string, edit bool, st *remotebackup.Settings, field string) string {
		t.Helper()
		fd := remoteBackupFormFor(provider, edit, st).Field(field)
		if fd == nil {
			t.Fatalf("%s : champ %s absent", provider, field)
		}
		for _, a := range fd.Attr {
			if a.Key == "placeholder" {
				return a.Value
			}
		}
		return ""
	}
	s3 := &remotebackup.Settings{Provider: remotebackup.AmazonS3, SecretAccessKey: "wJalrXUtnFEMI/K7MDENG"}
	for _, c := range []struct {
		provider, field string
		edit            bool
		st              *remotebackup.Settings
		want            string
	}{
		{remotebackup.AmazonS3, "secretAccessKey", true, s3, "••••••••ENG"},
		{remotebackup.AmazonS3, "secretAccessKey", false, nil, "lubkWMvb5f46GWoniX7oYbh1wq7XP+LUObym+HG1"},
		{remotebackup.Wasabi, "secretAccessKey", true, &remotebackup.Settings{SecretAccessKey: "s3cret"}, "••••••••"},
		{remotebackup.DigitalOceanSpaces, "secretAccessKey", true, &remotebackup.Settings{SecretAccessKey: "abcdefgh12"}, "••••••••h12"},
		{remotebackup.SFTP, "password", true, &remotebackup.Settings{AuthMethod: "password", Password: "hHt3Pq2a5PHY-4UTIrfP0iNtM58dpO69JRWv"}, "••••••••abc"},
		{remotebackup.SFTP, "password", true, &remotebackup.Settings{AuthMethod: "key", KeyFile: "/root/.ssh/id"}, "****************"},
		{remotebackup.GoogleDrive, "serviceAccount", true, &remotebackup.Settings{ServiceAccount: `{"type":"service_account","private_key_id":"079ff00946151a15e54969bee627d4697356c8f2","private_key":"-----BEGIN PRIVATE KEY-----"}`},
			`"private_key_id": "••••••••8f2"`},
		{remotebackup.GoogleDrive, "serviceAccount", true, &remotebackup.Settings{ServiceAccount: "illisible"}, ""},
	} {
		if got := placeholder(c.provider, c.edit, c.st, c.field); got != c.want {
			t.Errorf("%s %s (modification %v) : %q, attendu %q", c.provider, c.field, c.edit, got, c.want)
		}
	}
}
