package i18n

import (
	"encoding/xml"
	"html"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"w3panel/internal/stagingname"
)

func cat(t *testing.T) *Catalog {
	t.Helper()
	c, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLocalesComplete(t *testing.T) {
	if len(Locales) != 33 {
		t.Fatalf("%d locales, 33 attendues", len(Locales))
	}
	c := cat(t)
	for _, l := range Locales {
		// Chaque locale a un catalogue « messages », directement ou par sa locale parente.
		found := false
		for _, f := range fallbacks(l.Code) {
			if f != "en" && c.Has("messages", f) || l.Code == "en" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s : aucun catalogue", l.Code)
		}
	}
}

func TestTrans(t *testing.T) {
	c := cat(t)
	if got := c.Trans("Yes", "messages", "fr", nil); got != "Oui" {
		t.Fatalf("fr : %q", got)
	}
	if got := c.Trans("Yes", "messages", "en", nil); got != "Yes" {
		t.Fatalf("en : %q", got)
	}
	if got := c.Trans("Texte inconnu", "messages", "fr", nil); got != "Texte inconnu" {
		t.Fatalf("clé absente : %q", got)
	}
	// fi_fi n'a pas de fichier : repli sur « fi » (fichier messages.fi.xlf), pas sur l'anglais.
	if got := c.Trans("Yes", "messages", "fi_fi", nil); got == "Yes" {
		t.Fatalf("fi_fi devrait se replier sur fi : %q", got)
	}
	if got := c.Trans("An error has occurred, error message: %errorMessage%", "messages", "en", map[string]string{"%errorMessage%": "boom"}); !strings.HasSuffix(got, "boom") {
		t.Fatalf("paramètre : %q", got)
	}
}

func TestSecurityDomain(t *testing.T) {
	c := cat(t)
	if got := c.Trans("Invalid credentials.", "security", "fr", nil); got == "Invalid credentials." || got == "" {
		t.Fatalf("domaine security non traduit : %q", got)
	}
}

func TestCDATAKept(t *testing.T) {
	c := cat(t)
	for src := range c.msgs["messages"]["en"] {
		if strings.Contains(src, "license terms") {
			// Chaque langue mène aux pages publiées sur w3panel.io : en français pour le français, en anglais ailleurs.
			for lang := range c.msgs["messages"] {
				terms, privacy := "https://w3panel.io/en/terms-of-use", "https://w3panel.io/en/privacy-policy"
				if lang == "fr" {
					terms, privacy = "https://w3panel.io/conditions-generales-d-utilisation", "https://w3panel.io/politique-de-confidentialite"
				}
				got := c.Trans(src, "messages", lang, nil)
				if !strings.Contains(got, `<a href="`+terms+`"`) || !strings.Contains(got, `<a href="`+privacy+`"`) {
					t.Errorf("%s : liens perdus ou changés : %q", lang, got)
				}
			}
			return
		}
	}
	t.Fatal("message des conditions de licence absent")
}

func TestFallbackOrder(t *testing.T) {
	if got := strings.Join(fallbacks("zh_HANS"), ","); got != "zh_HANS,zh,en" {
		t.Fatal(got)
	}
	if got := strings.Join(fallbacks("en"), ","); got != "en" {
		t.Fatal(got)
	}
}

// Chaque fichier XLIFF : identifiants uniques, aucune source en double ; dans « messages »,
// les paramètres (%nom%) de chaque traduction sont exactement ceux du texte source (le
// domaine « security » a des formes plurielles, qui répètent ou omettent %minutes%).
func TestCatalogFilesConsistent(t *testing.T) {
	param := regexp.MustCompile(`%[A-Za-z]+%`)
	entries, err := fs.ReadDir(files, "translations")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := fs.ReadFile(files, "translations/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Units []struct {
				ID     string `xml:"id,attr"`
				Source string `xml:"source"`
				Target string `xml:"target"`
			} `xml:"file>body>trans-unit"`
		}
		if err := xml.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s : %v", e.Name(), err)
		}
		ids, sources := map[string]bool{}, map[string]bool{}
		for _, u := range doc.Units {
			if ids[u.ID] {
				t.Errorf("%s : identifiant %q en double", e.Name(), u.ID)
			}
			ids[u.ID] = true
			if sources[u.Source] {
				t.Errorf("%s : source %q en double", e.Name(), u.Source)
			}
			sources[u.Source] = true
			if u.Target == "" || !strings.HasPrefix(e.Name(), "messages.") {
				continue
			}
			// Un pluriel (formes séparées par « | ») a autant de formes que la langue en demande
			// (une en japonais, trois en russe, six en arabe) : chaque forme doit alors porter
			// les paramètres d'une forme de la source (G-367). Sinon, mêmes paramètres, en même nombre.
			params := func(s string) string {
				p := param.FindAllString(s, -1)
				sort.Strings(p)
				return strings.Join(p, ",")
			}
			if strings.Contains(u.Source, "|") {
				forms := map[string]bool{}
				for _, f := range strings.Split(u.Source, "|") {
					forms[params(f)] = true
				}
				for _, f := range strings.Split(u.Target, "|") {
					if !forms[params(f)] {
						t.Errorf("%s : la forme %q a les paramètres [%s], qu'aucune forme de la source n'a", e.Name(), f, params(f))
					}
				}
				continue
			}
			if want, got := params(u.Source), params(u.Target); want != got {
				t.Errorf("%s : %q a les paramètres [%s], la source [%s]", e.Name(), u.Target, got, want)
			}
		}
	}
}

// Libellés ajoutés par W3Panel, traduits dans toutes les langues le 15 nov. 2026 (G-070) :
// un échantillon pris dans chaque partie de l'interface doit l'être partout. Les termes que
// certains catalogues laissent en anglais (« ZFS Snapshot ») en sont exclus ; les libellés de DNS-01, retiré
// (G-077), aussi.
func TestW3PanelLabelsTranslated(t *testing.T) {
	c := cat(t)
	sample := []string{
		"Toggle theme", "Open menu", "Copy", "This folder is empty.", "Setup Token", "API Keys",
		"Allowed IPs", "ZFS is not available: /home is not on a ZFS dataset.", "Site Usage", "Alerts",
		"The alert settings have been saved.",
		"Encryption (age public key)", "Fetch Host Key",
		"This PHP version is used by sites.", "The restore has been started in the background.",
		"interrupted (the panel was restarted during the restore)",
		// G-086 : libellés ajoutés depuis G-070 (DNS-01, Redis, FTP, pare-feu, retouches du 17 nov.).
		"Add my IP", "DNS Validation", "Configured in the SMTP tab.", "The SMTP settings have been saved.", "Redis Settings have been saved.",
		"Memory Limit (MB)", "Usual values: 644 for files, 755 for folders, 640 or 600 for files that contain passwords (wp-config.php, .env).",
	}
	for _, l := range Locales {
		if l.Code == "en" {
			continue
		}
		for _, s := range sample {
			if got := c.Trans(s, "messages", l.Code, nil); got == s {
				t.Errorf("%s : %q non traduit", l.Code, s)
			}
		}
	}
}

// Onglet SSH / FTP du site, compte unique et réglages par site (G-241 à G-245) : traduits en
// français seulement, sur demande de l'utilisateur du 25 nov. 2026 (w3panel-g245-*). Un
// échantillon pris dans chaque bloc doit l'être.
func TestSiteAccountLabelsFrench(t *testing.T) {
	c := cat(t)
	for s, want := range map[string]string{
		"SSH/SFTP Authentication":          "Authentification SSH/SFTP",
		"%proto% Authentication":           "Authentification %proto%",
		"SSH / SFTP connection":            "Connexion SSH / SFTP",
		"FTP connection":                   "Connexion FTP",
		"Copy all":                         "Tout copier",
		"Password (SSH/SFTP)":              "Mot de passe (SSH/SFTP)",
		"FTPS Password":                    "Mot de passe FTPS",
		"The site account has been saved.": "Le compte du site a été enregistré.",
		"Unchanged (not shown)":            "Inchangé (non affiché)",
		"Too many SSH keys: 50 at most.":   "Trop de clés SSH : 50 au plus.",
		"The FTPS password must differ from the SSH/SFTP password.": "Le mot de passe FTPS doit différer du mot de passe SSH/SFTP.",
	} {
		if got := c.Trans(s, "messages", "fr", nil); got != want {
			t.Errorf("%q : %q, attendu %q", s, got, want)
		}
	}
}

// Formes plurielles du domaine « security » : la forme est choisie par %count% selon la
// langue, au lieu d'afficher toutes les formes séparées par « | ».
func TestPluralForms(t *testing.T) {
	c := cat(t)
	key := "Too many failed login attempts, please try again in %minutes% minutes."
	for _, tc := range []struct{ locale, count, want string }{
		{"ru", "15", "Слишком много неудачных попыток входа, повторите попытку через 15 минут."},
		{"ru", "2", "Слишком много неудачных попыток входа, повторите попытку через 2 минуты."},
		{"ru", "21", "Слишком много неудачных попыток входа, повторите попытку через 21 минуту."},
		{"pl", "15", "Zbyt wiele nieudanych prób logowania, spróbuj ponownie za 15 minut."},
		{"cs", "3", "Příliš mnoho neúspěšných pokusů o přihlášení, zkuste to prosím znovu za 3 minuty."},
	} {
		got := c.Trans(key, "security", tc.locale, map[string]string{"%minutes%": tc.count, "%count%": tc.count})
		if got != tc.want {
			t.Errorf("%s %s : %q", tc.locale, tc.count, got)
		}
	}
	for _, l := range Locales {
		got := c.Trans(key, "security", l.Code, map[string]string{"%minutes%": "15", "%count%": "15"})
		if strings.Contains(got, "|") {
			t.Errorf("%s : formes plurielles non résolues : %q", l.Code, got)
		}
	}
	// Sans %count%, le texte est rendu tel quel.
	if got := c.Trans("a|b", "messages", "ru", nil); got != "a|b" {
		t.Errorf("sans %%count%% : %q", got)
	}
	for _, tc := range []struct {
		n      int
		locale string
		want   int
	}{
		{1, "fr", 0}, {0, "fr", 0}, {2, "fr", 1}, {1, "de", 0}, {0, "de", 1}, {1, "pt_BR", 0}, {0, "pt_BR", 0},
		{11, "uk", 2}, {22, "uk", 1}, {101, "sr_rs", 0}, {12, "pl", 2}, {22, "pl", 1}, {5, "cs", 2},
		{11, "lt", 2}, {21, "lt", 0}, {19, "ro", 1}, {20, "ro", 2}, {0, "ar", 0}, {3, "ar", 3}, {11, "ar", 4},
		{100, "ar", 5}, {5, "ja_JP", 0}, {5, "zh_HANS", 0}, {1, "hu_hu", 0}, {2, "hu_hu", 1},
	} {
		if got := pluralIndex(tc.n, tc.locale); got != tc.want {
			t.Errorf("pluralIndex(%d, %s) = %d, attendu %d", tc.n, tc.locale, got, tc.want)
		}
	}
}

// G-111 : libellés ajoutés depuis G-086 (Protection, pare-feu, page API, Redis, extensions PHP),
// traduits en français seulement à la demande de l'utilisateur (18 nov. 2026, panneau en français).
func TestFrenchLabelsG111(t *testing.T) {
	c := cat(t)
	for s, want := range map[string]string{
		"Application Firewall": "Pare-feu applicatif", "Blocked IPs": "IP bloquées", "Endpoints": "Points d'accès",
		"Paranoia Level": "Niveau de paranoïa", "Application Firewall (WAF)": "Firewall applicatif (WAF)", "Forbidden PHP extensions": "Extensions PHP interdites", "Collation": "Interclassement",
	} {
		if got := c.Trans(s, "messages", "fr", nil); got != want {
			t.Errorf("%q : %q, attendu %q", s, got, want)
		}
	}
}

// G-130 : libellés des comptes SFTP et de l'onglet Paramètres > SSH / FTP, traduits en
// français seulement à la demande de l'utilisateur (19 nov. 2026).
func TestFrenchLabelsG130(t *testing.T) {
	c := cat(t)
	for s, want := range map[string]string{
		"SFTP Users": "Utilisateurs SFTP", "New SFTP User": "Nouvel utilisateur SFTP", "SSH key": "Clé SSH",
		"Minimum Password Length":                 "Longueur minimale du mot de passe",
		"Allow login with user name and password": "Permettre la connexion par nom d'utilisateur et mot de passe",
		// G-131 : avertissement pendant la création d'un site.
		"The site is being created: this can take a minute or more. Do not close or reload this page.": "Le site est en cours de création : cela peut prendre une minute ou plus. Ne fermez pas et ne rechargez pas cette page.",
		"At least one SSH key is required: password login is disabled for SFTP.":                       "Au moins une clé SSH est requise : la connexion par mot de passe est désactivée pour le SFTP.",
		"Login with an SSH key only: password login is disabled in Settings > SSH / FTP.":              "Connexion par clé SSH seulement : la connexion par mot de passe est désactivée dans Paramètres > SSH / FTP.",
	} {
		if got := c.Trans(s, "messages", "fr", map[string]string{"%min%": "6", "%max%": "32"}); got != want {
			t.Errorf("%q : %q, attendu %q", s, got, want)
		}
	}
}

// G-138 : libellés de l'onglet Paramètres > Applications, en français seulement.
func TestFrenchLabelsG138(t *testing.T) {
	c := cat(t)
	for s, want := range map[string]string{
		"Applications": "Applications", "Installed Applications": "Applications installées", "Repository": "Dépôt",
		"Update available": "Mise à jour disponible", "Up to date": "À jour", "With W3Panel": "Avec W3Panel", "W3Panel package": "Paquet W3Panel",
		"Copy the command":           "Copier la commande",
		"Updates available: %count%": "Mises à jour disponibles : 3",
		"The panel does not update the applications: the command copied from the Action column is to be run as root on the server.": "Le panneau ne met pas à jour les applications : la commande copiée depuis la colonne Action est à lancer en root sur le serveur.",
	} {
		if got := c.Trans(s, "messages", "fr", map[string]string{"%count%": "3"}); got != want {
			t.Errorf("%q : %q, attendu %q", s, got, want)
		}
	}
}

// G-139 : libellés de la page ModSecurity reformulés pour les novices, en français seulement.
func TestFrenchLabelsG139(t *testing.T) {
	c := cat(t)
	for s, want := range map[string]string{
		"Site Application":                 "Application du site",
		"Other application or custom site": "Autre application ou site sur mesure",
		"Choose the application installed on this site. The firewall then avoids blocking its normal actions, such as saving a post in WordPress. Protection against attacks stays active in every case.": "Choisissez l'application installée sur ce site. Le pare-feu évite alors de bloquer ses actions normales, comme enregistrer un article dans WordPress. La protection contre les attaques reste active dans tous les cas.",
		"Detection only: attacks are recorded in the events, nothing is blocked. Blocking: attacks are refused. Start with detection, check the events, then switch to blocking.":                         "Détection seule : les attaques sont notées dans les événements, rien n'est bloqué. Blocage : les attaques sont refusées. Commencez par la détection, vérifiez les événements, puis passez au blocage.",
	} {
		if got := c.Trans(s, "messages", "fr", nil); got != want {
			t.Errorf("%q : %q, attendu %q", s, got, want)
		}
	}
}

// G-142 : libellés de la rubrique Protection > Connexion d'un site (limite des tentatives de
// connexion), en français seulement (onglet demandé en français par l'utilisateur, 20 nov. 2026).
func TestFrenchLabelsG142(t *testing.T) {
	c := cat(t)
	for s, want := range map[string]string{
		"Login":                                         "Connexion",
		"Limit login attempts":                          "Limiter les tentatives de connexion",
		"Login Page Address":                            "Adresse de la page de connexion",
		"Attempts per Minute":                           "Tentatives par minute",
		"This value should be between 1 and 60.":        "Cette valeur doit être comprise entre 1 et 60.",
		"Login attempt limit settings have been saved.": "Les réglages de la limite des tentatives de connexion ont été enregistrés.",
		"Only the sending of the form is counted: displaying the login page is never limited. The address of the visitor is not blocked, its attempts are slowed down. The vhost of the site must keep %token%.": "Seul l'envoi du formulaire est compté : l'affichage de la page de connexion n'est jamais limité. L'adresse du visiteur n'est pas bloquée, ses tentatives sont ralenties. Le vhost du site doit garder {{settings}}.",
	} {
		if got := c.Trans(s, "messages", "fr", map[string]string{"%token%": "{{settings}}"}); got != want {
			t.Errorf("%q : %q, attendu %q", s, got, want)
		}
	}
}

// G-143 : « Site User » se dit « Compte UNIX » (demande de l'utilisateur, 20 nov. 2026). L'ancienne
// traduction, « Gestionnaire du site », se confondait avec le rôle « Gestionnaire de site ».
func TestFrenchLabelsG143(t *testing.T) {
	c := cat(t)
	for s, want := range map[string]string{
		"Site User":                           "Compte UNIX",
		"Site User Settings":                  "Compte UNIX",
		"Site User Password":                  "Mot de passe du compte UNIX",
		"Site User Settings have been saved.": "Identifiants du compte UNIX sauvegardés.",
		"Site Manager":                        "Gestionnaire de site",
	} {
		if got := c.Trans(s, "messages", "fr", nil); got != want {
			t.Errorf("%q : %q, attendu %q", s, got, want)
		}
	}
}

// G-149 : simulation d'une mise à jour (Paramètres > Applications), libellés en français.
func TestFrenchLabelsG149(t *testing.T) {
	c := cat(t)
	for s, want := range map[string]string{
		"Simulate":                  "Simuler",
		"High risk":                 "Risque élevé",
		"Warning: database server":  "Attention : serveur de bases de données",
		"Rollback":                  "Retour arrière",
		"No service restarts.":      "Aucun service ne redémarre.",
		"Simulation: %application%": "Simulation : nginx",
		"New packages:":             "Paquets nouveaux :",
		"Nothing was installed: this is what the update would do.": "Rien n'a été installé : voici ce que ferait la mise à jour.",
	} {
		if got := c.Trans(s, "messages", "fr", map[string]string{"%application%": "nginx"}); got != want {
			t.Errorf("%q : %q, attendu %q", s, got, want)
		}
	}
}

// G-225 : libellés et messages laissés en anglais depuis G-188 (ACME-DNS, Applications, clés
// d'API, antivirus, socket Unix) traduits en français seulement (demande de l'utilisateur, 24 nov. 2026).
func TestFrenchLabelsG225(t *testing.T) {
	c := cat(t)
	for s, want := range map[string]string{
		"ACME-DNS Server":    "Serveur ACME-DNS",
		"Check Delegation":   "Vérifier la délégation",
		"Package lists":      "Listes de paquets",
		"Every %count% days": "Tous les 3 jours",
		"Regenerate":         "Régénérer",
		"Add my address":     "Ajouter mon adresse",
		"Scan now":           "Analyser maintenant",
		"In quarantine":      "En quarantaine",
		"Move %file% to quarantine? It leaves the site.": "Mettre a.php en quarantaine ? Il quitte le site.",
		"Daemon mode":        "Mode du démon",
		"ClamAV is enabled.": "ClamAV est activé.",
		"A scan of this site is already queued or running.": "Une analyse de ce site est déjà en attente ou en cours.",
		"Inside the zone. Empty: ns.<zone>.":                "Dans la zone. Vide : ns.<zone>.",
		"App Listens On":                                    "L'application écoute sur",
		"Remote Host":                                       "Hôte distant",
		"Remote User":                                       "Utilisateur distant",
		"Remote Port":                                       "Port distant",
		"Cloud Snapshots":                                   "Snapshots cloud",
		"Local, on this server, alongside the provider":     "Local, sur ce serveur, en plus de l'hébergeur",
		"Overview":                                          "Vue d'ensemble",
		"Set up the schedule":                               "Planifier",
		"Change the hosting provider? The automatic snapshots of %provider% stop; its access, settings and existing snapshots are kept.": "Changer d'hébergeur ? Les snapshots automatiques de %provider% s'arrêtent ; son accès, ses réglages et ses snapshots existants sont gardés.",
		"What does this page back up?": "Que sauvegarde cette page ?",
	} {
		if got := c.Trans(s, "messages", "fr", map[string]string{"%count%": "3", "%file%": "a.php"}); got != want {
			t.Errorf("%q : %q, attendu %q", s, got, want)
		}
	}
}

// G-295 : la page des comptes du panneau s'appelle « Clients » (« Customers » en anglais),
// demande de l'utilisateur du 28 nov. 2026. Les clés restent les textes d'origine ; la
// suppression d'un client a sa propre clé, « User has been deleted. » restant celle des
// comptes des sites.
func TestCustomerLabelsG295(t *testing.T) {
	c := cat(t)
	for s, want := range map[string][2]string{
		"Users":                      {"Customers", "Clients"},
		"Add User":                   {"Add Customer", "Ajouter un client"},
		"New User":                   {"New Customer", "Nouveau client"},
		"No users found.":            {"No customers found.", "Aucun client trouvé."},
		"User has been added.":       {"Customer has been added.", "Client ajouté."},
		"User has been updated.":     {"Customer has been updated.", "Client mis à jour."},
		"Customer has been deleted.": {"Customer has been deleted.", "Client supprimé."},
		"Delete the user %name%? Their API keys are revoked.": {"Delete the customer bob? Their API keys are revoked.", "Supprimer le client bob ? Ses clés d'API sont révoquées."},
		"User has been deleted.":                              {"User has been deleted.", "Utilisateur supprimé."},
	} {
		for i, l := range []string{"en", "fr"} {
			if got := c.Trans(s, "messages", l, map[string]string{"%name%": "bob"}); got != want[i] {
				t.Errorf("%s %q : %q, attendu %q", l, s, got, want[i])
			}
		}
	}
	// Les autres langues gardent leur traduction de la suppression.
	if got := c.Trans("Customer has been deleted.", "messages", "de", nil); got != "Benutzer wurde gelöscht." {
		t.Errorf("de : %q", got)
	}
}

// G-296 : le rôle « Utilisateur » s'appelle « Client » (« Customer »), demande de l'utilisateur
// du 28 nov. 2026. Clé propre au rôle (« Customer ») ; « User » garde « Utilisateur » ailleurs
// (propriétaire d'une clé d'API). Les autres langues gardent leur traduction du rôle.
func TestCustomerRoleG296(t *testing.T) {
	c := cat(t)
	for l, want := range map[string]string{"en": "Customer", "fr": "Client", "de": "Benutzer", "zh_TW": "使用者"} {
		if got := c.Trans("Customer", "messages", l, nil); got != want {
			t.Errorf("%s : %q, attendu %q", l, got, want)
		}
	}
	if got := c.Trans("User", "messages", "fr", nil); got != "Utilisateur" {
		t.Errorf("User : %q", got)
	}
	help := "The key has the rights of this user in the panel, limited by its scopes: a user only reaches their own sites. It stops working when the user is disabled or deleted."
	if got := c.Trans(help, "messages", "fr", nil); !strings.Contains(got, "un client n'atteint que ses propres sites") {
		t.Errorf("aide de la clé d'API : %q", got)
	}
	if got := c.Trans(help, "messages", "en", nil); !strings.Contains(got, "a customer only reaches") {
		t.Errorf("aide de la clé d'API (en) : %q", got)
	}
}

// G-210 (AG-55) : messages de validation traduits : catalogue messages, puis validators, puis
// messages de longueur par leur forme (nombre gardé, pluriel) ; inconnu ou anglais : inchangé.
func TestTransValidation(t *testing.T) {
	c := cat(t)
	for msg, want := range map[string]string{
		"This value should not be blank.":                                "Cette valeur ne doit pas être vide.",
		"Port is already in use.":                                        "Port déjà utilisé.",
		"This value is too short. It should have 8 characters or more.":  "Cette valeur est trop courte. Elle doit avoir au minimum 8 caractères.",
		"This value is too short. It should have 1 character or more.":   "Cette valeur est trop courte. Elle doit avoir au minimum 1 caractère.",
		"This value is too long. It should have 100 characters or less.": "Cette valeur est trop longue. Elle doit avoir au maximum 100 caractères.",
		"This value is not a valid email address.":                       "Cette valeur n'est pas une adresse e-mail valide.",
		"Message inconnu.": "Message inconnu.",
	} {
		if got := c.TransValidation(msg, "fr"); got != want {
			t.Errorf("%q : %q, attendu %q", msg, got, want)
		}
	}
	if got := c.TransValidation("This value is too short. It should have 8 characters or more.", "en"); got != "This value is too short. It should have 8 characters or more." {
		t.Errorf("anglais : %q", got)
	}
}

// G-298 : tableau de bord d'un client, traduit en français (comme G-292).
func TestFrenchLabelsG298(t *testing.T) {
	c := cat(t)
	for s, want := range map[string]string{
		"Resources allocated to your sites":        "Ressources allouées à vos sites",
		"No site is attached to your account yet.": "Aucun site n'est encore rattaché à votre compte.",
		"Allocated Memory":                         "Mémoire allouée",
		"Allocated CPU":                            "Processeur alloué",
		"Allocated Processes":                      "Processus alloués",
		"Disk Used":                                "Disque utilisé",
		"Allocated":                                "Allouée",
	} {
		if got := c.Trans(s, "messages", "fr", nil); got != want {
			t.Errorf("%q : %q, attendu %q", s, got, want)
		}
	}
}

// Onglet Git (G-339) : tous les libellés des gabarits du module sont traduits en français, sur
// demande de l'utilisateur du 2 déc. 2026 (w3panel-g339-*) ; les messages du module aussi
// (échantillon). wpanelctl et la description de l'API restent en anglais.
func TestFrenchLabelsGitG339(t *testing.T) {
	c := cat(t)
	files, err := filepath.Glob("../../web/templates/Module/Git/*.twig")
	if err != nil || len(files) == 0 {
		t.Fatalf("gabarits introuvables : %v", err)
	}
	re := regexp.MustCompile(`\bt\("((?:[^"\\]|\\.)*)"`)
	// Identiques en français (G-355 : titre de la page de réglages ; G-395 : fenêtre du commit ;
	// G-421 : dépôt local ; G-422 : Push et Pull, termes de Git gardés).
	same := map[string]bool{"Versions": true, "Date": true, "Modules": true, "Message": true, "Application": true, "Commit": true, "Push": true, "Pull": true}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(data), -1) {
			if got := c.Trans(m[1], "messages", "fr", nil); got == m[1] && !same[m[1]] {
				t.Errorf("%s : %q non traduit", filepath.Base(f), m[1])
			}
		}
	}
	for s, want := range map[string]string{
		"Directory of the repository":                   "Dossier du dépôt",
		"Other directory":                               "Autre dossier",
		"Site root":                                     "Racine du site",
		"GitHub (private)":                              "GitHub (privé)",
		"The site has been updated.":                    "Le site a été mis à jour.",
		"This branch does not exist in the repository.": "Cette branche n'existe pas dans le dépôt.",
		// G-403 : commandes après la mise à jour (messages du module).
		"The commands after update have been saved.":   "Les commandes après la mise à jour ont été enregistrées.",
		"The commands are too long: 50 lines at most.": "Les commandes sont trop longues : 50 lignes au plus.",
	} {
		if got := c.Trans(s, "messages", "fr", nil); got != want {
			t.Errorf("%q : %q, attendu %q", s, got, want)
		}
	}
}

// G-345 (demande de l'utilisateur, 2 déc. 2026) : carte Domains de l'onglet Settings et messages
// des domaines associés traduits en français.
func TestFrenchLabelsDomainsG345(t *testing.T) {
	c := cat(t)
	data, err := os.ReadFile("../../web/templates/Frontend/Site/settings.html.twig")
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	start, end := strings.Index(body, `id="domains"`), strings.Index(body, "{#- Bloc « Compte UNIX »")
	if start < 0 || end < start {
		t.Fatal("carte Domains introuvable")
	}
	re := regexp.MustCompile(`\bt\("((?:[^"\\]|\\.)*)"`)
	labels := []string{"The domain %domain% has been added.", "The domain %domain% has been updated.", "The domain %domain% has been removed.",
		"Wildcard domains need ACME-DNS (Settings > ACME-DNS): their certificate can only be obtained by DNS.", "This domain is not an associated domain of the site.",
		"This domain is already used by the site %site%.", "This domain is the domain of the panel.",
		"The certificate of the site is being updated with its domains in the background. A notification tells you if a domain could not be validated."}
	for _, m := range re.FindAllStringSubmatch(body[start:end], -1) {
		labels = append(labels, strings.ReplaceAll(m[1], `\"`, `"`))
	}
	for _, l := range labels {
		if got := c.Trans(l, "messages", "fr", nil); got == l {
			t.Errorf("non traduit en français : %q", l)
		}
	}
	if got := c.Trans("This domain is already used by the site %site%.", "messages", "fr", map[string]string{"%site%": "shop.test"}); got != "Ce domaine est déjà utilisé par le site shop.test." {
		t.Errorf("paramètre : %q", got)
	}
}

// G-404 (actions personnalisées d'un site, 5 déc. 2026) : libellés des gabarits (carte de
// l'onglet Settings, fenêtres, menu et tuiles de la navigation du site) et messages traduits en
// français.
func TestFrenchLabelsSiteActionsG404(t *testing.T) {
	c := cat(t)
	re := regexp.MustCompile(`\bt\("((?:[^"\\]|\\.)*)"`)
	for _, f := range []string{
		"../../web/templates/Frontend/Site/Partial/site-actions-card.html.twig",
		"../../web/templates/Frontend/Site/Partial/site-action-form.html.twig",
		"../../web/templates/UI/site-action-dialog.html.twig",
	} {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(data), -1) {
			if got := c.Trans(m[1], "messages", "fr", nil); got == m[1] {
				t.Errorf("%s : %q non traduit", filepath.Base(f), m[1])
			}
		}
	}
	for _, s := range []string{
		"The label is required (40 characters at most).",
		"The directory must be a path relative to the directory of the site, without “..”.",
		"The commands are required.",
		"A site has 20 actions at most.",
		"The action %label% has been added.",
		"The action %label% has been saved.",
		"The action %label% has been deleted.",
		"The action %label% has started.",
		"The action %label% is already running.",
		"Running",
	} {
		if got := c.Trans(s, "messages", "fr", nil); got == s {
			t.Errorf("%q non traduit", s)
		}
	}
}

// Module MCP, lot M1 (G-414) : onglet MCP Access et messages du module traduits en français.
func TestFrenchLabelsMcpG414(t *testing.T) {
	c := cat(t)
	files, err := filepath.Glob("../../web/templates/Module/Mcp/*.twig")
	if err != nil || len(files) == 0 {
		t.Fatalf("gabarits introuvables : %v", err)
	}
	re := regexp.MustCompile(`\bt\("((?:[^"\\]|\\.)*)"`)
	same := map[string]bool{"Actions": true, "Date": true} // identiques en français
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(data), -1) {
			if got := c.Trans(m[1], "messages", "fr", nil); got == m[1] && !same[m[1]] {
				t.Errorf("%s : %q non traduit", filepath.Base(f), m[1])
			}
		}
	}
	for s, want := range map[string]string{
		"MCP Access":                      "Accès MCP",
		"The token could not be created.": "Le jeton n'a pas pu être créé.",
		"This token cannot be revoked.":   "Ce jeton ne peut pas être révoqué.",
		"The token has been revoked: MCP clients that use it are refused from now on.": "Le jeton a été révoqué : les clients MCP qui l'utilisent sont refusés dès maintenant.",
	} {
		if got := c.Trans(s, "messages", "fr", nil); got != want {
			t.Errorf("%q : %q, attendu %q", s, got, want)
		}
	}
}

// G-427 : jeton MCP en lecture seule ; libellés traduits dans toutes les langues à la demande de
// l'utilisateur (7 déc. 2026). « Access » et « Full access » l'étaient déjà.
func TestMcpReadOnlyLabelsG427(t *testing.T) {
	c := cat(t)
	labels := []string{
		"An AI assistant that supports MCP (Claude Code, Cursor…) can work on this site with a token: its files, under its Linux account like the file manager, its databases, its logs, its Node.js version and its Redis. A token opens this site only: no command, no other site, no setting of the panel. A read-only token cannot change anything.",
		"Copy the token now: it is shown only once and cannot be read again. Anyone who has it can read the files and databases of this site until it expires or is revoked.",
		// G-463 : trois accès au lieu de la case « lecture seule ».
		"Reads the files, databases, logs and settings of the site, and changes nothing.",
		"Also changes the files of the site and the rows of its databases.",
		"Also creates, changes and deletes databases and tables, and changes the settings of the site.",
		"The access of a token cannot be changed later.",
		"Read only", "Read and Write", "Access", "Full access",
	}
	for _, l := range Locales {
		if l.Code == "en" {
			continue
		}
		for _, s := range labels {
			if got := c.Trans(s, "messages", l.Code, nil); got == s {
				t.Errorf("%s : %q non traduit", l.Code, s)
			}
		}
	}
}

// Libellés ajoutés depuis G-367 (G-387 à G-423 : actions shell, alertes, suspension, SQLite,
// MCP, Git), restés en français seul jusqu'au 7 déc. 2026, puis traduits dans toutes les langues
// à la demande de l'utilisateur (G-427) : un échantillon de chaque lot doit l'être partout.
func TestLabelsSinceG367Translated(t *testing.T) {
	c := cat(t)
	sample := []string{
		"The commands could not be saved.", "No custom action yet.", "Link SQLite3 database",
		"Reminder interval (hours)", "Suspended by an administrator: visitors receive a 503 page.",
		"Command for Claude Code", "Add files first.", "Also send the tracked files that the .gitignore excludes",
		"Roll back the local repository",
	}
	for _, l := range Locales {
		if l.Code == "en" {
			continue
		}
		for _, s := range sample {
			if got := c.Trans(s, "messages", l.Code, nil); got == s {
				t.Errorf("%s : %q non traduit", l.Code, s)
			}
		}
	}
}

// G-440 (lot O3) : onglet « Modules externes », en anglais et en français ; les autres langues
// sont couvertes par TestExternalModuleLabelsG449.
func TestFrenchLabelsExternalModulesG440(t *testing.T) {
	c := cat(t)
	for _, s := range []string{"Built-in modules", "External modules", "Approve and install", "Requested permissions",
		"Run PHP scripts on the sites it created, under their account", "Delete the data of the module",
		"The module has been uninstalled. Its data is kept.", "This server reads the test catalog instead of the official one."} {
		if got := c.Trans(s, "messages", "fr", nil); got == s {
			t.Errorf("%q non traduit", s)
		}
	}
}

// G-441 (lot O4) : pages des modules externes, en anglais et en français ; les autres langues
// sont couvertes par TestExternalModuleLabelsG449.
func TestFrenchLabelsModulePagesG441(t *testing.T) {
	c := cat(t)
	for _, s := range []string{
		"Module unavailable",
		"The module does not answer or its answer could not be read. The rest of the panel keeps working.",
		"Your request may have been processed: check before sending it again.",
		"This task is no longer available.",
		"Shown only once: copy it now.",
		"Shown here once the task is finished.",
		"Already shown, or no longer available.",
		"This page has changed or is too old. Check it and try again.",
	} {
		if got := c.Trans(s, "messages", "fr", nil); got == s {
			t.Errorf("%q non traduit", s)
		}
	}
}

// Lot O5a (G-442) : causes d'échec d'une tâche d'un module externe, données par le panneau.
func TestFrenchLabelsModuleJobsG442(t *testing.T) {
	c := cat(t)
	for _, s := range []string{
		"The task took more than one hour.",
		"The module stopped during the task.",
		"The panel was restarted during the task.",
		"The task failed: what it created is being removed.",
		"A site it created could not be removed: an administrator must delete it.",
		"External module: a site could not be removed",
	} {
		if got := c.Trans(s, "messages", "fr", nil); got == s {
			t.Errorf("%q non traduit", s)
		}
	}
}

// G-448 : page de configuration d'un module externe, dans toutes les langues du panneau.
func TestModuleConfigLabelsG448(t *testing.T) {
	c := cat(t)
	vars := map[string]string{"%memory%": "128", "%cpu%": "50", "%tasks%": "32"}
	for _, l := range strings.Fields("ar bg bs cs da de es fa fi fr gr he hu_hu id it ja_JP ka_ge ko lt nl pl pt_BR ro ru sk sr_rs th tr uk vi zh_HANS zh_TW") {
		for _, s := range []string{"Minimum role", "Previous version", "W3Panel version required", "System account", "Data directory", "Resource limits",
			"The API of the panel is stopped: these addresses do not answer until the w3panel-api service is started.", "Each request needs an API key that has the scope shown."} {
			if got := c.Trans(s, "messages", l, nil); got == s || got == "" {
				t.Errorf("%s : %q non traduit", l, s)
			}
		}
		const limits = "%memory% MB of memory, %cpu%% of a processor, %tasks% processes"
		got := c.Trans(limits, "messages", l, vars)
		if got == c.Trans(limits, "messages", "en", vars) || !strings.Contains(got, "128") || !strings.Contains(got, "50") || !strings.Contains(got, "32") || strings.Contains(got, "%cpu%") {
			t.Errorf("%s : limites : %q", l, got)
		}
	}
}

// G-449 : libellés des modules externes (G-440 à G-442) dans toutes les langues du panneau.
func TestExternalModuleLabelsG449(t *testing.T) {
	c := cat(t)
	sources := []string{
		"Built-in modules",
		"External modules",
		"No permission requested.",
		"Hosts the panel contacts for the module:",
		"Hosts archives are downloaded from:",
		"Official modules, signed by the publisher of W3Panel and downloaded on request. Each one runs apart from the panel, under its own account, with only the permissions you approve.",
		"Catalog read on %date%.",
		"This server reads the test catalog instead of the official one.",
		"The module catalog could not be read or its signature could not be verified. Installed modules keep working.",
		"No external module is available yet.",
		"The module does not answer. See its logs.",
		"The module reports a problem:",
		"Available version",
		"No version of this module works with this version of W3Panel or this processor architecture.",
		"Approved permissions",
		"Requested permissions",
		"Go back to version %version%? The data of the module goes back to its state before the update.",
		"Disable this module? It is stopped; its data and the sites it created are kept.",
		"Update this module to version %version%? Its data is saved first.",
		"This version asks for more than what you approved:",
		"This module asks for the following permissions. It can do nothing else on the server.",
		"Approve and update",
		"Approve and install",
		"Uninstall %name%",
		"The sites created by the module are never touched. Its data is kept, and found again if you reinstall it, unless you check the box.",
		"Delete the data of the module",
		"Read the name, the system and the W3Panel version of the server",
		"Read the installed PHP versions and their extensions",
		"Read the available database engines, without their passwords",
		"Read the name and e-mail address of the customers, at the request of an administrator",
		"Have the panel read public pages on the hosts listed below",
		"Create sites, with the limits of an ordinary creation",
		"Create databases on the sites it created",
		"Change the data in the databases of the sites it created",
		"Put archives downloaded from the hosts listed below on the sites it created",
		"Read the files of the sites it created",
		"Change the files of the sites it created",
		"Run PHP scripts on the sites it created, under their account",
		"Give a site it created to a customer, at the request of an administrator",
		"Send an e-mail to the customer of a site it created",
		"Write in the audit log",
		"The module catalog has been read again.",
		"The module has been installed.",
		"The module has been updated.",
		"The previous version of the module is back.",
		"The module has been uninstalled. Its data is kept.",
		"The module has been uninstalled and its data deleted.",
		"Another operation on a module is in progress. Try again in a moment.",
		"This module is already installed.",
		"This module is not installed.",
		"Enable the module first.",
		"The catalog no longer offers this version. Check the page again.",
		"The permissions of the module must be approved. Check them again.",
		"There is no previous version to go back to.",
		"The module did not start correctly: the operation was undone. The details are in the log of the panel.",
		"Module unavailable",
		"The module does not answer or its answer could not be read. The rest of the panel keeps working.",
		"Your request may have been processed: check before sending it again.",
		"This task is no longer available.",
		"Shown only once: copy it now.",
		"Shown here once the task is finished.",
		"Already shown, or no longer available.",
		"This page has changed or is too old. Check it and try again.",
		"The task took more than one hour.",
		"The module stopped during the task.",
		"The panel was restarted during the task.",
		"The task failed: what it created is being removed.",
		"A site it created could not be removed: an administrator must delete it.",
		"External module: a site could not be removed",
	}
	vars := regexp.MustCompile(`%[a-z]+%`)
	for _, l := range Locales {
		if l.Code == "en" {
			continue
		}
		for _, s := range sources {
			got := c.Trans(s, "messages", l.Code, nil)
			if got == s || got == "" {
				t.Errorf("%s : %q non traduit", l.Code, s)
			}
			if want := vars.FindString(s); want != "" && !strings.Contains(got, want) {
				t.Errorf("%s : %q sans %s", l.Code, got, want)
			}
		}
	}
}

// G-454 : tous les textes du module Staging, dans toutes les langues du panneau. Ils sont lus à la
// source (gabarits, module, cœur) : un texte ajouté ou changé sans traduction fait échouer l'essai.
func TestStagingLabelsG454(t *testing.T) {
	c := cat(t)
	sources := map[string]bool{"Staging": true}
	for _, x := range []struct {
		glob string
		text *regexp.Regexp
		min  int
	}{
		{"web/templates/Module/Staging/*.twig", regexp.MustCompile(`\bt\("([^"]+)"`), 50},
		{"internal/modules/staging/panel.go", regexp.MustCompile(`"([A-Z][a-z]+ [^"]+)"`), 15},
		{"internal/modules/staging/module.go", regexp.MustCompile(`return "(Copy [^"]+)"`), 1},
		{"internal/sitestaging/*.go", regexp.MustCompile(`(?:refuse|message)\("([^"]+)"`), 15},
	} {
		files, err := filepath.Glob(filepath.Join("..", "..", filepath.FromSlash(x.glob)))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range x.text.FindAllStringSubmatch(string(b), -1) {
				sources[m[1]] = true
				n++
			}
		}
		if n < x.min {
			t.Errorf("%s : %d textes trouvés", x.glob, n)
		}
	}
	sources[stagingname.MsgReserved] = true
	delete(sources, "The CSRF token is invalid.") // réponse 403 brute, comme partout dans le panneau
	// Textes courts que certaines langues écrivent comme l'anglais.
	same := map[string]bool{"Staging": true, "SSL/TLS": true, "Application": true, "Domain": true, "Port %port%": true, "Unix socket": true}
	vars := regexp.MustCompile(`%[a-z]+%`)
	for _, l := range Locales {
		if l.Code == "en" {
			continue
		}
		for s := range sources {
			got := c.Trans(s, "messages", l.Code, nil)
			if got == "" || got == s && !same[s] && (l.Code != "nl" || s != "Databases") { // même mot en néerlandais
				t.Errorf("%s : %q non traduit", l.Code, s)
			}
			want, have := vars.FindAllString(s, -1), vars.FindAllString(got, -1)
			slices.Sort(want)
			slices.Sort(have)
			if !slices.Equal(want, have) {
				t.Errorf("%s : %q : valeurs %v, attendu %v", l.Code, got, have, want)
			}
		}
	}
}

// En arabe, persan et hébreu, « .env » s'affiche « env. » si une marque gauche-droite (U+200E) ne
// précède pas le point (G-456) ; de même « .git », « .gitignore » et « .claude » (G-457).
func TestDotFilesRightToLeftG456(t *testing.T) {
	// Nom écrit en dur dans un gabarit : <bdi dir="ltr">.
	hard := regexp.MustCompile(`<[a-z]+[^>]*>\.[a-z]+<`)
	files, err := filepath.Glob(filepath.Join("..", "..", "web", "templates", "Module", "*", "*.twig"))
	if err != nil || len(files) < 10 {
		t.Fatalf("%d gabarits, %v", len(files), err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range hard.FindAllString(string(b), -1) {
			if !strings.HasPrefix(m, `<bdi dir="ltr"`) {
				t.Errorf("%s : %s", f, m)
			}
		}
	}
	bare := regexp.MustCompile(`(^|[^A-Za-z0-9_/\x{200E}])\.(env|git|gitignore|claude)\b`)
	for _, l := range []string{"ar", "fa", "he"} {
		b, err := os.ReadFile(filepath.Join("translations", "messages."+l+".xlf"))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, m := range regexp.MustCompile(`<target>(.*)</target>`).FindAllStringSubmatch(string(b), -1) {
			text := html.UnescapeString(m[1])
			n += strings.Count(text, "\u200e.")
			if bare.MatchString(text) {
				t.Errorf("%s : %s", l, text)
			}
		}
		if n < 20 {
			t.Errorf("%s : %d noms de fichiers marqués", l, n)
		}
	}
}

// G-474 : les écrans des journaux (page Logs, onglet Logs d'un site, carte « Log events » des
// alertes) sont traduits partout. Chaque libellé de leurs gabarits a une entrée dans chaque
// catalogue ; la traduction peut être identique à l'anglais (« Live », « Service »).
func TestLogLabelsTranslated(t *testing.T) {
	label := regexp.MustCompile(`\bt\("([^"]+)"`)
	labels := []string{"Advanced logs", "Log files", "Log events", "Open Logs", "Notify administrators of", "Show in Logs",
		"Critical events", "Critical events and repeated errors", "Last hour", "Last 7 days", "All levels", "Error and above"}
	b, err := os.ReadFile("../../web/templates/UI/log-viewer.html.twig")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range label.FindAllStringSubmatch(string(b), -1) {
		labels = append(labels, m[1])
	}
	if len(labels) < 60 {
		t.Fatalf("%d libellés trouvés", len(labels))
	}
	labelsTranslated(t, labels)
}

// G-477 : réglage « nouveaux sites » des modules traduit dans toutes les langues.
func TestNewSitesLabelsTranslated(t *testing.T) {
	labelsTranslated(t, []string{"Enable on new sites", "Checked automatically when a site is created, except for reverse proxies and staging copies. Existing sites are not changed.",
		"Everyone who has access to a new site gets a terminal in the browser.", "The module will be enabled on new sites.", "The module will not be enabled on new sites."})
}

// labelsTranslated : libellés présents dans le catalogue de chaque langue, anglais excepté.
func labelsTranslated(t *testing.T, labels []string) {
	t.Helper()
	for _, l := range Locales {
		if l.Code == "en" {
			continue
		}
		b, err := os.ReadFile(filepath.Join("translations", "messages."+l.Code+".xlf"))
		if os.IsNotExist(err) { // « fi_fi » : catalogue de la langue seule
			parent, _, _ := strings.Cut(l.Code, "_")
			b, err = os.ReadFile(filepath.Join("translations", "messages."+parent+".xlf"))
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range labels {
			if s != "PID" && !strings.Contains(string(b), "<source>"+s+"</source>") {
				t.Errorf("%s : %q non traduit", l.Code, s)
			}
		}
	}
}

// G-504 : accès MCP par le domaine du site, traduit dans toutes les langues.
func TestMcpDomainLabelsG504(t *testing.T) {
	c := cat(t)
	for _, l := range Locales {
		if l.Code == "en" {
			continue
		}
		for _, s := range []string{
			"Access through the domain of the site", "Run this command in a terminal, not in a chat.",
			"If the site already has a page at /mcp, visitors no longer see it.",
			"The vhost of this site no longer contains {{settings}}: an administrator must put it back first, in the Vhost tab.",
			"The vhost of this site already has its own rule for /mcp: an administrator must remove it first, in the Vhost tab.",
		} {
			if got := c.Trans(s, "messages", l.Code, nil); got == s {
				t.Errorf("%s : %q non traduit", l.Code, s)
			}
		}
	}
}

// G-506 : l'adresse par le domaine du site n'accepte que les jetons du client du site (SEC2-02),
// et l'infobulle des jetons de l'éditeur de vhost, dits dans toutes les langues.
func TestLabelsG506(t *testing.T) {
	c := cat(t)
	for _, l := range Locales {
		if l.Code == "en" {
			continue
		}
		for _, s := range []string{
			"The address through the domain of the site only accepts the tokens of the customer of the site: those of an administrator or of a site manager are refused, because the customer controls this domain.",
			"Placeholders filled in by the panel",
		} {
			if got := c.Trans(s, "messages", l.Code, nil); got == s {
				t.Errorf("%s : %q non traduit", l.Code, s)
			}
		}
	}
}
