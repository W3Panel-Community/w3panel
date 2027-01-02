package rootop

import (
	"bytes"
	"encoding/pem"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"w3panel/internal/phpfpm"
)

// Contrôles de contenu des fichiers écrits par « w3panel-root file » (file.go). Chaque
// fichier a une forme fermée : ce que le panneau écrit aujourd'hui, rien de plus. Un contenu
// d'une autre forme est refusé, même s'il était inoffensif.

// lines découpe un contenu en lignes, sans la dernière ligne vide d'un fichier terminé par un
// saut de ligne. Refus : caractère de contrôle (hors saut de ligne et tabulation).
func lines(content []byte) ([]string, error) {
	for _, c := range content {
		if (c < 0x20 && c != '\n' && c != '\t') || c == 0x7f {
			return nil, refuse("caractère de contrôle dans le contenu")
		}
	}
	out := strings.Split(string(content), "\n")
	if n := len(out); n > 0 && out[n-1] == "" {
		out = out[:n-1]
	}
	return out, nil
}

// matchContent : contenu d'une seule ligne (saut de ligne final facultatif) de la forme re.
func matchContent(content []byte, re *regexp.Regexp, want string) error {
	if !re.Match(bytes.TrimSuffix(content, []byte("\n"))) {
		return refuse("%s", want)
	}
	return nil
}

var (
	redisConfRe   = regexp.MustCompile(`^MAXMEMORY=[0-9]{1,6}mb$`)
	panelDomainRe = regexp.MustCompile(`^` + domainPat + `$`)
	acmeContentRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,512}$`)
)

// checkPool : le pool PHP-FPM d'un site est rendu ici (phpfpm.Build) à partir du compte nommé
// dans le contenu reçu et de ses réglages PHP (phpfpm.ParseLimits), puis comparé à ce contenu. PHP-FPM lit ses pools en root : un pool
// libre lancerait du PHP sous n'importe quel compte (« user = root ») ou écrirait ses journaux
// n'importe où.
func checkPool(a *accounts, version, domain string, content []byte) error {
	m := poolUserRe.FindSubmatch(content)
	if m == nil {
		return refuse("pool sans ligne « user = <compte> »")
	}
	user := string(m[1])
	if _, err := a.site(user); err != nil {
		return err
	}
	// Pool au nom d'un compte (G-358) : celui de ce compte seulement.
	if !strings.Contains(domain, ".") && domain != user {
		return refuse("pool %s.conf pour le compte %s : un pool au nom d'un compte n'appartient qu'à lui", domain, user)
	}
	// Réglages PHP du site (memory_limit…) : retrouvés dans le contenu, seulement sous leur forme
	// acceptée ; le pool est ensuite rendu ici avec eux et comparé en entier.
	limits, ok := phpfpm.ParseLimits(string(content))
	if !ok {
		return refuse("pool : réglages PHP absents ou de forme refusée")
	}
	want := phpfpm.Build(phpfpm.Pool{Name: domain, Socket: phpfpm.SocketPath(user, version), User: user, Group: user, WebUser: WebServerUser, Limits: limits}) + "\n"
	if string(content) != want {
		return refuse("pool différent de celui que W3Panel écrit pour %s (compte %s, PHP %s)", domain, user, version)
	}
	return nil
}

var poolUserRe = regexp.MustCompile(`(?m)^user = ([a-z_][a-z0-9_-]{0,31})$`)

// backupCronRe : tâche de la sauvegarde distante (remotebackup.RenderCron), sous wpanel.
var backupCronRe = regexp.MustCompile(`^MAILTO=""\n0 (?:[0-9]|1[0-9]|2[0-3]|\*/(?:[1-9]|1[0-9]|2[0-3])) \* \* \* wpanel /usr/bin/nice -n 10 /usr/bin/ionice -c2 -n7 /usr/bin/wpanelctl remote-backup:create --delay=true 2>&1 \| /usr/bin/systemd-cat -t w3panel-cron\n$`)

func checkBackupCron(content []byte) error {
	if !backupCronRe.Match(content) {
		return refuse("tâche de sauvegarde distante attendue")
	}
	return nil
}

// cronFieldRe : champ de planification (chiffres, « * », « / », « , », « - »).
var cronFieldRe = regexp.MustCompile(`^[0-9*/,-]{1,16}$`)

// checkSiteCron : fichier /etc/cron.d/<compte> (cronjobs.Content). cron lance chaque ligne sous
// le compte nommé en sixième champ : ce doit être le compte du fichier, jamais root. Aucune
// autre variable que MAILTO="" (SHELL ou PATH changeraient ce qui est lancé).
func checkSiteCron(account string, content []byte) error {
	ls, err := lines(content)
	if err != nil {
		return err
	}
	if len(ls) == 0 || ls[0] != `MAILTO=""` || !bytes.HasSuffix(content, []byte("\n")) {
		return refuse(`fichier cron : première ligne MAILTO="" et saut de ligne final attendus`)
	}
	for i, l := range ls[1:] {
		f := strings.SplitN(l, " ", 7)
		if len(f) != 7 || f[5] != account || strings.TrimSpace(f[6]) == "" || strings.Contains(l, "\t") {
			return refuse("fichier cron, ligne %d : « <planification> %s <commande> » attendu", i+2, account)
		}
		for _, field := range f[:5] {
			if !cronFieldRe.MatchString(field) {
				return refuse("fichier cron, ligne %d : planification %q", i+2, field)
			}
		}
	}
	return nil
}

// checkLogrotate : le fichier logrotate d'un site est le modèle du paquet rempli pour le
// compte, rien d'autre (logrotate tourne en root et lance les scripts « postrotate »).
func (h *Host) checkLogrotate(account string, content []byte) error {
	tpl, err := os.ReadFile(h.fs(logrotateTemplate))
	if err != nil {
		return err
	}
	want := strings.NewReplacer("{{user}}", account, "{{group}}", account).Replace(string(tpl)) + "\n"
	if string(content) != want {
		return refuse("fichier logrotate différent du modèle du paquet (%s)", logrotateTemplate)
	}
	return nil
}

// logrotateSignature : première ligne des fichiers logrotate écrits par W3Panel.
func logrotateSignature(account string, content []byte) error {
	first, _, _ := strings.Cut(string(content), "\n")
	if first != nginxLogRoot+"/"+account+"/*.log {" {
		return refuse("fichier logrotate d'une autre origine")
	}
	return nil
}

// checkPEM : blocs PEM des types donnés, sans rien d'autre.
func checkPEM(content []byte, types ...string) error {
	rest, blocks := content, 0
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if !slices.Contains(types, b.Type) {
			return refuse("bloc PEM %q inattendu", b.Type)
		}
		blocks++
	}
	if blocks == 0 || len(bytes.TrimSpace(rest)) != 0 {
		return refuse("contenu PEM attendu (%s)", strings.Join(types, ", "))
	}
	return nil
}

// commentRe : ligne de commentaire sans antislash (pas de continuation de ligne).
var commentRe = regexp.MustCompile(`^#[^\\]*$`)

var wafSettingsRes = []*regexp.Regexp{
	regexp.MustCompile(`^SecAction "id:900000,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx\.blocking_paranoia_level=[1-4]"$`),
	regexp.MustCompile(`^SecAction "id:900110,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx\.inbound_anomaly_score_threshold=[0-9]{1,5},setvar:tx\.outbound_anomaly_score_threshold=[0-9]{1,5}"$`),
}

// checkWAFSettings : réglages du pare-feu applicatif du serveur (waf.RenderSettings) : niveau
// de paranoïa et seuils, deux lignes SecAction de forme fixe.
func checkWAFSettings(content []byte) error {
	ls, err := lines(content)
	if err != nil {
		return err
	}
	seen := 0
	for i, l := range ls {
		switch {
		case commentRe.MatchString(l):
		case seen < len(wafSettingsRes) && wafSettingsRes[seen].MatchString(l):
			seen++
		default:
			return refuse("réglages du pare-feu applicatif, ligne %d : forme inattendue", i+1)
		}
	}
	if seen != len(wafSettingsRes) {
		return refuse("réglages du pare-feu applicatif incomplets")
	}
	return nil
}

// Règles d'un site (waf.Render), entre « modsecurity_rules ' » et « '; ».
var (
	wafEngineRe = regexp.MustCompile(`^  SecRuleEngine (On|DetectionOnly)$`)
	wafRuleRes  = []*regexp.Regexp{
		// Accès MCP par le domaine du site (G-504) : une adresse fixe, qu'un jeton protège.
		regexp.MustCompile(`^  SecRule REQUEST_FILENAME "@streq /mcp" "id:10999,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off,ctl:requestBodyAccess=Off"$`),
		regexp.MustCompile(`^  SecAction "id:[0-9]{1,9},phase:1,pass,nolog,t:none,setvar:tx\.(wordpress|nextcloud|drupal)-rule-exclusions-plugin_enabled=1"$`),
		regexp.MustCompile(`^  SecAction "id:[0-9]{1,9},phase:1,pass,nolog,t:none,ctl:ruleRemoveById=[0-9]{1,6}"$`),
		regexp.MustCompile(`^  SecRule REQUEST_FILENAME "@beginsWith /[A-Za-z0-9._~%/-]*" "id:[0-9]{1,9},phase:1,pass,nolog,t:none,ctl:ruleRemoveById=[0-9]{1,6}"$`),
	}
)

// checkWAFSite : fichier du pare-feu applicatif d'un site. nginx l'inclut : le journal d'audit
// est ouvert par root, et une règle libre pourrait en nommer un autre.
func checkWAFSite(domain string, content []byte) error {
	ls, err := lines(content)
	if err != nil {
		return err
	}
	bad := func(i int) error {
		return refuse("pare-feu applicatif de %s, ligne %d : forme inattendue", domain, i+1)
	}
	i := 0
	for i < len(ls) && commentRe.MatchString(ls[i]) {
		i++
	}
	for _, want := range []string{"modsecurity on;", "modsecurity_rules '"} {
		if i >= len(ls) || ls[i] != want {
			return bad(i)
		}
		i++
	}
	if i >= len(ls) || !wafEngineRe.MatchString(ls[i]) {
		return bad(i)
	}
	i++
	if i >= len(ls) || ls[i] != "  SecAuditLog "+wafAuditDir+"/"+domain+".log" {
		return bad(i)
	}
	for i++; i < len(ls) && ls[i] != "';"; i++ {
		if !slices.ContainsFunc(wafRuleRes, func(re *regexp.Regexp) bool { return re.MatchString(ls[i]) }) {
			return bad(i)
		}
	}
	if i != len(ls)-1 {
		return bad(i)
	}
	return nil
}

// htpasswdRe : « utilisateur:empreinte », une ligne.
var htpasswdRe = regexp.MustCompile(`^[^:\s]{1,255}:[!-~]{1,255}\n$`)

func checkHtpasswd(content []byte) error {
	if !htpasswdRe.Match(content) {
		return refuse("ligne « utilisateur:empreinte » attendue")
	}
	return nil
}

// checkRanges : fichier de plages d'adresses inclus par nginx : une plage (ou une adresse) par
// ligne entre prefix et suffix, puis la ligne last si elle est donnée. Fichier vide accepté
// (état posé par l'installation).
func checkRanges(content []byte, prefix, suffix, last string) error {
	ls, err := lines(content)
	if err != nil {
		return err
	}
	if len(ls) == 0 {
		return nil
	}
	if last != "" {
		if ls[len(ls)-1] != last {
			return refuse("dernière ligne %q attendue", last)
		}
		ls = ls[:len(ls)-1]
	}
	for i, l := range ls {
		v, ok := strings.CutPrefix(l, prefix)
		if ok {
			v, ok = strings.CutSuffix(v, suffix)
		}
		if !ok {
			return refuse("ligne %d : « %s<plage>%s » attendu", i+1, prefix, suffix)
		}
		if !canonicalRange(v) {
			return refuse("ligne %d : plage d'adresses %q", i+1, v)
		}
	}
	return nil
}

// canonicalRange : plage ou adresse IPv4 ou IPv6 sans zone, écrite sous sa forme canonique
// (celle que le panneau écrit, sitesecurity.Cloudflare). netip.ParseAddr accepte une adresse
// IPv6 suivie de « %<zone> », et la zone est un texte quelconque (espaces, « ; », accolades) :
// sans ce refus, une ligne « set_real_ip_from <adresse>%<zone> … ; » passait le contrôle, et
// nginx lisait la suite comme d'autres directives du contexte http (ARC2-011). La comparaison
// avec la forme réécrite ne laisse passer que des chiffres, « . », « : » et « / ».
func canonicalRange(v string) bool {
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Addr().Zone() == "" && p.String() == v
	}
	a, err := netip.ParseAddr(v)
	return err == nil && a.Zone() == "" && a.String() == v
}

// phpForbiddenLineRe : ligne de la liste des extensions désactivées, lue par w3panel-php :
// nom seul ou précédé de sa portée, « * » (toutes les versions) ou une version (G-292).
var phpForbiddenLineRe = regexp.MustCompile(`^(?:(?:\*|[5-9]\.[0-9]) )?[a-z][a-z0-9_]{1,31}$`)

func checkPHPForbidden(content []byte) error {
	ls, err := lines(content)
	if err != nil {
		return err
	}
	for i, l := range ls {
		if !commentRe.MatchString(l) && !phpForbiddenLineRe.MatchString(l) {
			return refuse("extensions désactivées, ligne %d : « [version|*] extension » attendu", i+1)
		}
	}
	return nil
}

// knownHostRe : ligne de known_hosts (knownhosts.Line) : hôtes, type de clé, clé.
var knownHostRe = regexp.MustCompile(`^[A-Za-z0-9.:_\[\],-]{1,512} (ssh-(rsa|ed25519|dss)|ecdsa-sha2-nistp(256|384|521)|sk-[a-z0-9@.-]{1,64}) [A-Za-z0-9+/]+={0,2}$`)

// maxKnownHostLine : longueur maximale d'une ligne de known_hosts.
const maxKnownHostLine = 8192

func checkKnownHosts(content []byte) error {
	ls, err := lines(content)
	if err != nil {
		return err
	}
	for i, l := range ls {
		if len(l) > maxKnownHostLine || !knownHostRe.MatchString(l) {
			return refuse("known_hosts, ligne %d : « hôte type clé » attendu", i+1)
		}
	}
	return nil
}

// rcloneKeys : clés permises par type de distant, dans les configurations que le panneau écrit
// (remotebackup.RenderConfig). rclone tourne en root (w3panel-rclone) : un distant « local »
// lirait et écrirait les fichiers du serveur, et « ssh = <commande> » d'un distant sftp
// lancerait cette commande en root.
var rcloneKeys = map[string]map[string]bool{
	"s3":    toSet("type", "provider", "env_auth", "acl", "storage_class", "region", "endpoint", "access_key_id", "secret_access_key"),
	"drive": toSet("type", "scope", "service_account_credentials"),
	"sftp":  toSet("type", "shell_type", "disable_hashcheck", "host", "user", "pass", "key_file", "port", "known_hosts_file"),
}

// rcloneKeyNameRe : nom d'un fichier de clé privée dans RcloneKeysDir.
var rcloneKeyNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// rcloneKeyRe : nom d'une clé de configuration de rclone.
var rcloneKeyRe = regexp.MustCompile(`^[a-z_]{1,64}$`)

// CheckRcloneConf contrôle une configuration de rclone écrite par le panneau : une seule
// section [remote], d'un type connu, avec les seules clés que le panneau pose. Une
// configuration personnalisée s'écrit à la main, en root, dans rclone.conf : elle ne passe pas
// par ici.
func CheckRcloneConf(content []byte) error {
	ls, err := lines(content)
	if err != nil {
		return err
	}
	if len(ls) < 2 || ls[0] != "[remote]" {
		return refuse("configuration de rclone : section [remote] attendue")
	}
	values := map[string]string{}
	for i, l := range ls[1:] {
		k, v, ok := strings.Cut(l, " = ")
		if !ok || !rcloneKeyRe.MatchString(k) || strings.ContainsAny(v, "\t") {
			return refuse("configuration de rclone, ligne %d : « clé = valeur » attendu", i+2)
		}
		if _, dup := values[k]; dup {
			return refuse("configuration de rclone : clé %q en double", k)
		}
		values[k] = v
	}
	// env_auth sans clés (G-265) : rclone prendrait les identifiants AWS de l'environnement de
	// root (fichiers, variables, rôle de la machine).
	if values["type"] == "s3" && values["env_auth"] == "true" && (values["access_key_id"] == "" || values["secret_access_key"] == "") {
		return refuse("configuration de rclone : env_auth sans access_key_id ni secret_access_key")
	}
	allowed, ok := rcloneKeys[values["type"]]
	if !ok {
		return refuse("configuration de rclone : type %q non géré par le panneau", values["type"])
	}
	for k, v := range values {
		if !allowed[k] {
			return refuse("configuration de rclone : clé %q non permise pour le type %s", k, values["type"])
		}
		switch k {
		case "known_hosts_file":
			if v != rcloneKnownHosts && v != rcloneKnownHostsTmp {
				return refuse("configuration de rclone : known_hosts_file hors de %s", rcloneDir)
			}
		case "key_file":
			// Clé sous RcloneKeysDir seulement, sans sous-dossier (G-265, LP-AUDIT-142).
			name, ok := strings.CutPrefix(v, RcloneKeysDir+"/")
			if !ok || !rcloneKeyNameRe.MatchString(name) {
				return refuse("configuration de rclone : key_file hors de %s", RcloneKeysDir)
			}
		case "shell_type":
			if v != "unix" {
				return refuse("configuration de rclone : shell_type %q", v)
			}
		}
	}
	return nil
}

// appPortRe : contenu du fichier du port d'une application en mode port (G-266).
var appPortRe = regexp.MustCompile(`^APP_PORT=([0-9]{4,5})\n$`)

// checkAppPort : « APP_PORT=<port> » sur une ligne, port de 1024 à 65535 (rien d'autre : le
// fichier est lu par systemd comme fichier d'environnement du relais).
func checkAppPort(c []byte) error {
	m := appPortRe.FindSubmatch(c)
	if m == nil {
		return refuse("port de l'application : « APP_PORT=<port> » attendu")
	}
	if p, _ := strconv.Atoi(string(m[1])); p < 1024 || p > 65535 {
		return refuse("port de l'application : %s hors de 1024 à 65535", m[1])
	}
	return nil
}
